package check

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DriftOptions configures RunDrift.
type DriftOptions struct {
	Lockfile      string
	Format        string
	JSONOut       string
	MarkdownOut   string
	FailOnDrift   bool
	GitHubAPIBase string
	MaxRetries    int
	RetryDelay    time.Duration
	Timeout       time.Duration
}

// DriftReport matches the JSON contract consumed by .github/workflows/conformance.yml.
type DriftReport struct {
	GeneratedAt string        `json:"generated_at"`
	Lockfile    string        `json:"lockfile"`
	Summary     DriftSummary  `json:"summary"`
	Targets     []DriftTarget `json:"targets"`
}

// DriftSummary aggregates target drift check counts.
type DriftSummary struct {
	Total     int  `json:"total"`
	Synced    int  `json:"synced"`
	Drifted   int  `json:"drifted"`
	Errors    int  `json:"errors"`
	HasDrift  bool `json:"has_drift"`
	HasErrors bool `json:"has_errors"`
}

// DriftTarget records the drift result for one lockfile target.
type DriftTarget struct {
	Name              string  `json:"name"`
	Repository        string  `json:"repository"`
	RepoSlug          string  `json:"repo_slug"`
	TrackingPolicy    string  `json:"tracking_policy"`
	PinnedSpecVersion string  `json:"pinned_spec_version"`
	PinnedRef         string  `json:"pinned_ref"`
	PinnedSHA         string  `json:"pinned_sha"`
	LatestRef         *string `json:"latest_ref"`
	LatestSHA         *string `json:"latest_sha"`
	Status            string  `json:"status"`
	Drifted           bool    `json:"drifted"`
	CompareURL        *string `json:"compare_url"`
	Error             *string `json:"error"`
}

var prereleaseRe = regexp.MustCompile(`(?i)(?:^|[.-])(alpha|beta|rc|dev|pre)(?:[.-]?\d+)?$`)

// RunDrift checks upstream GitHub refs for every target pinned in conformance/upstream-lock.json.
// Exit codes match the legacy Python checker: 0 = ok, 2 = API/network errors, 3 = drift with FailOnDrift.
func RunDrift(ctx context.Context, root string, opts DriftOptions) (int, error) {
	if opts.Format == "" {
		opts.Format = "markdown"
	}
	if opts.Format != "markdown" && opts.Format != "json" {
		return 1, fmt.Errorf("invalid --format %q (expected markdown or json)", opts.Format)
	}
	lockfile := opts.Lockfile
	if lockfile == "" {
		if env := strings.TrimSpace(os.Getenv("UPSTREAM_LOCKFILE")); env != "" {
			lockfile = env
		} else {
			lockfile = filepath.Join(root, "conformance", "upstream-lock.json")
		}
	}
	apiBase := opts.GitHubAPIBase
	if apiBase == "" {
		if env := strings.TrimSpace(os.Getenv("GITHUB_API_BASE")); env != "" {
			apiBase = env
		} else {
			apiBase = "https://api.github.com"
		}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 15 * time.Second
	}
	if opts.RetryDelay <= 0 {
		opts.RetryDelay = time.Second
	}
	if opts.MaxRetries < 0 {
		opts.MaxRetries = 0
	}

	raw, err := os.ReadFile(lockfile) //nolint:gosec // user-specified lockfile path
	if err != nil {
		return 1, fmt.Errorf("upstream lockfile not found at %s: %w", lockfile, err)
	}
	var lockDoc struct {
		Targets map[string]struct {
			Repository  string `json:"repository"`
			GitRef      string `json:"git_ref"`
			CommitSHA   string `json:"commit_sha"`
			SpecVersion string `json:"spec_version"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(raw, &lockDoc); err != nil {
		return 1, fmt.Errorf("failed to parse lockfile %s: %w", lockfile, err)
	}
	if len(lockDoc.Targets) == 0 {
		return 1, fmt.Errorf("lockfile %s has no targets object", lockfile)
	}

	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		token = os.Getenv("GH_TOKEN")
	}
	relLockfile := lockfile
	if filepath.IsAbs(lockfile) {
		if rel, relErr := filepath.Rel(root, lockfile); relErr == nil {
			relLockfile = filepath.ToSlash(rel)
		}
	}

	client := &driftClient{
		httpClient: &http.Client{Timeout: opts.Timeout},
		apiBase:    strings.TrimRight(apiBase, "/"),
		token:      token,
		maxRetries: opts.MaxRetries,
		retryDelay: opts.RetryDelay,
	}

	var results []DriftTarget
	var synced, drifted, errCount int

	for name, cfg := range lockDoc.Targets {
		policy := classifyTrackingPolicy(cfg.GitRef)
		entry := DriftTarget{
			Name:              name,
			Repository:        strings.TrimSpace(cfg.Repository),
			TrackingPolicy:    policy,
			PinnedSpecVersion: strings.TrimSpace(cfg.SpecVersion),
			PinnedRef:         strings.TrimSpace(cfg.GitRef),
			PinnedSHA:         strings.TrimSpace(cfg.CommitSHA),
			Status:            "error",
		}

		slug, slugErr := parseRepoSlug(entry.Repository)
		if slugErr != nil {
			msg := slugErr.Error()
			entry.Error = &msg
			errCount++
			fmt.Fprintf(os.Stderr, "ERROR [%s]: %s\n", name, msg)
			results = append(results, entry)
			continue
		}
		entry.RepoSlug = slug

		var latestRef, latestSHA string
		var resErr error
		var isDrifted bool
		if policy == "branch" {
			latestRef, latestSHA, resErr = client.resolveBranchTip(ctx, slug, entry.PinnedRef)
			isDrifted = latestSHA != entry.PinnedSHA
		} else {
			latestRef, latestSHA, resErr = client.resolveLatestReleaseTag(ctx, slug, entry.PinnedRef)
			isDrifted = latestRef != entry.PinnedRef || latestSHA != entry.PinnedSHA
		}

		if resErr != nil {
			msg := resErr.Error()
			entry.Error = &msg
			errCount++
			fmt.Fprintf(os.Stderr, "ERROR [%s]: %s\n", name, msg)
			results = append(results, entry)
			continue
		}

		entry.LatestRef = &latestRef
		entry.LatestSHA = &latestSHA
		entry.Drifted = isDrifted
		if isDrifted {
			entry.Status = "drifted"
			drifted++
			if entry.PinnedSHA != "" && latestSHA != "" {
				cmp := fmt.Sprintf("https://github.com/%s/compare/%s...%s", slug, entry.PinnedSHA, latestSHA)
				entry.CompareURL = &cmp
			}
		} else {
			entry.Status = "synced"
			synced++
		}
		results = append(results, entry)
	}

	report := DriftReport{
		GeneratedAt: time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		Lockfile:    relLockfile,
		Summary: DriftSummary{
			Total:     len(results),
			Synced:    synced,
			Drifted:   drifted,
			Errors:    errCount,
			HasDrift:  drifted > 0,
			HasErrors: errCount > 0,
		},
		Targets: results,
	}

	jsonBytes, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return 1, err
	}
	jsonText := string(jsonBytes) + "\n"
	mdText := RenderDriftMarkdown(report)

	if opts.JSONOut != "" {
		if err := os.WriteFile(opts.JSONOut, []byte(jsonText), 0o600); err != nil { //nolint:gosec // user-specified output path
			return 1, err
		}
	}
	if opts.MarkdownOut != "" {
		if err := os.WriteFile(opts.MarkdownOut, []byte(mdText), 0o600); err != nil { //nolint:gosec // user-specified output path
			return 1, err
		}
	}

	if opts.Format == "json" {
		_, _ = io.WriteString(os.Stdout, jsonText)
	} else {
		_, _ = io.WriteString(os.Stdout, mdText)
	}

	if errCount > 0 {
		return 2, nil
	}
	if opts.FailOnDrift && drifted > 0 {
		return 3, nil
	}
	return 0, nil
}

// RenderDriftMarkdown renders a DriftReport as a concise GitHub Markdown table.
func RenderDriftMarkdown(report DriftReport) string {
	var b strings.Builder
	s := report.Summary
	b.WriteString("## Upstream Drift Report\n\n")
	fmt.Fprintf(&b, "- **Lockfile**: `%s`\n", report.Lockfile)
	fmt.Fprintf(&b, "- **Checked at**: `%s`\n", report.GeneratedAt)
	fmt.Fprintf(&b, "- **Summary**: %d targets checked — %d synced, %d drifted, %d errors\n\n", s.Total, s.Synced, s.Drifted, s.Errors)
	b.WriteString("| Target | Tracking Policy | Pinned Ref | Pinned SHA | Latest Ref | Latest SHA | Status | Diff |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- |\n")

	var errs []struct{ name, msg string }
	for _, t := range report.Targets {
		latestRef := "—"
		if t.LatestRef != nil {
			latestRef = "`" + *t.LatestRef + "`"
		}
		statusLabel := t.Status
		switch t.Status {
		case "synced":
			statusLabel = "Synced"
		case "drifted":
			statusLabel = "Drifted"
		case "error":
			statusLabel = "Error"
		}
		diffCell := "—"
		if t.CompareURL != nil && *t.CompareURL != "" {
			diffCell = fmt.Sprintf("[compare](%s)", *t.CompareURL)
		}
		latestSHA := ""
		if t.LatestSHA != nil {
			latestSHA = *t.LatestSHA
		}
		fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | %s | %s | %s | %s | %s |\n",
			t.Name, t.TrackingPolicy, t.PinnedRef, shortSHA(t.PinnedSHA), latestRef, shortSHA(latestSHA), statusLabel, diffCell)
		if t.Error != nil && *t.Error != "" {
			errs = append(errs, struct{ name, msg string }{t.Name, *t.Error})
		}
	}
	if len(errs) > 0 {
		b.WriteString("\n### Errors\n\n")
		for _, e := range errs {
			fmt.Fprintf(&b, "- **`%s`**: %s\n", e.name, e.msg)
		}
	}
	return b.String()
}

type driftClient struct {
	httpClient *http.Client
	apiBase    string
	token      string
	maxRetries int
	retryDelay time.Duration
}

func (c *driftClient) getJSON(ctx context.Context, path string, allow404 bool, out any) (bool, error) {
	fullURL := c.apiBase + path
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
		if err != nil {
			return false, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", "ucp-ap2-go-upstream-drift")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}

		resp, err := c.httpClient.Do(req) //nolint:gosec // configured GitHub API base
		if err != nil {
			if attempt < c.maxRetries {
				time.Sleep(c.retryDelay * time.Duration(1<<attempt))
				continue
			}
			return false, fmt.Errorf("network error requesting %s: %w", path, err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			return false, readErr
		}

		status := resp.StatusCode
		if allow404 && status == http.StatusNotFound {
			return false, nil
		}
		if status >= 200 && status < 300 {
			if err := json.Unmarshal(body, out); err != nil {
				return false, err
			}
			return true, nil
		}

		remaining := resp.Header.Get("X-RateLimit-Remaining")
		resetAt := formatResetTime(resp.Header.Get("X-RateLimit-Reset"))
		if status == http.StatusTooManyRequests || (status == http.StatusForbidden && (remaining == "0" || strings.Contains(strings.ToLower(string(body)), "rate limit"))) {
			hint := "Set GITHUB_TOKEN to raise the GitHub API rate limit."
			if c.token != "" {
				hint = "Authenticated rate limit exhausted."
			}
			return false, fmt.Errorf("GitHub API rate limit exceeded (HTTP %d, resets at %s). %s", status, resetAt, hint)
		}
		if (status == 500 || status == 502 || status == 503 || status == 504) && attempt < c.maxRetries {
			time.Sleep(c.retryDelay * time.Duration(1<<attempt))
			continue
		}
		var errDoc struct {
			Message string `json:"message"`
		}
		detail := ""
		if json.Unmarshal(body, &errDoc) == nil && errDoc.Message != "" {
			detail = ": " + errDoc.Message
		} else if trimmed := strings.TrimSpace(string(body)); trimmed != "" {
			if len(trimmed) > 200 {
				trimmed = trimmed[:200]
			}
			detail = ": " + trimmed
		}
		return false, fmt.Errorf("GitHub API HTTP %d for %s%s", status, path, detail)
	}
}

func (c *driftClient) resolveBranchTip(ctx context.Context, slug, branch string) (string, string, error) {
	var doc struct {
		SHA string `json:"sha"`
	}
	if _, err := c.getJSON(ctx, "/repos/"+slug+"/commits/"+url.PathEscape(branch), false, &doc); err != nil {
		return "", "", err
	}
	sha := strings.TrimSpace(doc.SHA)
	if sha == "" {
		return "", "", fmt.Errorf("missing commit SHA for %s@%s", slug, branch)
	}
	return branch, sha, nil
}

func (c *driftClient) resolveLatestReleaseTag(ctx context.Context, slug, pinnedRef string) (string, string, error) {
	var rel struct {
		TagName string `json:"tag_name"`
	}
	found, err := c.getJSON(ctx, "/repos/"+slug+"/releases/latest", true, &rel)
	if err != nil {
		return "", "", err
	}
	if found && strings.TrimSpace(rel.TagName) != "" {
		tagName := strings.TrimSpace(rel.TagName)
		var commit struct {
			SHA string `json:"sha"`
		}
		if _, err := c.getJSON(ctx, "/repos/"+slug+"/commits/"+url.PathEscape(tagName), false, &commit); err != nil {
			return "", "", err
		}
		sha := strings.TrimSpace(commit.SHA)
		if sha == "" {
			return "", "", fmt.Errorf("missing commit SHA for release tag %s@%s", slug, tagName)
		}
		return tagName, sha, nil
	}

	var tags []struct {
		Name   string `json:"name"`
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	if _, err := c.getJSON(ctx, "/repos/"+slug+"/tags?per_page=100", false, &tags); err != nil {
		return "", "", err
	}
	if len(tags) == 0 {
		return "", "", fmt.Errorf("no releases or tags found for %s", slug)
	}
	allowPre := prereleaseRe.MatchString(pinnedRef)
	idx := 0
	foundTag := false
	for i, t := range tags {
		name := strings.TrimSpace(t.Name)
		if name == "" {
			continue
		}
		if !allowPre && prereleaseRe.MatchString(name) {
			continue
		}
		idx = i
		foundTag = true
		break
	}
	if !foundTag {
		idx = 0
	}
	tagName := strings.TrimSpace(tags[idx].Name)
	sha := strings.TrimSpace(tags[idx].Commit.SHA)
	if tagName == "" || sha == "" {
		return "", "", errors.New("incomplete tag metadata returned for " + slug)
	}
	return tagName, sha, nil
}

func classifyTrackingPolicy(gitRef string) string {
	switch strings.TrimSpace(gitRef) {
	case "main", "master":
		return "branch"
	default:
		return "release-tag"
	}
}

func parseRepoSlug(repoURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(repoURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid repository URL: %q", repoURL)
	}
	var parts []string
	for p := range strings.SplitSeq(strings.Trim(u.Path, "/"), "/") {
		if p != "" {
			parts = append(parts, p)
		}
	}
	if len(parts) < 2 {
		return "", fmt.Errorf("cannot extract owner/repo from URL: %q", repoURL)
	}
	repo := strings.TrimSuffix(parts[1], ".git")
	return parts[0] + "/" + repo, nil
}

func formatResetTime(raw string) string {
	if raw == "" {
		return "unknown"
	}
	ts, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return raw
	}
	return time.Unix(ts, 0).UTC().Format("2006-01-02T15:04:05Z")
}

func shortSHA(sha string) string {
	if sha == "" {
		return "—"
	}
	if len(sha) > 7 {
		return "`" + sha[:7] + "`"
	}
	return "`" + sha + "`"
}
