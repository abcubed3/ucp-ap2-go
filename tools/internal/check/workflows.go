package check

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// WorkflowViolation describes a single unpinned or invalid `uses:` reference in
// a GitHub Actions workflow file.
type WorkflowViolation struct {
	File   string
	Line   int
	Uses   string
	Reason string
}

// String formats the violation as "<file>:<line>: unpinned uses <value> (<reason>)".
func (v WorkflowViolation) String() string {
	return fmt.Sprintf("%s:%d: unpinned uses %q (%s)", v.File, v.Line, v.Uses, v.Reason)
}

// RunWorkflows scans every .yml and .yaml file under .github/workflows/ and
// returns an error if any external `uses:` target is not pinned to a full
// 40-character lowercase hexadecimal commit SHA (or sha256 digest for docker://).
func RunWorkflows(root string) error {
	violations, checked, err := checkWorkflowsWithCount(root)
	if err != nil {
		return err
	}
	if len(violations) > 0 {
		for _, v := range violations {
			fmt.Fprintln(os.Stderr, v.String())
		}
		return fmt.Errorf("found %d unpinned GitHub Actions workflow reference(s)", len(violations))
	}
	fmt.Printf("OK: all GitHub Actions workflow uses: references across %d file(s) are pinned.\n", checked)
	return nil
}

// ScanWorkflows scans every .yml and .yaml file under <root>/.github/workflows/
// and returns all pinning violations in deterministic file and line order.
func ScanWorkflows(root string) ([]WorkflowViolation, error) {
	violations, _, err := checkWorkflowsWithCount(root)
	return violations, err
}

func checkWorkflowsWithCount(root string) ([]WorkflowViolation, int, error) {
	workflowsDir := filepath.Join(root, ".github", "workflows")
	entries, err := os.ReadDir(workflowsDir)
	if err != nil {
		return nil, 0, fmt.Errorf("read %s: %w", workflowsDir, err)
	}

	var violations []WorkflowViolation
	checked := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		lower := strings.ToLower(name)
		if !strings.HasSuffix(lower, ".yml") && !strings.HasSuffix(lower, ".yaml") {
			continue
		}
		checked++
		fullPath := filepath.Join(workflowsDir, name)
		data, readErr := os.ReadFile(fullPath) //nolint:gosec // repo-relative workflow path
		if readErr != nil {
			return nil, checked, fmt.Errorf("read %s: %w", fullPath, readErr)
		}
		relPath := filepath.ToSlash(filepath.Join(".github", "workflows", name))
		violations = append(violations, scanWorkflowContent(relPath, string(data))...)
	}

	if checked == 0 {
		return nil, 0, errors.New("no .yml or .yaml workflow files found in .github/workflows")
	}
	return violations, checked, nil
}

func scanWorkflowContent(relPath, content string) []WorkflowViolation {
	var violations []WorkflowViolation
	inBlockScalar := false
	blockIndent := 0
	lineNum := 0

	for rawLine := range strings.SplitSeq(content, "\n") {
		lineNum++
		line := strings.TrimSuffix(rawLine, "\r")
		trimmed := strings.TrimSpace(line)

		if inBlockScalar {
			if trimmed == "" {
				continue
			}
			if leadingSpaces(line) > blockIndent {
				continue
			}
			inBlockScalar = false
		}

		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		if rawUses, ok := extractUsesValue(trimmed); ok {
			usesVal := parseYAMLUsesScalar(rawUses)
			if reason := validateUsesTarget(usesVal); reason != "" {
				violations = append(violations, WorkflowViolation{
					File:   relPath,
					Line:   lineNum,
					Uses:   usesVal,
					Reason: reason,
				})
			}
			continue
		}

		if startsBlockScalar(trimmed) {
			inBlockScalar = true
			blockIndent = leadingSpaces(line)
		}
	}

	return violations
}

func leadingSpaces(line string) int {
	n := 0
	for n < len(line) && (line[n] == ' ' || line[n] == '\t') {
		n++
	}
	return n
}

func extractUsesValue(trimmed string) (string, bool) {
	s := trimmed
	if strings.HasPrefix(s, "-") {
		rest := s[1:]
		if rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
			return "", false
		}
		s = strings.TrimSpace(rest)
	}
	if !strings.HasPrefix(s, "uses:") {
		return "", false
	}
	after := s[len("uses:"):]
	if after != "" && after[0] != ' ' && after[0] != '\t' {
		return "", false
	}
	return strings.TrimSpace(after), true
}

func parseYAMLUsesScalar(raw string) string {
	if raw == "" {
		return ""
	}
	switch raw[0] {
	case '\'', '"':
		quote := raw[0]
		if end := strings.IndexByte(raw[1:], quote); end >= 0 {
			return strings.TrimSpace(raw[1 : 1+end])
		}
		return strings.TrimSpace(raw[1:])
	default:
		return strings.TrimSpace(stripInlineComment(raw))
	}
}

func stripInlineComment(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return s[:i]
		}
	}
	return s
}

func startsBlockScalar(trimmed string) bool {
	// Strip optional leading list marker "- ".
	s := trimmed
	if strings.HasPrefix(s, "-") && len(s) > 1 && (s[1] == ' ' || s[1] == '\t') {
		s = strings.TrimSpace(s[1:])
	}
	_, after, ok := strings.Cut(s, ":")
	if !ok {
		return false
	}
	val := strings.TrimSpace(stripInlineComment(after))
	if val == "" {
		return false
	}
	if val[0] != '|' && val[0] != '>' {
		return false
	}
	// Block scalar headers only contain optional chomping (-/+) and indent digits (1-9).
	for i := 1; i < len(val); i++ {
		c := val[i]
		if c != '-' && c != '+' && (c < '1' || c > '9') {
			return false
		}
	}
	return true
}

func validateUsesTarget(uses string) string {
	if uses == "" {
		return "empty uses reference"
	}
	if strings.HasPrefix(uses, "./") {
		if len(uses) == len("./") {
			return "empty local workflow/action path"
		}
		return ""
	}
	if strings.HasPrefix(uses, "docker://") {
		imageRef := strings.TrimPrefix(uses, "docker://")
		image, digest, ok := strings.Cut(imageRef, "@sha256:")
		if !ok || image == "" || !isLowerHex(digest, 64) {
			return "docker:// reference must be pinned by @sha256:<64-char-lowercase-hex> digest"
		}
		return ""
	}

	target, ref, ok := strings.Cut(uses, "@")
	if !ok || target == "" {
		return "missing @<40-char-commit-sha> pin"
	}
	if !strings.Contains(target, "/") {
		return "external action reference must include owner/repo"
	}
	if !isLowerHex(ref, 40) {
		return "must pin to a 40-character lowercase hexadecimal commit SHA"
	}
	return ""
}

func isLowerHex(s string, wantLen int) bool {
	if len(s) != wantLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
