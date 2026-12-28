#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(jj --no-pager root 2>/dev/null || git rev-parse --show-toplevel 2>/dev/null || (cd "$(dirname "$0")/.." && pwd))"
cd "$ROOT_DIR"

exec python3 - "$ROOT_DIR" "$@" <<'PY'
import argparse
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


PRERELEASE_RE = re.compile(r"(?:^|[.-])(alpha|beta|rc|dev|pre)(?:[.-]?\d+)?$", re.IGNORECASE)
BRANCH_REFS = {"main", "master"}


def parse_args(root_dir: str, argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="scripts/check-upstream-drift.sh",
        description="Check upstream GitHub refs for all targets pinned in conformance/upstream-lock.json.",
    )
    parser.add_argument(
        "--lockfile",
        default=os.environ.get("UPSTREAM_LOCKFILE", os.path.join(root_dir, "conformance", "upstream-lock.json")),
        help="Path to upstream lockfile JSON (default: conformance/upstream-lock.json).",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Stdout report format (default: markdown).",
    )
    parser.add_argument(
        "--json-out",
        default="",
        help="Optional file path to write the structured JSON drift report.",
    )
    parser.add_argument(
        "--markdown-out",
        default="",
        help="Optional file path to write the Markdown drift report.",
    )
    parser.add_argument(
        "--fail-on-drift",
        action="store_true",
        help="Exit with code 3 when one or more targets have drifted (and no API errors occurred).",
    )
    parser.add_argument(
        "--github-api-base",
        default=os.environ.get("GITHUB_API_BASE", "https://api.github.com"),
        help="GitHub REST API base URL (default: https://api.github.com).",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=int(os.environ.get("UPSTREAM_DRIFT_MAX_RETRIES", "2")),
        help="Maximum retries for transient network/5xx errors (default: 2).",
    )
    parser.add_argument(
        "--retry-delay",
        type=float,
        default=float(os.environ.get("UPSTREAM_DRIFT_RETRY_DELAY", "1.0")),
        help="Base delay in seconds for exponential retry backoff (default: 1.0).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=float(os.environ.get("UPSTREAM_DRIFT_TIMEOUT", "15.0")),
        help="Per-request HTTP timeout in seconds (default: 15.0).",
    )
    return parser.parse_args(argv)


class APIError(Exception):
    def __init__(self, message: str, status: int | None = None, rate_limited: bool = False):
        super().__init__(message)
        self.status = status
        self.rate_limited = rate_limited


def parse_repo_slug(repo_url: str) -> str:
    parsed = urllib.parse.urlparse(repo_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"invalid repository URL: {repo_url!r}")
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(parts) < 2:
        raise ValueError(f"cannot extract owner/repo from URL: {repo_url!r}")
    owner, repo = parts[0], parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]
    return f"{owner}/{repo}"


def format_reset_time(reset_header: str | None) -> str:
    if not reset_header:
        return "unknown"
    try:
        ts = int(reset_header)
        return dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OSError):
        return reset_header


def github_get_json(
    api_base: str,
    path: str,
    token: str,
    timeout: float,
    max_retries: int,
    retry_delay: float,
    allow_404: bool = False,
):
    url = api_base.rstrip("/") + path
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "ucp-ap2-go-upstream-drift",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    attempt = 0
    while True:
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw)
        except urllib.error.HTTPError as exc:
            status = exc.code
            body = ""
            try:
                body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                body = ""
            if allow_404 and status == 404:
                return None

            remaining = exc.headers.get("X-RateLimit-Remaining") if exc.headers else None
            reset_at = format_reset_time(exc.headers.get("X-RateLimit-Reset") if exc.headers else None)
            if status == 429 or (status == 403 and (remaining == "0" or "rate limit" in body.lower())):
                hint = "Set GITHUB_TOKEN to raise the GitHub API rate limit." if not token else "Authenticated rate limit exhausted."
                raise APIError(
                    f"GitHub API rate limit exceeded (HTTP {status}, resets at {reset_at}). {hint}",
                    status=status,
                    rate_limited=True,
                )

            if status in (500, 502, 503, 504) and attempt < max_retries:
                attempt += 1
                time.sleep(retry_delay * (2 ** (attempt - 1)))
                continue

            detail = ""
            try:
                msg = json.loads(body).get("message", "")
                if msg:
                    detail = f": {msg}"
            except Exception:
                if body.strip():
                    detail = f": {body.strip()[:200]}"
            raise APIError(f"GitHub API HTTP {status} for {path}{detail}", status=status)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if attempt < max_retries:
                attempt += 1
                time.sleep(retry_delay * (2 ** (attempt - 1)))
                continue
            reason = getattr(exc, "reason", exc)
            raise APIError(f"Network error requesting {path}: {reason}")


def classify_tracking_policy(git_ref: str) -> str:
    if git_ref in BRANCH_REFS:
        return "branch"
    return "release-tag"


def resolve_branch_tip(
    slug: str,
    branch: str,
    api_base: str,
    token: str,
    timeout: float,
    max_retries: int,
    retry_delay: float,
) -> tuple[str, str]:
    encoded = urllib.parse.quote(branch, safe="")
    commit = github_get_json(
        api_base,
        f"/repos/{slug}/commits/{encoded}",
        token,
        timeout,
        max_retries,
        retry_delay,
    )
    sha = (commit or {}).get("sha", "").strip()
    if not sha:
        raise APIError(f"Missing commit SHA for {slug}@{branch}")
    return branch, sha


def resolve_latest_release_tag(
    slug: str,
    pinned_ref: str,
    api_base: str,
    token: str,
    timeout: float,
    max_retries: int,
    retry_delay: float,
) -> tuple[str, str]:
    release = github_get_json(
        api_base,
        f"/repos/{slug}/releases/latest",
        token,
        timeout,
        max_retries,
        retry_delay,
        allow_404=True,
    )
    if release and release.get("tag_name"):
        tag_name = str(release["tag_name"]).strip()
        encoded = urllib.parse.quote(tag_name, safe="")
        commit = github_get_json(
            api_base,
            f"/repos/{slug}/commits/{encoded}",
            token,
            timeout,
            max_retries,
            retry_delay,
        )
        sha = (commit or {}).get("sha", "").strip()
        if not sha:
            raise APIError(f"Missing commit SHA for release tag {slug}@{tag_name}")
        return tag_name, sha

    # Fallback for repositories that publish git tags without GitHub Releases.
    tags = github_get_json(
        api_base,
        f"/repos/{slug}/tags?per_page=100",
        token,
        timeout,
        max_retries,
        retry_delay,
    )
    if not isinstance(tags, list) or not tags:
        raise APIError(f"No releases or tags found for {slug}")

    allow_prerelease = bool(PRERELEASE_RE.search(pinned_ref))
    selected = None
    for item in tags:
        name = str(item.get("name", "")).strip()
        if not name:
            continue
        if not allow_prerelease and PRERELEASE_RE.search(name):
            continue
        selected = item
        break
    if selected is None:
        selected = tags[0]

    tag_name = str(selected.get("name", "")).strip()
    sha = str((selected.get("commit") or {}).get("sha", "")).strip()
    if not tag_name or not sha:
        raise APIError(f"Incomplete tag metadata returned for {slug}")
    return tag_name, sha


def short_sha(sha: str | None) -> str:
    if not sha:
        return "—"
    return f"`{sha[:7]}`"


def render_markdown(report: dict) -> str:
    summary = report["summary"]
    lines = [
        "## Upstream Drift Report",
        "",
        f"- **Lockfile**: `{report['lockfile']}`",
        f"- **Checked at**: `{report['generated_at']}`",
        (
            f"- **Summary**: {summary['total']} targets checked — "
            f"{summary['synced']} synced, {summary['drifted']} drifted, {summary['errors']} errors"
        ),
        "",
        "| Target | Tracking Policy | Pinned Ref | Pinned SHA | Latest Ref | Latest SHA | Status | Diff |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    errors = []
    for target in report["targets"]:
        name = target["name"]
        policy = target["tracking_policy"]
        pinned_ref = f"`{target['pinned_ref']}`"
        pinned_sha = short_sha(target["pinned_sha"])
        latest_ref = f"`{target['latest_ref']}`" if target["latest_ref"] else "—"
        latest_sha = short_sha(target["latest_sha"])
        status_map = {
            "synced": "Synced",
            "drifted": "Drifted",
            "error": "Error",
        }
        status_label = status_map.get(target["status"], target["status"])
        diff_cell = f"[compare]({target['compare_url']})" if target.get("compare_url") else "—"
        lines.append(
            f"| `{name}` | `{policy}` | {pinned_ref} | {pinned_sha} | {latest_ref} | {latest_sha} | {status_label} | {diff_cell} |"
        )
        if target.get("error"):
            errors.append((name, target["error"]))

    if errors:
        lines.extend(["", "### Errors", ""])
        for name, err in errors:
            lines.append(f"- **`{name}`**: {err}")

    return "\n".join(lines) + "\n"


def main() -> int:
    root_dir = sys.argv[1]
    args = parse_args(root_dir, sys.argv[2:])

    lockfile_path = args.lockfile
    if not os.path.isfile(lockfile_path):
        print(f"ERROR: upstream lockfile not found at {lockfile_path}", file=sys.stderr)
        return 1

    try:
        with open(lockfile_path, "r", encoding="utf-8") as fh:
            lock_doc = json.load(fh)
    except Exception as exc:
        print(f"ERROR: failed to parse lockfile {lockfile_path}: {exc}", file=sys.stderr)
        return 1

    targets_map = lock_doc.get("targets")
    if not isinstance(targets_map, dict) or not targets_map:
        print(f"ERROR: lockfile {lockfile_path} has no targets object", file=sys.stderr)
        return 1

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    rel_lockfile = os.path.relpath(lockfile_path, root_dir) if os.path.isabs(lockfile_path) else lockfile_path

    results = []
    synced_count = 0
    drifted_count = 0
    error_count = 0

    for name, cfg in targets_map.items():
        repo_url = str(cfg.get("repository", "")).strip()
        pinned_ref = str(cfg.get("git_ref", "")).strip()
        pinned_sha = str(cfg.get("commit_sha", "")).strip()
        pinned_spec_version = str(cfg.get("spec_version", "")).strip()
        policy = classify_tracking_policy(pinned_ref)

        entry = {
            "name": name,
            "repository": repo_url,
            "repo_slug": "",
            "tracking_policy": policy,
            "pinned_spec_version": pinned_spec_version,
            "pinned_ref": pinned_ref,
            "pinned_sha": pinned_sha,
            "latest_ref": None,
            "latest_sha": None,
            "status": "error",
            "drifted": False,
            "compare_url": None,
            "error": None,
        }

        try:
            slug = parse_repo_slug(repo_url)
            entry["repo_slug"] = slug
            if policy == "branch":
                latest_ref, latest_sha = resolve_branch_tip(
                    slug,
                    pinned_ref,
                    args.github_api_base,
                    token,
                    args.timeout,
                    args.max_retries,
                    args.retry_delay,
                )
                drifted = latest_sha != pinned_sha
            else:
                latest_ref, latest_sha = resolve_latest_release_tag(
                    slug,
                    pinned_ref,
                    args.github_api_base,
                    token,
                    args.timeout,
                    args.max_retries,
                    args.retry_delay,
                )
                drifted = (latest_ref != pinned_ref) or (latest_sha != pinned_sha)

            entry["latest_ref"] = latest_ref
            entry["latest_sha"] = latest_sha
            entry["drifted"] = drifted
            entry["status"] = "drifted" if drifted else "synced"
            if drifted and pinned_sha and latest_sha:
                entry["compare_url"] = f"https://github.com/{slug}/compare/{pinned_sha}...{latest_sha}"
            if drifted:
                drifted_count += 1
            else:
                synced_count += 1
        except (APIError, ValueError) as exc:
            entry["status"] = "error"
            entry["error"] = str(exc)
            error_count += 1
            print(f"ERROR [{name}]: {exc}", file=sys.stderr)

        results.append(entry)

    report = {
        "generated_at": dt.datetime.now(tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "lockfile": rel_lockfile,
        "summary": {
            "total": len(results),
            "synced": synced_count,
            "drifted": drifted_count,
            "errors": error_count,
            "has_drift": drifted_count > 0,
            "has_errors": error_count > 0,
        },
        "targets": results,
    }

    json_text = json.dumps(report, indent=2) + "\n"
    markdown_text = render_markdown(report)

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            fh.write(json_text)
    if args.markdown_out:
        with open(args.markdown_out, "w", encoding="utf-8") as fh:
            fh.write(markdown_text)

    if args.format == "json":
        sys.stdout.write(json_text)
    else:
        sys.stdout.write(markdown_text)

    if error_count > 0:
        return 2
    if args.fail_on_drift and drifted_count > 0:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
PY
