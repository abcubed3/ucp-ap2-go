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
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path


DEFAULT_BASE_URL = "https://stitch.googleapis.com/v2alpha"
REPO_SLUG = "abcubed3/ucp-ap2-go"
ALL_STREAMS = (
    "protocol-drift-conformance",
    "security-lint-invariants",
    "benchmarks-test-coverage",
    "release-docs-oss-health",
)
WORKSPACE_MODULES = (
    "ap2",
    "ucp",
    "otel/ap2",
    "otel/ucp",
    "connect",
    "examples",
    "tools",
)
LINT_MODULES = WORKSPACE_MODULES + ("conformance",)
MAX_PAYLOAD_BYTES = 512 * 1024
STITCH_LIMIT_BYTES = 10 * 1024 * 1024
TAIL_CHARS = 3500
MAX_LINT_ISSUES = 150
MAX_VULN_FINDINGS = 100


# ---------------------------------------------------------------------------
# CLI & configuration helpers
# ---------------------------------------------------------------------------

def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="scripts/sync-stitch-sdk-streams.sh",
        description="Collect SDK engineering data streams for ucp-ap2-go and sync rolling contexts to Stitch Loop.",
    )
    parser.add_argument(
        "--stream",
        action="append",
        default=[],
        help=f"Stream(s) to sync (comma-separated or repeatable). Allowed: all, {', '.join(ALL_STREAMS)}. Default: all.",
    )
    parser.add_argument(
        "--workspace",
        default=os.environ.get("STITCH_WORKSPACE", ""),
        help="Stitch Loop workspace ID (defaults to STITCH_WORKSPACE, then .stitch.json).",
    )
    parser.add_argument(
        "--base-url",
        default=os.environ.get("STITCH_BASE_URL", DEFAULT_BASE_URL),
        help=f"Stitch API base URL (default: STITCH_BASE_URL or {DEFAULT_BASE_URL}).",
    )
    parser.add_argument(
        "--context-id",
        default=os.environ.get("STITCH_CONTEXT_ID", ""),
        help="Optional explicit context ID override (valid only when running a single stream).",
    )
    parser.add_argument(
        "--benchtime",
        default="50ms",
        help="Benchmark duration passed to 'go test -benchtime' (default: 50ms).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate Stitch schema and preview create/edit requests without mutating remote state.",
    )
    parser.add_argument(
        "--skip-remote-lookup",
        action="store_true",
        help="Skip calling 'stitch find contexts' (useful for offline/unauthenticated --dry-run checks).",
    )
    parser.add_argument(
        "--out-dir",
        default="",
        help="Optional directory to write <stream>.json, <stream>.md, and combined summary.md.",
    )
    return parser.parse_args(argv)


def resolve_streams(raw_values: list[str]) -> list[str]:
    if not raw_values:
        return list(ALL_STREAMS)
    selected: list[str] = []
    for raw in raw_values:
        for item in raw.split(","):
            name = item.strip()
            if not name:
                continue
            if name == "all":
                for s in ALL_STREAMS:
                    if s not in selected:
                        selected.append(s)
            elif name in ALL_STREAMS:
                if name not in selected:
                    selected.append(name)
            else:
                raise ValueError(
                    f"Unknown stream {name!r}. Allowed values: all, {', '.join(ALL_STREAMS)}"
                )
    if not selected:
        return list(ALL_STREAMS)
    return selected


def resolve_workspace(root_dir: Path, explicit: str) -> str:
    if explicit.strip():
        return explicit.strip()
    stitch_cfg = root_dir / ".stitch.json"
    if stitch_cfg.is_file():
        data = json.loads(stitch_cfg.read_text(encoding="utf-8"))
        ws = str(data.get("workspace", "")).strip()
        if ws:
            return ws
    raise RuntimeError(
        "No Stitch workspace configured. Pass --workspace, set STITCH_WORKSPACE, or run 'stitch config set workspace <id>'."
    )


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def truncate_tail(text: str, limit: int = TAIL_CHARS) -> str:
    cleaned = text.strip()
    if len(cleaned) <= limit:
        return cleaned
    return "...(truncated)\n" + cleaned[-limit:]


def run_cmd(
    cmd: list[str],
    cwd: Path,
    timeout: int = 120,
    env_extra: dict[str, str] | None = None,
) -> tuple[int, str, str, float, bool]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    start = time.monotonic()
    try:
        res = subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return res.returncode, res.stdout, res.stderr, round(time.monotonic() - start, 2), False
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return 124, out, err + f"\ncommand timed out after {timeout}s", round(time.monotonic() - start, 2), True
    except OSError as exc:
        return 127, "", str(exc), round(time.monotonic() - start, 2), False


def detect_commit(root_dir: Path) -> str:
    for cmd in (
        ["jj", "--no-pager", "log", "--no-graph", "-r", "@-", "-T", "commit_id.short(12)"],
        ["git", "rev-parse", "--short=12", "HEAD"],
    ):
        rc, out, _, _, _ = run_cmd(cmd, cwd=root_dir, timeout=5)
        if rc == 0 and out.strip():
            return out.strip()
    return "unknown"


def detect_go_version(root_dir: Path) -> str:
    rc, out, _, _, _ = run_cmd(["go", "version"], cwd=root_dir, timeout=5)
    if rc == 0 and out.strip():
        return out.strip()
    return "unknown"


def read_repo_version(root_dir: Path) -> str:
    cl_file = root_dir / "CHANGELOG.md"
    if cl_file.is_file():
        for line in cl_file.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^## \[([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)\]", line)
            if m:
                return f"v{m.group(1)}"
    for cmd in (
        ["jj", "--no-pager", "tag", "list", "-T", 'if(!remote, name ++ "\\n")', "glob:ap2/v*"],
        ["git", "tag", "-l", "ap2/v*", "--sort=-v:refname"],
    ):
        rc, out, _, _, _ = run_cmd(cmd, cwd=root_dir, timeout=5)
        if rc == 0:
            vers = [ln.strip().removeprefix("ap2/") for ln in out.splitlines() if ln.strip().startswith("ap2/v")]
            if vers:
                vers.sort(
                    key=lambda v: tuple(int(p) for p in re.sub(r"-.*", "", v.lstrip("v")).split(".")[:3]),
                    reverse=True,
                )
                return vers[0]
    return "unknown"


def get_github_token(root_dir: Path) -> str:
    for key in ("GITHUB_TOKEN", "GH_TOKEN"):
        val = os.environ.get(key, "").strip()
        if val:
            return val
    if shutil.which("gh"):
        rc, out, _, _, _ = run_cmd(["gh", "auth", "token"], cwd=root_dir, timeout=10)
        if rc == 0 and out.strip():
            return out.strip()
    return ""


def gh_api_json(root_dir: Path, path: str, timeout: int = 20) -> tuple[bool, object, str]:
    if not shutil.which("gh"):
        return False, None, "gh CLI not installed"
    rc, out, err, _, _ = run_cmd(["gh", "api", path], cwd=root_dir, timeout=timeout)
    if rc != 0:
        return False, None, truncate_tail(err or out, 400)
    try:
        return True, json.loads(out), ""
    except json.JSONDecodeError as exc:
        return False, None, f"invalid JSON from gh api: {exc}"


def parse_go_test_json(raw_stdout: str) -> dict:
    packages: dict[str, dict] = {}
    failing_tests: list[dict] = []
    test_outputs: dict[tuple[str, str], list[str]] = {}
    passed_tests = 0
    failed_tests = 0
    skipped_tests = 0

    for line in raw_stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        pkg = str(ev.get("Package", ""))
        action = str(ev.get("Action", ""))
        test = str(ev.get("Test", ""))
        output = str(ev.get("Output", ""))
        if not pkg:
            continue
        entry = packages.setdefault(
            pkg,
            {
                "package": pkg,
                "status": "unknown",
                "tests_passed": 0,
                "tests_failed": 0,
                "tests_skipped": 0,
                "elapsed_seconds": 0.0,
                "coverage_pct": None,
                "no_test_files": False,
            },
        )
        if output:
            if "[no test files]" in output:
                entry["no_test_files"] = True
            m_cov = re.search(r"coverage:\s+([0-9]+(?:\.[0-9]+)?)%\s+of\s+statements", output)
            if m_cov:
                entry["coverage_pct"] = float(m_cov.group(1))
            if test:
                buf = test_outputs.setdefault((pkg, test), [])
                if len(buf) < 20:
                    buf.append(output.rstrip())
        if test:
            if action == "pass":
                entry["tests_passed"] += 1
                passed_tests += 1
            elif action == "fail":
                entry["tests_failed"] += 1
                failed_tests += 1
                snippet = "\n".join(test_outputs.get((pkg, test), [])[-8:])
                failing_tests.append({
                    "package": pkg,
                    "test": test,
                    "elapsed_seconds": ev.get("Elapsed"),
                    "output_tail": truncate_tail(snippet, 500),
                })
            elif action == "skip":
                entry["tests_skipped"] += 1
                skipped_tests += 1
        else:
            if action in ("pass", "fail", "skip"):
                entry["status"] = action
                if isinstance(ev.get("Elapsed"), (int, float)):
                    entry["elapsed_seconds"] = round(float(ev["Elapsed"]), 3)

    return {
        "packages": list(packages.values()),
        "tests_passed": passed_tests,
        "tests_failed": failed_tests,
        "tests_skipped": skipped_tests,
        "failing_tests": failing_tests[:40],
    }


def parse_json_stream(raw_text: str) -> list[dict]:
    """Parse concatenated JSON objects (e.g. govulncheck -json) using JSONDecoder.raw_decode."""
    decoder = json.JSONDecoder()
    idx = 0
    n = len(raw_text)
    objs: list[dict] = []
    while idx < n:
        while idx < n and raw_text[idx].isspace():
            idx += 1
        if idx >= n:
            break
        try:
            obj, end = decoder.raw_decode(raw_text, idx)
        except json.JSONDecodeError:
            next_brace = raw_text.find("{", idx + 1)
            if next_brace == -1:
                break
            idx = next_brace
            continue
        if isinstance(obj, dict):
            objs.append(obj)
        idx = end
    return objs


def base_envelope(schema_version: str, meta: dict) -> dict:
    return {
        "schema_version": schema_version,
        "collected_at": utc_now_iso(),
        "repo": REPO_SLUG,
        "commit": meta["commit"],
        "version": meta["version"],
        "go_version": meta["go_version"],
    }


# ---------------------------------------------------------------------------
# Stream 1: protocol-drift-conformance
# ---------------------------------------------------------------------------

def collect_protocol_drift_conformance(root_dir: Path, meta: dict, _args: argparse.Namespace) -> dict:
    data = base_envelope("ucp-ap2-go.protocol_drift_conformance.v1", meta)

    # 1. Upstream drift report
    drift_env = {}
    gh_tok = get_github_token(root_dir)
    if gh_tok:
        drift_env["GITHUB_TOKEN"] = gh_tok
    with tempfile.NamedTemporaryFile(prefix="stitch-drift-", suffix=".json", delete=False) as tf:
        drift_path = Path(tf.name)
    try:
        rc, out, err, elapsed, timed_out = run_cmd(
            ["go", "run", "./tools/cmd/repo", "check", "drift", "--format", "json", "--json-out", str(drift_path)],
            cwd=root_dir,
            timeout=120,
            env_extra=drift_env,
        )
        drift_report = None
        if drift_path.is_file() and drift_path.stat().st_size > 0:
            try:
                drift_report = json.loads(drift_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                drift_report = None
        if drift_report is not None:
            drift_section = {
                "available": True,
                "exit_code": rc,
                "duration_seconds": elapsed,
                "timed_out": timed_out,
                "report": drift_report,
            }
        else:
            drift_section = {
                "available": False,
                "exit_code": rc,
                "duration_seconds": elapsed,
                "timed_out": timed_out,
                "error": truncate_tail(err or out, 1000),
            }
    finally:
        drift_path.unlink(missing_ok=True)

    # 2. Embedded spec & upstream lockfiles
    lockfiles: dict[str, dict] = {}
    upstream_lock_path = root_dir / "conformance/upstream-lock.json"
    if upstream_lock_path.is_file():
        ul = json.loads(upstream_lock_path.read_text(encoding="utf-8"))
        targets = ul.get("targets", {})
        lockfiles["conformance/upstream-lock.json"] = {
            "target_count": len(targets),
            "targets": {
                k: {
                    "repository": v.get("repository"),
                    "spec_version": v.get("spec_version"),
                    "git_ref": v.get("git_ref"),
                    "commit_sha": str(v.get("commit_sha", ""))[:12],
                }
                for k, v in targets.items()
            },
        }
    for rel in ("ap2/spec/lock.json", "ucp/spec/2026-08-25/lock.json"):
        p = root_dir / rel
        if p.is_file():
            lk = json.loads(p.read_text(encoding="utf-8"))
            lockfiles[rel] = {
                "spec": lk.get("spec"),
                "version": lk.get("version"),
                "ref": lk.get("ref"),
                "file_count": len(lk.get("files", {})),
            }

    # 3. Offline schema & golden-vector tests
    test_suites: dict[str, dict] = {}
    commands = [
        ("spec_and_schema", root_dir, ["go", "test", "-json", "./ap2/spec", "./ucp/spec", "./ucp/schema"], None),
        (
            "golden_vectors",
            root_dir,
            ["go", "test", "-json", "-run", "TestConformanceVectors|TestConformanceJCSVectors|TestConformanceSDJWTMandateVectors", "./ap2", "./ucp"],
            None,
        ),
        (
            "conformance_lockfile",
            root_dir / "conformance",
            ["go", "test", "-json", "-run", "TestValidateLockfileAndFixtures", "./..."],
            {"GOWORK": "off"},
        ),
    ]
    total_tests_passed = 0
    total_tests_failed = 0
    for suite_name, cwd, cmd, env_extra in commands:
        rc, out, err, elapsed, timed_out = run_cmd(cmd, cwd=cwd, timeout=180, env_extra=env_extra)
        parsed = parse_go_test_json(out)
        total_tests_passed += parsed["tests_passed"]
        total_tests_failed += parsed["tests_failed"]
        test_suites[suite_name] = {
            "passed": rc == 0 and not timed_out,
            "exit_code": rc,
            "duration_seconds": elapsed,
            "timed_out": timed_out,
            "tests_passed": parsed["tests_passed"],
            "tests_failed": parsed["tests_failed"],
            "tests_skipped": parsed["tests_skipped"],
            "failing_tests": parsed["failing_tests"],
            "stderr_tail": truncate_tail(err, 800) if rc != 0 else "",
        }

    # 4. ucp-schema CLI check
    rc_ver, out_ver, err_ver, _, _ = run_cmd(
        ["go", "run", "./tools/cmd/repo", "check", "ucp-schema", "--print-version"],
        cwd=root_dir,
        timeout=30,
    )
    pinned_ucp_schema = out_ver.strip() if rc_ver == 0 else ""
    if shutil.which("ucp-schema") or os.environ.get("INSTALL_UCP_SCHEMA") == "1":
        rc_s, out_s, err_s, el_s, to_s = run_cmd(
            ["go", "run", "./tools/cmd/repo", "check", "ucp-schema"],
            cwd=root_dir,
            timeout=180,
        )
        ucp_schema_info = {
            "pinned_version": pinned_ucp_schema,
            "status": "passed" if rc_s == 0 and not to_s else "failed",
            "exit_code": rc_s,
            "duration_seconds": el_s,
            "output_tail": truncate_tail(err_s if rc_s != 0 else out_s, 1000),
        }
    else:
        ucp_schema_info = {
            "pinned_version": pinned_ucp_schema,
            "status": "skipped_missing_binary",
            "note": "ucp-schema binary not on PATH (set INSTALL_UCP_SCHEMA=1 to install and run).",
            "version_probe_error": truncate_tail(err_ver, 300) if rc_ver != 0 else "",
        }

    # 5. Latest CI conformance workflow runs
    ok_runs, runs_payload, runs_err = gh_api_json(
        root_dir,
        f"repos/{REPO_SLUG}/actions/workflows/conformance.yml/runs?per_page=5",
    )
    if ok_runs and isinstance(runs_payload, dict):
        ci_runs = {
            "available": True,
            "runs": [
                {
                    "id": r.get("id"),
                    "event": r.get("event"),
                    "status": r.get("status"),
                    "conclusion": r.get("conclusion"),
                    "head_sha": str(r.get("head_sha", ""))[:12],
                    "created_at": r.get("created_at"),
                    "html_url": r.get("html_url"),
                }
                for r in runs_payload.get("workflow_runs", [])[:5]
            ],
        }
    else:
        ci_runs = {"available": False, "error": runs_err}

    drift_summary = (drift_section.get("report") or {}).get("summary", {}) if drift_section["available"] else {}
    data["summary"] = {
        "drift_available": drift_section["available"],
        "drift_targets_total": drift_summary.get("total", 0),
        "drift_targets_synced": drift_summary.get("synced", 0),
        "drift_targets_drifted": drift_summary.get("drifted", 0),
        "drift_targets_errors": drift_summary.get("errors", 0),
        "offline_tests_passed": total_tests_passed,
        "offline_tests_failed": total_tests_failed,
        "ucp_schema_status": ucp_schema_info["status"],
        "latest_ci_status": (
            ci_runs["runs"][0].get("status") if ci_runs.get("available") and ci_runs.get("runs") else None
        ),
        "latest_ci_conclusion": (
            next(
                (r.get("conclusion") for r in ci_runs["runs"] if r.get("conclusion")),
                None,
            )
            if ci_runs.get("available") and ci_runs.get("runs")
            else None
        ),
    }
    data["drift"] = drift_section
    data["lockfiles"] = lockfiles
    data["offline_tests"] = test_suites
    data["ucp_schema"] = ucp_schema_info
    data["ci_conformance_runs"] = ci_runs
    return data


def render_md_protocol_drift(data: dict) -> str:
    s = data["summary"]
    lines = [
        "## Protocol Drift & Conformance (`ucp-ap2-go/protocol-drift-conformance`)",
        "",
        f"- **Collected at**: `{data['collected_at']}` | **Commit**: `{data['commit']}` | **Version**: `{data['version']}`",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Upstream drift (synced / drifted / errors / total) | {s['drift_targets_synced']} / {s['drift_targets_drifted']} / {s['drift_targets_errors']} / {s['drift_targets_total']} |",
        f"| Offline schema & vector tests (pass / fail) | {s['offline_tests_passed']} / {s['offline_tests_failed']} |",
        f"| `ucp-schema` CLI | `{s['ucp_schema_status']}` |",
        f"| Latest CI `conformance.yml` conclusion | `{s['latest_ci_conclusion'] or 'n/a'}` |",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Stream 2: security-lint-invariants
# ---------------------------------------------------------------------------

def collect_security_lint_invariants(root_dir: Path, meta: dict, _args: argparse.Namespace) -> dict:
    data = base_envelope("ucp-ap2-go.security_lint_invariants.v1", meta)

    # 1. golangci-lint v2 per module
    has_lint = shutil.which("golangci-lint") is not None
    lint_by_module: dict[str, dict] = {}
    lint_issues: list[dict] = []
    linter_counts: Counter[str] = Counter()
    total_lint_issues = 0
    lint_config = root_dir / ".golangci.yml"

    for mod in LINT_MODULES:
        mod_dir = root_dir / mod
        if not has_lint:
            lint_by_module[mod] = {"status": "skipped_missing_binary", "issue_count": 0}
            continue
        with tempfile.NamedTemporaryFile(prefix="stitch-lint-", suffix=".json", delete=False) as tf:
            lint_json_path = Path(tf.name)
        try:
            env_extra = {"GOWORK": "off"} if mod == "conformance" else None
            rc, out, err, elapsed, timed_out = run_cmd(
                ["golangci-lint", "run", "-c", str(lint_config), "--output.json.path", str(lint_json_path), "./..."],
                cwd=mod_dir,
                timeout=180,
                env_extra=env_extra,
            )
            mod_issues_count = 0
            parse_err = ""
            if lint_json_path.is_file() and lint_json_path.stat().st_size > 0:
                try:
                    parsed = json.loads(lint_json_path.read_text(encoding="utf-8"))
                    issues = parsed.get("Issues") or []
                    mod_issues_count = len(issues)
                    total_lint_issues += mod_issues_count
                    for iss in issues:
                        from_linter = str(iss.get("FromLinter", "unknown"))
                        linter_counts[from_linter] += 1
                        if len(lint_issues) < MAX_LINT_ISSUES:
                            pos = iss.get("Pos") or {}
                            lint_issues.append({
                                "module": mod,
                                "linter": from_linter,
                                "file": f"{mod}/{pos.get('Filename', '')}" if pos.get("Filename") else mod,
                                "line": pos.get("Line", 0),
                                "severity": iss.get("Severity") or "warning",
                                "text": str(iss.get("Text", ""))[:300],
                            })
                except json.JSONDecodeError as exc:
                    parse_err = str(exc)
            lint_by_module[mod] = {
                "status": "passed" if rc == 0 and not timed_out else ("timeout" if timed_out else "issues_or_error"),
                "exit_code": rc,
                "duration_seconds": elapsed,
                "issue_count": mod_issues_count,
                "error_tail": truncate_tail(err or parse_err, 500) if (rc != 0 and mod_issues_count == 0) or parse_err else "",
            }
        finally:
            lint_json_path.unlink(missing_ok=True)

    # 2. govulncheck per module
    has_vuln = shutil.which("govulncheck") is not None
    vuln_by_module: dict[str, dict] = {}
    vuln_findings: list[dict] = []
    osv_finding_ids: set[str] = set()
    total_vuln_findings = 0

    for mod in LINT_MODULES:
        mod_dir = root_dir / mod
        if not has_vuln:
            vuln_by_module[mod] = {"status": "skipped_missing_binary", "finding_count": 0}
            continue
        env_extra = {"GOWORK": "off"} if mod == "conformance" else None
        rc, out, err, elapsed, timed_out = run_cmd(
            ["govulncheck", "-json", "./..."],
            cwd=mod_dir,
            timeout=180,
            env_extra=env_extra,
        )
        objs = parse_json_stream(out)
        mod_osvs: dict[str, dict] = {}
        mod_findings: list[dict] = []
        for obj in objs:
            if "osv" in obj and isinstance(obj["osv"], dict):
                osv = obj["osv"]
                oid = str(osv.get("id", ""))
                if oid:
                    summary = str(osv.get("summary", ""))[:240]
                    aliases = [str(a) for a in (osv.get("aliases") or [])][:5]
                    mod_osvs[oid] = {"id": oid, "summary": summary, "aliases": aliases}
            if "finding" in obj and isinstance(obj["finding"], dict):
                f = obj["finding"]
                oid = str(f.get("osv", ""))
                if oid:
                    osv_finding_ids.add(oid)
                trace = f.get("trace") or []
                first_frame = trace[0] if trace and isinstance(trace[0], dict) else {}
                has_symbol = any(isinstance(t, dict) and bool(t.get("function")) for t in trace)
                mod_findings.append({
                    "module": mod,
                    "osv": oid,
                    "summary": mod_osvs.get(oid, {}).get("summary", ""),
                    "aliases": mod_osvs.get(oid, {}).get("aliases", []),
                    "fixed_version": f.get("fixed_version"),
                    "trace_module": first_frame.get("module"),
                    "trace_package": first_frame.get("package"),
                    "has_symbol_trace": has_symbol,
                })
        total_vuln_findings += len(mod_findings)
        for f in mod_findings:
            if len(vuln_findings) < MAX_VULN_FINDINGS:
                vuln_findings.append(f)
        if timed_out:
            vuln_status = "timeout"
        elif mod_findings:
            vuln_status = "findings"
        elif rc != 0:
            vuln_status = "error"
        else:
            vuln_status = "passed"
        vuln_by_module[mod] = {
            "status": vuln_status,
            "exit_code": rc,
            "duration_seconds": elapsed,
            "finding_count": len(mod_findings),
            "error_tail": truncate_tail(err, 500) if (rc != 0 and not mod_findings) else "",
        }

    # 3. Standalone module invariants
    rc_st, out_st, err_st, el_st, to_st = run_cmd(
        ["go", "run", "./tools/cmd/repo", "check", "standalone"],
        cwd=root_dir,
        timeout=300,
    )
    standalone_info = {
        "passed": rc_st == 0 and not to_st,
        "exit_code": rc_st,
        "duration_seconds": el_st,
        "timed_out": to_st,
        "output_tail": truncate_tail(err_st if rc_st != 0 else out_st, 2000),
    }

    # 4. gorelease API compatibility
    if shutil.which("gorelease"):
        rc_gr, out_gr, err_gr, el_gr, to_gr = run_cmd(
            ["go", "run", "./tools/cmd/repo", "check", "gorelease"],
            cwd=root_dir,
            timeout=240,
        )
        gorelease_info = {
            "status": "passed" if rc_gr == 0 and not to_gr else ("timeout" if to_gr else "failed"),
            "exit_code": rc_gr,
            "duration_seconds": el_gr,
            "timed_out": to_gr,
            "output_tail": truncate_tail(err_gr if rc_gr != 0 else out_gr, 2000),
        }
    else:
        gorelease_info = {"status": "skipped_missing_binary"}

    data["summary"] = {
        "modules_checked": len(LINT_MODULES),
        "golangci_lint_issues_total": total_lint_issues,
        "golangci_lint_issues_by_linter": dict(linter_counts.most_common()),
        "govulncheck_findings_total": total_vuln_findings,
        "govulncheck_unique_osvs": len(osv_finding_ids),
        "govulncheck_error_modules": sum(1 for m in vuln_by_module.values() if m.get("status") == "error"),
        "standalone_invariants_passed": standalone_info["passed"],
        "gorelease_status": gorelease_info["status"],
    }
    data["golangci_lint"] = {
        "available": has_lint,
        "by_module": lint_by_module,
        "issues_truncated": total_lint_issues > MAX_LINT_ISSUES,
        "issues": lint_issues,
    }
    data["govulncheck"] = {
        "available": has_vuln,
        "by_module": vuln_by_module,
        "findings_truncated": total_vuln_findings > MAX_VULN_FINDINGS,
        "findings": vuln_findings,
    }
    data["standalone_invariants"] = standalone_info
    data["gorelease"] = gorelease_info
    return data


def render_md_security_lint(data: dict) -> str:
    s = data["summary"]
    lines = [
        "## Security, Lint & Module Invariants (`ucp-ap2-go/security-lint-invariants`)",
        "",
        f"- **Collected at**: `{data['collected_at']}` | **Commit**: `{data['commit']}` | **Version**: `{data['version']}`",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Modules checked | {s['modules_checked']} |",
        f"| `golangci-lint` issues | {s['golangci_lint_issues_total']} |",
        f"| `govulncheck` findings (unique OSVs) | {s['govulncheck_findings_total']} ({s['govulncheck_unique_osvs']}) |",
        f"| Standalone invariants | `{'passed' if s['standalone_invariants_passed'] else 'failed'}` |",
        f"| `gorelease` API check | `{s['gorelease_status']}` |",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Stream 3: benchmarks-test-coverage
# ---------------------------------------------------------------------------

BENCH_LINE_RE = re.compile(
    r"^(Benchmark\S+)\s+(\d+)\s+([0-9]+(?:\.[0-9]+)?)\s+ns/op"
    r"(?:\s+([0-9]+(?:\.[0-9]+)?)\s+MB/s)?"
    r"(?:\s+(\d+)\s+B/op)?"
    r"(?:\s+(\d+)\s+allocs/op)?"
)


def parse_bench_output(module: str, raw_stdout: str) -> list[dict]:
    records: list[dict] = []
    current_pkg = module
    for line in raw_stdout.splitlines():
        if line.startswith("pkg: "):
            current_pkg = line[5:].strip()
            continue
        m = BENCH_LINE_RE.match(line.strip())
        if not m:
            continue
        rec: dict = {
            "module": module,
            "package": current_pkg,
            "name": m.group(1),
            "iterations": int(m.group(2)),
            "ns_per_op": float(m.group(3)),
        }
        if m.group(4) is not None:
            rec["mb_per_s"] = float(m.group(4))
        if m.group(5) is not None:
            rec["b_per_op"] = int(m.group(5))
        if m.group(6) is not None:
            rec["allocs_per_op"] = int(m.group(6))
        records.append(rec)
    return records


def module_name_for_pkg(pkg_path: str) -> str:
    if pkg_path.startswith("ap2.abcubed3.dev/otel"):
        return "otel/ap2"
    if pkg_path.startswith("ap2.abcubed3.dev"):
        return "ap2"
    if pkg_path.startswith("ucp.abcubed3.dev/otel"):
        return "otel/ucp"
    if pkg_path.startswith("ucp.abcubed3.dev/connect"):
        return "connect"
    if pkg_path.startswith("ucp.abcubed3.dev"):
        return "ucp"
    if "/tools/" in pkg_path or pkg_path.endswith("/tools"):
        return "tools"
    return "other"


def collect_benchmarks_test_coverage(root_dir: Path, meta: dict, args: argparse.Namespace) -> dict:
    data = base_envelope("ucp-ap2-go.benchmarks_test_coverage.v1", meta)

    # 1. Package test & statement coverage telemetry
    rc_t, out_t, err_t, el_t, to_t = run_cmd(
        ["go", "test", "-json", "-cover", "./ap2/...", "./ucp/...", "./otel/ap2/...", "./otel/ucp/...", "./connect/...", "./tools/..."],
        cwd=root_dir,
        timeout=300,
    )
    parsed_tests = parse_go_test_json(out_t)
    packages = parsed_tests["packages"]

    cov_by_module_vals: dict[str, list[float]] = {}
    packages_with_cov: list[dict] = []
    for p in packages:
        cov = p["coverage_pct"]
        if cov is not None:
            mod = module_name_for_pkg(p["package"])
            cov_by_module_vals.setdefault(mod, []).append(cov)
            packages_with_cov.append({"package": p["package"], "coverage_pct": cov, "status": p["status"]})

    avg_cov_by_module = {
        mod: round(sum(vals) / len(vals), 2)
        for mod, vals in sorted(cov_by_module_vals.items())
        if vals
    }
    all_cov_vals = [p["coverage_pct"] for p in packages_with_cov]
    overall_avg_cov = round(sum(all_cov_vals) / len(all_cov_vals), 2) if all_cov_vals else None
    bottom_10_cov = sorted(packages_with_cov, key=lambda x: x["coverage_pct"])[:10]

    # 2. Go -benchmem benchmarks across ap2 and ucp
    bench_records: list[dict] = []
    bench_runs: dict[str, dict] = {}
    for mod in ("ap2", "ucp"):
        rc_b, out_b, err_b, el_b, to_b = run_cmd(
            ["go", "test", "-run=^$", "-bench=.", "-benchmem", f"-benchtime={args.benchtime}", "-count=1", "./..."],
            cwd=root_dir / mod,
            timeout=300,
            env_extra={"GOWORK": "off"},
        )
        recs = parse_bench_output(mod, out_b)
        bench_records.extend(recs)
        bench_runs[mod] = {
            "passed": rc_b == 0 and not to_b,
            "exit_code": rc_b,
            "duration_seconds": el_b,
            "timed_out": to_b,
            "benchmark_count": len(recs),
            "stderr_tail": truncate_tail(err_b, 800) if rc_b != 0 else "",
        }

    top_15_slowest = sorted(bench_records, key=lambda r: r.get("ns_per_op", 0.0), reverse=True)[:15]
    top_15_bytes = sorted(
        [r for r in bench_records if "b_per_op" in r],
        key=lambda r: r.get("b_per_op", 0),
        reverse=True,
    )[:15]
    top_15_allocs = sorted(
        [r for r in bench_records if "allocs_per_op" in r],
        key=lambda r: r.get("allocs_per_op", 0),
        reverse=True,
    )[:15]

    data["summary"] = {
        "benchtime": args.benchtime,
        "packages_tested": len(packages),
        "tests_passed": parsed_tests["tests_passed"],
        "tests_failed": parsed_tests["tests_failed"],
        "tests_skipped": parsed_tests["tests_skipped"],
        "test_suite_passed": rc_t == 0 and not to_t,
        "overall_avg_coverage_pct": overall_avg_cov,
        "avg_coverage_by_module": avg_cov_by_module,
        "benchmarks_total": len(bench_records),
        "benchmarks_by_module": {m: info["benchmark_count"] for m, info in bench_runs.items()},
    }
    data["tests"] = {
        "exit_code": rc_t,
        "duration_seconds": el_t,
        "timed_out": to_t,
        "stderr_tail": truncate_tail(err_t, 800) if rc_t != 0 else "",
        "failing_tests": parsed_tests["failing_tests"],
        "bottom_10_coverage": bottom_10_cov,
        "packages": packages,
    }
    data["benchmarks"] = {
        "runs": bench_runs,
        "top_15_slowest_ns_per_op": top_15_slowest,
        "top_15_highest_b_per_op": top_15_bytes,
        "top_15_highest_allocs_per_op": top_15_allocs,
        "records": bench_records,
    }
    return data


def render_md_benchmarks_cov(data: dict) -> str:
    s = data["summary"]
    lines = [
        "## Benchmarks & Test Coverage (`ucp-ap2-go/benchmarks-test-coverage`)",
        "",
        f"- **Collected at**: `{data['collected_at']}` | **Commit**: `{data['commit']}` | **Benchtime**: `{s['benchtime']}`",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Packages tested | {s['packages_tested']} |",
        f"| Tests (pass / fail / skip) | {s['tests_passed']} / {s['tests_failed']} / {s['tests_skipped']} |",
        f"| Avg statement coverage (all covered pkgs) | {s['overall_avg_coverage_pct']}% |",
        f"| Benchmarks captured (`ap2` + `ucp`) | {s['benchmarks_total']} |",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Stream 4: release-docs-oss-health
# ---------------------------------------------------------------------------

def parse_version_show(raw_text: str) -> dict:
    info: dict = {"latest_tags": {}}
    in_tags = False
    for line in raw_text.splitlines():
        if line.startswith("Current version:"):
            info["current_version"] = line.split(":", 1)[1].strip()
        elif line.startswith("Next (auto):"):
            val = line.split(":", 1)[1].strip()
            info["next_version_line"] = val
            m = re.match(r"^(\S+)", val)
            if m:
                info["next_version"] = m.group(1)
        elif line.startswith("CHANGELOG.md:"):
            info["changelog_version"] = line.split(":", 1)[1].strip()
        elif line.startswith("Latest tags:"):
            in_tags = True
        elif in_tags and ":" in line:
            k, v = line.split(":", 1)
            info["latest_tags"][k.strip()] = v.strip()
    return info


def parse_changelog_releases(root_dir: Path, limit: int = 5) -> list[dict]:
    cl_file = root_dir / "CHANGELOG.md"
    if not cl_file.is_file():
        return []
    releases: list[dict] = []
    for line in cl_file.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^## \[([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)\]\s*-\s*(\d{4}-\d{2}-\d{2})", line)
        if m:
            releases.append({"version": f"v{m.group(1)}", "date": m.group(2)})
            if len(releases) >= limit:
                break
    return releases


def count_unreleased_commits(root_dir: Path, latest_root_tag: str) -> int | None:
    if latest_root_tag and latest_root_tag != "none":
        rc, out, _, _, _ = run_cmd(
            ["jj", "--no-pager", "log", "--no-graph", "-r", f"{latest_root_tag}..@-", "-T", "commit_id ++ \"\\n\""],
            cwd=root_dir,
            timeout=10,
        )
        if rc == 0:
            return len([ln for ln in out.splitlines() if ln.strip()])
        rc_g, out_g, _, _, _ = run_cmd(
            ["git", "rev-list", "--count", f"{latest_root_tag}..HEAD"],
            cwd=root_dir,
            timeout=10,
        )
        if rc_g == 0 and out_g.strip().isdigit():
            return int(out_g.strip())
    return None


def collect_release_docs_oss_health(root_dir: Path, meta: dict, _args: argparse.Namespace) -> dict:
    data = base_envelope("ucp-ap2-go.release_docs_oss_health.v1", meta)

    # 1. Version & release metadata
    rc_v, out_v, err_v, el_v, _ = run_cmd(
        ["go", "run", "./tools/cmd/repo", "version", "show"],
        cwd=root_dir,
        timeout=30,
    )
    version_info = parse_version_show(out_v) if rc_v == 0 else {"error": truncate_tail(err_v or out_v, 500)}
    latest_root_tag = str(version_info.get("latest_tags", {}).get("root", ""))
    unreleased_commits = count_unreleased_commits(root_dir, latest_root_tag)
    recent_changelog = parse_changelog_releases(root_dir, limit=5)

    # 2. Changelog & docs checks
    rc_cl, out_cl, err_cl, el_cl, to_cl = run_cmd(
        ["go", "run", "./tools/cmd/repo", "check", "changelog"],
        cwd=root_dir,
        timeout=60,
    )
    changelog_check = {
        "passed": rc_cl == 0 and not to_cl,
        "exit_code": rc_cl,
        "duration_seconds": el_cl,
        "output_tail": truncate_tail(err_cl if rc_cl != 0 else out_cl, 1000),
    }

    rc_dc, out_dc, err_dc, el_dc, to_dc = run_cmd(
        ["go", "run", "./tools/cmd/repo", "check", "standalone", "--check-docs"],
        cwd=root_dir,
        timeout=180,
    )
    docs_check = {
        "passed": rc_dc == 0 and not to_dc,
        "exit_code": rc_dc,
        "duration_seconds": el_dc,
        "output_tail": truncate_tail(err_dc if rc_dc != 0 else out_dc, 1500),
    }

    # 3. GitHub OSS health
    gh_section: dict = {"available": False}
    ok_repo, repo_obj, repo_err = gh_api_json(root_dir, f"repos/{REPO_SLUG}")
    if ok_repo and isinstance(repo_obj, dict):
        gh_section["available"] = True
        gh_section["repository"] = {
            "stargazers_count": repo_obj.get("stargazers_count"),
            "forks_count": repo_obj.get("forks_count"),
            "open_issues_count": repo_obj.get("open_issues_count"),
            "watchers_count": repo_obj.get("watchers_count"),
            "default_branch": repo_obj.get("default_branch"),
            "pushed_at": repo_obj.get("pushed_at"),
            "archived": repo_obj.get("archived"),
        }

        ok_iss, iss_obj, _ = gh_api_json(root_dir, f"repos/{REPO_SLUG}/issues?state=open&per_page=100")
        if ok_iss and isinstance(iss_obj, list):
            real_issues = [i for i in iss_obj if isinstance(i, dict) and "pull_request" not in i][:50]
            gh_section["open_issues"] = [
                {
                    "number": i.get("number"),
                    "title": str(i.get("title", ""))[:180],
                    "labels": [str(lb.get("name", "")) for lb in (i.get("labels") or []) if isinstance(lb, dict)],
                    "comments": i.get("comments"),
                    "created_at": i.get("created_at"),
                    "updated_at": i.get("updated_at"),
                }
                for i in real_issues
            ]
        else:
            gh_section["open_issues"] = []

        ok_prs, prs_obj, _ = gh_api_json(root_dir, f"repos/{REPO_SLUG}/pulls?state=open&per_page=30")
        if ok_prs and isinstance(prs_obj, list):
            gh_section["open_pull_requests"] = [
                {
                    "number": p.get("number"),
                    "title": str(p.get("title", ""))[:180],
                    "draft": p.get("draft"),
                    "user": (p.get("user") or {}).get("login"),
                    "labels": [str(lb.get("name", "")) for lb in (p.get("labels") or []) if isinstance(lb, dict)],
                    "created_at": p.get("created_at"),
                    "updated_at": p.get("updated_at"),
                }
                for p in prs_obj[:30]
                if isinstance(p, dict)
            ]
        else:
            gh_section["open_pull_requests"] = []

        ok_rel, rel_obj, _ = gh_api_json(root_dir, f"repos/{REPO_SLUG}/releases?per_page=5")
        if ok_rel and isinstance(rel_obj, list):
            gh_section["latest_releases"] = [
                {
                    "tag_name": r.get("tag_name"),
                    "name": r.get("name"),
                    "published_at": r.get("published_at"),
                    "draft": r.get("draft"),
                    "prerelease": r.get("prerelease"),
                }
                for r in rel_obj[:5]
                if isinstance(r, dict)
            ]
        else:
            gh_section["latest_releases"] = []

        ok_wf, wf_obj, _ = gh_api_json(root_dir, f"repos/{REPO_SLUG}/actions/runs?per_page=20")
        if ok_wf and isinstance(wf_obj, dict):
            runs = [r for r in (wf_obj.get("workflow_runs") or []) if isinstance(r, dict)][:20]
            by_wf: dict[str, Counter[str]] = {}
            compact_runs = []
            for r in runs:
                wf_name = str(r.get("name", "unknown"))
                conc = str(r.get("conclusion") or r.get("status") or "unknown")
                by_wf.setdefault(wf_name, Counter())[conc] += 1
                compact_runs.append({
                    "name": wf_name,
                    "path": r.get("path"),
                    "event": r.get("event"),
                    "status": r.get("status"),
                    "conclusion": r.get("conclusion"),
                    "head_sha": str(r.get("head_sha", ""))[:12],
                    "created_at": r.get("created_at"),
                })
            gh_section["workflow_runs"] = compact_runs
            gh_section["workflow_conclusions"] = {k: dict(v) for k, v in sorted(by_wf.items())}
        else:
            gh_section["workflow_runs"] = []
            gh_section["workflow_conclusions"] = {}
    else:
        gh_section["error"] = repo_err

    data["summary"] = {
        "current_version": version_info.get("current_version", meta["version"]),
        "next_version": version_info.get("next_version"),
        "unreleased_commits": unreleased_commits,
        "changelog_check_passed": changelog_check["passed"],
        "docs_check_passed": docs_check["passed"],
        "github_available": gh_section["available"],
        "open_issues_count": len(gh_section.get("open_issues", [])) if gh_section["available"] else None,
        "open_prs_count": len(gh_section.get("open_pull_requests", [])) if gh_section["available"] else None,
    }
    data["release_state"] = {
        "version_show": version_info,
        "unreleased_commits": unreleased_commits,
        "recent_changelog_releases": recent_changelog,
    }
    data["checks"] = {
        "changelog": changelog_check,
        "docs": docs_check,
    }
    data["github"] = gh_section
    return data


def render_md_release_oss(data: dict) -> str:
    s = data["summary"]
    lines = [
        "## Release, Docs & OSS Health (`ucp-ap2-go/release-docs-oss-health`)",
        "",
        f"- **Collected at**: `{data['collected_at']}` | **Commit**: `{data['commit']}` | **Version**: `{s['current_version']}`",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Next auto version | `{s['next_version'] or 'n/a'}` |",
        f"| Unreleased commits since root tag | {s['unreleased_commits'] if s['unreleased_commits'] is not None else 'n/a'} |",
        f"| Changelog check | `{'passed' if s['changelog_check_passed'] else 'failed'}` |",
        f"| Docs / GoDoc check | `{'passed' if s['docs_check_passed'] else 'failed'}` |",
        f"| GitHub open issues / open PRs | {s['open_issues_count'] if s['open_issues_count'] is not None else 'n/a'} / {s['open_prs_count'] if s['open_prs_count'] is not None else 'n/a'} |",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Stream registry
# ---------------------------------------------------------------------------

STREAM_SPECS = {
    "protocol-drift-conformance": {
        "data_source": "ucp-ap2-go/protocol-drift-conformance",
        "schema": "ucp-ap2-go.protocol_drift_conformance.v1",
        "description": (
            "Upstream protocol drift report, embedded AP2/UCP spec lockfiles, "
            "schema/golden-vector validation, and conformance test status for ucp-ap2-go."
        ),
        "loops": "upstream-protocol-alignment,cicd-best-practices",
        "collector": collect_protocol_drift_conformance,
        "renderer": render_md_protocol_drift,
    },
    "security-lint-invariants": {
        "data_source": "ucp-ap2-go/security-lint-invariants",
        "schema": "ucp-ap2-go.security_lint_invariants.v1",
        "description": (
            "Multi-module golangci-lint v2, govulncheck vulnerability scan, "
            "standalone module invariant verification, and gorelease API compatibility audit for ucp-ap2-go."
        ),
        "loops": "security-hardening,code-health,cicd-best-practices",
        "collector": collect_security_lint_invariants,
        "renderer": render_md_security_lint,
    },
    "benchmarks-test-coverage": {
        "data_source": "ucp-ap2-go/benchmarks-test-coverage",
        "schema": "ucp-ap2-go.benchmarks_test_coverage.v1",
        "description": (
            "Per-package Go test results, statement coverage percentages, "
            "and -benchmem benchmark telemetry across ap2 and ucp modules."
        ),
        "loops": "performance-optimization,code-health",
        "collector": collect_benchmarks_test_coverage,
        "renderer": render_md_benchmarks_cov,
    },
    "release-docs-oss-health": {
        "data_source": "ucp-ap2-go/release-docs-oss-health",
        "schema": "ucp-ap2-go.release_docs_oss_health.v1",
        "description": (
            "Release version state, CHANGELOG/docs verification, unreleased commit volume, "
            "and GitHub repository/issue/PR/CI health snapshot for ucp-ap2-go."
        ),
        "loops": "open-source-adoption,product-excellence,cicd-best-practices",
        "collector": collect_release_docs_oss_health,
        "renderer": render_md_release_oss,
    },
}


# ---------------------------------------------------------------------------
# Stitch CLI helpers
# ---------------------------------------------------------------------------

def run_stitch(args: list[str], timeout: int = 45) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["stitch", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def validate_stitch_schemas() -> None:
    res_create = run_stitch(["create", "context", "--schema"])
    if res_create.returncode != 0:
        raise RuntimeError(
            f"'stitch create context --schema' failed (exit {res_create.returncode}): "
            f"{res_create.stderr.strip() or res_create.stdout.strip()}"
        )
    create_schema = json.loads(res_create.stdout)
    create_req = create_schema.get("properties", {}).get("body", {}).get("required", [])
    if not isinstance(create_req, list) or "data" not in create_req or "description" not in create_req:
        raise RuntimeError(f"Unexpected Stitch create context schema required fields: {create_req!r}")

    res_edit = run_stitch(["edit", "context", "--schema"])
    if res_edit.returncode != 0:
        raise RuntimeError(
            f"'stitch edit context --schema' failed (exit {res_edit.returncode}): "
            f"{res_edit.stderr.strip() or res_edit.stdout.strip()}"
        )
    edit_schema = json.loads(res_edit.stdout)
    edit_req = edit_schema.get("required", [])
    if not isinstance(edit_req, list) or not all(k in edit_req for k in ("id", "workspace", "body")):
        raise RuntimeError(f"Unexpected Stitch edit context schema required fields: {edit_req!r}")


def fetch_existing_contexts(workspace: str, base_url: str) -> dict[str, str]:
    res = run_stitch([
        "find", "contexts",
        "-w", workspace,
        "--base-url", base_url,
        "--no-cache",
        "--page-size", "100",
        "--json",
    ])
    if res.returncode != 0:
        raise RuntimeError(
            f"'stitch find contexts' failed (exit {res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
        )
    parsed = json.loads(res.stdout)
    if not parsed.get("success", False):
        err = parsed.get("error", {})
        raise RuntimeError(
            f"'stitch find contexts' returned error: {err.get('code', 'UNKNOWN')}: {err.get('message', res.stdout.strip())}"
        )
    mapping: dict[str, str] = {}
    for item in parsed.get("data", {}).get("items", []):
        ds = item.get("dataSource")
        cid = item.get("id")
        if ds and cid:
            mapping[str(ds)] = str(cid)
    return mapping


def enforce_payload_size(stream_name: str, payload: dict) -> str:
    payload_str = json.dumps(payload, separators=(",", ":"))
    size = len(payload_str.encode("utf-8"))
    if size <= MAX_PAYLOAD_BYTES:
        return payload_str

    # Progressive compaction to keep CLI argv safe below macOS ARG_MAX and Stitch 10 MiB cap.
    data = payload.get("data", {})
    if stream_name == "benchmarks-test-coverage":
        data.get("benchmarks", {}).pop("records", None)
        data["benchmarks"]["records_omitted_for_size"] = True
    elif stream_name == "security-lint-invariants":
        lint = data.get("golangci_lint", {})
        if isinstance(lint.get("issues"), list):
            lint["issues"] = lint["issues"][:50]
            lint["issues_truncated"] = True
    elif stream_name == "protocol-drift-conformance":
        pass

    payload_str = json.dumps(payload, separators=(",", ":"))
    size = len(payload_str.encode("utf-8"))
    if size >= STITCH_LIMIT_BYTES:
        raise RuntimeError(f"Stream {stream_name} payload exceeds Stitch 10MB limit ({size} bytes).")
    if size > MAX_PAYLOAD_BYTES:
        raise RuntimeError(f"Stream {stream_name} payload exceeds CLI argv safety limit ({size} bytes > {MAX_PAYLOAD_BYTES}).")
    return payload_str


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(root_dir_str: str, argv: list[str]) -> int:
    args = parse_args(argv)
    root_dir = Path(root_dir_str)
    streams = resolve_streams(args.stream)

    if args.context_id.strip() and len(streams) > 1:
        raise RuntimeError("--context-id can only be used when syncing a single --stream.")

    workspace = resolve_workspace(root_dir, args.workspace)
    base_url = args.base_url.rstrip("/")

    validate_stitch_schemas()

    existing_contexts: dict[str, str] = {}
    if not args.context_id.strip() and not args.skip_remote_lookup:
        existing_contexts = fetch_existing_contexts(workspace, base_url)

    meta = {
        "commit": detect_commit(root_dir),
        "version": read_repo_version(root_dir),
        "go_version": detect_go_version(root_dir),
    }

    out_dir = Path(args.out_dir) if args.out_dir else None
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)

    results: list[dict] = []
    md_sections: list[str] = [
        "# Stitch Loop SDK Data Streams Sync",
        "",
        f"- **Workspace**: `{workspace}`",
        f"- **Commit**: `{meta['commit']}` | **Version**: `{meta['version']}` | **Dry run**: `{bool(args.dry_run)}`",
        "",
    ]
    any_failed = False

    for stream_name in streams:
        spec = STREAM_SPECS[stream_name]
        data = spec["collector"](root_dir, meta, args)
        md = spec["renderer"](data)
        md_sections.append(md)

        if out_dir:
            (out_dir / f"{stream_name}.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            (out_dir / f"{stream_name}.md").write_text(md, encoding="utf-8")

        context_payload = {
            "dataSource": spec["data_source"],
            "description": spec["description"],
            "schema": spec["schema"],
            "annotations": {
                "repo": REPO_SLUG,
                "stream": stream_name,
                "loops": spec["loops"],
                "commit": meta["commit"],
                "version": meta["version"],
            },
            "data": data,
        }
        payload_str = enforce_payload_size(stream_name, context_payload)
        payload_bytes = len(payload_str.encode("utf-8"))

        target_id = args.context_id.strip() or existing_contexts.get(spec["data_source"], "")
        if target_id:
            cmd = [
                "edit", "context", target_id,
                "-w", workspace,
                "--base-url", base_url,
                "--json", payload_str,
            ]
            action = f"edit:{target_id}"
        else:
            cmd = [
                "create", "context",
                "-w", workspace,
                "--base-url", base_url,
                "--json", payload_str,
            ]
            action = "create"

        if args.dry_run:
            cmd.append("--dry-run")

        res = run_stitch(cmd, timeout=60)
        if res.returncode != 0:
            any_failed = True
            results.append({
                "stream": stream_name,
                "success": False,
                "action": action,
                "dataSource": spec["data_source"],
                "payloadBytes": payload_bytes,
                "exitCode": res.returncode,
                "error": truncate_tail(res.stderr or res.stdout, 1000),
            })
            continue

        try:
            parsed = json.loads(res.stdout)
        except json.JSONDecodeError:
            any_failed = True
            results.append({
                "stream": stream_name,
                "success": False,
                "action": action,
                "dataSource": spec["data_source"],
                "payloadBytes": payload_bytes,
                "error": f"non-JSON stitch CLI response: {truncate_tail(res.stdout, 600)}",
            })
            continue

        if not parsed.get("success", False):
            any_failed = True
            results.append({
                "stream": stream_name,
                "success": False,
                "action": action,
                "dataSource": spec["data_source"],
                "payloadBytes": payload_bytes,
                "error": parsed.get("error", parsed),
            })
            continue

        resp_data = parsed.get("data", {})
        results.append({
            "stream": stream_name,
            "success": True,
            "action": action,
            "dataSource": spec["data_source"],
            "payloadBytes": payload_bytes,
            "summary": data.get("summary", {}),
            "stitchResponse": {
                "dryRun": resp_data.get("dryRun"),
                "verb": resp_data.get("verb"),
                "method": resp_data.get("method"),
                "path": resp_data.get("path"),
                "id": resp_data.get("id"),
                "name": resp_data.get("name"),
                "createTime": resp_data.get("createTime"),
                "updateTime": resp_data.get("updateTime"),
            },
        })

    if out_dir:
        (out_dir / "summary.md").write_text("\n".join(md_sections), encoding="utf-8")

    output = {
        "success": not any_failed,
        "dryRun": bool(args.dry_run),
        "workspace": workspace,
        "baseUrl": base_url,
        "commit": meta["commit"],
        "version": meta["version"],
        "streams": results,
    }
    sys.stdout.write(json.dumps(output, indent=2) + "\n")
    return 1 if any_failed else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1], sys.argv[2:]))
    except Exception as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        raise SystemExit(1)
PY
