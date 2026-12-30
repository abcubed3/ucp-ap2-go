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
import subprocess
import sys
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path


DEFAULT_BASE_URL = "https://stitch.googleapis.com/v2alpha"
DEFAULT_DATA_SOURCE = "ucp-ap2-go/sites-a11y-audit"
SCHEMA_VERSION = "ucp-ap2-go.sites_a11y_audit.v1"
MAX_DATA_BYTES = 10 * 1024 * 1024


def parse_args(root_dir: str, argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="scripts/sync-stitch-sites-a11y.sh",
        description="Collect WCAG 2.2 accessibility & quality audits for sites/ap2 and sites/ucp and sync to Stitch Loop.",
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
        "--data-source",
        default=DEFAULT_DATA_SOURCE,
        help=f"Rolling context dataSource identifier (default: {DEFAULT_DATA_SOURCE}).",
    )
    parser.add_argument(
        "--context-id",
        default=os.environ.get("STITCH_CONTEXT_ID", ""),
        help="Optional explicit context ID to update in place (skips find contexts lookup).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate schema and preview the Stitch create/edit request without mutating remote state.",
    )
    parser.add_argument(
        "--skip-remote-lookup",
        action="store_true",
        help="Skip calling 'stitch find contexts' (useful for offline/unauthenticated --dry-run checks).",
    )
    parser.add_argument(
        "--json-out",
        default="",
        help="Optional path to write the collected raw audit JSON payload.",
    )
    parser.add_argument(
        "--markdown-out",
        default="",
        help="Optional path to write a concise Markdown summary report.",
    )
    return parser.parse_args(argv)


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


def detect_commit(root_dir: Path) -> str:
    try:
        res = subprocess.run(
            ["jj", "--no-pager", "log", "--no-graph", "-r", "@-", "-T", "commit_id.short(12)"],
            cwd=root_dir,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        res = subprocess.run(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=root_dir,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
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
        try:
            res = subprocess.run(cmd, cwd=root_dir, capture_output=True, text=True, timeout=5)
            if res.returncode == 0:
                vers = [ln.strip().removeprefix("ap2/") for ln in res.stdout.splitlines() if ln.strip().startswith("ap2/v")]
                if vers:
                    vers.sort(
                        key=lambda v: tuple(int(p) for p in re.sub(r"-.*", "", v.lstrip("v")).split(".")[:3]),
                        reverse=True,
                    )
                    return vers[0]
        except (OSError, subprocess.SubprocessError):
            continue
    return "unknown"


# ---------------------------------------------------------------------------
# Color & WCAG 2.2 contrast helpers
# ---------------------------------------------------------------------------

def parse_color(raw: str, vars_map: dict[str, str], depth: int = 0) -> tuple[int, int, int, float] | None:
    if depth > 6:
        return None
    s = raw.strip()
    if not s:
        return None
    m_var = re.fullmatch(r"var\(\s*(--[a-zA-Z0-9_-]+)(?:\s*,\s*(.+))?\s*\)", s)
    if m_var:
        key = m_var.group(1)
        if key in vars_map:
            return parse_color(vars_map[key], vars_map, depth + 1)
        if m_var.group(2):
            return parse_color(m_var.group(2), vars_map, depth + 1)
        return None
    m_hex = re.fullmatch(r"#([0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})", s)
    if m_hex:
        h = m_hex.group(1)
        if len(h) == 3:
            r, g, b = (int(c * 2, 16) for c in h)
            return (r, g, b, 1.0)
        if len(h) == 6:
            return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), 1.0)
        return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), int(h[6:8], 16) / 255.0)
    m_rgb = re.fullmatch(r"rgba?\(([^)]+)\)", s, re.IGNORECASE)
    if m_rgb:
        inner = m_rgb.group(1).strip()
        alpha = 1.0
        if "/" in inner:
            rgb_part, a_part = inner.split("/", 1)
            nums = rgb_part.strip().split()
            a_str = a_part.strip()
            alpha = float(a_str[:-1]) / 100.0 if a_str.endswith("%") else float(a_str)
        elif "," in inner:
            parts = [p.strip() for p in inner.split(",")]
            nums = parts[:3]
            if len(parts) == 4:
                a_str = parts[3]
                alpha = float(a_str[:-1]) / 100.0 if a_str.endswith("%") else float(a_str)
        else:
            nums = inner.split()
        if len(nums) == 3:
            try:
                return (int(float(nums[0])), int(float(nums[1])), int(float(nums[2])), max(0.0, min(1.0, alpha)))
            except ValueError:
                return None
    named = {
        "black": (0, 0, 0, 1.0),
        "white": (255, 255, 255, 1.0),
        "transparent": (0, 0, 0, 0.0),
    }
    return named.get(s.lower())


def composite_color(fg: tuple[int, int, int, float], bg: tuple[int, int, int, float]) -> tuple[int, int, int]:
    a = fg[3]
    return (
        round(fg[0] * a + bg[0] * (1.0 - a)),
        round(fg[1] * a + bg[1] * (1.0 - a)),
        round(fg[2] * a + bg[2] * (1.0 - a)),
    )


def rgb_to_hex(rgb: tuple[int, int, int]) -> str:
    return f"#{rgb[0]:02x}{rgb[1]:02x}{rgb[2]:02x}"


def relative_luminance(rgb: tuple[int, int, int]) -> float:
    def channel(c: int) -> float:
        cs = c / 255.0
        return cs / 12.92 if cs <= 0.04045 else ((cs + 0.055) / 1.055) ** 2.4

    r, g, b = rgb
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def contrast_ratio(c1: tuple[int, int, int], c2: tuple[int, int, int]) -> float:
    l1 = relative_luminance(c1)
    l2 = relative_luminance(c2)
    lighter = max(l1, l2)
    darker = min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


# ---------------------------------------------------------------------------
# HTML & ARIA parser
# ---------------------------------------------------------------------------

LANDMARK_TAGS = {"header", "nav", "main", "footer", "aside"}
GENERIC_ARIA_DISALLOWED = {"div", "span", "p", "small", "strong", "em", "i", "b", "code"}
ROLE_ALLOWS_NAME = {
    "region", "group", "img", "figure", "list", "listitem", "navigation",
    "banner", "contentinfo", "main", "complementary", "form", "search",
    "tablist", "tab", "tabpanel", "dialog", "alert", "status", "note",
    "article", "button", "link", "heading",
}


class SiteHTMLAuditor(HTMLParser):
    def __init__(self, rel_path: str, site: str, raw_html: str) -> None:
        super().__init__(convert_charrefs=True)
        self.rel_path = rel_path
        self.site = site
        self.raw_html = raw_html
        self.html_lang: str | None = None
        self.title_text = ""
        self._in_title = False
        self.meta_viewport: str | None = None
        self.meta_description: str | None = None
        self.meta_refresh: list[dict] = []
        self.go_import: str | None = None
        self.go_source: str | None = None
        self.landmarks: dict[str, int] = {}
        self.ids: dict[str, list[int]] = {}
        self.headings: list[dict] = []
        self.skip_links: list[dict] = []
        self.external_blank_links: list[dict] = []
        self.buttons: list[dict] = []
        self.links: list[dict] = []
        self.images: list[dict] = []
        self.svgs: list[dict] = []
        self.aria_refs: list[dict] = []
        self.generic_aria_labels: list[dict] = []
        self.aria_live_regions: list[dict] = []
        self.tablist_count = 0
        self.tabs: list[dict] = []
        self.tabpanels: list[dict] = []
        self.install_commands: list[dict] = []

        self._stack: list[dict] = []
        self._svg_depth = 0
        self._current_svg: dict | None = None

    def _active_text_append(self, data: str) -> None:
        if self._in_title:
            self.title_text += data
        for frame in self._stack:
            frame["text"] += data
        if self._current_svg and self._svg_depth > 0 and self._stack and self._stack[-1]["tag"] == "title":
            self._current_svg["has_title"] = True

    def handle_starttag(self, tag: str, attrs_list: list[tuple[str, str | None]]) -> None:
        line, _ = self.getpos()
        attrs = {k.lower(): (v if v is not None else "") for k, v in attrs_list}

        if tag == "html":
            self.html_lang = attrs.get("lang") or None
        elif tag == "title":
            if self._svg_depth == 0:
                self._in_title = True
        elif tag == "meta":
            name = attrs.get("name", "").lower()
            http_equiv = attrs.get("http-equiv", "").lower()
            content = attrs.get("content", "")
            if name == "viewport":
                self.meta_viewport = content
            elif name == "description":
                self.meta_description = content
            elif name == "go-import":
                self.go_import = content
            elif name == "go-source":
                self.go_source = content
            if http_equiv == "refresh":
                self.meta_refresh.append({"line": line, "content": content})

        if tag in LANDMARK_TAGS:
            self.landmarks[tag] = self.landmarks.get(tag, 0) + 1

        elem_id = attrs.get("id", "").strip()
        if elem_id:
            self.ids.setdefault(elem_id, []).append(line)

        role = attrs.get("role", "").strip().lower()
        aria_label = attrs.get("aria-label", "").strip()
        aria_labelledby = attrs.get("aria-labelledby", "").strip()
        aria_controls = attrs.get("aria-controls", "").strip()
        aria_describedby = attrs.get("aria-describedby", "").strip()
        aria_live = attrs.get("aria-live", "").strip()
        aria_hidden = attrs.get("aria-hidden", "").strip().lower()

        if aria_live:
            self.aria_live_regions.append({"line": line, "tag": tag, "aria_live": aria_live, "id": elem_id})

        for attr_name, ref_val in (
            ("aria-controls", aria_controls),
            ("aria-labelledby", aria_labelledby),
            ("aria-describedby", aria_describedby),
        ):
            if ref_val:
                for ref_id in ref_val.split():
                    self.aria_refs.append({
                        "line": line,
                        "tag": tag,
                        "attr": attr_name,
                        "target_id": ref_id,
                    })

        if tag in GENERIC_ARIA_DISALLOWED and (aria_label or aria_labelledby):
            if not role or role not in ROLE_ALLOWS_NAME:
                self.generic_aria_labels.append({
                    "line": line,
                    "tag": tag,
                    "class": attrs.get("class", ""),
                    "role": role or None,
                    "aria_label": aria_label or None,
                    "aria_labelledby": aria_labelledby or None,
                })

        if role == "tablist":
            self.tablist_count += 1
        elif role == "tab":
            self.tabs.append({
                "line": line,
                "id": elem_id,
                "aria_controls": aria_controls,
                "aria_selected": attrs.get("aria-selected", ""),
                "tabindex": attrs.get("tabindex", ""),
            })
        elif role == "tabpanel":
            self.tabpanels.append({
                "line": line,
                "id": elem_id,
                "aria_labelledby": aria_labelledby,
                "tabindex": attrs.get("tabindex", ""),
            })

        if tag == "img":
            self.images.append({
                "line": line,
                "src": attrs.get("src", ""),
                "has_alt": "alt" in attrs,
                "alt": attrs.get("alt", ""),
            })

        if tag == "svg":
            self._svg_depth += 1
            self._current_svg = {
                "line": line,
                "aria_hidden": aria_hidden == "true",
                "aria_label": aria_label,
                "role": role,
                "has_title": False,
            }

        frame = {"tag": tag, "line": line, "attrs": attrs, "text": "", "has_aria_hidden_child": False}
        self._stack.append(frame)

    def handle_endtag(self, tag: str) -> None:
        if tag == "title" and self._svg_depth == 0:
            self._in_title = False

        if tag == "svg" and self._svg_depth > 0:
            self._svg_depth -= 1
            if self._svg_depth == 0 and self._current_svg is not None:
                self.svgs.append(self._current_svg)
                self._current_svg = None

        idx = -1
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i]["tag"] == tag:
                idx = i
                break
        if idx == -1:
            return
        frame = self._stack.pop(idx)
        attrs = frame["attrs"]
        text = re.sub(r"\s+", " ", frame["text"]).strip()
        line = frame["line"]

        if re.fullmatch(r"h[1-6]", tag):
            self.headings.append({"level": int(tag[1]), "line": line, "text": text})
        elif tag == "a":
            href = attrs.get("href", "")
            cls = attrs.get("class", "")
            aria_label = attrs.get("aria-label", "")
            target = attrs.get("target", "")
            rel = attrs.get("rel", "")
            self.links.append({
                "line": line,
                "href": href,
                "text": text,
                "aria_label": aria_label,
                "target": target,
                "rel": rel,
            })
            if "skip-link" in cls.split() or (href.startswith("#") and "skip" in text.lower()):
                self.skip_links.append({"line": line, "href": href, "text": text})
            if target == "_blank":
                hint_source = f"{text} {aria_label}".lower()
                has_sr_hint = any(k in hint_source for k in ("new tab", "new window", "opens in"))
                self.external_blank_links.append({
                    "line": line,
                    "href": href,
                    "text": text,
                    "rel": rel,
                    "has_sr_new_tab_hint": has_sr_hint,
                })
        elif tag == "button":
            self.buttons.append({
                "line": line,
                "type": attrs.get("type", ""),
                "class": attrs.get("class", ""),
                "text": text,
                "aria_label": attrs.get("aria-label", ""),
                "aria_expanded": attrs.get("aria-expanded", ""),
                "aria_controls": attrs.get("aria-controls", ""),
            })
        elif tag == "code" and attrs.get("id") == "install-command":
            self.install_commands.append({"line": line, "text": text})

    def handle_data(self, data: str) -> None:
        self._active_text_append(data)

    def handle_startendtag(self, tag: str, attrs_list: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs_list)
        if tag in {"img", "svg"}:
            self.handle_endtag(tag)


# ---------------------------------------------------------------------------
# CSS auditor
# ---------------------------------------------------------------------------

DARK_SELECTOR_HINTS = {
    "ap2": (
        (".hero", "#101b1a"),
        (".proof-card", "#162422"),
        (".proof-amount", "#162422"),
        (".proof-caption", "#162422"),
        (".proof-live", "#162422"),
        (".proof-card-bottom", "#162422"),
        (".binding-", "#162422"),
        (".closing", "#172522"),
        (".eyebrow", "#101b1a"),
        (".button-lime", "#c7f36b"),
        (".skip-link:focus", "#c7f36b"),
    ),
    "ucp": (
        (".hero", "#202923"),
        (".conversation-", "#29332d"),
        (".session-state", "#29332d"),
        (".version-chip", "#29332d"),
        (".message", "#29332d"),
        (".closing", "#252e28"),
        (".eyebrow", "#202923"),
        (".button-coral", "#ff9678"),
        (".skip-link:focus", "#ff9678"),
    ),
}

SURFACE_SELECTOR_HINTS = {
    "ap2": (
        (".signal-strip", "#ebeee6"),
        (".signal-", "#ebeee6"),
        (".flow-", "#e9ede5"),
        (".start-section", "#e9ede5"),
        (".start-copy", "#e9ede5"),
        (".start-links", "#e9ede5"),
        (".card-featured", "#e8eee5"),
        (".capability-card", "#fbfcf7"),
        (".capability-top", "#fbfcf7"),
        (".card-arrow", "#fbfcf7"),
        (".capability-glyph", "#fbfcf7"),
        (".capability-link", "#fbfcf7"),
        (".install-panel", "#fbfcf7"),
        (".install-top", "#fbfcf7"),
        (".module-description", "#fbfcf7"),
        (".install-meta", "#fbfcf7"),
        (".install-source", "#fbfcf7"),
        (".command-row", "#f1f4ed"),
        (".copy-button", "#fbfcf8"),
        (".site-header", "#f4f4ee"),
        (".site-footer", "#f4f4ee"),
    ),
    "ucp": (
        (".signal-strip", "#e9ebe5"),
        (".signal-", "#e9ebe5"),
        (".journey-", "#e9ebe5"),
        (".start-section", "#e9ebe5"),
        (".start-copy", "#e9ebe5"),
        (".start-links", "#e9ebe5"),
        (".card-featured", "#e9ece4"),
        (".capability-card", "#fbfcf8"),
        (".capability-top", "#fbfcf8"),
        (".card-arrow", "#fbfcf8"),
        (".capability-glyph", "#fbfcf8"),
        (".capability-link", "#fbfcf8"),
        (".capability-card code", "#edf0e9"),
        (".install-panel", "#fbfcf8"),
        (".install-tabs", "#fbfcf8"),
        (".install-tab", "#fbfcf8"),
        (".install-content", "#fbfcf8"),
        (".install-caption", "#fbfcf8"),
        (".module-description", "#fbfcf8"),
        (".install-footer", "#fbfcf8"),
        (".install-links", "#fbfcf8"),
        (".command-row", "#f0f1eb"),
        (".copy-button", "#fbfcf8"),
        (".site-header", "#f3f3ef"),
        (".site-footer", "#f3f3ef"),
    ),
}


def strip_css_comments(css: str) -> str:
    return re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), css, flags=re.S)


def extract_css_blocks(css: str) -> list[dict]:
    """Extract flat selector -> declarations blocks with accurate starting line numbers."""
    clean = strip_css_comments(css)
    blocks: list[dict] = []
    i = 0
    n = len(clean)
    line = 1
    media_stack: list[str] = []

    def advance_line(text: str) -> None:
        nonlocal line
        line += text.count("\n")

    buf_start_line = 1
    buf: list[str] = []
    while i < n:
        ch = clean[i]
        if ch == "{":
            header = "".join(buf).strip()
            header_line = buf_start_line
            buf = []
            if header.startswith("@media") or header.startswith("@supports"):
                media_stack.append(header)
                i += 1
                advance_line(ch)
                buf_start_line = line
                continue
            # Scan until matching }
            j = i + 1
            depth = 1
            while j < n and depth > 0:
                if clean[j] == "{":
                    depth += 1
                elif clean[j] == "}":
                    depth -= 1
                j += 1
            body = clean[i + 1 : j - 1]
            blocks.append({
                "selector": re.sub(r"\s+", " ", header),
                "line": header_line,
                "body": body,
                "media": media_stack[-1] if media_stack else None,
            })
            advance_line(clean[i:j])
            i = j
            buf_start_line = line
            continue
        elif ch == "}":
            if media_stack:
                media_stack.pop()
            buf = []
            i += 1
            advance_line(ch)
            buf_start_line = line
            continue
        else:
            if not buf and ch.isspace():
                advance_line(ch)
                i += 1
                continue
            if not buf:
                buf_start_line = line
            buf.append(ch)
            advance_line(ch)
            i += 1
    return blocks


def parse_declarations(body: str) -> list[tuple[str, str]]:
    decls: list[tuple[str, str]] = []
    for part in body.split(";"):
        part = part.strip()
        if not part or ":" not in part:
            continue
        prop, val = part.split(":", 1)
        decls.append((prop.strip().lower(), val.strip()))
    return decls


def infer_bg_hex(site: str, selector: str, own_bg: str | None, vars_map: dict[str, str]) -> str:
    if own_bg:
        m = re.search(r"#[0-9a-fA-F]{3,8}|var\(--[a-zA-Z0-9_-]+\)|rgba?\([^)]+\)", own_bg)
        if m:
            parsed = parse_color(m.group(0), vars_map)
            if parsed and parsed[3] >= 0.85:
                return rgb_to_hex((parsed[0], parsed[1], parsed[2]))
    for token, bg_hex in DARK_SELECTOR_HINTS.get(site, ()):
        if token in selector:
            return bg_hex
    for token, bg_hex in SURFACE_SELECTOR_HINTS.get(site, ()):
        if token in selector:
            return bg_hex
    default_paper = vars_map.get("--paper", "#f4f4ee")
    parsed_default = parse_color(default_paper, vars_map)
    if parsed_default:
        return rgb_to_hex((parsed_default[0], parsed_default[1], parsed_default[2]))
    return "#f4f4ee"


def parse_px_font_size(prop: str, val: str) -> float | None:
    if prop == "font-size":
        m = re.match(r"^([0-9]+(?:\.[0-9]+)?)px$", val.strip())
        if m:
            return float(m.group(1))
    elif prop == "font":
        m = re.search(r"\b([0-9]+(?:\.[0-9]+)?)px(?:/[^\s]+)?\b", val)
        if m:
            return float(m.group(1))
    return None


def parse_font_weight(decls: list[tuple[str, str]]) -> int:
    for prop, val in decls:
        if prop == "font-weight":
            if val.isdigit():
                return int(val)
            if val == "bold":
                return 700
        elif prop == "font":
            m = re.match(r"^(?:italic\s+)?([1-9]00)\b", val)
            if m:
                return int(m.group(1))
    return 400


def audit_css(site: str, rel_path: str, css_text: str) -> dict:
    blocks = extract_css_blocks(css_text)
    vars_map: dict[str, str] = {}
    for b in blocks:
        if b["selector"] == ":root":
            for prop, val in parse_declarations(b["body"]):
                if prop.startswith("--"):
                    vars_map[prop] = val

    focus_rules = [b["selector"] for b in blocks if ":focus" in b["selector"]]
    outline_removed_without_replacement: list[dict] = []
    has_reduced_motion = any("prefers-reduced-motion" in (b["media"] or "") for b in blocks)
    uses_smooth_scroll = "scroll-behavior: smooth" in css_text or "scroll-behavior:smooth" in css_text
    sub_12px_fonts: list[dict] = []
    contrast_checks: list[dict] = []
    seen_contrast: set[tuple[str, str, str]] = set()
    interactive_dimensions: list[dict] = []

    for b in blocks:
        sel = b["selector"]
        line = b["line"]
        decls = parse_declarations(b["body"])
        decl_map = dict(decls)

        if decl_map.get("outline") in ("none", "0"):
            has_replacement = any(k in decl_map for k in ("box-shadow", "border", "background"))
            if not has_replacement:
                outline_removed_without_replacement.append({"selector": sel, "line": line, "media": b["media"]})

        # Track interactive target dimensions where explicitly set
        if any(tok in sel for tok in (".button", ".menu-toggle", ".copy-button", ".install-tab", ".nav-cta")):
            dims = {k: decl_map[k] for k in ("width", "height", "min-width", "min-height", "padding") if k in decl_map}
            if dims:
                interactive_dimensions.append({"selector": sel, "line": line, "media": b["media"], "dimensions": dims})

        # Font sizes
        font_px: float | None = None
        for prop, val in decls:
            px = parse_px_font_size(prop, val)
            if px is not None:
                font_px = px
                if px < 12.0:
                    sub_12px_fonts.append({
                        "selector": sel,
                        "line": line,
                        "media": b["media"],
                        "property": prop,
                        "value": val,
                        "px": px,
                    })

        # Contrast checks on explicit foreground color declarations
        fg_raw = decl_map.get("color")
        if fg_raw and sel not in (":root", "a"):
            # Skip rules that explicitly set transparent or inherit or decorative border-only/orbit elements
            if fg_raw.lower() in ("inherit", "currentcolor", "transparent"):
                continue
            own_bg = decl_map.get("background") or decl_map.get("background-color")
            bg_hex = infer_bg_hex(site, sel, own_bg, vars_map)
            fg_parsed = parse_color(fg_raw, vars_map)
            bg_parsed = parse_color(bg_hex, vars_map)
            if fg_parsed and bg_parsed:
                bg_rgb = (bg_parsed[0], bg_parsed[1], bg_parsed[2])
                fg_rgb = composite_color(fg_parsed, bg_parsed) if fg_parsed[3] < 1.0 else (fg_parsed[0], fg_parsed[1], fg_parsed[2])
                # Skip pseudo/decorative-only selectors with very low alpha dots or arrows
                if sel.endswith("::before") or sel.endswith("::after") or ".brand-slash" in sel:
                    continue
                fg_hex = rgb_to_hex(fg_rgb)
                dedup_key = (sel, fg_hex, bg_hex)
                if dedup_key in seen_contrast:
                    continue
                seen_contrast.add(dedup_key)
                weight = parse_font_weight(decls)
                # Check large text, including inherited h1/h2 display span selectors
                is_large = bool(
                    (font_px is not None and (font_px >= 24.0 or (font_px >= 18.66 and weight >= 700)))
                    or (font_px is None and re.search(r"\bh[12]\b", sel))
                )
                threshold = 3.0 if is_large else 4.5
                ratio = round(contrast_ratio(fg_rgb, bg_rgb), 2)
                contrast_checks.append({
                    "selector": sel,
                    "line": line,
                    "media": b["media"],
                    "foreground": fg_hex,
                    "foreground_raw": fg_raw,
                    "background": bg_hex,
                    "font_size_px": font_px,
                    "font_weight": weight,
                    "ratio": ratio,
                    "required_aa_ratio": threshold,
                    "passes_aa": ratio >= threshold,
                    "passes_aaa": ratio >= (4.5 if is_large else 7.0),
                })

    return {
        "file": rel_path,
        "custom_properties": vars_map,
        "focus_selectors": focus_rules,
        "has_focus_visible": any(":focus-visible" in s for s in focus_rules),
        "outline_removed_without_replacement": outline_removed_without_replacement,
        "has_prefers_reduced_motion": has_reduced_motion,
        "uses_smooth_scroll": uses_smooth_scroll,
        "sub_12px_fonts": sub_12px_fonts,
        "contrast_checks": contrast_checks,
        "contrast_failing_aa": [c for c in contrast_checks if not c["passes_aa"]],
        "contrast_passing_aa": [c for c in contrast_checks if c["passes_aa"]],
        "interactive_dimensions": interactive_dimensions,
    }


# ---------------------------------------------------------------------------
# JS interaction auditor
# ---------------------------------------------------------------------------

def audit_js(rel_path: str, js_text: str, live_region_ids: list[str] | None = None) -> dict:
    has_copy_handler = "clipboard.writeText" in js_text
    copy_mutates_aria_label = bool(re.search(r"copyButton\.setAttribute\(\s*[\"']aria-label[\"']", js_text))
    updates_known_live_region = bool(
        live_region_ids
        and ("textContent" in js_text or "innerText" in js_text)
        and any(f"#{rid}" in js_text or f'"{rid}"' in js_text or f"'{rid}'" in js_text for rid in live_region_ids)
    )
    uses_live_region_update = bool(re.search(r"aria-live|role[\"']\s*,\s*[\"']status|liveRegion|statusRegion", js_text)) or updates_known_live_region
    has_menu_toggle = "menuToggle" in js_text and "aria-expanded" in js_text
    handles_escape_key = bool(re.search(r"Escape", js_text))
    has_tablist_keys = all(k in js_text for k in ("ArrowRight", "ArrowLeft", "Home", "End"))
    has_resize_close = "resize" in js_text and "aria-expanded" in js_text
    install_versions = re.findall(r"@v([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)", js_text)
    return {
        "file": rel_path,
        "has_copy_handler": has_copy_handler,
        "copy_mutates_aria_label": copy_mutates_aria_label,
        "uses_live_region_update": uses_live_region_update,
        "has_menu_toggle": has_menu_toggle,
        "handles_escape_key": handles_escape_key,
        "has_tablist_keyboard_nav": has_tablist_keys,
        "has_resize_close": has_resize_close,
        "install_versions_found": sorted(set(install_versions)),
    }


# ---------------------------------------------------------------------------
# Full repository sites collector
# ---------------------------------------------------------------------------

def collect_audit(root_dir: Path) -> dict:
    repo_version = read_repo_version(root_dir)
    expected_ver = repo_version.lstrip("v")
    commit = detect_commit(root_dir)
    collected_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    findings: list[dict] = []
    sites_report: dict[str, dict] = {}
    fid = 0

    def add_finding(
        *,
        site: str,
        file: str,
        line: int,
        wcag_criterion: str,
        wcag_level: str,
        category: str,
        severity: str,
        selector_or_element: str,
        summary: str,
        evidence: str,
    ) -> None:
        nonlocal fid
        fid += 1
        findings.append({
            "id": f"F-{fid:03d}",
            "site": site,
            "file": file,
            "line": line,
            "wcag_criterion": wcag_criterion,
            "wcag_level": wcag_level,
            "category": category,
            "severity": severity,
            "selector_or_element": selector_or_element,
            "summary": summary,
            "evidence": evidence,
        })

    for site in ("ap2", "ucp"):
        site_dir = root_dir / "sites" / site
        html_files = sorted(site_dir.rglob("*.html"))
        html_inventories: list[dict] = []
        version_refs: list[dict] = []

        for html_path in html_files:
            rel_path = html_path.relative_to(root_dir).as_posix()
            raw_html = html_path.read_text(encoding="utf-8")
            parser = SiteHTMLAuditor(rel_path, site, raw_html)
            parser.feed(raw_html)
            parser.close()

            is_redirect_stub = "_go/" in rel_path
            h1_count = sum(1 for h in parser.headings if h["level"] == 1)
            duplicate_ids = {k: v for k, v in parser.ids.items() if len(v) > 1}
            broken_aria_refs = [r for r in parser.aria_refs if r["target_id"] not in parser.ids]
            broken_skip_links = [
                s for s in parser.skip_links if s["href"].startswith("#") and s["href"][1:] not in parser.ids
            ]
            unlabeled_buttons = [
                b for b in parser.buttons if not b["text"] and not b["aria_label"]
            ]
            buttons_missing_type = [b for b in parser.buttons if not b["type"]]
            unlabeled_links = [
                lnk for lnk in parser.links if not lnk["text"] and not lnk["aria_label"]
            ]
            imgs_missing_alt = [im for im in parser.images if not im["has_alt"]]
            svgs_missing_a11y = [
                sv for sv in parser.svgs if not sv["aria_hidden"] and not sv["aria_label"] and not sv["has_title"]
            ]
            blank_missing_hint = [lnk for lnk in parser.external_blank_links if not lnk["has_sr_new_tab_hint"]]
            heading_skips: list[dict] = []
            prev_level = 0
            for h in parser.headings:
                if prev_level and h["level"] > prev_level + 1:
                    heading_skips.append({"from": prev_level, "to": h["level"], "line": h["line"], "text": h["text"]})
                prev_level = h["level"]

            for ic in parser.install_commands:
                m_ver = re.search(r"@v([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)", ic["text"])
                if m_ver:
                    version_refs.append({"file": rel_path, "line": ic["line"], "found": m_ver.group(1), "expected": expected_ver})

            inv = {
                "file": rel_path,
                "is_redirect_stub": is_redirect_stub,
                "html_lang": parser.html_lang,
                "title": parser.title_text.strip(),
                "meta_viewport": parser.meta_viewport,
                "meta_description_present": bool(parser.meta_description),
                "meta_refresh": parser.meta_refresh,
                "go_import_present": bool(parser.go_import),
                "go_source_present": bool(parser.go_source),
                "landmarks": parser.landmarks,
                "skip_links": parser.skip_links,
                "headings": parser.headings,
                "h1_count": h1_count,
                "heading_skips": heading_skips,
                "duplicate_ids": duplicate_ids,
                "button_count": len(parser.buttons),
                "link_count": len(parser.links),
                "external_blank_link_count": len(parser.external_blank_links),
                "external_blank_missing_sr_hint_count": len(blank_missing_hint),
                "generic_aria_label_elements": parser.generic_aria_labels,
                "broken_aria_refs": broken_aria_refs,
                "aria_live_regions": parser.aria_live_regions,
                "tablist_count": parser.tablist_count,
                "tabs": parser.tabs,
                "tabpanels": parser.tabpanels,
                "imgs_missing_alt": imgs_missing_alt,
                "svgs_missing_a11y": svgs_missing_a11y,
            }
            html_inventories.append(inv)

            # Generate factual findings
            if not parser.html_lang:
                add_finding(
                    site=site, file=rel_path, line=1, wcag_criterion="3.1.1", wcag_level="A",
                    category="html-lang", severity="high", selector_or_element="<html>",
                    summary="Missing lang attribute on <html> element.",
                    evidence="<html> has no lang attribute.",
                )
            if not parser.title_text.strip():
                add_finding(
                    site=site, file=rel_path, line=1, wcag_criterion="2.4.2", wcag_level="A",
                    category="page-title", severity="high", selector_or_element="<title>",
                    summary="Missing or empty <title> element.",
                    evidence="Document title is empty.",
                )
            if parser.meta_viewport:
                vp_low = parser.meta_viewport.lower()
                if "user-scalable=no" in vp_low or "user-scalable=0" in vp_low:
                    add_finding(
                        site=site, file=rel_path, line=1, wcag_criterion="1.4.4", wcag_level="AA",
                        category="viewport", severity="high", selector_or_element='meta[name="viewport"]',
                        summary="Viewport disables pinch-to-zoom.",
                        evidence=f"content={parser.meta_viewport!r}",
                    )
            for mr in parser.meta_refresh:
                add_finding(
                    site=site, file=rel_path, line=mr["line"], wcag_criterion="2.2.1", wcag_level="A",
                    category="meta-refresh", severity="low", selector_or_element='meta[http-equiv="refresh"]',
                    summary="Go vanity import stub uses instant meta http-equiv='refresh' redirect.",
                    evidence=f"content={mr['content']!r}",
                )
            if not is_redirect_stub:
                if "main" not in parser.landmarks:
                    add_finding(
                        site=site, file=rel_path, line=1, wcag_criterion="1.3.1", wcag_level="A",
                        category="landmarks", severity="high", selector_or_element="<main>",
                        summary="Missing <main> landmark.",
                        evidence=f"landmarks={parser.landmarks}",
                    )
                if not parser.skip_links:
                    add_finding(
                        site=site, file=rel_path, line=1, wcag_criterion="2.4.1", wcag_level="A",
                        category="bypass-blocks", severity="medium", selector_or_element="a.skip-link",
                        summary="Missing skip navigation link.",
                        evidence="No skip-link anchor found.",
                    )
                if h1_count != 1:
                    add_finding(
                        site=site, file=rel_path, line=1, wcag_criterion="1.3.1", wcag_level="A",
                        category="heading-hierarchy", severity="medium", selector_or_element="<h1>",
                        summary=f"Expected exactly 1 <h1>, found {h1_count}.",
                        evidence=f"h1_count={h1_count}",
                    )
            for bs in broken_skip_links:
                add_finding(
                    site=site, file=rel_path, line=bs["line"], wcag_criterion="2.4.1", wcag_level="A",
                    category="bypass-blocks", severity="high", selector_or_element=f'a[href="{bs["href"]}"]',
                    summary="Skip link target ID does not exist.",
                    evidence=f"href={bs['href']!r}",
                )
            for dup_id, lines in duplicate_ids.items():
                add_finding(
                    site=site, file=rel_path, line=lines[0], wcag_criterion="4.1.2", wcag_level="A",
                    category="duplicate-id", severity="high", selector_or_element=f"#{dup_id}",
                    summary=f"Duplicate id='{dup_id}' found on lines {lines}.",
                    evidence=f"lines={lines}",
                )
            for hs in heading_skips:
                add_finding(
                    site=site, file=rel_path, line=hs["line"], wcag_criterion="1.3.1", wcag_level="A",
                    category="heading-hierarchy", severity="medium", selector_or_element=f"h{hs['to']}",
                    summary=f"Heading level skipped from h{hs['from']} to h{hs['to']}.",
                    evidence=f"text={hs['text']!r}",
                )
            for b in unlabeled_buttons:
                add_finding(
                    site=site, file=rel_path, line=b["line"], wcag_criterion="4.1.2", wcag_level="A",
                    category="accessible-name", severity="critical", selector_or_element="button",
                    summary="Button has no accessible name.",
                    evidence=f"class={b['class']!r}",
                )
            for b in buttons_missing_type:
                add_finding(
                    site=site, file=rel_path, line=b["line"], wcag_criterion="4.1.2", wcag_level="A",
                    category="semantics", severity="low", selector_or_element="button",
                    summary="Button is missing explicit type attribute.",
                    evidence=f"text={b['text']!r}",
                )
            for lnk in unlabeled_links:
                add_finding(
                    site=site, file=rel_path, line=lnk["line"], wcag_criterion="2.4.4", wcag_level="A",
                    category="accessible-name", severity="critical", selector_or_element=f'a[href="{lnk["href"]}"]',
                    summary="Link has no accessible name.",
                    evidence=f"href={lnk['href']!r}",
                )
            for im in imgs_missing_alt:
                add_finding(
                    site=site, file=rel_path, line=im["line"], wcag_criterion="1.1.1", wcag_level="A",
                    category="non-text-content", severity="critical", selector_or_element="img",
                    summary="Image is missing alt attribute.",
                    evidence=f"src={im['src']!r}",
                )
            for sv in svgs_missing_a11y:
                add_finding(
                    site=site, file=rel_path, line=sv["line"], wcag_criterion="1.1.1", wcag_level="A",
                    category="non-text-content", severity="medium", selector_or_element="svg",
                    summary="Inline SVG lacks aria-hidden='true' or accessible label/title.",
                    evidence=f"line={sv['line']}",
                )
            for ga in parser.generic_aria_labels:
                sel = f"{ga['tag']}.{ga['class'].split()[0]}" if ga["class"] else ga["tag"]
                add_finding(
                    site=site, file=rel_path, line=ga["line"], wcag_criterion="4.1.2", wcag_level="A",
                    category="aria-prohibited-name", severity="medium", selector_or_element=sel,
                    summary=f"aria-label used on role-less <{ga['tag']}> element (prohibited by ARIA in HTML).",
                    evidence=f"aria-label={ga['aria_label']!r}, role={ga['role']!r}",
                )
            for br in broken_aria_refs:
                add_finding(
                    site=site, file=rel_path, line=br["line"], wcag_criterion="4.1.2", wcag_level="A",
                    category="aria-references", severity="high", selector_or_element=f"{br['tag']}[{br['attr']}]",
                    summary=f"{br['attr']} references non-existent ID '{br['target_id']}'.",
                    evidence=f"target_id={br['target_id']!r}",
                )
            if blank_missing_hint:
                sample_lines = [x["line"] for x in blank_missing_hint[:8]]
                add_finding(
                    site=site, file=rel_path, line=blank_missing_hint[0]["line"],
                    wcag_criterion="3.2.5", wcag_level="AAA",
                    category="external-links", severity="low",
                    selector_or_element='a[target="_blank"]',
                    summary=f"{len(blank_missing_hint)} link(s) open in a new tab without screen-reader hint (visual-only ↗ is aria-hidden).",
                    evidence=f"sample_lines={sample_lines}",
                )

        # CSS audit
        css_path = site_dir / "styles.css"
        css_report = audit_css(site, css_path.relative_to(root_dir).as_posix(), css_path.read_text(encoding="utf-8"))
        if not css_report["has_focus_visible"]:
            add_finding(
                site=site, file=css_report["file"], line=1, wcag_criterion="2.4.7", wcag_level="AA",
                category="focus-visible", severity="medium", selector_or_element="*:focus-visible",
                summary="Stylesheet defines no custom :focus-visible styling (relies solely on browser default outline).",
                evidence=f"focus_selectors={css_report['focus_selectors']}",
            )
        if css_report["uses_smooth_scroll"] and not css_report["has_prefers_reduced_motion"]:
            add_finding(
                site=site, file=css_report["file"], line=1, wcag_criterion="2.3.3", wcag_level="AAA",
                category="reduced-motion", severity="medium", selector_or_element="html",
                summary="Uses smooth scrolling without @media (prefers-reduced-motion: reduce).",
                evidence="has_prefers_reduced_motion=False",
            )
        for c in css_report["contrast_failing_aa"]:
            add_finding(
                site=site, file=css_report["file"], line=c["line"], wcag_criterion="1.4.3", wcag_level="AA",
                category="color-contrast", severity="high", selector_or_element=c["selector"],
                summary=f"Contrast {c['ratio']}:1 below WCAG AA {c['required_aa_ratio']}:1 ({c['foreground']} on {c['background']}).",
                evidence=f"fg={c['foreground']} ({c['foreground_raw']}), bg={c['background']}, font_size_px={c['font_size_px']}, weight={c['font_weight']}",
            )
        if css_report["sub_12px_fonts"]:
            smallest = min(css_report["sub_12px_fonts"], key=lambda x: x["px"])
            add_finding(
                site=site, file=css_report["file"], line=smallest["line"], wcag_criterion="1.4.4", wcag_level="AA",
                category="typography-size", severity="medium", selector_or_element="styles.css",
                summary=f"{len(css_report['sub_12px_fonts'])} CSS declaration(s) set font size below 12px (smallest: {smallest['px']}px at {smallest['selector']}).",
                evidence=f"smallest={smallest['value']} at line {smallest['line']}, total_sub_12px={len(css_report['sub_12px_fonts'])}",
            )

        # JS audit
        main_html = next((h for h in html_inventories if not h["is_redirect_stub"]), None)
        live_region_ids = [r["id"] for r in (main_html["aria_live_regions"] if main_html else []) if r.get("id")]
        js_path = site_dir / "script.js"
        js_report = audit_js(js_path.relative_to(root_dir).as_posix(), js_path.read_text(encoding="utf-8"), live_region_ids=live_region_ids)
        for ver in js_report["install_versions_found"]:
            version_refs.append({"file": js_report["file"], "line": 0, "found": ver, "expected": expected_ver})

        has_live_region = bool(main_html and main_html["aria_live_regions"])
        if js_report["has_copy_handler"] and not (js_report["uses_live_region_update"] and has_live_region):
            add_finding(
                site=site, file=js_report["file"], line=1, wcag_criterion="4.1.3", wcag_level="AA",
                category="status-messages", severity="medium", selector_or_element="[data-copy]",
                summary="Copy-to-clipboard button updates aria-label and visible text without an aria-live status region.",
                evidence=f"copy_mutates_aria_label={js_report['copy_mutates_aria_label']}, html_aria_live_count={len(main_html['aria_live_regions']) if main_html else 0}",
            )
        if js_report["has_menu_toggle"] and not js_report["handles_escape_key"]:
            add_finding(
                site=site, file=js_report["file"], line=1, wcag_criterion="2.1.1", wcag_level="A",
                category="keyboard-interaction", severity="medium", selector_or_element=".menu-toggle",
                summary="Mobile navigation disclosure does not close on Escape key.",
                evidence="handles_escape_key=False",
            )

        # Version sync check
        stale_versions = [v for v in version_refs if v["found"] != expected_ver]
        for sv in stale_versions:
            add_finding(
                site=site, file=sv["file"], line=sv["line"], wcag_criterion="quality", wcag_level="N/A",
                category="version-sync", severity="low", selector_or_element="#install-command",
                summary=f"Install snippet references v{sv['found']} while latest release version is {repo_version}.",
                evidence=f"found=v{sv['found']}, expected={repo_version}",
            )

        sites_report[site] = {
            "html": html_inventories,
            "css": {
                "file": css_report["file"],
                "has_focus_visible": css_report["has_focus_visible"],
                "focus_selectors": css_report["focus_selectors"],
                "outline_removed_without_replacement": css_report["outline_removed_without_replacement"],
                "has_prefers_reduced_motion": css_report["has_prefers_reduced_motion"],
                "uses_smooth_scroll": css_report["uses_smooth_scroll"],
                "sub_12px_font_count": len(css_report["sub_12px_fonts"]),
                "sub_12px_fonts": css_report["sub_12px_fonts"],
                "contrast_total": len(css_report["contrast_checks"]),
                "contrast_failing_aa_count": len(css_report["contrast_failing_aa"]),
                "contrast_passing_aa_count": len(css_report["contrast_passing_aa"]),
                "contrast_failing_aa": css_report["contrast_failing_aa"],
                "interactive_dimensions": css_report["interactive_dimensions"],
            },
            "js": js_report,
            "version_references": version_refs,
        }

    # Firebase Hosting audit
    firebase_path = root_dir / "sites" / "firebase.json"
    firebase_report: dict = {"file": "sites/firebase.json", "targets": []}
    if firebase_path.is_file():
        fb = json.loads(firebase_path.read_text(encoding="utf-8"))
        recommended_headers = [
            "Strict-Transport-Security",
            "X-Content-Type-Options",
            "Content-Security-Policy",
            "Referrer-Policy",
            "Permissions-Policy",
        ]
        for target in fb.get("hosting", []):
            site_name = target.get("site", "")
            public_dir = target.get("public", "")
            header_keys: list[str] = []
            for hblock in target.get("headers", []):
                for h in hblock.get("headers", []):
                    if "key" in h:
                        header_keys.append(h["key"])
            missing_headers = [k for k in recommended_headers if k not in header_keys]
            missing_rewrites: list[dict] = []
            for rw in target.get("rewrites", []):
                dest = rw.get("destination", "").lstrip("/")
                if dest and not (root_dir / "sites" / public_dir / dest).is_file():
                    missing_rewrites.append(rw)
                    add_finding(
                        site=public_dir or site_name, file="sites/firebase.json", line=1,
                        wcag_criterion="quality", wcag_level="N/A",
                        category="hosting-rewrites", severity="high", selector_or_element=rw.get("source", ""),
                        summary=f"Hosting rewrite destination '{dest}' does not exist under sites/{public_dir}/.",
                        evidence=json.dumps(rw),
                    )
            if missing_headers:
                add_finding(
                    site=public_dir or site_name, file="sites/firebase.json", line=1,
                    wcag_criterion="quality", wcag_level="N/A",
                    category="security-headers", severity="low", selector_or_element=site_name,
                    summary=f"Missing recommended HTTP headers: {', '.join(missing_headers)}.",
                    evidence=f"present={sorted(set(header_keys))}",
                )
            firebase_report["targets"].append({
                "site": site_name,
                "public": public_dir,
                "headers_present": sorted(set(header_keys)),
                "headers_missing": missing_headers,
                "rewrite_count": len(target.get("rewrites", [])),
                "missing_rewrites": missing_rewrites,
            })

    severity_counts = dict(Counter(f["severity"] for f in findings))
    site_counts = dict(Counter(f["site"] for f in findings))
    criterion_counts = dict(Counter(f["wcag_criterion"] for f in findings))
    total_contrast_checked = sum(s["css"]["contrast_total"] for s in sites_report.values())
    total_contrast_fail = sum(s["css"]["contrast_failing_aa_count"] for s in sites_report.values())

    return {
        "schema_version": SCHEMA_VERSION,
        "collected_at": collected_at,
        "repo": "abcubed3/ucp-ap2-go",
        "commit": commit,
        "version": repo_version,
        "sites_audited": ["ap2", "ucp"],
        "summary": {
            "total_findings": len(findings),
            "by_severity": severity_counts,
            "by_site": site_counts,
            "by_wcag_criterion": dict(sorted(criterion_counts.items())),
            "contrast_checks_total": total_contrast_checked,
            "contrast_failing_aa": total_contrast_fail,
            "contrast_passing_aa": total_contrast_checked - total_contrast_fail,
        },
        "findings": findings,
        "sites": sites_report,
        "firebase_hosting": firebase_report,
    }


def render_markdown(audit: dict) -> str:
    s = audit["summary"]
    lines = [
        "## Sites Accessibility & Quality Audit (Stitch Loop Context)",
        "",
        f"- **Collected at**: `{audit['collected_at']}`",
        f"- **Commit**: `{audit['commit']}`",
        f"- **Repo Version**: `{audit['version']}`",
        f"- **Schema**: `{audit['schema_version']}`",
        f"- **Sites**: `sites/ap2` (`ap2.abcubed3.dev`), `sites/ucp` (`ucp.abcubed3.dev`)",
        "",
        "### Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Total findings | {s['total_findings']} |",
        f"| Critical / High / Medium / Low | {s['by_severity'].get('critical', 0)} / {s['by_severity'].get('high', 0)} / {s['by_severity'].get('medium', 0)} / {s['by_severity'].get('low', 0)} |",
        f"| Contrast checks (pass / fail AA) | {s['contrast_passing_aa']} / {s['contrast_failing_aa']} (of {s['contrast_checks_total']}) |",
        "",
        "### Findings",
        "",
        "| ID | Site | Severity | WCAG | Location | Summary |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for f in audit["findings"]:
        loc = f"`{f['file']}:{f['line']}`" if f["line"] else f"`{f['file']}`"
        wcag = f"{f['wcag_criterion']} ({f['wcag_level']})" if f["wcag_level"] != "N/A" else "quality"
        lines.append(f"| {f['id']} | {f['site']} | {f['severity']} | {wcag} | {loc} | {f['summary']} |")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Stitch CLI helpers
# ---------------------------------------------------------------------------

def run_stitch(args: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["stitch", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def validate_stitch_schema() -> None:
    res = run_stitch(["create", "context", "--schema"])
    if res.returncode != 0:
        raise RuntimeError(f"'stitch create context --schema' failed (exit {res.returncode}): {res.stderr.strip() or res.stdout.strip()}")
    try:
        schema = json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"'stitch create context --schema' returned invalid JSON: {exc}") from exc
    required = schema.get("properties", {}).get("body", {}).get("required", [])
    if not isinstance(required, list) or "data" not in required or "description" not in required:
        raise RuntimeError(f"Unexpected Stitch context schema required fields: {required!r}")


def find_existing_context_id(workspace: str, base_url: str, data_source: str) -> str | None:
    res = run_stitch([
        "find", "contexts",
        "-w", workspace,
        "--base-url", base_url,
        "--no-cache",
        "--page-size", "100",
        "--json",
    ])
    if res.returncode != 0:
        raise RuntimeError(f"'stitch find contexts' failed (exit {res.returncode}): {res.stderr.strip() or res.stdout.strip()}")
    parsed = json.loads(res.stdout)
    if not parsed.get("success", False):
        err = parsed.get("error", {})
        raise RuntimeError(f"'stitch find contexts' returned error: {err.get('code', 'UNKNOWN')}: {err.get('message', res.stdout.strip())}")
    items = parsed.get("data", {}).get("items", [])
    for item in items:
        if item.get("dataSource") == data_source and item.get("id"):
            return str(item["id"])
    return None


def main(root_dir_str: str, argv: list[str]) -> int:
    args = parse_args(root_dir_str, argv)
    root_dir = Path(root_dir_str)

    workspace = resolve_workspace(root_dir, args.workspace)
    base_url = args.base_url.rstrip("/")

    audit = collect_audit(root_dir)
    audit_json = json.dumps(audit, indent=2)
    markdown = render_markdown(audit)

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(audit_json + "\n", encoding="utf-8")
    if args.markdown_out:
        md_path = Path(args.markdown_out)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(markdown, encoding="utf-8")

    # Validate payload size and Stitch CLI Draft 2020-12 schema before sending
    serialized_data = json.dumps(audit, separators=(",", ":"))
    if len(serialized_data.encode("utf-8")) >= MAX_DATA_BYTES:
        raise RuntimeError(f"Audit payload exceeds Stitch 10MB limit ({len(serialized_data.encode('utf-8'))} bytes).")

    validate_stitch_schema()

    context_payload = {
        "dataSource": args.data_source,
        "description": (
            "WCAG 2.2 accessibility, color contrast, ARIA, keyboard interaction, "
            "and hosting quality audit for sites/ap2 (ap2.abcubed3.dev) and sites/ucp (ucp.abcubed3.dev)."
        ),
        "schema": SCHEMA_VERSION,
        "annotations": {
            "repo": "abcubed3/ucp-ap2-go",
            "stream": "sites-a11y-audit",
            "sites": "ap2,ucp",
            "loop": "web-accessibility",
            "commit": audit["commit"],
            "version": audit["version"],
        },
        "data": audit,
    }
    payload_str = json.dumps(context_payload, separators=(",", ":"))

    target_context_id: str | None = args.context_id.strip() or None
    if not target_context_id and not args.skip_remote_lookup:
        target_context_id = find_existing_context_id(workspace, base_url, args.data_source)

    if target_context_id:
        cmd = [
            "edit", "context", target_context_id,
            "-w", workspace,
            "--base-url", base_url,
            "--json", payload_str,
        ]
        action = f"edit:{target_context_id}"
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

    res = run_stitch(cmd)
    if res.returncode != 0:
        sys.stderr.write(res.stderr or res.stdout)
        return res.returncode

    try:
        parsed = json.loads(res.stdout)
    except json.JSONDecodeError:
        sys.stdout.write(res.stdout)
        return 0

    if not parsed.get("success", False):
        sys.stderr.write(json.dumps(parsed, indent=2) + "\n")
        return 1

    # Output concise structured result (avoid dumping massive inline data string on stdout)
    data = parsed.get("data", {})
    summary_out = {
        "success": True,
        "action": action,
        "dryRun": bool(args.dry_run),
        "workspace": workspace,
        "baseUrl": base_url,
        "dataSource": args.data_source,
        "findingsTotal": audit["summary"]["total_findings"],
        "contrastFailingAA": audit["summary"]["contrast_failing_aa"],
        "stitchResponse": {
            "dryRun": data.get("dryRun"),
            "verb": data.get("verb"),
            "method": data.get("method"),
            "path": data.get("path"),
            "query": data.get("query"),
            "id": data.get("id"),
            "name": data.get("name"),
            "updateTime": data.get("updateTime"),
            "createTime": data.get("createTime"),
        },
    }
    sys.stdout.write(json.dumps(summary_out, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1], sys.argv[2:]))
    except Exception as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        raise SystemExit(1)
PY
