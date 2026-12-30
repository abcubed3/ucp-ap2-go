#!/usr/bin/env python3
"""Playwright WCAG 2.2 keyboard focus test suite for AP2 and UCP interactive demos.

Covers:
  - SC 2.4.1 Bypass Blocks: .skip-link reveals visibly above sticky .topbar on first Tab
    and moves focus to #main on activation.
  - SC 2.4.7 Focus Visible: every focusable element on light and dark surfaces displays a
    >=2px solid :focus-visible outline matching demo palette tokens.
  - SC 2.4.11 Focus Not Obscured (Minimum): full Tab traversal at 1280x800 and 390x844
    produces zero obscured_by_header controls, including button#btn-dispute and
    button#btn-discover.
  - Embedded mode (?embed=1): html scroll-padding-top resets to 0px.
"""

from __future__ import annotations

import argparse
import functools
import http.server
import json
import os
import socketserver
import sys
import threading
from pathlib import Path

from playwright.sync_api import Page, sync_playwright


VIEWPORTS = [
    ("desktop", {"width": 1280, "height": 800}),
    ("mobile", {"width": 390, "height": 844}),
]

DEMOS = [
    {
        "name": "ap2-demo",
        "path": "/sites/ap2/demo/index.html",
        "focus_light": "rgb(69, 106, 85)",
        "focus_dark": "rgb(199, 243, 107)",
        "skip_bg": "rgb(199, 243, 107)",
        "skip_ink": "rgb(25, 38, 36)",
        "key_control": "button#btn-dispute",
    },
    {
        "name": "ucp-demo",
        "path": "/sites/ucp/demo/index.html",
        "focus_light": "rgb(140, 82, 63)",
        "focus_dark": "rgb(255, 150, 120)",
        "skip_bg": "rgb(255, 150, 120)",
        "skip_ink": "rgb(32, 37, 33)",
        "key_control": "button#btn-discover",
    },
    {
        "name": "ap2-sample",
        "path": "/samples/ap2-mission-control/web/index.html",
        "focus_light": "rgb(69, 106, 85)",
        "focus_dark": "rgb(199, 243, 107)",
        "skip_bg": "rgb(199, 243, 107)",
        "skip_ink": "rgb(25, 38, 36)",
        "key_control": "button#btn-dispute",
    },
    {
        "name": "ucp-sample",
        "path": "/samples/ucp-deal-hunter/web/index.html",
        "focus_light": "rgb(140, 82, 63)",
        "focus_dark": "rgb(255, 150, 120)",
        "skip_bg": "rgb(255, 150, 120)",
        "skip_ink": "rgb(32, 37, 33)",
        "key_control": "button#btn-discover",
    },
]


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True


def start_static_server(root_dir: Path) -> tuple[ReusableTCPServer, int]:
    handler = functools.partial(QuietHandler, directory=str(root_dir))
    server = ReusableTCPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


ACTIVE_INFO_JS = """() => {
  const el = document.activeElement;
  if (!el || el === document.body || el === document.documentElement) {
    return null;
  }
  const rect = el.getBoundingClientRect();
  const cs = getComputedStyle(el);
  const topbar = document.getElementById('topbar');
  const topbarRect = topbar ? topbar.getBoundingClientRect() : null;
  const topbarCS = topbar ? getComputedStyle(topbar) : null;
  const inTopbar = !!(topbar && topbar.contains(el));
  const isSkip = el.classList.contains('skip-link');
  const inDark = !!el.closest('[data-surface="dark"], .topbar, .topology-card, .merchants-card, .msg-user');
  const tag = el.tagName.toLowerCase();
  const id = el.id ? '#' + el.id : '';
  const cls = typeof el.className === 'string' && el.className.trim()
    ? '.' + el.className.trim().split(/\\s+/).join('.')
    : '';
  const obscuredByHeader = !!(
    topbarRect &&
    topbarCS &&
    topbarCS.display !== 'none' &&
    !inTopbar &&
    !isSkip &&
    topbarRect.bottom > 0 &&
    rect.top < topbarRect.bottom - 1
  );
  return {
    selector: tag + id + cls,
    tag,
    id: el.id || '',
    text: (el.textContent || '').trim().slice(0, 60),
    isSkip,
    inTopbar,
    inDark,
    rect: {
      top: Math.round(rect.top * 10) / 10,
      bottom: Math.round(rect.bottom * 10) / 10,
      left: Math.round(rect.left * 10) / 10,
      right: Math.round(rect.right * 10) / 10,
      width: Math.round(rect.width * 10) / 10,
      height: Math.round(rect.height * 10) / 10,
    },
    topbarBottom: topbarRect ? Math.round(topbarRect.bottom * 10) / 10 : 0,
    topbarZIndex: topbarCS ? parseInt(topbarCS.zIndex || '0', 10) : 0,
    position: cs.position,
    zIndex: parseInt(cs.zIndex || '0', 10) || 0,
    backgroundColor: cs.backgroundColor,
    color: cs.color,
    outlineStyle: cs.outlineStyle,
    outlineWidth: cs.outlineWidth,
    outlineColor: cs.outlineColor,
    outlineOffset: cs.outlineOffset,
    obscuredByHeader,
    scrollY: Math.round(window.scrollY),
    scrollPaddingTop: getComputedStyle(document.documentElement).scrollPaddingTop,
  };
}"""


def assert_demo_viewport(
    page: Page,
    base_url: str,
    demo: dict[str, str],
    vp_name: str,
    vp_size: dict[str, int],
    screenshots_dir: Path | None,
) -> list[str]:
    failures: list[str] = []
    prefix = f"[{demo['name']} @ {vp_name} {vp_size['width']}x{vp_size['height']}]"

    page.set_viewport_size(vp_size)
    page.goto(f"{base_url}{demo['path']}", wait_until="domcontentloaded")
    page.wait_for_timeout(150)

    # Verify demo-a11y.css loaded and scroll-padding-top matches breakpoint.
    expected_spt = "132px" if vp_size["width"] <= 1024 else "72px"
    actual_spt = page.evaluate("() => getComputedStyle(document.documentElement).scrollPaddingTop")
    if actual_spt != expected_spt:
        failures.append(f"{prefix} expected scroll-padding-top={expected_spt}, got {actual_spt}")

    # Verify .skip-link is clipped to 1x1px before focus.
    pre_skip = page.evaluate("""() => {
      const a = document.querySelector('a.skip-link');
      if (!a) return null;
      const r = a.getBoundingClientRect();
      return { width: r.width, height: r.height, href: a.getAttribute('href') };
    }""")
    if not pre_skip:
        failures.append(f"{prefix} missing a.skip-link element")
        return failures
    if pre_skip["width"] > 2 or pre_skip["height"] > 2:
        failures.append(f"{prefix} a.skip-link should be visually hidden before focus, got {pre_skip}")

    # SC 2.4.1: First Tab press reveals .skip-link visibly above .topbar.
    page.keyboard.press("Tab")
    skip_info = page.evaluate(ACTIVE_INFO_JS)
    if not skip_info or not skip_info["isSkip"]:
        failures.append(f"{prefix} first Tab did not focus .skip-link; focused={skip_info}")
    else:
        if skip_info["position"] != "fixed":
            failures.append(f"{prefix} .skip-link:focus position={skip_info['position']}, expected fixed")
        if skip_info["zIndex"] <= skip_info["topbarZIndex"]:
            failures.append(
                f"{prefix} .skip-link:focus z-index ({skip_info['zIndex']}) must exceed .topbar ({skip_info['topbarZIndex']})"
            )
        if skip_info["rect"]["width"] < 60 or skip_info["rect"]["height"] < 24:
            failures.append(f"{prefix} .skip-link:focus too small/clipped: {skip_info['rect']}")
        if skip_info["backgroundColor"] != demo["skip_bg"]:
            failures.append(
                f"{prefix} .skip-link:focus bg={skip_info['backgroundColor']}, expected {demo['skip_bg']}"
            )
        if skip_info["color"] != demo["skip_ink"]:
            failures.append(
                f"{prefix} .skip-link:focus color={skip_info['color']}, expected {demo['skip_ink']}"
            )
        if screenshots_dir and demo["name"].endswith("-demo"):
            page.screenshot(path=str(screenshots_dir / f"{demo['name']}-{vp_name}-skip-link.png"))

        # Activate skip link via Enter and verify focus moves to #main.
        page.keyboard.press("Enter")
        page.wait_for_timeout(50)
        after_enter = page.evaluate("() => ({ id: document.activeElement?.id || '', hash: location.hash })")
        if after_enter["id"] != "main":
            failures.append(f"{prefix} activating .skip-link did not move focus to #main: {after_enter}")

    # Reload cleanly and perform full forward Tab traversal for SC 2.4.7 & SC 2.4.11.
    page.goto(f"{base_url}{demo['path']}", wait_until="domcontentloaded")
    page.wait_for_timeout(150)

    visited: list[dict] = []
    seen_keys: set[str] = set()
    key_control_seen = False

    for step in range(80):
        page.keyboard.press("Tab")
        info = page.evaluate(ACTIVE_INFO_JS)
        if not info:
            break
        elem_key = f"{info['selector']}|{info['text']}"
        if step > 0 and info["isSkip"]:
            break
        if elem_key in seen_keys and step > 2:
            break
        seen_keys.add(elem_key)
        visited.append(info)

        # Check SC 2.4.7 outline thickness and palette color.
        try:
            ow = float(info["outlineWidth"].replace("px", ""))
        except ValueError:
            ow = 0.0
        if info["outlineStyle"] != "solid" or ow < 2.0:
            failures.append(
                f"{prefix} SC 2.4.7 weak outline on {info['selector']} ({info['text']}): "
                f"style={info['outlineStyle']} width={info['outlineWidth']} color={info['outlineColor']}"
            )
        else:
            if info["isSkip"]:
                expected_color = demo["skip_ink"]
            elif info["inDark"]:
                expected_color = demo["focus_dark"]
            else:
                expected_color = demo["focus_light"]
            if info["outlineColor"] != expected_color:
                failures.append(
                    f"{prefix} SC 2.4.7 wrong focus color on {info['selector']} (dark={info['inDark']}): "
                    f"got {info['outlineColor']}, expected {expected_color}"
                )

        # Check SC 2.4.11 sticky header obscuration.
        if info["obscuredByHeader"]:
            failures.append(
                f"{prefix} SC 2.4.11 obscured_by_header on {info['selector']} ({info['text']}): "
                f"rect.top={info['rect']['top']} < topbarBottom={info['topbarBottom']}"
            )

        if f"{info['tag']}#{info['id']}" == demo["key_control"]:
            key_control_seen = True
            if screenshots_dir and demo["name"].endswith("-demo"):
                page.screenshot(
                    path=str(screenshots_dir / f"{demo['name']}-{vp_name}-key-control.png")
                )

    if not key_control_seen:
        failures.append(f"{prefix} key control {demo['key_control']} was not reached during Tab traversal")

    # Also test reverse-Tab from bottom of page back up to key control (reproduces scroll-up obscuration).
    page.evaluate("() => window.scrollTo(0, document.body.scrollHeight)")
    page.wait_for_timeout(50)
    # Focus the last tab button and Shift+Tab back up past the key control.
    last_tab = page.locator(".tab").last
    last_tab.focus()
    for _ in range(10):
        page.keyboard.press("Shift+Tab")
        info = page.evaluate(ACTIVE_INFO_JS)
        if not info:
            break
        if info["obscuredByHeader"]:
            failures.append(
                f"{prefix} SC 2.4.11 reverse-Tab obscured_by_header on {info['selector']} ({info['text']}): "
                f"rect.top={info['rect']['top']} < topbarBottom={info['topbarBottom']}"
            )
        if f"{info['tag']}#{info['id']}" == demo["key_control"]:
            break

    # Verify embed mode (?embed=1) resets scroll-padding-top to 0px.
    page.goto(f"{base_url}{demo['path']}?embed=1", wait_until="domcontentloaded")
    page.wait_for_timeout(100)
    embed_spt = page.evaluate("() => getComputedStyle(document.documentElement).scrollPaddingTop")
    if embed_spt != "0px":
        failures.append(f"{prefix} ?embed=1 expected scroll-padding-top=0px, got {embed_spt}")

    print(
        f"PASS {prefix}: visited={len(visited)} controls, key_control={demo['key_control']} ok, "
        f"scroll-padding-top={actual_spt}, embed=0px"
        if not failures
        else f"FAIL {prefix}: {len(failures)} issue(s)"
    )
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Playwright WCAG 2.2 keyboard focus tests for demos.")
    parser.add_argument(
        "--screenshots-dir",
        default="",
        help="Optional directory to write verification PNG screenshots.",
    )
    parser.add_argument(
        "--json-out",
        default="",
        help="Optional path to write JSON test summary.",
    )
    args = parser.parse_args()

    root_dir = Path(__file__).resolve().parent.parent
    screenshots_dir = Path(args.screenshots_dir) if args.screenshots_dir else None
    if screenshots_dir:
        screenshots_dir.mkdir(parents=True, exist_ok=True)

    server, port = start_static_server(root_dir)
    base_url = f"http://127.0.0.1:{port}"
    all_failures: list[str] = []

    try:
        with sync_playwright() as p:
            launch_kwargs: dict[str, object] = {"headless": True}
            chrome_path = Path("/usr/bin/google-chrome")
            if not os.environ.get("PLAYWRIGHT_CHROMIUM_USE_BUNDLED") and chrome_path.is_file():
                launch_kwargs["executable_path"] = str(chrome_path)
            browser = p.chromium.launch(**launch_kwargs)
            try:
                context = browser.new_context()
                page = context.new_page()
                for demo in DEMOS:
                    for vp_name, vp_size in VIEWPORTS:
                        failures = assert_demo_viewport(
                            page, base_url, demo, vp_name, vp_size, screenshots_dir
                        )
                        all_failures.extend(failures)
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()

    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps({"passed": len(all_failures) == 0, "failures": all_failures}, indent=2) + "\n",
            encoding="utf-8",
        )

    if all_failures:
        print("\nKeyboard accessibility test failures:", file=sys.stderr)
        for item in all_failures:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print("\nAll WCAG 2.2 SC 2.4.1 / 2.4.7 / 2.4.11 keyboard focus checks passed!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
