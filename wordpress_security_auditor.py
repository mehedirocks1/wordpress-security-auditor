#!/usr/bin/env python3
"""Passive security auditor for WordPress sites you own or are authorized to test.

AUTHORIZED USE ONLY: run this only against sites you own or have explicit
written permission to assess. Every check is a plain, unauthenticated GET
request -- no login attempts, no exploitation, no brute force, no POSTs.

Checks: HTTPS, security headers, WordPress version exposure (generator
meta tag / readme.html), XML-RPC availability, directory-listing hints,
and user enumeration via the public REST API author endpoint
(presence/count only -- usernames are never printed or stored).

Author: Mehedi Hasan
License: MIT
"""
from __future__ import annotations

import argparse
import http.client
import json
import re
import sys
import urllib.error
import urllib.request

__version__ = "1.0.0"
AUTHORIZED_NOTICE = (
    "AUTHORIZED USE ONLY: only audit WordPress sites you own or have explicit "
    "permission to test. Re-run with --authorized to confirm."
)
MAX_BODY = 262_144  # 256 KiB is plenty for passive fingerprinting


def normalize_url(url: str) -> str:
    url = url.strip().rstrip("/")
    if not url.lower().startswith(("http://", "https://")):
        url = "https://" + url
    return url


def _safe_read(stream) -> str:
    """Read up to MAX_BODY bytes, tolerating truncated/chunked responses."""
    try:
        data = stream.read(MAX_BODY)
    except http.client.IncompleteRead as exc:  # seen live behind Cloudflare chunked 404s
        data = exc.partial or b""
    except Exception:
        return ""
    return data.decode("utf-8", errors="replace")


def fetch(url: str, timeout: float = 15.0) -> tuple[int, dict, str]:
    """GET a URL. Returns (status, headers, body). Never raises for HTTP errors."""
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "wordpress-security-auditor/1.0 (passive, authorized use)"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, dict(response.headers.items()), _safe_read(response)
    except urllib.error.HTTPError as exc:
        body = _safe_read(exc) if exc.fp else ""
        return exc.code, dict(exc.headers.items()) if exc.headers else {}, body
    except Exception:
        return 0, {}, ""


def _finding(check: str, status: str, points: int, max_points: int, detail: str) -> dict:
    return {"check": check, "status": status, "points": points, "max_points": max_points, "detail": detail}


def check_https(base_url: str) -> dict:
    if base_url.lower().startswith("https://"):
        return _finding("HTTPS", "pass", 15, 15, "Site is served over HTTPS.")
    return _finding("HTTPS", "fail", 0, 15, "Site is served over plain HTTP. Install a TLS certificate.")


def check_security_headers(headers: dict) -> dict:
    h = {k.lower(): v for k, v in headers.items()}
    wanted = {
        "strict-transport-security": "HSTS",
        "content-security-policy": "CSP",
        "x-content-type-options": "X-Content-Type-Options",
        "x-frame-options": "X-Frame-Options",
        "referrer-policy": "Referrer-Policy",
    }
    # CSP frame-ancestors also satisfies clickjacking protection.
    present = [label for name, label in wanted.items() if h.get(name)]
    if "frame-ancestors" in h.get("content-security-policy", "") and "X-Frame-Options" not in present:
        present.append("X-Frame-Options (via CSP)")
    missing = [label for name, label in wanted.items() if not h.get(name)]
    points = round(20 * len(present) / len(wanted))
    status = "pass" if not missing else ("warn" if present else "fail")
    detail = f"Present: {', '.join(present) or 'none'}."
    if missing:
        detail += f" Missing: {', '.join(missing)}."
    return _finding("Security headers", status, points, 20, detail)


def check_version_exposure(homepage_html: str, readme_status: int, readme_body: str) -> dict:
    match = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s*([\d.]+)?', homepage_html, re.I)
    readme_exposed = readme_status == 200 and "wordpress" in readme_body.lower()
    if match and match.group(1):
        return _finding(
            "Version exposure", "warn", 5, 15,
            f"Generator meta tag reveals WordPress {match.group(1)}. Remove it (e.g. remove_action('wp_head', 'wp_generator')).",
        )
    if readme_exposed:
        return _finding("Version exposure", "warn", 8, 15, "/readme.html is publicly readable. Delete or block it.")
    if match:
        return _finding("Version exposure", "warn", 10, 15, "Generator meta tag present (no version number).")
    return _finding("Version exposure", "pass", 15, 15, "No generator version or readme.html exposure found.")


def check_xmlrpc(status: int, body: str) -> dict:
    if status in (200, 405) and ("xml-rpc" in body.lower() or "xmlrpc" in body.lower() or status == 405):
        return _finding(
            "XML-RPC", "warn", 5, 15,
            "/xmlrpc.php responds. Disable it if you do not use Jetpack/mobile apps (it enables pingback abuse and credential stuffing amplification).",
        )
    return _finding("XML-RPC", "pass", 15, 15, "/xmlrpc.php does not appear to be reachable.")


def check_directory_listing(status: int, body: str) -> dict:
    if status == 200 and re.search(r"<title>Index of /|Index of /wp-content", body, re.I):
        return _finding(
            "Directory listing", "fail", 0, 15,
            "/wp-content/uploads/ shows a directory index. Disable autoindex / add an index file.",
        )
    return _finding("Directory listing", "pass", 15, 15, "No directory listing detected under /wp-content/uploads/.")


def check_user_enumeration(status: int, body: str) -> dict:
    """Presence/count only -- usernames are deliberately never reported."""
    if status == 200:
        try:
            data = json.loads(body)
        except (ValueError, TypeError):
            data = None
        if isinstance(data, list) and data and isinstance(data[0], dict) and ("slug" in data[0] or "id" in data[0]):
            return _finding(
                "User enumeration", "warn", 5, 20,
                f"REST endpoint /wp-json/wp/v2/users publicly lists {len(data)} author account(s) "
                "(names not collected). Restrict it or use a security plugin to block enumeration.",
            )
    return _finding("User enumeration", "pass", 20, 20, "REST author endpoint does not publicly list users.")


def grade(score: int) -> str:
    for threshold, letter in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
        if score >= threshold:
            return letter
    return "F"


def audit(base_url: str, fetcher=fetch) -> dict:
    """Run all passive checks. `fetcher(url) -> (status, headers, body)`."""
    base = normalize_url(base_url)
    home_status, home_headers, home_body = fetcher(base + "/")
    readme_status, _, readme_body = fetcher(base + "/readme.html")
    xmlrpc_status, _, xmlrpc_body = fetcher(base + "/xmlrpc.php")
    uploads_status, _, uploads_body = fetcher(base + "/wp-content/uploads/")
    users_status, _, users_body = fetcher(base + "/wp-json/wp/v2/users")

    findings = [
        check_https(base),
        check_security_headers(home_headers),
        check_version_exposure(home_body, readme_status, readme_body),
        check_xmlrpc(xmlrpc_status, xmlrpc_body),
        check_directory_listing(uploads_status, uploads_body),
        check_user_enumeration(users_status, users_body),
    ]
    score = sum(f["points"] for f in findings)
    return {
        "url": base,
        "homepage_status": home_status,
        "looks_like_wordpress": any(
            marker in home_body.lower() for marker in ("wp-content", "wp-includes", "wp-json", "wordpress")
        ),
        "score": score,
        "max_score": 100,
        "grade": grade(score),
        "findings": findings,
        "notice": "Passive checks only. Audit only sites you own or are authorized to test.",
    }


def format_report(result: dict) -> str:
    lines = [
        f"WordPress passive security audit for {result['url']}  (homepage HTTP {result['homepage_status']})",
        "=" * 78,
    ]
    if not result["looks_like_wordpress"]:
        lines.append("[INFO] Homepage does not obviously look like WordPress; results may not apply.")
    marks = {"pass": "[PASS]", "warn": "[WARN]", "fail": "[FAIL]"}
    for f in result["findings"]:
        lines.append(f"{marks[f['status']]} {f['check']:<22} {f['points']:>2}/{f['max_points']}  {f['detail']}")
    lines.append("-" * 78)
    lines.append(f"Score: {result['score']}/100   Grade: {result['grade']}")
    lines.append(result["notice"])
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Passive security audit for a WordPress site you own.",
        epilog=AUTHORIZED_NOTICE,
    )
    parser.add_argument("url", help="Site URL, e.g. https://example.com")
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm you own this site or have explicit permission to test it (required)",
    )
    parser.add_argument("--json", action="store_true", help="Output JSON instead of text")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    if not args.authorized:
        print(AUTHORIZED_NOTICE, file=sys.stderr)
        return 2
    result = audit(args.url)
    if result["homepage_status"] == 0:
        print(f"Error: could not reach {args.url}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2) if args.json else format_report(result))
    return 0 if result["grade"] in ("A", "B") else 1


if __name__ == "__main__":
    raise SystemExit(main())
