# Copyright © 2026 Devin B. Royal. All Rights Reserved.
"""JAVA1KIND Site Evidence Gate.

Website evidence checks for CI over user-supplied URLs:
  * HTTP status, HTTPS, redirect chain, response time
  * title, meta description, canonical, OpenGraph tags
  * robots.txt, sitemap.xml (XML sanity), llms.txt (content sanity)
  * security headers (HSTS, X-Content-Type-Options, Referrer-Policy, CSP)
  * 0-100 score per URL, JSON report + GitHub job summary

Standard library only. No token, no cookies, no credentials. Network
access goes only to the URLs the user supplies (and their same-origin
robots.txt / sitemap.xml / llms.txt). SSRF guard: http/https only, no
credentials in URL, hosts resolving to private/loopback/link-local
addresses are blocked unless --allow-private is set (local testing).
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
import socket
import ssl
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

VERSION = "1.0.0-rc.1"
USER_AGENT = f"JAVA1KIND-Site-Evidence-Gate/{VERSION} (+https://java1kind.xyz)"
MAX_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 5

WEIGHTS = {
    "status_ok": 20,
    "https": 10,
    "redirects_sane": 5,
    "title": 10,
    "meta_description": 10,
    "canonical": 10,
    "opengraph": 10,
    "robots_txt": 5,
    "sitemap_xml": 10,
    "llms_txt": 5,
    "security_headers": 5,
}
assert sum(WEIGHTS.values()) == 100


class BlockedURL(ValueError):
    pass


def split_list(raw: str) -> list[str]:
    items: list[str] = []
    for part in raw.replace(",", "\n").splitlines():
        part = part.strip()
        if part:
            items.append(part)
    return items


def validate_url(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise BlockedURL(f"only http/https URLs are allowed: {url}")
    if parts.username or parts.password:
        raise BlockedURL(f"credentials in URL are refused: {url}")
    if not parts.hostname:
        raise BlockedURL(f"URL has no host: {url}")
    return url


def check_host_allowed(hostname: str, allow_private: bool) -> None:
    if allow_private:
        return
    try:
        infos = socket.getaddrinfo(hostname, None)
    except OSError as exc:
        raise BlockedURL(f"DNS resolution failed for {hostname}: {exc}") from exc
    if not infos:
        raise BlockedURL(f"DNS resolution returned no addresses for {hostname}")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise BlockedURL(
                f"host {hostname} resolves to non-public address {ip}; "
                "blocked by SSRF guard (set allow-private=true only for local testing)"
            )


@dataclass
class FetchResult:
    url: str
    final_url: str = ""
    status: int = 0
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    redirects: list = field(default_factory=list)
    elapsed_ms: int = 0
    error: str = ""
    truncated: bool = False


def _fetch_once(url: str, timeout: float) -> tuple[int, dict, bytes, bool]:
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,text/plain,application/xml;q=0.9,*/*;q=0.5",
        "Accept-Encoding": "identity",
        "Connection": "close",
    }
    if parts.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, port or 443, timeout=timeout, context=ssl.create_default_context()
        )
    else:
        conn = http.client.HTTPConnection(host, port or 80, timeout=timeout)
    try:
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        body = response.read(MAX_BYTES + 1)
        truncated = len(body) > MAX_BYTES
        return (
            response.status,
            {k.lower(): v for k, v in response.getheaders()},
            body[:MAX_BYTES],
            truncated,
        )
    finally:
        conn.close()


def fetch(url: str, timeout: float, allow_private: bool) -> FetchResult:
    result = FetchResult(url=url)
    start = time.monotonic()
    current = url
    try:
        for _ in range(MAX_REDIRECTS + 1):
            validate_url(current)
            check_host_allowed(urlsplit(current).hostname or "", allow_private)
            status, headers, body, truncated = _fetch_once(current, timeout)
            if status in (301, 302, 303, 307, 308) and headers.get("location"):
                target = urljoin(current, headers["location"])
                result.redirects.append(
                    {"from": current, "to": target, "status": status}
                )
                current = target
                continue
            result.final_url = current
            result.status = status
            result.headers = headers
            result.body = body
            result.truncated = truncated
            break
        else:
            result.final_url = current
            result.error = f"too many redirects (>{MAX_REDIRECTS})"
    except (BlockedURL, OSError, http.client.HTTPException, ssl.SSLError) as exc:
        result.final_url = current
        result.error = str(exc)
    result.elapsed_ms = int((time.monotonic() - start) * 1000)
    return result


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = ""
        self._in_title = False
        self.meta: dict[str, str] = {}
        self.canonical = ""

    def handle_starttag(self, tag: str, attrs: list) -> None:
        attr = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "meta":
            key = attr.get("name") or attr.get("property")
            if key and attr.get("content"):
                self.meta[key.lower()] = attr["content"].strip()
        elif tag == "link" and "canonical" in attr.get("rel", "").lower():
            self.canonical = attr.get("href", "").strip()

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data


def parse_page(body: bytes) -> dict:
    parser = PageParser()
    parser.feed(body.decode("utf-8", errors="replace"))
    return {
        "title": parser.title.strip(),
        "meta_description": parser.meta.get("description", ""),
        "canonical": parser.canonical,
        "og_title": parser.meta.get("og:title", ""),
        "og_description": parser.meta.get("og:description", ""),
    }


def sitemap_sane(body: bytes) -> bool:
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return False
    return root.tag.rsplit("}", 1)[-1] in ("urlset", "sitemapindex")


def llms_sane(body: bytes, content_type: str) -> bool:
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        return False
    lowered = text.lower()
    if lowered.startswith("<!doctype") or lowered.startswith("<html"):
        return False  # homepage HTML served at /llms.txt is not an llms.txt
    if "text/html" in content_type.lower() and "<html" in lowered:
        return False
    first = next((line.strip() for line in text.splitlines() if line.strip()), "")
    return first.startswith("#") or "http" in lowered


def security_header_points(headers: dict) -> tuple[int, dict]:
    detail = {
        "strict-transport-security": bool(headers.get("strict-transport-security")),
        "x-content-type-options": headers.get("x-content-type-options", "").lower()
        == "nosniff",
        "referrer-policy": bool(headers.get("referrer-policy")),
        "content-security-policy": bool(headers.get("content-security-policy")),
    }
    points = (
        (2 if detail["strict-transport-security"] else 0)
        + (1 if detail["x-content-type-options"] else 0)
        + (1 if detail["referrer-policy"] else 0)
        + (1 if detail["content-security-policy"] else 0)
    )
    return points, detail


def score_checks(checks: dict) -> int:
    score = 0
    for name, weight in WEIGHTS.items():
        value = checks.get(name)
        if name == "security_headers":
            score += int(value or 0)  # already points out of 5
        elif name == "opengraph":
            score += int(value or 0)  # 0, 5, or 10
        elif value:
            score += weight
    return max(0, min(100, score))


def check_url(url: str, timeout: float, allow_private: bool) -> dict:
    page = fetch(url, timeout, allow_private)
    findings: list[str] = []
    checks: dict = {name: False for name in WEIGHTS}
    checks["opengraph"] = 0
    checks["security_headers"] = 0
    detail: dict = {}

    if page.error:
        findings.append(f"fetch failed: {page.error}")
        return {
            "url": url,
            "final_url": page.final_url,
            "status": page.status,
            "redirects": page.redirects,
            "response_time_ms": page.elapsed_ms,
            "score": 0,
            "checks": checks,
            "detail": detail,
            "findings": findings,
            "error": page.error,
        }

    checks["status_ok"] = 200 <= page.status < 300
    if not checks["status_ok"]:
        findings.append(f"HTTP status {page.status} (expected 2xx)")
    checks["https"] = urlsplit(page.final_url).scheme == "https"
    if not checks["https"]:
        findings.append("final URL is not HTTPS")
    checks["redirects_sane"] = len(page.redirects) <= 3
    if not checks["redirects_sane"]:
        findings.append(f"{len(page.redirects)} redirects (expected <= 3)")

    parsed = parse_page(page.body)
    detail.update(parsed)
    checks["title"] = bool(parsed["title"])
    checks["meta_description"] = bool(parsed["meta_description"])
    checks["canonical"] = bool(parsed["canonical"])
    checks["opengraph"] = (5 if parsed["og_title"] else 0) + (
        5 if parsed["og_description"] else 0
    )
    for name in ("title", "meta_description", "canonical"):
        if not checks[name]:
            findings.append(f"missing {name.replace('_', ' ')}")
    if checks["opengraph"] < 10:
        findings.append("incomplete OpenGraph tags (og:title / og:description)")

    points, header_detail = security_header_points(page.headers)
    checks["security_headers"] = points
    detail["security_headers"] = header_detail
    missing_headers = [k for k, v in header_detail.items() if not v]
    if missing_headers:
        findings.append("missing security headers: " + ", ".join(missing_headers))

    origin = "{0.scheme}://{0.netloc}".format(urlsplit(page.final_url))
    robots = fetch(origin + "/robots.txt", timeout, allow_private)
    checks["robots_txt"] = robots.status == 200 and bool(robots.body.strip())
    if not checks["robots_txt"]:
        findings.append("robots.txt missing or empty")

    sitemap = fetch(origin + "/sitemap.xml", timeout, allow_private)
    checks["sitemap_xml"] = sitemap.status == 200 and sitemap_sane(sitemap.body)
    if not checks["sitemap_xml"]:
        findings.append("sitemap.xml missing or not valid urlset/sitemapindex XML")

    llms = fetch(origin + "/llms.txt", timeout, allow_private)
    checks["llms_txt"] = llms.status == 200 and llms_sane(
        llms.body, llms.headers.get("content-type", "")
    )
    if not checks["llms_txt"]:
        findings.append("llms.txt missing or not sane (HTML homepage fallback?)")

    return {
        "url": url,
        "final_url": page.final_url,
        "status": page.status,
        "redirects": page.redirects,
        "response_time_ms": page.elapsed_ms,
        "truncated": page.truncated,
        "score": score_checks(checks),
        "checks": checks,
        "detail": detail,
        "findings": findings,
        "error": "",
    }


def run(args: argparse.Namespace) -> int:
    urls = split_list(args.urls)
    if not urls:
        print("::error::no URLs supplied")
        return 2
    results = [check_url(url, args.timeout_seconds, args.allow_private) for url in urls]
    score = round(sum(r["score"] for r in results) / len(results))
    fatal = [r for r in results if r["error"] or not r["checks"]["status_ok"]]
    passed = all(r["score"] >= args.min_score for r in results) and not (
        fatal and args.fail_on_error
    )
    report = {
        "tool": "java1kind-site-evidence-gate",
        "version": VERSION,
        "result": "pass" if passed else "fail",
        "score": score,
        "min_score": args.min_score,
        "url_count": len(results),
        "urls": results,
    }
    report_path = Path(args.report_output)
    if not report_path.is_absolute():
        report_path = Path(os.environ.get("GITHUB_WORKSPACE", ".")) / report_path
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    lines = [
        "## JAVA1KIND Site Evidence Gate",
        "",
        f"- Result: **{report['result']}** (score {score}/100, minimum {args.min_score})",
        "",
        "| URL | Status | Score | Response | Findings |",
        "|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(
            f"| {r['url']} | {r['status'] or 'error'} | {r['score']} | "
            f"{r['response_time_ms']} ms | {'; '.join(r['findings']) or 'none'} |"
        )
    summary = "\n".join(lines) + "\n"
    print(summary)
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as handle:
            handle.write(summary)
    output_file = os.environ.get("GITHUB_OUTPUT")
    if output_file:
        with open(output_file, "a", encoding="utf-8") as handle:
            handle.write(f"result={report['result']}\n")
            handle.write(f"score={score}\n")
            handle.write(f"url-count={len(results)}\n")
            handle.write(f"report-path={args.report_output}\n")
    if not passed:
        for r in results:
            for finding in r["findings"]:
                print(f"::error::{r['url']}: {finding}")
    return 0 if passed else 1


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="JAVA1KIND Site Evidence Gate")
    parser.add_argument("--urls", required=True, help="Newline/comma separated URLs")
    parser.add_argument("--min-score", type=int, default=70)
    parser.add_argument("--timeout-seconds", type=float, default=15)
    parser.add_argument("--allow-private", action="store_true")
    parser.add_argument("--fail-on-error", action="store_true")
    parser.add_argument("--report-output", default="site-evidence.json")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    return run(parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())

# Copyright © 2026 Devin B. Royal. All Rights Reserved.
