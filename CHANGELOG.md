# Changelog

## v1.0.0-rc.1 — 2026-12-20 (release candidate, unpublished)

- Per-URL website evidence checks: status, HTTPS, redirect chain,
  response time, title, meta description, canonical, OpenGraph,
  robots.txt, sitemap.xml XML sanity, llms.txt content sanity,
  security headers.
- 0–100 scoring, `min-score` gate, `fail-on-error`, JSON report,
  GitHub job summary and outputs.
- SSRF guard: http/https only, no URL credentials, private/loopback/
  link-local hosts blocked by default (`allow-private` for local tests),
  redirect targets re-validated, 2 MB response cap, timeout input.
- Standard library only; no token; network only to user-supplied URLs.

Copyright © 2026 Devin B. Royal. All Rights Reserved.
