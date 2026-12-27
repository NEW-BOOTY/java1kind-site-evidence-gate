# JAVA1KIND Site Evidence Gate

Created by Devin B. Royal

Copyright © 2026 Devin B. Royal. All Rights Reserved.

## Proprietary source snapshot

This repository contains proprietary JAVA1KIND™ source code created by Devin B. Royal. Publication of this source does not grant a licence to use, copy, modify, distribute, or create derivative works, except where a separate licence file in this repository expressly grants those rights.

Repository visibility at publication: **public**.

### Included source components

- `.` — source component `github-marketplace-campaign/actions/site-evidence-gate` (19 files)

Runtime state, credentials, private keys, environment files, dependency directories, databases, logs, backups, and generated build caches were excluded from this snapshot.

---

## Project README

# JAVA1KIND Site Evidence Gate

**Catch the website regressions your deploy pipeline can't see — in CI, with a score and evidence.**

A GitHub Action that checks the public evidence surface of your site:
HTTP status, HTTPS, redirect chain, response time, title, meta
description, canonical, OpenGraph tags, `robots.txt`, `sitemap.xml`
(XML sanity), `llms.txt` (content sanity — an HTML homepage served at
`/llms.txt` fails), and security headers (HSTS, X-Content-Type-Options,
Referrer-Policy, CSP). Each URL scores 0–100; the job fails below your
`min-score`, with a JSON report and job summary as evidence.

Part of the JAVA1KIND™ enterprise technology ecosystem —
[java1kind.xyz](https://java1kind.xyz). This Action is free. It is a CI
check slice in the lineage of JAVA1KIND's Revenue Sentinel, Citable, and
SiteFix products; it is not those hosted SaaS products. Enterprise
evaluation, licensing, and support pathways are at java1kind.xyz.

> Status: release candidate v1.0.0-rc.1. Not yet published to GitHub
> Marketplace. Licensed under Apache-2.0 (approved 2026-12-27; see `LICENSE` and `NOTICE`). Publisher repository pending JAVA1KIND organization creation.

## Why

Deploys go green while the sitemap goes stale, the canonical points at
the wrong host, `llms.txt` silently serves homepage HTML, or a security
header disappears. This gate makes those regressions fail the build:

- **Evidence, not vibes.** Every check, finding, redirect, and timing is
  in the JSON report you can archive per release.
- **No account, no token.** Standard-library Python only; no secrets.
- **Network only where you point it.** Requests go only to the URLs you
  supply plus their same-origin `robots.txt` / `sitemap.xml` / `llms.txt`.
  Nothing is sent to JAVA1KIND or any third party.
- **SSRF-guarded by default.** http/https only, credentials in URLs
  refused, hosts resolving to private/loopback/link-local addresses
  blocked (redirect targets re-checked) unless you explicitly set
  `allow-private: "true"` for local/staging testing.
- **Honest scope.** Presence/sanity checks, not a full SEO audit, not
  accessibility or performance testing, not uptime monitoring.

## Installation & usage

```yaml
name: Site evidence
on: [push]
permissions:
  contents: read
jobs:
  evidence:
    runs-on: ubuntu-latest
    steps:
      - uses: <publisher>/java1kind-site-evidence-gate@v1
        with:
          urls: |
            https://example.com/
            https://example.com/products
          min-score: "80"
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: site-evidence
          path: site-evidence.json
```

`<publisher>` is finalized at Marketplace publication (JAVA1KIND
organization decision pending).

## Scoring (per URL, 100 points)

| Check | Points |
|---|---|
| HTTP 2xx status | 20 |
| Final URL is HTTPS | 10 |
| Redirect chain sane (≤ 3) | 5 |
| Title present | 10 |
| Meta description present | 10 |
| Canonical present | 10 |
| OpenGraph og:title + og:description | 10 |
| robots.txt present | 5 |
| sitemap.xml present + valid urlset/sitemapindex | 10 |
| llms.txt present + sane (not homepage HTML) | 5 |
| Security headers (HSTS 2, XCTO/Referrer/CSP 1 each) | 5 |

Response time is recorded in the report, not scored. The job passes when
every URL reaches `min-score` and (with `fail-on-error`, default true)
no URL errors or returns non-2xx.

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `urls` | yes | — | Newline/comma separated URLs to check |
| `min-score` | no | `"70"` | Minimum score every URL must reach |
| `timeout-seconds` | no | `"15"` | Per-request timeout |
| `allow-private` | no | `"false"` | Allow private/loopback hosts (local testing only) |
| `fail-on-error` | no | `"true"` | Fail on fetch errors / non-2xx |
| `report-output` | no | `site-evidence.json` | JSON report path |

## Outputs

`result` (pass/fail), `score` (average), `url-count`, `report-path`.

## Permissions & security

No token or secrets needed; `contents: read` is enough for the workflow.
The Action makes outbound requests **only to your supplied URLs** (and
their same-origin robots/sitemap/llms files), caps responses at 2 MB,
sends no cookies or credentials, and identifies itself with a
`JAVA1KIND-Site-Evidence-Gate` User-Agent. See `SECURITY.md`.

## Local test

No Docker required:

```bash
python3 -m unittest discover -s tests -v
python3 src/gate.py --urls "https://example.com/" --min-score 70
```

## Honest limits

Structural presence/sanity checks only — a present meta description can
still be bad copy, and a valid sitemap can still list stale URLs. DNS is
resolved for the SSRF check and again by the HTTP client, so a hostile
DNS rebinding between the two is not fully excluded (see `SECURITY.md`).
No independent security audit has been performed.

## Support & enterprise

- Website: https://java1kind.xyz
- Portfolio: https://java1kind.org
- Enterprise evaluation, licensing, OEM and support inquiries: via
  java1kind.xyz (inquiry pathway to be linked at publication).

Copyright © 2026 Devin B. Royal. All Rights Reserved.

---

Created by Devin B. Royal

Copyright © 2026 Devin B. Royal. All Rights Reserved.
