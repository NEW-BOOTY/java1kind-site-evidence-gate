# Security Policy — JAVA1KIND Site Evidence Gate

## Design commitments

- Standard-library Python 3 only; no third-party dependencies to audit.
- No token, no cookies, no credentials; credentials embedded in URLs are
  refused.
- Network access only to user-supplied URLs and their same-origin
  `robots.txt`, `sitemap.xml`, and `llms.txt`. Nothing is sent to
  JAVA1KIND or any third party; no telemetry.
- SSRF guard (default on): http/https only; every host — including
  redirect targets — is resolved and blocked if it resolves to a
  private, loopback, link-local, multicast, reserved, or unspecified
  address. `allow-private=true` disables this for local/staging testing
  and should never be used with untrusted URL input.
- Responses capped at 2 MB; per-request timeout; max 5 redirects;
  identifiable User-Agent (`JAVA1KIND-Site-Evidence-Gate`).
- Recommended workflow permission: `contents: read` only.

## Honest limits

- DNS is resolved for the SSRF check and again by the HTTP client; the
  connection is not IP-pinned, so DNS rebinding between check and
  connect is a residual risk. Do not feed this Action untrusted URLs in
  a network position where internal services are reachable.
- Checks are presence/sanity level, not a security or SEO audit.
- No independent security audit has been performed on this release
  candidate.

## Reporting

Report suspected vulnerabilities via the contact pathway at
https://java1kind.xyz. Do not include secrets or private contents in a
report.

Copyright © 2026 Devin B. Royal. All Rights Reserved.
