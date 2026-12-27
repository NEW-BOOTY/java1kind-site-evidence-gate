# Marketplace Listing Draft — JAVA1KIND Site Evidence Gate

**Status:** Draft, unpublished. Publisher/repo TBD pending JAVA1KIND
organization decision. Categories to confirm in the release UI
(Continuous integration / Code quality / Monitoring as offered).
Branding: Feather icon `globe`, colour `yellow`.

**Tagline:** Catch website regressions in CI — status, SEO surface,
sitemap, llms.txt, and security headers, scored with evidence.

**Short description:** Website evidence checks for user-supplied URLs:
HTTP status, HTTPS, redirects, title/meta/canonical/OpenGraph,
robots.txt, sitemap.xml, llms.txt, and security headers. 0–100 score,
JSON report, no token.

**Full description:** Deploys go green while the sitemap goes stale, the
canonical points at the wrong host, llms.txt silently serves homepage
HTML, or a security header disappears. JAVA1KIND Site Evidence Gate
checks the public evidence surface of your site in the workflow and
fails the job below your minimum score, with a JSON report and job
summary as evidence. Network requests go only to the URLs you supply
(plus same-origin robots/sitemap/llms files); an SSRF guard blocks
private/loopback hosts by default. It is a CI check slice in the
lineage of JAVA1KIND's Revenue Sentinel, Citable, and SiteFix products,
not those hosted SaaS products, and it is not a full SEO audit or
uptime monitor.

**Installation:**

```yaml
- uses: <publisher>/java1kind-site-evidence-gate@v1
  with:
    urls: |
      https://example.com/
    min-score: "80"
```

**Permissions disclosure:** No token or secrets. Outbound HTTPS/HTTP
only to user-supplied URLs. `contents: read` suffices for the workflow.

**Support / website:** https://java1kind.xyz · Portfolio:
https://java1kind.org · Enterprise evaluation, licensing, and support
via java1kind.xyz.

**SEO keywords:** website check, site audit CI, sitemap validator,
robots.txt check, llms.txt, canonical check, OpenGraph validator,
security headers check, SEO regression, GitHub Action.

Copyright © 2026 Devin B. Royal. All Rights Reserved.
