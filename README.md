# HeaderHawk

Audit a site's HTTP security headers, grade them **A+..F**, and get the exact
header to add for every miss. Two modes: **live** (fetch a URL) and
**offline** (analyze headers saved from curl / Burp / ZAP without touching the
network again).

> **In simple words:** every website sends invisible name tags with each reply.
> HeaderHawk reads them, grades the site's safety setup from A+ to F, and tells
> you exactly which tags to add.

Stdlib-only Python. No dependencies, no API keys, nothing to install beyond
Python 3.9+.

Pairs well with [Xploit](https://github.com/harshzagade/Xploit): Xploit finds
the bugs, HeaderHawk hardens the headers.

## Install

```bash
git clone https://github.com/harshzagade/HeaderHawk.git
cd HeaderHawk
pip install .          # or: pip install -e .
```

Or run it straight from the source tree without installing:

```bash
python3 -m headerhawk.cli https://example.com
```

## Usage

```bash
# Live audit of a site (https:// is assumed if you omit the scheme)
headerhawk example.com

# Fully offline: analyze headers saved earlier (curl -i, Burp, ZAP...)
# A curl -i dump of a redirecting URL holds several response blocks —
# only the final response is analyzed, earlier hops and bodies ignored
headerhawk --headers response-headers.txt
curl -sI https://example.com | headerhawk --json

# Machine-readable report for piping into other tools
headerhawk example.com --json | jq .grade
# Per-severity counts ride along, so CI parsers need not recount findings
headerhawk example.com --json | jq .severity_counts
# Every --json report is stamped with the audit run's UTC time
headerhawk example.com --json | jq .generated_at   # "2026-11-12T14:48:11Z"

# CI gate: exit 1 unless the grade is at least B
headerhawk example.com --fail-below B

# One-line summary (grade, score, host) for status bars / CI matrices
headerhawk example.com --summary-line
# A+ 100 example.com

# Plain-English explainer for non-security teammates: only HIGH findings,
# each with "what it means" and "what to do" notes plus a summary paragraph
headerhawk example.com --explain HIGH

# See the raw headers too
headerhawk example.com --raw

# Save the report
headerhawk example.com -o report.txt

# Bulk mode: audit a list of targets (one URL per line, # comments ok),
# print a summary grade table (unreachable targets show as ERROR rows)
headerhawk --bulk targets.txt
headerhawk --bulk targets.txt --json | jq '.targets[].grade'

# Slow targets in a fast bulk run: a `# timeout=N` line in the target file
# sets the fetch timeout (seconds) for every target listed after it, until
# another directive changes it (targets before any directive use --timeout).
# targets.txt:
#   https://fast.example.com
#   # timeout=2
#   https://slow-legacy.example.com
#   # timeout=10
#   https://also-slow.example.com

# Bulk mode with per-target reports: the summary table still prints, and each
# audited target also gets its full report as a file in reports/ (named from
# its host and path; JSON files with --json). Unreachable targets get no file.
headerhawk --bulk targets.txt --bulk-output reports/

# Bulk mode with an SRI audit per target: the same page-HTML check as --sri,
# run once per reachable target (failed HTML fetches fail open per target)
headerhawk --bulk targets.txt --sri

# Bulk mode, worst target first: after the summary table, print the full
# report of the single worst-graded target, for triage without re-running it
# (with --json, it appears as a 'worst_target' key instead)
headerhawk --bulk targets.txt --bulk-worst

# Bulk mode with a TLS column: probe each HTTPS target and show its
# negotiated TLS version in the table (plain-HTTP targets and failed
# probes show '-'; the probe never changes a grade)
headerhawk --bulk targets.txt --bulk-tls

# Bulk mode, worst first: order the summary table by grade (worst first) or
# score (lowest first) instead of file order, for triage on long target lists
# (unreachable targets always sort last; JSON reports carry a 'sorted_by' key)
headerhawk --bulk targets.txt --sort grade
headerhawk --bulk targets.txt --sort score

# Compare two targets side by side (before/after hardening checks):
# shows regressed, new, resolved, and improved findings
headerhawk --compare http://staging.example.com https://example.com

# Same diff, but hide INFO/OK-only changes so reviews focus on real changes
headerhawk --compare http://staging.example.com https://example.com --ignore-info

# Compare against a saved --json baseline instead of a second live URL
# (drift detection for CI / post-deploy checks; same diff output)
headerhawk https://example.com --diff-against baseline.json

# Compare two saved header dumps offline (same diff as --compare, but no
# live targets: review a config change from captures taken before/after)
headerhawk --compare-headers before-headers.txt after-headers.txt

# Watch mode: re-audit every 60 seconds, alerting only when the grade or
# findings change (for monitoring your own site after deploys)
headerhawk example.com --watch 60

# Watch mode with an audit trail: append timestamped baseline, change alerts,
# fetch gaps, and stop events to a log file (overnight runs)
headerhawk example.com --watch 60 --watch-log watch.log

# Watch mode as a CI gate: exit 1 as soon as a re-audit detects a grade or
# finding change, so a deploy that regressed headers fails the job
headerhawk example.com --watch 60 --fail-on-change

# Subresource Integrity audit: fetch the page HTML and flag external
# scripts/stylesheets loading without an integrity= hash (MED, -4 each)
headerhawk example.com --sri

# Grade history: record one (timestamp, url, grade, score) row per audit,
# then print the trend over time
headerhawk example.com --history grades.jsonl
headerhawk --history-report grades.jsonl
```

Options: `--timeout SEC`, `--tls-timeout SEC`, `--max-redirects N`, `--user-agent UA`, `--no-color`, `--no-tls`,
`-o/--output FILE`,
`--fail-below GRADE`, `--fail-on SEVERITY`, `--only SEV`, `--explain SEV`,
`--summary-line`,
`--sri`, `--history FILE`, `--history-report FILE`, `--bulk FILE`,
`--bulk-output DIR`, `--bulk-worst`, `--bulk-tls`, `--sort grade|score`,
`--compare URL_A URL_B`, `--compare-headers FILE_A FILE_B`, `--diff-against FILE`,
`--watch SEC`, `--watch-log FILE`, `--fail-on-change`, `--version`. Run
`headerhawk --help` for the full list.

## Sample output

`headerhawk https://example.com` (real run):

```
HeaderHawk v1.0.0 - HTTP security header audit
Target: https://example.com  (HTTP 200, 411ms)

GRADE: F   (score 39/100)

[-] Content-Security-Policy  [HIGH -20]
    No Content-Security-Policy header.
    Why: CSP is the strongest browser-side defense against XSS: it controls exactly which scripts, styles and objects a page may load. Without it, any injected script runs.
    Fix: Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'

[-] Strict-Transport-Security  [HIGH -15]
    HSTS header is missing.
    Why: Without HSTS, a first-time visitor can be downgraded to plain HTTP by an active network attacker (SSL stripping), exposing cookies and credentials.
    Fix: Strict-Transport-Security: max-age=63072000; includeSubDomains; preload

[-] X-Content-Type-Options  [MED -8]
    X-Content-Type-Options is missing.
    Why: Without nosniff, browsers may MIME-sniff responses: an uploaded 'image' served as text/html can execute as a stored-XSS payload in older browsers.
    Fix: X-Content-Type-Options: nosniff

[-] X-Frame-Options  [MED -10]
    X-Frame-Options is missing (no CSP frame-ancestors either).
    Why: The site can be embedded in an <iframe> on any origin, enabling clickjacking attacks against its users.
    Fix: X-Frame-Options: DENY  (or SAMEORIGIN if framing is needed)

[-] Permissions-Policy  [LOW -3]
    Permissions-Policy is missing.
    Why: Without it, any third-party script on the page can use the camera, microphone, geolocation, etc.
    Fix: Permissions-Policy: camera=(), microphone=(), geolocation=()

[-] Referrer-Policy  [LOW -5]
    Referrer-Policy is missing.
    Why: Without an explicit policy, browsers may send the full page URL (including query strings with tokens or IDs) as the Referer to third parties.
    Fix: Referrer-Policy: strict-origin-when-cross-origin

[i] Cross-Origin-Embedder-Policy
    Cross-Origin-Embedder-Policy is not set.
    Why: COEP: require-corp blocks no-cors cross-origin loads, a prerequisite for crossOriginIsolated (SharedArrayBuffer).
    Fix: Cross-Origin-Embedder-Policy: require-corp

[i] Cross-Origin-Opener-Policy
    Cross-Origin-Opener-Policy is not set.
    Why: COOP: same-origin breaks the window.opener link, blocking cross-origin XS-Leak and tab-nabbing style attacks.
    Fix: Cross-Origin-Opener-Policy: same-origin

[i] Cross-Origin-Resource-Policy
    Cross-Origin-Resource-Policy is not set.
    Why: CORP: same-site stops other sites from loading your resources no-cors (Spectre / resource-theft mitigation).
    Fix: Cross-Origin-Resource-Policy: same-site

Analyzed 12 response headers. No Set-Cookie headers seen; cookie flags not applicable.
```

Real terminal capture of the same run (`headerhawk https://example.com` — a
documentation-reserved domain):

![HeaderHawk live scan of example.com](assets/screenshots/live-scan.png)

## What it checks

| Check | What it looks for |
|---|---|
| Content-Security-Policy | Missing policy; per-directive `unsafe-inline` breakdown — `script-src` (MED, -8, incl. via `default-src` fallback) vs `style-src`-only (LOW, -3, scripts unaffected); a `script-src` that allows inline scripts via a nonce (`'nonce-…'`) or hash (`'sha256-'`/`'sha384-'`/`'sha512-'`) instead of `'unsafe-inline'` earns an explicit OK pass naming the modern pattern; a strict policy — `default-src 'none'` plus a nonce/hash `script-src` with no `'unsafe-inline'` in any directive — earns its own OK pass naming the strict pattern; `unsafe-eval`; wildcard or scheme-wide script sources; missing `default-src`, `object-src`, `base-uri`; violation reporting (`report-uri` / `report-to`) presence — dangling `report-to` flagged; `Report-Only` variant set without an enforcing policy (false confidence); Trusted Types adoption — missing `trusted-types` / `require-trusted-types-for 'script'` on enforcing policies is an INFO hardening note; a missing `upgrade-insecure-requests` directive on HTTPS targets is an INFO hardening note (it auto-upgrades `http://` subresources) |
| Strict-Transport-Security | Missing on HTTPS; short `max-age`; `max-age=0` is a deliberate opt-out (MED, -8) — browsers delete the stored policy; missing `includeSubDomains`; `preload` hint — and in live mode, whether the domain is actually on the hstspreload.org preload list (a bare directive without a list entry is false confidence). A `preload` candidate with `max-age` under 6 months also gets a LOW nudge toward the 1-year preload minimum. A `Strict-Transport-Security` header sent over plain HTTP is an INFO note — browsers ignore HSTS on HTTP responses (RFC 6797) |
| Reporting-Endpoints | A defined endpoint group that no CSP `report-to` directive or NEL `report_to` references is an INFO note (dead config — browsers never send reports to an unreferenced group); fully-referenced groups earn an OK pass. Silent when the header is absent |
| NEL | A NEL header whose `report_to` names no defined endpoint group (neither a `Report-To` nor a `Reporting-Endpoints` group) is an INFO note (dead config — browsers drop the reports); a defined group earns an OK pass. Silent when NEL is absent, malformed, or has no `report_to` |
| Report-To | A legacy `Report-To` header defining endpoint groups that no CSP `report-to` directive or NEL `report_to` references is an INFO note (dead config — browsers never send reports to an unreferenced group); fully-referenced groups earn an OK pass. A `Reporting-Endpoints` header alone does not count as a reference. Silent when the header is absent or malformed |
| X-Content-Type-Options | Must be `nosniff` |
| X-Frame-Options | Missing (unless CSP `frame-ancestors` covers it); non-standard values; obsolete `ALLOW-FROM` (LOW, -3) — modern browsers ignore it, use CSP `frame-ancestors` instead; a DENY/SAMEORIGIN value that disagrees with CSP `frame-ancestors` (LOW, -2) — browsers honor CSP and ignore XFO, so the XFO value is dead config |
| Expect-CT | Obsolete — Chrome removed enforcement in Jan 2025, so a present header is an INFO note (it does nothing now; safe to remove). Absent headers stay silent |
| Public-Key-Pins | Obsolete — Chrome removed HPKP in Chrome 72 (Jan 2019) and Firefox in Firefox 72 (Jan 2020), so a present header is an INFO note (it does nothing now; safe to remove). Absent headers stay silent |
| X-XSS-Protection | `1; mode=block` is the sane value (OK pass); `0` disables the filter (INFO, no penalty); `1` without `mode=block` (LOW, -2) lets the browser rewrite page content instead of blocking; unrecognized values (LOW, -2) are ignored by browsers. Absent headers stay silent |
| Referrer-Policy | Missing; `unsafe-url`; lax browser default; `no-referrer` is an INFO note (strongest privacy, but breaks analytics — no penalty) |
| Permissions-Policy | Missing (flags legacy `Feature-Policy` for migration); unrecognized feature names — LOW (-2), a typo means the restriction is silently unenforced; deprecated/removed features — INFO (do nothing); legacy `interest-cohort=()` FLoC opt-out — INFO (FLoC removed; the Topics API is gated by `browsing-topics`); malformed `=(...)` shapes or invalid allowlist tokens — LOW (-2); sensitive features (`camera`, `microphone`, `geolocation`) allowed to `*` — MED (-5), every origin may use the device |
| COOP / COEP / CORP | Informational: missing cross-origin isolation headers. COEP `credentialless` is accepted as a valid modern value alongside `require-corp` (no-cors cross-origin loads go out without credentials; credentialed loads still need CORP on the resource — a missing CORP next to `credentialless` says so), and unrecognized COEP values are ignored by browsers (LOW, -2). CORP `cross-origin` (LOW, -2) lets any origin load the resource no-cors, and unrecognized CORP values are ignored by browsers (LOW, -2) — use `same-site` (or `same-origin`) |
| CORS | `Access-Control-Allow-Origin: *` together with `Access-Control-Allow-Credentials: true` is a MED (-5) conflict — browsers ignore the credentials flag for a wildcard origin, so credentialed cross-origin requests are rejected; allow credentials only for a specific origin (echo the request Origin, with `Vary: Origin`). A wildcard without credentials, or a specific origin with credentials, stays silent |
| Information disclosure | Version strings in `Server`, `X-Powered-By`, `X-AspNet-*` |
| Cookie flags | Every `Set-Cookie` audited for `Secure`, `HttpOnly`, and `SameSite` (missing flags, `SameSite=None` without `Secure`, unrecognized values); a `SameSite=None` cookie without the `Partitioned` attribute gets an INFO note on HTTPS targets (Chrome's CHIPS rollout restricts unpartitioned third-party cookies — no penalty) |
| Cache-Control | `public` on a response that also sets cookies (MED, -5) — a shared cache may store the response and serve it, `Set-Cookie` included, to other users; use `private` (or `no-store`) instead. `public` on a cookie-free response stays silent |
| Vary | `Vary: *` makes the response effectively uncacheable by shared caches — an INFO note on its own, and a LOW (-2) when the response also sets cookies (every request is a fresh origin hit carrying `Set-Cookie`); list the headers the response actually varies on (`Accept-Encoding`, `Accept-Language`) instead |
| Cookie name prefixes | `__Secure-` cookies without `Secure` (MED); `__Host-` cookies missing `Secure`, setting `Domain`, or not scoped to `Path=/` (HIGH each — browsers silently drop the cookie); session-ish cookies without either prefix get an INFO adoption nudge on HTTPS targets (no penalty) |
| Cookie expiry | Session-ish cookies with `Max-Age` or `Expires` over 1 year (LOW, -2) — a stolen cookie stays valid far too long; `Max-Age` wins over `Expires` per RFC 6265. Non-session cookies stay silent |
| Duplicate headers | Same header sent 2+ times: conflicting values flagged (browser honors first vs. last inconsistently); identical duplicates noted as informational |
| Redirect chain | HTTP→HTTPS upgrades (good), HTTPS→HTTP downgrades (HIGH), chains longer than 3 redirects, final response still on plain HTTP. `--max-redirects N` (default 5) caps the chain a fetch follows: a longer chain is a fetch error, not an audit of an intermediate hop |
| TLS versions / cipher | Live-only probe (stdlib `ssl`): servers still accepting TLS 1.0 (HIGH) or 1.1 (MED), weak negotiated ciphers (RC4, 3DES, NULL, anon, EXPORT — HIGH), and certificate expiry — expired certs (HIGH), certs expiring within 30 days (LOW). Skipped for offline and plain-HTTP targets; in bulk mode only via `--bulk-tls` (negotiated version shown as a table column, never graded); `--no-tls` skips it on demand |
| Subresource Integrity | `--sri` mode (live single-URL and `--bulk` modes): fetches the page HTML (2 MB cap) and flags external `<script>` / stylesheet `<link>` tags loading without an `integrity=` hash — MED (-4) each. `<link rel="preload" as="script">` / `as="style"` resources are audited the same way (they fetch early, like the tags they stand in for); preloads of fonts, images, or `fetch` stay out of scope. In bulk mode one bounded HTML fetch runs per reachable target; a failed fetch fails open for that target (header-only audit, no SRI findings). SRI pins a third-party file to a hash so a tampered CDN copy is refused by the browser. Same-origin (relative) loads are out of scope |
| SRI `crossorigin` check | `--sri` mode: flags SRI-pinned external resources whose tag lacks `crossorigin=` — LOW (-2) each. Without CORS the browser cannot verify the hash, so the `integrity=` attribute is silently ignored and a tampered CDN copy loads anyway. Same-origin loads are out of scope |
| Mixed content | `--sri` mode on HTTPS targets: flags `http://` scripts, stylesheets, and images — HIGH (-8) each. Scripts/styles are *active* mixed content (browsers block them); images are *passive* (kill the padlock). Protocol-relative URLs are not mixed content; plain-HTTP pages are out of scope |
| Meta http-equiv fallback | `--sri` mode: flags security-relevant `<meta http-equiv>` pragmas — `Content-Security-Policy` via meta (INFO: `frame-ancestors`/`sandbox` ignored, cannot fully replace the header), `refresh` redirects (INFO: invisible to the HTTP redirect-chain audit), `X-UA-Compatible` (INFO: legacy IE hint, replaces no security header), `set-cookie` (INFO: ignored by every browser — no cookie is actually set). All INFO, never graded |
| security.txt | Live single-URL mode (including `--watch` re-audits): fetches `/.well-known/security.txt` (RFC 9116) from the target's origin and notes a missing file or a file without a `Contact:` field (INFO). Silent in offline and bulk mode |

Every finding explains **why it matters** and gives the **exact header to add**.

## Grading

Score starts at 100; each miss subtracts a weighted penalty. `A+` = 100,
`A` = 90+, `B` = 80+, `C` = 70+, `D` = 55+, `E` = 40+, `F` = below 40.

### Interpreting your grade

Score is `100 - (sum of penalties)`, floored at 0. Penalties are weighted
by real-world impact, so the fastest way up the ladder is to fix the
biggest penalties first. Work this list top-down:

1. **Ship a Content-Security-Policy (-20, HIGH).** A missing policy is the
   single biggest penalty in the tool. Even a conservative
   `default-src 'self'` baseline buys most of it back.
2. **Send Strict-Transport-Security on HTTPS (-15, HIGH).** A long
   `max-age` with `includeSubDomains` also clears the two smaller HSTS
   penalties (-8 short max-age, -5 missing includeSubDomains).
3. **Fix the -10s (all HIGH unless noted):** an HTTPS→HTTP redirect
   downgrade; TLS 1.0 still accepted; a weak negotiated cipher (RC4, 3DES,
   NULL, anonymous, EXPORT); an expired certificate; `__Host-` cookie
   prefix violations (each — browsers silently drop the cookie); and
   `X-Frame-Options` missing or non-standard (MED).
4. **Kill active mixed content (-8, HIGH).** `http://` scripts and styles
   on an HTTPS page are blocked by browsers anyway — serve them over
   HTTPS and the finding (and the broken page) goes away.
5. **Sweep the MED -8s:** a CSP with `unsafe-inline` in `script-src`
   (only `style-src` allowing it is a LOW, -3 — inline styles cannot
   run scripts); `unsafe-eval` is a LOW (-3) hygiene item too; a
   missing `X-Content-Type-Options: nosniff`; TLS 1.1 still accepted;
   a redirect chain that ends on plain HTTP; HSTS `max-age=0` (a
   deliberate opt-out — browsers forget the policy).
6. **Quick hygiene wins (-5 / -4 / -3):** cookie `Secure` and `HttpOnly`
   flags, `SameSite` values, `Cache-Control: public` on a response that
   sets cookies (-5, MED — shared caches may serve the cookie-setting
   response to other users), Permissions-Policy letting `camera` /
   `microphone` / `geolocation` to `*` (-5, MED each — every origin may
   use the device), a CORS wildcard origin combined with credentials
   (-5, MED — browsers ignore the credentials flag for `*`, so
   credentialed cross-origin requests are rejected), SRI hashes on external scripts/styles
   (-4 each), a `Referrer-Policy`, and a bare HSTS `preload` directive
   with no preload-list entry (-5, MED — false confidence: remove the
   token or actually submit the domain). These are one-line header changes.
7. **Polish the LOWs (-2 each):** cert expiring within 30 days, SRI
   `crossorigin=` attributes, Permissions-Policy typos / malformed
   directives (browsers ignore them, so the fix is free points), a
   CORP value of `cross-origin` or an unrecognized value (same reason —
   the header does nothing as sent), and an X-Frame-Options value that
   disagrees with CSP `frame-ancestors` (browsers honor CSP, so the XFO
   value is dead config), and a `Vary: *` response that also sets cookies
   (the origin pays a full round trip per request for no caching benefit).
   Small effort, last few points.

INFO and OK findings cost nothing — they are hardening notes and
confirmations, not score. If the report is noisy, run with
`--only HIGH,MED` or `--explain HIGH` to see only what moves the grade,
`--fail-below B` in CI to gate deploys, `--fail-on HIGH` when a passing grade
must still not hide a severe finding, and `--watch` to catch regressions.

## Scope notes

- HeaderHawk audits **response headers only**, plus (with `--sri`) the page
  HTML for Subresource Integrity. It does not crawl, inject payloads, or
  test for vulnerabilities. Only scan targets you own or are authorized to
  test.
- Cookie flag auditing (`Secure`, `HttpOnly`, `SameSite`) is covered as a
  built-in check — each `Set-Cookie` is audited for the three flags.
- The HSTS preload-list check queries hstspreload.org, so it only runs in
  live single-URL, `--watch`, and `--compare` mode — never offline or in
  bulk runs.

## Development

```bash
python3 -m pytest -q     # 205 tests, localhost fixtures only, no real targets
```

## License

MIT. See [LICENSE](LICENSE).
