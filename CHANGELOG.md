# Changelog

## Unreleased
### Added
- CSP missing `form-action` hardening note: an enforcing CSP that omits
  `form-action` now gets an INFO note (0 score) — without the directive,
  forms on the page can submit to any origin, letting an attacker exfiltrate
  form data (credentials, tokens) to a server they control. The fix is
  `form-action 'self'`. The note mirrors the shape of the neighbouring
  `object-src` / `base-uri` missing-directive findings but is INFO/0 rather
  than LOW/-2. Silent when `form-action` is present, and silent when no CSP
  is set at all (the HIGH missing-policy finding owns that case). Covered by
  7 new tests in `tests/test_csp_form_action.py`.
- Permissions-Policy sensitive-feature allowlist extended: `payment`, `usb`,
  `serial`, `hid`, and `bluetooth` are now flagged alongside `camera`,
  `microphone`, and `geolocation` when allowed to `*` — MED (-5) each, same
  shape as the existing three findings. Any third-party script on the page
  could silently acquire payment credentials or raw device access through
  those APIs. Non-sensitive features (e.g. `fullscreen`) allowed to `*`
  stay silent. Covered by 8 new tests in
  `tests/test_permissions_policy_sensitive_allowlist.py`.
- Set-Cookie far-future expiry note: session-ish cookies with `Max-Age` or
  `Expires` over 1 year get a LOW (-2) persistence note — a stolen cookie
  stays valid far too long. `Max-Age` wins over `Expires` per RFC 6265,
  exactly 365 days is fine, unparseable dates stay silent, and non-session
  cookies are out of scope. Expires dates in the RFC 6265 dash form
  (`01-Jan-2031`) parse too, not just RFC 2822 dates. Covered by 10 new
  tests in `tests/test_cookie_expiry.py`.
- CORS wildcard + credentials conflict: `Access-Control-Allow-Origin: *`
  together with `Access-Control-Allow-Credentials: true` is now a MED
  (-5) finding — browsers ignore the credentials flag for a wildcard
  origin, so credentialed cross-origin requests (cookies, Authorization
  headers) are rejected and the flag does nothing as sent. The fix is to
  allow credentials only for a specific origin (echo the request Origin,
  with `Vary: Origin`). A wildcard without credentials, or a specific
  origin with credentials, stays silent. Covered by 8 new tests in
  `tests/test_cors.py`.
- HPKP `Public-Key-Pins` deprecation note: the header is obsolete (Chrome
  removed HPKP support in Chrome 72, January 2019; Firefox in Firefox 72,
  January 2020), so a present header gets an INFO note (no penalty) saying
  it does nothing now — Certificate Transparency enforcement by browsers
  covers what pinning was for. Absent headers stay silent. Covered by 4 new
  tests in `tests/test_hpkp.py`.
- Report-To present-but-unused note: a legacy `Report-To` header defining
  endpoint groups that no CSP `report-to` directive or NEL `report_to`
  references gets an INFO note (no penalty) — the endpoint is dead
  config, since browsers only send reports to groups a consumer names.
  Groups referenced by CSP `report-to` or NEL earn an OK pass; a
  `Reporting-Endpoints` header alone does not count as a reference, and a
  malformed `Report-To` value stays silent. Covered by 12 new tests in
  `tests/test_report_to_unused.py`.
- NEL dangling `report_to` note: a `NEL` header whose `report_to` names an endpoint group that no `Reporting-Endpoints` or legacy `Report-To` header defines gets an INFO note (no penalty) — the configuration is dead config, since browsers drop reports addressed to a group with no endpoint. Groups that are defined earn an OK pass; NEL absent, malformed, or without a `report_to` stays silent. Covered by 10 new tests in `tests/test_nel_dangling_report_to.py`.
- Reporting-Endpoints present-but-unused note: a `Reporting-Endpoints`
  header defining endpoint groups that no CSP `report-to` directive or NEL
  `report_to` references gets an INFO note (no penalty) — the endpoint is
  dead config, since browsers only send reports to groups a consumer names.
  Groups referenced by CSP `report-to` or NEL earn an OK pass; a legacy
  `Report-To` header alone does not count as a reference. Covered by 11 new
  tests in `tests/test_reporting_endpoints.py`.
- HSTS sent over plain HTTP is ignored: a `Strict-Transport-Security`
  header on a plain-HTTP response now gets its own INFO note (no penalty)
  naming that browsers discard it — RFC 6797 honors HSTS only over HTTPS —
  instead of the generic "Not applicable" note. The header-less HTTP case is
  unchanged. Covered by 4 new tests in `tests/test_hsts_over_http.py`.
- `--sri` preload audit: `<link rel="preload" as="script">` / `as="style"`
  resources are now included in the missing-integrity audit (MED, -4 each)
  alongside script/stylesheet tags, since they fetch early like the tags
  they stand in for — findings name them as "preloaded link", and the
  `crossorigin` check (LOW, -2) covers them too. Preloads of fonts, images,
  or `fetch` (and preloads with no `as`) stay out of the SRI audit's scope.
  Covered by 8 new tests in `tests/test_sri.py`.
- Cookie `Partitioned` attribute note: on HTTPS targets, a cookie set with
  `SameSite=None` but no `Partitioned` attribute gets an INFO note (no
  penalty) — Chrome's CHIPS rollout increasingly restricts unpartitioned
  third-party cookies, so the note points at opting into partitioned
  storage. Silent on plain HTTP and for `Lax`/`Strict`/absent `SameSite`.
  Covered by 10 new tests in `tests/test_cookie_partitioned.py`.
- `--watch --fail-on-change`: exit 1 as soon as a watch re-audit detects a
  grade or finding change, so CI can fail a deploy that regressed headers
  instead of only logging the alert — the change alert and diff still print
  first, and the event is logged to `--watch-log` when one is set. Without
  `--watch` the flag is rejected (exit 2). Covered by 3 new tests in
  `tests/test_watch.py`.
- Strict-CSP OK pass: a CSP with `default-src 'none'` plus a nonce/hash
  `script-src` and no `'unsafe-inline'` in any directive earns its own
  explicit OK pass naming the strict pattern, mirroring the nonce/hash
  credit (which it replaces for such policies, so the report does not
  credit the same nonce twice). A `style-src 'unsafe-inline'` disqualifies
  it, as does a `default-src` other than `'none'` or a `script-src` with
  no nonce/hash. Covered by 9 new tests in `tests/test_csp_strict.py`.
- COEP `credentialless` value support: `credentialless` is now accepted as
  a valid modern COEP value alongside `require-corp` — the page loads
  cross-origin no-cors resources without credentials, so its subresource
  loads stop depending on CORP, while any load that must carry credentials
  still needs CORP on the resource. Unrecognized COEP values are now
  flagged LOW (-2), mirroring the CORP branch, since browsers ignore them.
  A missing CORP header next to `credentialless` notes the implication in
  its INFO detail instead of the generic wording. Covered by 8 new tests
  in `tests/test_coep_credentialless.py`.
- `Vary: *` cache-busting note: a response with `Vary: *` is effectively
  uncacheable by shared caches — an INFO note on its own, escalated to a
  LOW (-2) when the response also sets cookies, since every request then
  becomes a fresh origin hit carrying `Set-Cookie`. The fix names the
  headers the response actually varies on instead of the wildcard.
  Covered by 8 new tests in `tests/test_vary_star.py`.
- CSP `upgrade-insecure-requests` missing note: on HTTPS targets with an
  enforcing CSP that lacks the directive, an INFO hardening note — it is
  the one-line fix that auto-upgrades `http://` subresources so
  mixed-content stragglers stop being blocked or downgraded. Silent with
  no CSP (the missing-policy HIGH owns that case), on plain HTTP, and
  when only a report-only policy is present. Covered by 6 new tests in
  `tests/test_csp_upgrade_insecure_requests.py`.
- CSP/XFO framing conflict: an `X-Frame-Options: DENY` (or `SAMEORIGIN`)
  value that disagrees with CSP `frame-ancestors` is now a LOW (-2)
  finding naming the conflict — browsers honor CSP and silently ignore
  XFO when both are present, so the XFO value is dead config that
  misleads anyone reading the headers. Agreement stays silent (DENY
  pairs with `frame-ancestors 'none'`, SAMEORIGIN with `'self'` or the
  stricter `'none'`). Covered by 10 new tests in
  `tests/test_framing_conflict.py`.
- HSTS `max-age=0` explicit opt-out: a `max-age=0` value is no longer
  folded into the generic short-max-age finding — it is a deliberate
  opt-out telling browsers to delete the stored HSTS policy, so it now
  gets its own MED (-8) finding, and the preload-eligibility nudge is
  skipped with it (preload with `max-age=0` is moot). Covered by 6 new
  tests in `tests/test_hsts_max_age_zero.py`.
- JSON `generated_at` timestamp: every `--json` report now carries the
  audit run's UTC ISO-8601 time (`"2026-11-12T14:48:11Z"`, same shape as
  the `--history` timestamps), so saved reports are datable without
  filesystem metadata. `Report.generated_at` is stamped in `analyze()`
  (callers may pin it via `meta`), carried by `to_dict()` into single,
  compare, and bulk JSON, and round-tripped by `report_from_dict()` —
  baselines saved before the field existed load with an empty stamp.
  Covered by 6 new tests in `tests/test_generated_at.py`.
- Multi-response header dumps: `--headers` files from `curl -i` on a
  redirecting URL contain several response blocks — only the last block
  (the final response) is now parsed and analyzed, instead of merging
  all blocks' headers. Each block starts at its status line and ends at
  the blank line before its body, so body lines are never read as
  headers; header-only dumps without a status line parse exactly as
  before. Covered by 8 new tests in
  `tests/test_multi_response_headers.py`.
- CSP nonce/hash OK note: a `script-src` that allows inline scripts via a
  nonce (`'nonce-…'`) or hash (`'sha256-'` / `'sha384-'` / `'sha512-'`)
  instead of `'unsafe-inline'` now earns an explicit OK pass naming the
  modern pattern, so hardened CSPs get visible credit. The effective
  `script-src` is resolved the same way as the `unsafe-inline` check
  (explicit directive, else `default-src` fallback); a nonce alongside
  `'unsafe-inline'` earns no credit, since the MED finding already covers
  that case. Covered by 8 new tests in `tests/test_csp_nonce_hash.py`.
- `--sort grade|score` for bulk mode: `--bulk --sort grade` orders the
  summary table worst grade first (ties break toward the lowest score) and
  `--bulk --sort score` orders it lowest score first (ties break toward
  the worst grade), for triage on long target lists. Unreachable targets
  always sort last, in file order, and full ties keep file order. The
  table header names the sort order and `--json` reports carry a
  `sorted_by` key; `--sort` without `--bulk` fails fast. Covered by 13 new
  tests in `tests/test_bulk_sort.py`.
- Permissions-Policy sensitive-feature allowlist audit: a lone `*` is
  valid per the spec (it allows the feature for every origin), so it is
  no longer reported as an invalid allowlist token — but for the
  sensitive features `camera`, `microphone`, and `geolocation` it now
  gets a MED (-5) finding each, since any third-party script on the
  page may then use the device. Other features allowed to `*` stay
  valid and silent. Covered by 9 new tests in
  `tests/test_permissions_policy_sensitive_allowlist.py` (plus one
  updated syntax test that now uses a genuinely invalid token).
- Cache-Control `public` + Set-Cookie clash: a `public` directive on a
  response that also sets cookies now gets a MED (-5) finding, since a
  shared cache may store the response and serve it — `Set-Cookie`
  included — to other users. The fix is `private` (or `no-store`) on
  cookie-setting responses. `public` on a cookie-free response stays
  silent, as does a cookie-setting response without `public`. Covered by
  8 new tests in `tests/test_cache_control_cookies.py`.
- X-Frame-Options `ALLOW-FROM` deprecation: the obsolete value was only
  ever honored by Internet Explorer and legacy Edge, so modern browsers
  ignore it entirely. It now gets its own LOW (-3) finding naming the
  deprecation and pointing at CSP `frame-ancestors`, instead of the generic
  "non-standard value" message (same penalty as before). When a CSP
  `frame-ancestors` policy is present the value stays moot behind the
  existing INFO note. Covered by 6 new tests in
  `tests/test_xfo_allow_from.py`.
- Expect-CT deprecation note: the header is obsolete (Chrome removed
  enforcement in Chrome 132, January 2025; no other browser ever enforced
  it), so a present header now gets an INFO finding saying it does nothing
  and is safe to remove, instead of passing silently. It costs no points —
  Certificate Transparency is enforced by browsers by default — and absent
  headers stay silent. Covered by 4 new tests in
  `tests/test_expect_ct.py`.
- CORP weak-value audit: a `Cross-Origin-Resource-Policy: cross-origin`
  value used to pass silently, but it lets every origin load the resource
  no-cors, switching off the Spectre / resource-theft protection the header
  exists for. It now gets a LOW (-2) finding pointing at `same-site` (or
  `same-origin`); unrecognized CORP values get the same LOW (-2), since
  browsers ignore values they do not know. Missing CORP stays an INFO note
  and `same-site` / `same-origin` stay silent. Covered by 5 new tests in
  `tests/test_corp_weak_value.py`.
- Per-target timeouts in bulk files: a `# timeout=N` directive line in a
  `--bulk` target file sets the fetch timeout (seconds) for every target
  listed after it, until another directive changes it, so slow targets can
  keep a generous timeout inside an otherwise fast bulk run (targets before
  any directive use `--timeout`). The override applies to the header fetch
  and the `--sri` HTML fetch alike. A directive with a non-numeric or
  non-positive value fails fast naming the offending line. Covered by 8 new
  tests in `tests/test_bulk_timeout.py`.
- JSON `severity_counts` histogram: `--json` reports now carry a
  per-severity finding count (`HIGH`/`MED`/`LOW`/`INFO`/`OK`, every key
  present even at zero) alongside the findings array, via a new
  `Report.severity_counts()` helper, so CI parsers need not recount. It
  flows through single-target, `--compare`/`--compare-headers` (both sides),
  and `--diff-against` reports, and survives a `report_from_dict()` round
  trip since it is recomputed from findings. Covered by 3 new tests in
  `tests/test_severity_histogram.py`.
- `--compare-headers FILE_A FILE_B`: offline compare mode — analyzes two
  saved header dumps (the same format `--headers` accepts) and prints the
  same before/after diff as `--compare` (text or `--json`, `--ignore-info`
  supported, `--fail-below`/`--fail-on` gate on FILE_B), so config changes
  can be reviewed from before/after captures without live targets. A
  missing or headerless file fails fast with exit 2; it cannot be combined
  with a URL, `--headers`, `--compare`, `--bulk`, `--watch`, `--raw`,
  `--only`, `--explain`, `--summary-line`, `--sri`, `--diff-against`, or
  `--history`. Covered by 7 new tests in
  `tests/test_compare_headers.py`.
- `--max-redirects N` (default 5): caps the redirect chain the fetcher
  follows in single-target, `--compare`, `--watch`, and `--bulk` audits.
  A chain longer than N now raises a fetch error naming the limit and
  the next hop, instead of silently auditing an intermediate redirect
  response; in `--bulk` it becomes an ERROR row for that target.
  Exactly N redirects followed by a final response still succeed, and
  negative values fail fast with exit 2. Covered by 7 new tests in
  `tests/test_max_redirects.py`; 5 existing fetch fakes in
  `tests/test_watch.py`/`tests/test_bulk.py` updated to accept the new
  keyword (assertions unchanged).
- HSTS preload-eligibility note: an HSTS value carrying a `preload`
  directive with `max-age` under 6 months (15768000s) now gets an extra
  LOW (-2) finding naming the 1-year (31536000s) minimum hstspreload.org
  requires for submission, on top of the existing MED short-max-age
  finding. It fires in offline analysis too, and stays silent without a
  `preload` directive, at exactly 6 months, without a `max-age`, or over
  plain HTTP. Covered by 6 new tests in
  `tests/test_hsts_preload_eligibility.py`.
- Permissions-Policy `interest-cohort` note: the legacy FLoC opt-out
  `interest-cohort=()` used to pass silently, but FLoC was removed and the
  directive now does nothing. It now gets an INFO note (no score penalty)
  naming the Topics API successor: `browsing-topics=()` to opt out of
  Topics, or just remove the directive when `browsing-topics` is already
  present. Covered by 6 new tests in `tests/test_interest_cohort.py`.
- Referrer-Policy `no-referrer` value audit: `no-referrer` used to be a
  silent OK pass, but it sends no Referer at all, breaking analytics and
  attribution that rely on the header. It now gets an INFO note (no score
  penalty) naming that trade-off and pointing at
  `strict-origin-when-cross-origin` for sites that want analytics to keep
  working. Missing stays LOW (-5) and `unsafe-url` stays MED (-3). Covered
  by 5 new tests in `tests/test_referrer_policy_no_referrer.py`.
- `--bulk-tls`: bulk mode runs the TLS version/cipher probe per reachable
  HTTPS target (capped by `--tls-timeout`) and adds a TLS column with the
  negotiated version to the summary table (and a `tls_version` key per
  target in `--json`). Plain-HTTP targets are not probed and failed probes
  show `-`; the probe is display-only and never changes a grade or adds
  findings. Rejected without `--bulk` and with `--no-tls`. Covered by 4
  new tests in `tests/test_bulk.py`.
- `--bulk-worst`: after the bulk summary table, print the full text report
  of the single worst-graded target (worst grade, ties broken by lowest
  score, then file order), for triage without re-running it. With `--json`
  the worst target and its full report appear as a `worst_target` key;
  when nothing was audited successfully the text mode says so instead.
  Covered by 5 new tests in `tests/test_bulk.py`.
- `--bulk-output DIR`: bulk mode also writes each audited target's full
  report to a file in DIR (named from the target's host and path, with
  `-2`/`-3` suffixes on collisions; text files, or JSON with `--json`).
  Unreachable targets get no file and are counted in a stderr note; the
  summary table still prints (or goes to `--output`) as before. The
  directory is created when missing, and write failures exit 2. Covered
  by 6 new tests in `tests/test_bulk.py`.
- `--sri` in bulk mode: `--bulk` now accepts `--sri`, running one bounded
  HTML fetch per reachable target for the Subresource Integrity audit
  (plus the mixed-content, SRI-crossorigin, and meta-http-equiv checks
  that ride on the fetched HTML). A failed HTML fetch fails open for
  that target alone — the header audit still runs, just without SRI
  findings. Covered by 4 new tests in `tests/test_bulk.py`.
- Cookie-prefix adoption note: on HTTPS targets, session-ish cookies (name
  matches session/auth/token/login/remember patterns, split on `-`/`_`/.`)
  that do not use a `__Host-`/`__Secure-` prefix now get an INFO finding —
  a defense-in-depth nudge with no score penalty. Already-prefixed cookies
  keep their existing validation; plain-HTTP targets and non-session cookies
  stay silent. Covered by 8 new tests in
  `tests/test_cookie_prefix_adoption.py`.
- `--fail-on SEVERITY`: a second CI gate that exits 1 when any finding at or
  above the given severity exists — independent of `--fail-below`, so a
  passing grade can still fail the pipeline on a hidden HIGH. Applies to
  single-target, `--bulk` (any target), `--compare` (URL_B), `--diff-against`
  (the fresh audit), and `--watch` (each re-audit); invalid severities fail
  fast with exit 2, and `--json` mode stays quiet on stdout like `--fail-below`.
  Covered by 14 new tests in `tests/test_fail_on.py`.
- `<meta http-equiv>` fallback audit in `--sri` mode: the fetched page HTML
  is scanned for security-relevant pragma directives (`content-security-policy`,
  `refresh` redirects, `x-ua-compatible`, `set-cookie`), and each finding
  states which real response headers the pragma can and cannot replace —
  a meta CSP cannot enforce `frame-ancestors`/`sandbox`, meta refresh
  redirects are invisible to the redirect-chain audit, `X-UA-Compatible`
  replaces no security header, and `set-cookie` is ignored by every browser
  (no cookie is actually set). All INFO, never graded; the text footer
  notes the pragma check alongside the SRI audit. Covered by 13 new tests
  in `tests/test_meta_http_equiv.py`.
- `--tls-timeout SEC` for single-target, `--compare`, and `--watch` audits:
  caps each TLS handshake probe at SEC seconds (default 5, replacing the
  hard-coded cap) for slow or rate-limited servers; non-positive values fail
  fast, and combining it with `--no-tls` (probe skipped) exits 2. Covered
  by 8 new tests in `tests/test_tls_timeout.py`.
- Permissions-Policy syntax validation in `check_permissions_policy()`: the
  header value is parsed directive by directive — unrecognized feature names
  (LOW, -2: browsers ignore unknown directives, so a typo silently defeats
  the restriction) and malformed `=(...)` shapes or invalid allowlist
  tokens (LOW, -2) are flagged; removed-from-spec feature names get an INFO
  note (the directive does nothing). Valid headers keep the OK pass.
  Covered by 13 new tests in `tests/test_permissions_policy_syntax.py`.
- Per-directive `unsafe-inline` breakdown in `check_csp()`: the MED (-8)
  finding now names exactly which directives allow `'unsafe-inline'`
  (`script-src`, `style-src`, or both), and notes when it is inherited via
  the `default-src` fallback. A policy whose inline allowance is limited
  to `style-src` is a separate LOW (-3) finding instead: inline styles
  cannot execute scripts, so the risk is a fraction of script XSS (residual
  CSS-based exfiltration only). Covered by 6 new tests in
  `tests/test_csp_unsafe_inline.py`.
- `--no-tls` flag for single-target, `--compare`, and `--watch` audits: skips
  the stdlib TLS version/cipher probe entirely for fast header-only audits
  (CI speed). When skipped the TLS check reports nothing — it never
  penalizes the grade. Covered by 4 new tests in `tests/test_no_tls.py`.
- README "Interpreting your grade" section: remediation priority order based
  on the actual penalty weights (missing CSP -20 first, then missing HSTS
  -15, the -10s, active mixed content, MED -8s, and hygiene wins), so users
  know what to fix first for the biggest score gain.
- `--ignore-info` for `--compare` / `--diff-against`: hides INFO/OK-only diffs
  so before/after reviews focus on real changes. A diff row is dropped only
  when every finding it carries (before and/or after) is INFO or OK severity;
  rows where one side is MED or worse are kept. When every diff is filtered
  out, the text report says so explicitly instead of claiming no differences,
  and the machine-readable diff gains an `"ignore_info"` flag. Covered by 7
  new tests in `tests/test_compare.py`.
- `--watch-log FILE` for `--watch` mode: appends timestamped events to FILE
  (ISO-8601, one per line) — start, per-audit baseline, every `CHANGE DETECTED`
  alert, mid-run fetch gaps, and the Ctrl-C stop summary — so overnight watch
  runs leave an audit trail. The file is opened in append mode (fail-fast
  exit 2 when unwritable), flushed per event, and closed on stop; `--watch-log`
  without `--watch` exits 2. Covered by 6 new tests in `tests/test_watch.py`.
- `security.txt` presence check (RFC 9116): in live single-URL mode (including
  `--watch` re-audits) HeaderHawk now fetches `/.well-known/security.txt`
  from the target's origin via a new stdlib-only `fetch.fetch_security_txt()`
  (404/410 = missing, other fetch failures raise `FetchError`, 32 KB body cap)
  and `checks.check_security_txt()` notes a missing file or a published file
  with no `Contact:` field as INFO — never penalized; a published file with a
  contact gets an OK pass. Silent in offline and bulk mode. Covered by 14 new
  tests in `tests/test_security_txt.py`.
- TLS certificate expiry: the live stdlib-`ssl` probe now reads the leaf
  certificate's `notAfter` off the same handshake (no extra connection) into
  `TLSInfo.cert_days_left` / `cert_not_after` (surfaced in `--json` too).
  `checks.check_tls()` flags an already-expired certificate as HIGH (-10)
  and one expiring within 30 days as LOW (-2); healthy or unreadable certs
  stay silent. Covered by 8 new tests in `tests/test_tls.py`.
- CSP Trusted Types note: on enforcing CSPs, `checks.check_csp_trusted_types()`
  now notes Trusted Types adoption as INFO (never penalized). A policy with
  `require-trusted-types-for 'script'` gets an OK pass; a `trusted-types`
  allow-list without enforcement gets an INFO nudge to add it; a policy with
  neither gets an INFO hardening note explaining the DOM-XSS gap it closes.
  Covered by 4 new tests in `tests/test_checks.py`.
- SRI `crossorigin` check in `--sri` mode: an `integrity=` hash on a
  cross-origin resource is ignored unless the tag fetches with CORS, so
  `sri.find_missing_crossorigin()` / `checks.check_sri_crossorigin()` flag
  every SRI-pinned external script/stylesheet missing `crossorigin=` as
  LOW (-2) — the pin is dead weight without it. Pages where every pinned
  resource carries `crossorigin=` get an OK pass; pages with no pinned
  resources stay silent (the main SRI check covers them). Empty and
  `use-credentials` attribute values count as present. Covered by 7 new
  tests in `tests/test_sri.py` (suite 253 green).
- Mixed-content check in `--sri` mode: on HTTPS targets, every `http://`
  subresource in the fetched HTML (scripts, stylesheets, and `<img>` tags —
  the tag scan now collects images too) is flagged as HIGH (-8) via new
  `sri.find_mixed_content()` / `checks.check_mixed_content()`. Scripts and
  stylesheets are called out as *active* mixed content (browsers block them)
  vs. images as *passive* in the finding detail; protocol-relative `//` URLs
  are not flagged, and plain-HTTP pages or missing HTML opt out silently.
  Clean HTTPS pages get an OK pass. The text-report SRI footer now counts
  all external subresources (including images) via `sri.count_external_resources()`.
  Covered by 10 new tests in `tests/test_sri.py` (suite 246 green).
- `__Host-` / `__Secure-` cookie-name prefix validation (RFC 6265bis, new
  `check_cookie_prefixes()` in `checks.py`, wired into `analyze()`). A
  `__Secure-` cookie without `Secure` is MED (-5); a `__Host-` cookie missing
  `Secure`, carrying a `Domain` attribute, or not scoped to `Path=/` is HIGH
  (-10) per violation — browsers silently ignore non-compliant prefixed
  cookies. Prefix matching is case-insensitive; fully compliant prefixed
  cookies get an OK pass. Covered by `tests/test_cookie_prefixes.py`.
- Grade history: `--history FILE` appends one (timestamp, url, grade, score)
  JSONL row per audit run (works with `--json`, `-o/--output`,
  `--summary-line`, and `--headers` offline mode; rejected with `--bulk`,
  `--compare`, and `--watch`), and `--history-report FILE` prints the trend
  from the file — per-URL run tables with score deltas plus an
  improving/declining/steady verdict. New `history.py` module
  (`append_run()`/`read_history()`; malformed lines are skipped with a
  count) and `report.render_history_report()`. Covered by
  `tests/test_history.py`.
- `--diff-against FILE`: compare a fresh audit against a saved `--json`
  baseline (drift detection without needing two live URLs). Rebuilds the
  baseline into a Report via a new `report.report_from_dict()` (lenient on
  missing fields, loud on malformed JSON) and renders the same
  regressed/new/resolved/improved diff as `--compare`; `--json` emits a
  machine-readable diff, and `--fail-below` gates on the fresh audit.
  Works in live single-URL mode and `--headers` offline mode; rejected with
  `--bulk`, `--compare`, `--watch`, `--raw`, `--only`, `--explain`, and
  `--summary-line`.
- `--sri` mode: Subresource Integrity audit. Fetches the page HTML (2 MB
  cap, live single-URL mode only) with a new stdlib-only `sri.py` module
  (`html.parser`-based tag scan + bounded `fetch_html()`), and flags every
  external `<script src>` / stylesheet `<link href>` loading without an
  `integrity=` hash as MED (-4): a tampered CDN copy would run unchallenged.
  Fully SRI-pinned pages get an OK pass; pages with no external
  subresources get an informational note. The text-report footer summarizes
  the SRI audit and `--json` carries an `sri_seen` count. Rejected with
  `--headers` (offline), `--bulk`, `--watch`, and `--compare`.
- CSP `Report-Only` presence check: when only `Content-Security-Policy-Report-Only`
  is set, the policy is NOT enforced — flagged as MED (-5) since a green "CSP
  present" check is a false sense of confidence (XSS protection is the same as
  having no CSP). Report-only alongside an enforcing policy is noted as
  informational (policy tuning mode).
- `--explain SEV`: plain-English explainer for one severity, made for
  non-security teammates. Shows only findings with that severity, each with
  "what it means" and "what to do" notes, and closes with a one-paragraph
  summary; grade/score still reflect all findings. Rejects combos with
  `--only`, `--json`, `--bulk`, `--compare`, and `--watch`.
- Cookie flag audit: every `Set-Cookie` is checked for the `Secure`,
  `HttpOnly`, and `SameSite` attributes. Missing `Secure` is MED (-5),
  missing `HttpOnly` MED (-3), missing `SameSite` LOW (-2, browsers now
  default to Lax), `SameSite=None` without `Secure` MED (-5, browsers reject
  the cookie), and unrecognized values LOW (-2); clean cookies are OK
  passes. The text-report footer now summarizes how many cookies were
  audited, and `--json` reports carry a `cookies_seen` count.
- Bulk mode (`--bulk FILE`): read target URLs from a file (one per line,
  `#` comments and blanks skipped), audit each, and print a summary grade
  table with HTTP status, score, and HIGH/MED finding counts. Unreachable
  targets show as ERROR rows instead of aborting the run. `--json` emits a
  machine-readable per-target list; `--fail-below` gates on the worst grade
  (unreachable targets fail the gate).
- "In simple words" plain-language intro line at the top of the README.
- Real terminal screenshot of a sample run against `example.com`
  (`assets/screenshots/sample-run.png`).
- Conflicting-duplicate detection: a header sent twice with different values
  (e.g. two `X-Frame-Options`) is flagged as MED (-5) since browsers disagree
  on which instance wins; identical duplicates are noted as informational.
- CSP violation-reporting check: flags a missing `report-uri` / `report-to`
  directive (informational, no penalty), notes deprecated `report-uri`, and
  catches a dangling `report-to` with no matching `Report-To` /
  `Reporting-Endpoints` header (LOW, -2, since reports go nowhere).
- `--only HIGH,MED` severity filter for the text report: hides lower-priority
  findings from the display (grade/score still reflect all findings); `--json`
  output keeps every finding; unknown severities exit with an error.
- Redirect-chain audit: every hop of the redirect chain is recorded (shown in
  `--json` as `redirect_chain`). HTTP→HTTPS upgrades are confirmed as OK;
  HTTPS→HTTP downgrades are HIGH (-10); chains longer than 3 redirects are
  flagged (LOW, -2); a final response still on plain HTTP is MED (-8).
- `--compare URL_A URL_B`: fetch two targets and print a before/after diff —
  regressed, new, resolved, and improved findings, with the score change.
  Made for checking hardening work; `--fail-below` gates on URL_B; `--json`
  emits both reports plus the diff.
- HSTS preload-list verification: when a live audit sees the `preload`
  directive, HeaderHawk queries the hstspreload.org status API and confirms
  the domain is actually submitted — a missing list entry is LOW (-2), since
  a bare directive is false confidence (first visits stay unprotected until
  submission). API failures surface as an informational note, never an
  error; skipped for IP targets, offline, and bulk runs (responses cached
  per process).
- `--watch SEC` mode: re-audit a URL on an interval and print an alert only
  when the grade or findings change (for monitoring your own site after
  deploys), reusing the `--compare` diff renderer for the alert. The first
  audit prints the full baseline report; later clean audits print one quiet
  heartbeat line; fetch failures mid-run are reported and retried. Ctrl-C
  stops with a summary; `--fail-below` gates every audit.
- TLS version/cipher sniff (live HTTPS audits only, stdlib `ssl` — no
  nmap/sslyze): handshakes restricted to each of TLS 1.0..1.3 reveal which
  versions the server still accepts. TLS 1.0 accepted is HIGH (-10), TLS 1.1
  MED (-8); a negotiated cipher with weak crypto (RC4, 3DES, NULL, anon,
  EXPORT suites) is HIGH (-10). A clean TLS 1.3 negotiation is an OK pass.
  Probe failures surface as informational, never as errors; skipped for
  offline, bulk, and plain-HTTP targets. `--json` reports carry the probe
  result under `tls`.
- `--summary-line`: one-line output (`A+ 100 example.com`) — grade, score,
  and host only — for status bars and CI matrices. Combines with
  `--fail-below` and `--output`; rejects combos with `--json`, `--raw`,
  `--only`, `--explain`, `--bulk`, `--compare`, and `--watch`.

### Changed
- HSTS preload false-confidence escalated from LOW (-2) to MED (-5): an
  HSTS header advertising `preload` when hstspreload.org shows no list
  entry is not minor hygiene — the site claims a protection that does not
  exist while the first visit stays strippable. The finding's fix now names
  both exits explicitly: remove the directive, or submit the domain.
  Covered by the renamed `test_hsts_preload_unknown_is_med` in
  `tests/test_checks.py`; README "Interpreting your grade" re-ordered
  accordingly.

## 1.0.0 - 2026-10-11
- Initial release: live + offline security-header auditing, A+..F grading,
  per-miss explanations with fix suggestions, text/JSON output, `--fail-below`
  CI gate.
