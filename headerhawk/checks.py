"""Security-header checks and scoring.

Each check inspects the response headers and returns a list of findings.
Every finding carries a score delta; the final score starts at 100 and is
clamped to 0..100, then mapped to a letter grade.
"""

from __future__ import annotations

import datetime
import json
import re
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime

from .tls import TLSInfo


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

import urllib.parse


def _utc_now_iso() -> str:
    """UTC timestamp in the same ``...Z`` ISO-8601 shape history.py uses."""
    return datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


@dataclass
class RedirectHop:
    """One response served while fetching a URL: the URL and its status.

    A redirect chain is a list of these in order; the last hop is the final
    response, the rest are the redirects that were followed.
    """

    url: str
    status: int


@dataclass
class Finding:
    """One check outcome for one header."""

    check: str          # human name of the check, e.g. "Content-Security-Policy"
    header: str         # header name examined
    status: str         # "pass" | "missing" | "weak" | "info"
    severity: str       # "HIGH" | "MED" | "LOW" | "INFO" | "OK"
    score_delta: int     # negative = penalty, 0 = informational
    summary: str         # one-line verdict
    detail: str = ""     # why it matters
    fix: str = ""        # suggested header value


@dataclass
class Report:
    """Full analysis result."""

    url: str
    final_url: str = ""
    status_code: int = 0
    redirects: int = 0
    elapsed_ms: int = 0
    generated_at: str = ""  # UTC ISO-8601 audit time, e.g. "2026-11-12T14:48:11Z"
    scheme: str = ""
    score: int = 100
    grade: str = ""
    findings: list[Finding] = field(default_factory=list)
    headers_seen: int = 0
    cookies_seen: int = 0
    sri_seen: int = 0  # external scripts/styles found in page HTML (--sri)
    redirect_chain: list[RedirectHop] = field(default_factory=list)
    tls_info: TLSInfo | None = None

    def severity_counts(self) -> dict[str, int]:
        """Per-severity finding counts, every severity present even at zero.

        CI parsers can read ``severity_counts["HIGH"]`` directly instead of
        recounting the findings array; unknown severities (none are produced
        today) fall under their own key rather than being dropped.
        """
        counts = {"HIGH": 0, "MED": 0, "LOW": 0, "INFO": 0, "OK": 0}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "final_url": self.final_url,
            "status_code": self.status_code,
            "redirects": self.redirects,
            "elapsed_ms": self.elapsed_ms,
            "generated_at": self.generated_at,
            "scheme": self.scheme,
            "score": self.score,
            "grade": self.grade,
            "severity_counts": self.severity_counts(),
            "headers_seen": self.headers_seen,
            "cookies_seen": self.cookies_seen,
            "sri_seen": self.sri_seen,
            "tls": self.tls_info.to_dict() if self.tls_info else None,
            "redirect_chain": [
                {"url": hop.url, "status": hop.status}
                for hop in self.redirect_chain
            ],
            "findings": [
                {
                    "check": f.check,
                    "header": f.header,
                    "status": f.status,
                    "severity": f.severity,
                    "score_delta": f.score_delta,
                    "summary": f.summary,
                    "detail": f.detail,
                    "fix": f.fix,
                }
                for f in self.findings
            ],
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Headers are stored lowercased -> list of values (duplicates preserved).
Headers = dict[str, list[str]]


def get(headers: Headers, name: str) -> str | None:
    """Return the first value for a header, or None if absent."""
    values = headers.get(name.lower())
    return values[0] if values else None


def all_values(headers: Headers, name: str) -> list[str]:
    return headers.get(name.lower(), [])


_VERSION_RE = re.compile(r"\d+\.\d+")


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------

def check_hsts(headers: Headers, scheme: str) -> list[Finding]:
    """Strict-Transport-Security forces HTTPS and kills SSL-stripping."""
    name = "Strict-Transport-Security"
    if scheme != "https":
        if get(headers, name) is not None:
            # An HSTS header on a plain-HTTP response is dead config: RFC
            # 6797 says browsers only honor HSTS on HTTPS responses, so the
            # header does nothing here — it is not even stored. It usually
            # means the header is set globally (e.g. on a load balancer)
            # instead of on the HTTPS virtual host, where it belongs.
            return [Finding(
                check="Strict-Transport-Security", header=name, status="info",
                severity="INFO", score_delta=0,
                summary="Strict-Transport-Security sent over plain HTTP is ignored by browsers.",
                detail=("HSTS is only honored on HTTPS responses (RFC 6797): "
                        "a browser receiving this header over plain HTTP "
                        "discards it without storing anything, so the "
                        "response carries no HSTS protection at all."),
                fix=("Serve the HSTS header on the HTTPS response "
                     "(and redirect HTTP to HTTPS)."),
            )]
        return [Finding(
            check="Strict-Transport-Security", header=name, status="info",
            severity="INFO", score_delta=0,
            summary="Not applicable over plain HTTP.",
            detail="HSTS is only honored on HTTPS responses; enable HTTPS first.",
        )]
    value = get(headers, name)
    if value is None:
        return [Finding(
            check="Strict-Transport-Security", header=name, status="missing",
            severity="HIGH", score_delta=-15,
            summary="HSTS header is missing.",
            detail=("Without HSTS, a first-time visitor can be downgraded to "
                    "plain HTTP by an active network attacker (SSL stripping), "
                    "exposing cookies and credentials."),
            fix="Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
        )]
    findings: list[Finding] = []
    m = re.search(r"max-age\s*=\s*(\d+)", value, re.IGNORECASE)
    if not m:
        findings.append(Finding(
            check="Strict-Transport-Security", header=name, status="weak",
            severity="MED", score_delta=-8,
            summary="HSTS present but has no max-age directive; browsers ignore it.",
            detail="An HSTS header without max-age is invalid per RFC 6797.",
            fix="Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
        ))
        return findings
    max_age = int(m.group(1))
    if max_age == 0:
        # max-age=0 is not a short policy: it is a deliberate opt-out that
        # tells browsers to delete the stored HSTS policy, so the next
        # visit can be downgraded to plain HTTP. It gets its own MED
        # finding instead of the generic short-max-age one below, and the
        # preload-eligibility nudge is skipped with it — preload with
        # max-age=0 is moot, the policy is being deleted, not submitted.
        findings.append(Finding(
            check="Strict-Transport-Security", header=name, status="weak",
            severity="MED", score_delta=-8,
            summary="HSTS max-age=0 explicitly opts out: browsers delete the stored policy.",
            detail=("max-age=0 is not a short policy, it is a deliberate "
                    "opt-out telling browsers to forget HSTS for this host, "
                    "so the next visit can be downgraded to plain HTTP. "
                    "Either re-enable HSTS with a real max-age, or remove "
                    "the header entirely if HSTS is intentionally off."),
            fix="Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
        ))
    elif max_age < 31536000:
        days = max_age // 86400
        findings.append(Finding(
            check="Strict-Transport-Security", header=name, status="weak",
            severity="MED", score_delta=-5,
            summary=f"HSTS max-age is only {max_age}s (~{days} days).",
            detail=("A short max-age means protection lapses quickly if the "
                    "header is ever dropped. One year (31536000) is the "
                    "recommended minimum; two years for preload."),
            fix="Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
        ))
    if max_age > 0 and "preload" in value.lower() and max_age < 15768000:
        # A preload candidate with under 6 months of max-age is nowhere
        # near submission-ready: hstspreload.org requires at least one
        # year (31536000s). This is a separate LOW nudge on top of the
        # MED short-max-age finding above, because it names the specific
        # preload-eligibility bar the site fails, not just short HSTS.
        days = max_age // 86400
        findings.append(Finding(
            check="HSTS preload eligibility", header=name, status="weak",
            severity="LOW", score_delta=-2,
            summary=(f"HSTS preload candidate with max-age {max_age}s "
                     f"(~{days} days): below the 1-year preload minimum "
                     f"(31536000s)."),
            detail=("The preload directive says this domain wants into the "
                    "HSTS preload list, but hstspreload.org requires "
                    "max-age of at least 31536000s (one year). At under six "
                    "months, a submission would be rejected outright."),
            fix="Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
        ))
    if "includesubdomains" not in value.lower():
        findings.append(Finding(
            check="Strict-Transport-Security", header=name, status="weak",
            severity="LOW", score_delta=-3,
            summary="HSTS lacks includeSubDomains; subdomains stay downgradeable.",
            detail="An attacker can strip TLS on e.g. static.example.com while "
                   "the apex domain is protected.",
            fix="Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
        ))
    if "preload" not in value.lower():
        findings.append(Finding(
            check="Strict-Transport-Security", header=name, status="info",
            severity="INFO", score_delta=0,
            summary="HSTS has no preload directive.",
            detail=("Preload bakes the domain into browsers so even the very "
                    "first visit is HTTPS-only. Submit at hstspreload.org only "
                    "after includeSubDomains is live everywhere."),
        ))
    if not findings:
        findings.append(Finding(
            check="Strict-Transport-Security", header=name, status="pass",
            severity="OK", score_delta=0,
            summary=f"HSTS is well configured (max-age={max_age}).",
        ))
    return findings


def check_hsts_preload(headers: Headers, scheme: str,
                     preload: str | None) -> list[Finding]:
    """Verify the domain is actually on the HSTS preload list.

    A ``preload`` directive in the HSTS header only expresses *intent*:
    browsers honor it after the domain is submitted at hstspreload.org and
    shipped in the preload list. Sending the directive without a list entry
    is false confidence — the very first visit is still unprotected. That
    makes it a MED finding, not a LOW: the site believes it has preloading
    and behaves accordingly, while the protection does not exist at all.
    ``preload`` is the list status queried from hstspreload.org
    (``"preloaded"``, ``"unknown"``, ...), None when the query was attempted
    but failed, or ``"unchecked"`` when the check did not run (offline or
    bulk analysis).
    """
    name = "Strict-Transport-Security"
    value = get(headers, name)
    if scheme != "https" or value is None or "preload" not in value.lower():
        return []
    if preload == "unchecked":
        return []
    if preload is None:
        return [Finding(
            check="HSTS preload list", header=name, status="info",
            severity="INFO", score_delta=0,
            summary="Preload-list status could not be verified in this run.",
            detail=("HeaderHawk could not reach hstspreload.org, so it cannot "
                    "confirm whether this preload directive is backed by a "
                    "real preload-list entry."),
        )]
    if preload == "preloaded":
        return [Finding(
            check="HSTS preload list", header=name, status="pass",
            severity="OK", score_delta=0,
            summary=("Domain is on the HSTS preload list "
                     "(verified via hstspreload.org)."),
        )]
    return [Finding(
        check="HSTS preload list", header=name, status="weak",
        severity="MED", score_delta=-5,
        summary=(f"HSTS advertises preload, but hstspreload.org reports status "
                 f"{preload!r}: the domain is not actually submitted."),
        detail=("False confidence: the preload token takes effect only after "
                "the domain is submitted and accepted into the preload list. "
                "Until then the very first visit is still vulnerable to SSL "
                "stripping — the token alone buys zero protection, while the "
                "site's operators may assume the protection is in place."),
        fix=("Either remove the preload directive (keep plain HSTS, honestly "
             "represented), or submit the domain at https://hstspreload.org "
             "(requires valid HSTS with includeSubDomains on the apex "
             "domain)."),
    )]


def check_security_txt(security_txt: tuple[bool, str | None] | str | None
                       ) -> list[Finding]:
    """Note whether the site publishes a security.txt contact file (RFC 9116).

    ``security_txt`` is the value from the report meta: ``"unchecked"`` when
    the check did not run (offline or bulk analysis), None when the fetch
    was attempted but failed, or a ``(found, text)`` tuple from the live
    single-URL path. The check never penalizes — it rewards discoverable
    contact info and otherwise nudges toward publishing the file.
    """
    if security_txt == "unchecked":
        return []
    if security_txt is None:
        return [Finding(
            check="security.txt", header="security.txt", status="info",
            severity="INFO", score_delta=0,
            summary="security.txt presence could not be checked in this run.",
            detail=("HeaderHawk could not retrieve /.well-known/security.txt, "
                    "so it cannot say whether the site publishes a contact "
                    "file."),
        )]
    found, text = security_txt
    if not found:
        return [Finding(
            check="security.txt", header="security.txt", status="info",
            severity="INFO", score_delta=0,
            summary="No security.txt published at /.well-known/security.txt.",
            detail=("A security.txt file (RFC 9116) tells researchers how to "
                    "report vulnerabilities instead of guessing at an email "
                    "address or filing a public issue."),
            fix="Publish /.well-known/security.txt with a Contact: line.",
        )]
    contacts = [
        line.strip() for line in (text or "").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
        and line.split(":", 1)[0].strip().lower() == "contact"
    ]
    if not contacts:
        return [Finding(
            check="security.txt", header="security.txt", status="info",
            severity="INFO", score_delta=0,
            summary=("security.txt is published but has no Contact: field — "
                     "researchers cannot reach anyone through it."),
            detail=("RFC 9116 requires at least one Contact field; a contact "
                    "file without one is dead weight."),
            fix="Add a 'Contact: mailto:security@example.com' line.",
        )]
    return [Finding(
        check="security.txt", header="security.txt", status="pass",
        severity="OK", score_delta=0,
        summary=(f"security.txt published with "
                 f"{len(contacts)} contact line(s)."),
    )]


def parse_csp(value: str) -> dict[str, list[str]]:
    """Parse a CSP header value into {directive: [sources]} (lowercased)."""
    directives: dict[str, list[str]] = {}
    for part in value.split(";"):
        part = part.strip()
        if not part:
            continue
        tokens = part.split()
        directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    return directives


_STRONG_SCRIPT_SOURCES = {"'self'", "'none'"}


def _csp_unsafe_inline_findings(csp: dict[str, list[str]]) -> list[Finding]:
    """Report per-directive ``'unsafe-inline'`` CSP coverage.

    Resolves the *effective* script-src and style-src: an explicitly set
    directive wins, otherwise default-src is the fallback (per the CSP spec),
    which is why one ``default-src 'unsafe-inline'`` weakens both. Scripts
    keep the MED (-8) finding, but now name exactly which directive allows
    inline execution. A policy that only allows inline *styles* gets a
    separate, weaker LOW finding: inline styles cannot run scripts — the
    residual risk is CSS-based data exfiltration, which is a fraction of
    script XSS.
    """
    affected: list[tuple[str, bool]] = []  # (directive, from_default_fallback)
    for directive in ("script-src", "style-src"):
        if directive in csp:
            sources, via_fallback = csp[directive], False
        elif "default-src" in csp:
            sources, via_fallback = csp["default-src"], True
        else:
            continue
        if "'unsafe-inline'" in sources:
            affected.append((directive, via_fallback))

    scripts = [d for d, _ in affected if d == "script-src"]
    styles = [d for d, _ in affected if d == "style-src"]
    fallback = {d: via for d, via in affected}

    def _where(directive: str) -> str:
        return (" (inherited from default-src)" if fallback[directive] else "")

    findings: list[Finding] = []
    if scripts:
        named = ", ".join(f"'{d}'{_where(d)}" for d, _ in affected)
        findings.append(Finding(
            check="Content-Security-Policy", header="Content-Security-Policy",
            status="weak", severity="MED", score_delta=-8,
            summary=(f"CSP allows 'unsafe-inline' in: {named}."),
            detail=("'unsafe-inline' lets any inline <script> run, which "
                    "largely defeats the XSS protection CSP is meant to give. "
                    "Use nonces or hashes instead."),
            fix="Replace 'unsafe-inline' with a nonce: script-src 'self' 'nonce-<random>'",
        ))
    elif styles:
        findings.append(Finding(
            check="Content-Security-Policy", header="Content-Security-Policy",
            status="weak", severity="LOW", score_delta=-3,
            summary=(f"CSP allows 'unsafe-inline' in style-src"
                     f"{_where('style-src')} — scripts are not affected."),
            detail=("Inline <style> blocks cannot execute scripts, so this is "
                    "far less risky than 'unsafe-inline' in script-src. The "
                    "residual risk is CSS-based data exfiltration via "
                    "injected styles. Consider nonces or hashes for styles "
                    "too if the markup is untrusted."),
            fix="Replace 'unsafe-inline' with a nonce or hash in style-src.",
        ))
    return findings


def _csp_nonce_hash_findings(csp: dict[str, list[str]]) -> list[Finding]:
    """Credit a CSP that allows inline scripts via nonce/hash, not 'unsafe-inline'.

    Resolves the *effective* script-src the same way the unsafe-inline check
    does (explicit directive, else default-src fallback). A nonce (``'nonce-…'``)
    or hash (``'sha256-'`` / ``'sha384-'`` / ``'sha512-'``) lets the page run
    exactly the inline scripts it intends, without opening the door to any
    injected inline script the way ``'unsafe-inline'`` does — so it earns an
    explicit OK pass naming the modern pattern. Silent when the policy has no
    nonce/hash, and silent when ``'unsafe-inline'`` is also present (the MED
    finding already covers that case; the nonce does not rescue it).
    """
    script_src = csp.get("script-src", csp.get("default-src", []))
    if "'unsafe-inline'" in script_src:
        return []
    used = [s for s in script_src
            if s.startswith("'nonce-") or s.startswith(("'sha256-", "'sha384-", "'sha512-"))]
    if not used:
        return []
    kinds = sorted({"nonce" if s.startswith("'nonce-") else "hash" for s in used})
    mechanism = " and a ".join(f"a {k}" for k in kinds)
    return [Finding(
        check="Content-Security-Policy", header="Content-Security-Policy",
        status="pass", severity="OK", score_delta=0,
        summary=(f"CSP script-src allows inline scripts via {mechanism} "
                 f"instead of 'unsafe-inline' — the modern pattern."),
        detail=("A nonce or hash lets the page run exactly the inline scripts "
                "it intends, without letting any injected inline script run "
                "the way 'unsafe-inline' does. Keep the nonce random per "
                "response (or the hash pinned to the script) and the "
                "protection holds."),
    )]


def _csp_strict_findings(csp: dict[str, list[str]]) -> list[Finding]:
    """Credit a strict CSP: ``default-src 'none'`` + nonce/hash script-src.

    A policy that denies everything by default and only lets scripts run via
    a nonce or hash — with no ``'unsafe-inline'`` in *any* directive (a
    ``style-src 'unsafe-inline'`` would disqualify it, even though inline
    styles cannot run scripts) — is the strict pattern CSP is designed for,
    so it earns its own explicit OK pass naming it. This is stricter than
    the nonce/hash credit: a ``default-src 'self'`` policy with a nonce
    still gets that credit, but not this one.
    """
    if "'none'" not in csp.get("default-src", []):
        return []
    if any("'unsafe-inline'" in sources for sources in csp.values()):
        return []
    script_src = csp.get("script-src", csp.get("default-src", []))
    used = [s for s in script_src
            if s.startswith("'nonce-") or s.startswith(("'sha256-", "'sha384-", "'sha512-"))]
    if not used:
        return []
    kinds = sorted({"nonce" if s.startswith("'nonce-") else "hash" for s in used})
    mechanism = " and a ".join(f"a {k}" for k in kinds)
    return [Finding(
        check="Content-Security-Policy", header="Content-Security-Policy",
        status="pass", severity="OK", score_delta=0,
        summary=(f"CSP is strict: default-src 'none' with script-src via "
                 f"{mechanism} and no 'unsafe-inline' anywhere."),
        detail=("Everything is denied by default and only the scripts the "
                "page intends — the ones carrying the nonce or matching the "
                "hash — may run. Keep the nonce random per response (or the "
                "hash pinned to the script) and the protection holds."),
    )]


def check_csp(headers: Headers) -> list[Finding]:
    """Content-Security-Policy is the main XSS mitigation header."""
    values = all_values(headers, "content-security-policy")
    if not values:
        return [Finding(
            check="Content-Security-Policy", header="Content-Security-Policy",
            status="missing", severity="HIGH", score_delta=-20,
            summary="No Content-Security-Policy header.",
            detail=("CSP is the strongest browser-side defense against XSS: it "
                    "controls exactly which scripts, styles and objects a page "
                    "may load. Without it, any injected script runs."),
            fix=("Content-Security-Policy: default-src 'self'; script-src 'self'; "
                 "object-src 'none'; base-uri 'self'; frame-ancestors 'self'"),
        )] + check_csp_report_only(headers, enforcing_present=False)
    csp = parse_csp("; ".join(values))
    findings: list[Finding] = []
    findings += _csp_unsafe_inline_findings(csp)
    strict = _csp_strict_findings(csp)
    findings += strict
    if not strict:
        # A strict policy already earns its own OK pass above; the plain
        # nonce/hash credit would just restate it.
        findings += _csp_nonce_hash_findings(csp)
    script_src = csp.get("script-src", csp.get("default-src", []))
    if "'unsafe-eval'" in script_src:
        findings.append(Finding(
            check="Content-Security-Policy", header="Content-Security-Policy",
            status="weak", severity="LOW", score_delta=-3,
            summary="CSP allows 'unsafe-eval' (eval, new Function).",
            detail="'unsafe-eval' re-enables string-to-code execution, a common "
                   "XSS sink. Remove it unless a library truly needs it.",
        ))
    broad = {"*", "http:", "https:", "data:"} & set(script_src)
    if broad:
        findings.append(Finding(
            check="Content-Security-Policy", header="Content-Security-Policy",
            status="weak", severity="MED", score_delta=-5,
            summary=f"CSP script sources are overly broad: {sorted(broad)}.",
            detail=("Wildcard or scheme-wide script sources let an attacker "
                    "load code from anywhere, weakening the policy to near "
                    "uselessness against XSS."),
            fix="script-src 'self' (plus explicit trusted hosts if needed)",
        ))
    if "default-src" not in csp:
        findings.append(Finding(
            check="Content-Security-Policy", header="Content-Security-Policy",
            status="weak", severity="MED", score_delta=-5,
            summary="CSP has no default-src fallback directive.",
            detail=("Directives not listed fall back to default-src; without it "
                    "they default to allowing everything."),
            fix="Add default-src 'self' to the policy.",
        ))
    for directive, recommended in (("object-src", "object-src 'none'"),
                                   ("base-uri", "base-uri 'self'")):
        if directive not in csp:
            findings.append(Finding(
                check="Content-Security-Policy", header="Content-Security-Policy",
                status="weak", severity="LOW", score_delta=-2,
                summary=f"CSP is missing {directive}.",
                detail=(f"Without {directive}, plugins/objects or the <base> tag "
                        "can be abused for hijacking."),
                fix=f"Add {recommended} to the policy.",
            ))
    findings += check_csp_reporting(headers, csp)
    findings += check_csp_trusted_types(csp)
    findings += check_csp_report_only(headers, enforcing_present=True)
    if not findings:
        findings.append(Finding(
            check="Content-Security-Policy", header="Content-Security-Policy",
            status="pass", severity="OK", score_delta=0,
            summary="CSP is present and strict (no unsafe-inline/eval, no wildcards).",
        ))
    elif not any(f.severity in ("HIGH", "MED") for f in findings):
        findings.append(Finding(
            check="Content-Security-Policy", header="Content-Security-Policy",
            status="info", severity="INFO", score_delta=0,
            summary="CSP is present; only minor hardening left.",
        ))
    return findings


def check_csp_upgrade_insecure_requests(
        csp: dict[str, list[str]], scheme: str) -> list[Finding]:
    """Note a missing ``upgrade-insecure-requests`` CSP directive on HTTPS.

    The directive is the one-line fix for mixed-content stragglers: the
    browser rewrites ``http://`` subresources to ``https://`` before
    fetching, instead of blocking them (active content) or dropping the
    padlock (passive content). It only applies on HTTPS targets with an
    enforcing policy — with no CSP at all the missing-policy HIGH finding
    owns the case, and on plain HTTP there is nothing to upgrade to.
    """
    if not csp or scheme != "https" or "upgrade-insecure-requests" in csp:
        return []
    return [Finding(
        check="Content-Security-Policy", header="Content-Security-Policy",
        status="info", severity="INFO", score_delta=0,
        summary="CSP has no upgrade-insecure-requests directive.",
        detail=("The 'upgrade-insecure-requests' directive tells the "
                "browser to rewrite http:// subresources to https:// "
                "before fetching, so mixed-content stragglers are fixed "
                "at the source instead of being blocked (scripts, "
                "styles) or killing the padlock (images)."),
        fix="Add upgrade-insecure-requests to the policy.",
    )]


def check_csp_reporting(headers: Headers, csp: dict[str, list[str]]) -> list[Finding]:
    """CSP violation-reporting: report-uri / report-to presence check.

    A policy without a reporting directive works, but the site owner never
    hears about violations, so legitimate scripts blocked by a too-strict
    policy go unnoticed (and real attacks go unlogged). ``report-uri`` is
    deprecated but still honored; the modern pair is ``report-to`` plus a
    ``Reporting-Endpoints`` response header naming the endpoint group. A
    ``report-to`` that names a group no endpoint header defines is dead
    config: browsers drop the reports silently.
    """
    if "report-uri" in csp:
        return [Finding(
            check="Content-Security-Policy", header="Content-Security-Policy",
            status="info", severity="INFO", score_delta=0,
            summary="CSP violation reporting uses report-uri (deprecated but functional).",
            detail=("report-uri still works in all browsers, but the standard "
                    "going forward is the report-to directive paired with a "
                    "Reporting-Endpoints response header."),
            fix=("Add report-to csp-endpoint and "
                 "Reporting-Endpoints: csp-endpoint=\"https://example.com/csp-reports\""),
        )]
    if "report-to" in csp:
        if get(headers, "reporting-endpoints") is not None or \
                get(headers, "report-to") is not None:
            return [Finding(
                check="Content-Security-Policy", header="Content-Security-Policy",
                status="pass", severity="OK", score_delta=0,
                summary="CSP violation reporting is configured (report-to + endpoints header).",
            )]
        return [Finding(
            check="Content-Security-Policy", header="Content-Security-Policy",
            status="weak", severity="LOW", score_delta=-2,
            summary=("CSP uses report-to, but no Report-To or Reporting-Endpoints "
                     "header defines the endpoint group: violation reports go nowhere."),
            detail=("The report-to directive names an endpoint group; without a "
                    "matching header, browsers have nowhere to send the "
                    "reports, so the directive is silently dead."),
            fix=("Reporting-Endpoints: csp-endpoint=\"https://example.com/csp-reports\" "
                 "(group name must match the report-to value)"),
        )]
    return [Finding(
        check="Content-Security-Policy", header="Content-Security-Policy",
        status="info", severity="INFO", score_delta=0,
        summary="CSP has no violation-reporting directive (report-uri / report-to).",
        detail=("The policy is enforced, but nobody is told about violations: "
                "legitimate scripts blocked by an over-strict policy stay "
                "invisible, and attack probes leave no trace server-side."),
        fix="Add report-uri https://example.com/csp-reports (simple) or the report-to + Reporting-Endpoints pair",
    )]


_REPORTING_ENDPOINT_RE = re.compile(
    r"([A-Za-z0-9_-]+)\s*=\s*(?:\"([^\"]*)\"|([^,\s]+))")


def _parse_reporting_endpoint_groups(headers: Headers) -> list[str]:
    """Group names declared by the Reporting-Endpoints header.

    Format is comma-separated ``group="url"`` pairs; unquoted URLs are
    accepted too, since some servers send them that way. Group names are
    lowercased (the CSP ``report-to`` values they are matched against are
    lowercased by ``parse_csp``), and first-seen order is kept.
    """
    groups: list[str] = []
    for value in all_values(headers, "reporting-endpoints"):
        for match in _REPORTING_ENDPOINT_RE.finditer(value):
            name = match.group(1).lower()
            if name not in groups:
                groups.append(name)
    return groups


def _nel_report_to_group(headers: Headers) -> str | None:
    """The endpoint group a NEL header reports to, or None.

    NEL is a JSON object (``{"report_to": "group", ...}``). Malformed JSON
    or a missing ``report_to`` just means no NEL reference — the header is
    never a finding of this check, so failures are swallowed, not raised.
    """
    raw = get(headers, "nel")
    if raw is None:
        return None
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    group = data.get("report_to")
    return group.lower() if isinstance(group, str) and group else None


def check_reporting_endpoints_unused(headers: Headers,
                                     csp: dict[str, list[str]]) -> list[Finding]:
    """Reporting-Endpoints groups no report consumer references.

    The reverse of the dangling ``report-to`` check: a ``Reporting-Endpoints``
    header can define endpoint groups that nothing ever uses. A group only
    receives reports when a CSP ``report-to`` directive or a NEL header's
    ``report_to`` names it — an unreferenced group is dead config the site
    owner believes is collecting reports. This is an INFO note, never a
    penalty: the header itself is harmless, it just does nothing.

    A legacy ``Report-To`` header alone does NOT count as a reference: it
    defines its own (legacy) groups rather than consuming
    ``Reporting-Endpoints`` groups, so a site reporting only through the
    legacy header still leaves its ``Reporting-Endpoints`` groups unused.
    """
    name = "Reporting-Endpoints"
    defined = _parse_reporting_endpoint_groups(headers)
    if not defined:
        return []
    referenced = set(csp.get("report-to", []))
    nel_group = _nel_report_to_group(headers)
    if nel_group is not None:
        referenced.add(nel_group)
    unused = [group for group in defined if group not in referenced]
    if not unused:
        return [Finding(
            check=name, header=name,
            status="pass", severity="OK", score_delta=0,
            summary="Every Reporting-Endpoints group is referenced (CSP report-to / NEL).",
        )]
    unused_str = ", ".join(unused)
    return [Finding(
        check=name, header=name,
        status="info", severity="INFO", score_delta=0,
        summary=(f"Reporting-Endpoints defines unused endpoint group(s): "
                 f"{unused_str} — no CSP report-to or NEL references them."),
        detail=("A Reporting-Endpoints group only receives reports when a "
                "CSP report-to directive or a NEL header's report_to names "
                "it. Browsers never send anything to an unreferenced group, "
                "so the endpoint is dead config the site owner may believe "
                "is collecting reports."),
        fix=(f"Reference the group from CSP (report-to {unused[0]}) or NEL "
             f"(\"report_to\": \"{unused[0]}\"), or remove the unused group "
             f"from the Reporting-Endpoints header."),
    )]


def _parse_report_to_groups(headers: Headers) -> list[str]:
    """Group names declared by the legacy Report-To header.

    The header is JSON: either a single ``{"group": "name", ...}`` object
    or a list of such objects. Malformed JSON, non-object entries, and
    objects without a string ``group`` declare nothing — the header is
    never a finding of the NEL check, so failures are swallowed, not
    raised. Names are lowercased (the NEL ``report_to`` value they are
    matched against is lowercased by ``_nel_report_to_group``), and
    first-seen order is kept.
    """
    groups: list[str] = []
    for raw in all_values(headers, "report-to"):
        try:
            data = json.loads(raw)
        except (ValueError, TypeError):
            continue
        items = data if isinstance(data, list) else [data]
        for item in items:
            if not isinstance(item, dict):
                continue
            name = item.get("group")
            if isinstance(name, str) and name:
                name = name.lower()
                if name not in groups:
                    groups.append(name)
    return groups


def check_nel_dangling_report_to(headers: Headers) -> list[Finding]:
    """A NEL header whose report_to names no defined endpoint group.

    The mirror of the Reporting-Endpoints check: NEL's ``report_to`` only
    delivers reports when the named group is defined by a
    ``Reporting-Endpoints`` header (modern) or a legacy ``Report-To``
    header (NEL's original home). A name matching neither is dead config
    the site owner believes is collecting network-error reports, while
    browsers silently drop every report. This is an INFO note, never a
    penalty: the header itself is harmless, it just does nothing.

    Silent when NEL is absent, malformed, or carries no ``report_to`` —
    a NEL header with no target group is inert, not a finding.
    """
    name = "NEL"
    group = _nel_report_to_group(headers)
    if group is None:
        return []
    defined = _parse_reporting_endpoint_groups(headers)
    defined += [g for g in _parse_report_to_groups(headers)
                if g not in defined]
    if group in defined:
        return [Finding(
            check=name, header=name,
            status="pass", severity="OK", score_delta=0,
            summary=f"NEL reports to a defined endpoint group ('{group}').",
        )]
    return [Finding(
        check=name, header=name,
        status="info", severity="INFO", score_delta=0,
        summary=(f"NEL names endpoint group '{group}', but no Report-To or "
                 f"Reporting-Endpoints header defines it — network-error "
                 f"reports go nowhere."),
        detail=("A NEL header's report_to only delivers reports when the "
                "named group is defined by a Reporting-Endpoints or legacy "
                "Report-To header. Browsers drop reports addressed to an "
                "undefined group, so the NEL configuration is dead config "
                "the site owner may believe is collecting reports."),
        fix=(f"Define the group (Reporting-Endpoints: {group}="
             f"\"https://example.com/nel-reports\") or change the NEL "
             f"report_to to a group an endpoint header defines."),
    )]


def check_report_to_unused(headers: Headers,
                           csp: dict[str, list[str]]) -> list[Finding]:
    """Legacy Report-To groups no report consumer references.

    The mirror of the Reporting-Endpoints check, for the legacy header:
    a ``Report-To`` header can define endpoint groups that nothing ever
    uses. A group only receives reports when a CSP ``report-to`` directive
    or a NEL header's ``report_to`` names it — an unreferenced group is
    dead config the site owner believes is collecting reports. This is an
    INFO note, never a penalty: the header itself is harmless, it just
    does nothing.

    A ``Reporting-Endpoints`` header alone does NOT count as a reference:
    it defines its own (modern) groups rather than consuming legacy
    ``Report-To`` groups, so a site reporting only through the modern
    header still leaves its legacy groups unused.
    """
    name = "Report-To"
    defined = _parse_report_to_groups(headers)
    if not defined:
        return []
    referenced = set(csp.get("report-to", []))
    nel_group = _nel_report_to_group(headers)
    if nel_group is not None:
        referenced.add(nel_group)
    unused = [group for group in defined if group not in referenced]
    if not unused:
        return [Finding(
            check=name, header=name,
            status="pass", severity="OK", score_delta=0,
            summary="Every Report-To group is referenced (CSP report-to / NEL).",
        )]
    unused_str = ", ".join(unused)
    return [Finding(
        check=name, header=name,
        status="info", severity="INFO", score_delta=0,
        summary=(f"Report-To defines unused endpoint group(s): "
                 f"{unused_str} — no CSP report-to or NEL references them."),
        detail=("A Report-To group only receives reports when a CSP "
                "report-to directive or a NEL header's report_to names "
                "it. Browsers never send anything to an unreferenced "
                "group, so the endpoint is dead config the site owner "
                "may believe is collecting reports."),
        fix=(f"Reference the group from CSP (report-to {unused[0]}) or NEL "
             f"(\"report_to\": \"{unused[0]}\"), or remove the unused group "
             f"from the Report-To header."),
    )]


def check_csp_report_only(headers: Headers, enforcing_present: bool) -> list[Finding]:
    """Content-Security-Policy-Report-Only presence vs. enforcement.

    ``Content-Security-Policy-Report-Only`` makes the browser send violation
    reports without enforcing anything: no script is ever blocked. A site
    sending only the report-only header has a false sense of confidence
    ("we have CSP") while remaining fully exposed to XSS. Report-only next
    to an enforcing policy is legitimate (tuning a stricter policy before
    rollout) and gets an INFO note.
    """
    if get(headers, "content-security-policy-report-only") is None:
        return []
    name = "Content-Security-Policy-Report-Only"
    if enforcing_present:
        return [Finding(
            check="Content-Security-Policy", header=name,
            status="info", severity="INFO", score_delta=0,
            summary="Report-Only variant is also sent (policy tuning mode).",
            detail=("An enforcing Content-Security-Policy is in place, so the "
                    "report-only copy only produces reports — typically used "
                    "to test a stricter policy before enforcing it. Make sure "
                    "the report-only policy matches the enforced one, or its "
                    "reports describe a policy that was never live."),
        )]
    return [Finding(
        check="Content-Security-Policy", header=name,
        status="weak", severity="MED", score_delta=-5,
        summary="Only Content-Security-Policy-Report-Only is set: the policy is NOT enforced.",
        detail=("Report-Only headers only trigger violation reports; nothing "
                "is ever blocked. Without a real Content-Security-Policy "
                "header, XSS protection is the same as having no CSP at all — "
                "a dashboard showing green checks for 'CSP present' is a "
                "false sense of security."),
        fix=("Promote the policy to an enforcing Content-Security-Policy "
             "header (keep the report-only variant only while tuning it)."),
    )]


def check_csp_trusted_types(csp: dict[str, list[str]]) -> list[Finding]:
    """Trusted Types adoption on an enforcing CSP.

    Trusted Types is the browser's DOM-XSS API: with
    ``require-trusted-types-for 'script'`` enforced, sinks like
    ``innerHTML`` refuse plain strings, so DOM-based XSS needs a crafted
    policy object instead of a string. This is strictly a hardening note
    (INFO, never a penalty): most real-world CSPs omit it, and enforcing
    it requires application changes, not just a header tweak.
    """
    check = "Content-Security-Policy"
    required = csp.get("require-trusted-types-for", [])
    if "'script'" in required:
        return [Finding(
            check=check, header=check,
            status="pass", severity="OK", score_delta=0,
            summary=("Trusted Types enforced for scripts "
                     "(require-trusted-types-for 'script')."),
            detail=("Script sinks such as innerHTML and document.write refuse "
                    "plain strings, which neutralizes most DOM-based XSS even "
                    "when an injection point is missed."),
        )]
    if "trusted-types" in csp:
        return [Finding(
            check=check, header=check,
            status="info", severity="INFO", score_delta=0,
            summary=("CSP allow-lists trusted-types policies but does not "
                     "require them for scripts."),
            detail=("A trusted-types directive names the Trusted Type "
                    "policies the page may create, but without "
                    "require-trusted-types-for 'script' browsers do not "
                    "enforce them at DOM sinks."),
            fix=("Add require-trusted-types-for 'script' to the policy once "
                 "the page's sink usage has been migrated."),
        )]
    return [Finding(
        check=check, header=check,
        status="info", severity="INFO", score_delta=0,
        summary="CSP does not use Trusted Types (no trusted-types directives).",
        detail=("Even a strict CSP cannot stop DOM-based XSS when the page "
                "writes attacker-controlled strings into innerHTML-style "
                "sinks. require-trusted-types-for 'script' makes the browser "
                "reject plain strings at those sinks; it needs application "
                "changes, so treat it as hardening, not a quick fix."),
        fix=("Plan require-trusted-types-for 'script' with an explicit "
             "trusted-types policy list for the app's sink usage."),
    )]


def check_x_content_type_options(headers: Headers) -> list[Finding]:
    name = "X-Content-Type-Options"
    value = get(headers, name)
    if value is None:
        return [Finding(
            check="X-Content-Type-Options", header=name, status="missing",
            severity="MED", score_delta=-8,
            summary="X-Content-Type-Options is missing.",
            detail=("Without nosniff, browsers may MIME-sniff responses: an "
                    "uploaded 'image' served as text/html can execute as a "
                    "stored-XSS payload in older browsers."),
            fix="X-Content-Type-Options: nosniff",
        )]
    if value.strip().lower() != "nosniff":
        return [Finding(
            check="X-Content-Type-Options", header=name, status="weak",
            severity="MED", score_delta=-8,
            summary=f"X-Content-Type-Options has an unexpected value: {value!r}.",
            detail="The only defined value is 'nosniff'; anything else is ignored.",
            fix="X-Content-Type-Options: nosniff",
        )]
    return [Finding(
        check="X-Content-Type-Options", header=name, status="pass",
        severity="OK", score_delta=0, summary="X-Content-Type-Options: nosniff is set.",
    )]


def check_x_frame_options(headers: Headers, csp_directives: dict[str, list[str]]) -> list[Finding]:
    name = "X-Frame-Options"
    if "frame-ancestors" in csp_directives:
        return [Finding(
            check="X-Frame-Options", header=name, status="info",
            severity="INFO", score_delta=0,
            summary="Framing is controlled by CSP frame-ancestors (modern approach).",
            detail="CSP frame-ancestors supersede X-Frame-Options in modern browsers.",
        )]
    value = get(headers, name)
    if value is None:
        return [Finding(
            check="X-Frame-Options", header=name, status="missing",
            severity="MED", score_delta=-10,
            summary="X-Frame-Options is missing (no CSP frame-ancestors either).",
            detail=("The site can be embedded in an <iframe> on any origin, "
                    "enabling clickjacking attacks against its users."),
            fix="X-Frame-Options: DENY  (or SAMEORIGIN if framing is needed)",
        )]
    if value.strip().upper().startswith("ALLOW-FROM"):
        # ALLOW-FROM was only ever honored by Internet Explorer and legacy
        # Edge; every modern browser ignores the value entirely, so a site
        # relying on it is effectively unprotected against framing from the
        # named origin. Same penalty as any other non-standard value (-3),
        # but the finding names the deprecation and the real replacement
        # instead of the generic "non-standard value" message.
        return [Finding(
            check="X-Frame-Options", header=name, status="weak",
            severity="LOW", score_delta=-3,
            summary="X-Frame-Options: ALLOW-FROM is obsolete — modern browsers ignore it.",
            detail=("ALLOW-FROM was only honored by Internet Explorer and "
                    "legacy Edge. Chrome, Firefox, and Safari ignore the "
                    "value entirely, so the page is effectively unprotected "
                    "against clickjacking from the named origin."),
            fix=("Content-Security-Policy: frame-ancestors https://example.com"
                 "  (and drop the ALLOW-FROM value)"),
        )]
    if value.strip().upper() not in ("DENY", "SAMEORIGIN"):
        return [Finding(
            check="X-Frame-Options", header=name, status="weak",
            severity="LOW", score_delta=-3,
            summary=f"X-Frame-Options has a non-standard value: {value!r}.",
            detail="Only DENY and SAMEORIGIN are consistently honored.",
            fix="X-Frame-Options: DENY",
        )]
    return [Finding(
        check="X-Frame-Options", header=name, status="pass",
        severity="OK", score_delta=0,
        summary=f"X-Frame-Options: {value.strip().upper()} is set.",
    )]


def check_framing_conflict(headers: Headers,
                           csp_directives: dict[str, list[str]]
                           ) -> list[Finding]:
    """Flag an X-Frame-Options value that disagrees with CSP frame-ancestors.

    When both headers are present, browsers honor CSP ``frame-ancestors``
    and silently ignore X-Frame-Options — so a DENY next to
    ``frame-ancestors 'self'`` (or a SAMEORIGIN next to a named host) means
    the effective policy is the CSP one and the XFO value is dead config
    that misleads anyone reading the headers. Agreement is silent: DENY
    pairs with ``'none'``, SAMEORIGIN pairs with ``'self'`` (and with
    ``'none'``, which is stricter than SAMEORIGIN, not looser). Non-standard
    XFO values already have their own findings, so they are skipped here.
    """
    if "frame-ancestors" not in csp_directives:
        return []
    values = all_values(headers, "X-Frame-Options")
    if len(values) != 1:
        # Missing (covered by the XFO check) or duplicated: with two XFO
        # values the effective value is ambiguous (browsers differ on
        # first vs last), so no conflict verdict is reliable — the
        # duplicate check owns that case.
        return []
    value = values[0]
    xfo = value.strip().upper()
    if xfo not in ("DENY", "SAMEORIGIN"):
        return []
    ancestors = csp_directives["frame-ancestors"]
    conflict = False
    if xfo == "DENY":
        conflict = ancestors != ["'none'"]
    else:  # SAMEORIGIN agrees with 'self' alone, or 'none' (stricter)
        conflict = ancestors not in (["'self'"], ["'none'"])
    if not conflict:
        return []
    matching = "'none'" if xfo == "DENY" else "'self'"
    return [Finding(
        check="X-Frame-Options", header="X-Frame-Options", status="weak",
        severity="LOW", score_delta=-2,
        summary=(f"X-Frame-Options: {xfo} conflicts with CSP frame-ancestors "
                 f"{' '.join(ancestors)}: browsers honor CSP and ignore "
                 f"X-Frame-Options."),
        detail=("Browsers honor CSP frame-ancestors and silently ignore "
                "X-Frame-Options when both are present, so the effective "
                "framing policy is the CSP one and the XFO value is dead "
                "config that misleads anyone reading the headers."),
        fix=(f"Align the two: X-Frame-Options: {xfo} pairs with "
             f"frame-ancestors {matching} — or drop X-Frame-Options and "
             f"rely on frame-ancestors alone."),
    )]


def check_expect_ct(headers: Headers) -> list[Finding]:
    """Flag a present Expect-CT header as an obsolete no-op (INFO only).

    Chrome removed Expect-CT enforcement in Chrome 132 (January 2025) and
    no other browser ever enforced it, so the header does nothing today:
    Certificate Transparency is enforced by browsers by default. It is a
    note, not a penalty — a site sending it is not less secure, just carrying
    dead configuration. Absent headers stay silent: there is nothing to do.
    """
    name = "Expect-CT"
    value = get(headers, name)
    if value is None:
        return []
    return [Finding(
        check="Expect-CT", header=name, status="info",
        severity="INFO", score_delta=0,
        summary="Expect-CT is obsolete — no browser enforces it anymore.",
        detail=("Chrome removed Expect-CT enforcement in Chrome 132 "
                "(January 2025); other browsers never enforced it. "
                "Certificate Transparency is enforced by browsers by "
                "default, so the header does nothing now."),
        fix="Remove the Expect-CT header.",
    )]


def check_hpkp(headers: Headers) -> list[Finding]:
    """Flag a present Public-Key-Pins header as an obsolete no-op (INFO only).

    Chrome removed HPKP support in Chrome 72 (January 2019) and Firefox
    removed it in Firefox 72 (January 2020); no modern browser enforces
    pinning anymore — Certificate Transparency enforcement by browsers
    covers what HPKP was for. It is a note, not a penalty: a site sending
    it is not less secure, just carrying dead configuration. Absent headers
    stay silent: there is nothing to do.
    """
    name = "Public-Key-Pins"
    value = get(headers, name)
    if value is None:
        return []
    return [Finding(
        check="Public-Key-Pins", header=name, status="info",
        severity="INFO", score_delta=0,
        summary="Public-Key-Pins is obsolete — no browser enforces it anymore.",
        detail=("Chrome removed HPKP support in Chrome 72 (January 2019) "
                "and Firefox removed it in Firefox 72 (January 2020); "
                "no modern browser enforces it. Pinning is now handled "
                "by Certificate Transparency enforcement in browsers."),
        fix="Remove the Public-Key-Pins header.",
    )]


def check_x_xss_protection(headers: Headers) -> list[Finding]:
    """Audit the X-XSS-Protection value: sane, disabled, or invalid.

    The header is legacy — modern browsers rely on Content-Security-Policy
    and Chromium removed its built-in XSS auditor — so an absent header
    stays silent: there is nothing to add. When a server still sends it,
    though, the value matters: ``1`` without ``mode=block`` lets the
    browser rewrite page content instead of blocking the response, and an
    unrecognized value is ignored entirely. ``0`` explicitly disables the
    filter, which earns a note, not a penalty.
    """
    name = "X-XSS-Protection"
    value = get(headers, name)
    if value is None:
        return []

    tokens = [part.strip().lower() for part in value.split(";")]
    first = tokens[0]  # split() always yields at least one element

    if first == "0":
        return [Finding(
            check="X-XSS-Protection", header=name, status="info",
            severity="INFO", score_delta=0,
            summary="X-XSS-Protection is explicitly disabled (0).",
            detail=("The value 0 disables the browser XSS filter, so any "
                    "reflected-XSS protection from this header is off. "
                    "Prefer a strong Content-Security-Policy instead."),
            fix="X-XSS-Protection: 1; mode=block",
        )]

    if first == "1" and "mode=block" in tokens[1:]:
        return [Finding(
            check="X-XSS-Protection", header=name, status="pass",
            severity="OK", score_delta=0,
            summary="X-XSS-Protection uses a sane value (1; mode=block).",
            detail=("The header enables filtering with mode=block rather "
                    "than page-rewriting mode."),
            fix="",
        )]

    if first == "1":
        return [Finding(
            check="X-XSS-Protection", header=name, status="weak",
            severity="LOW", score_delta=-2,
            summary="X-XSS-Protection enables filtering without mode=block.",
            detail=("Filter is on, but without mode=block the browser may "
                    "rewrite page content instead of blocking the response."),
            fix="X-XSS-Protection: 1; mode=block",
        )]

    return [Finding(
        check="X-XSS-Protection", header=name, status="weak",
        severity="LOW", score_delta=-2,
        summary="X-XSS-Protection has an unrecognized value.",
        detail=("The leading directive is unrecognized, so browsers ignore "
                "it rather than applying a clear policy."),
        fix="X-XSS-Protection: 1; mode=block",
    )]


_GOOD_REFERRER_POLICIES = {
    "same-origin", "strict-origin",
    "strict-origin-when-cross-origin", "origin", "origin-when-cross-origin",
}


def check_referrer_policy(headers: Headers) -> list[Finding]:
    name = "Referrer-Policy"
    value = get(headers, name)
    if value is None:
        return [Finding(
            check="Referrer-Policy", header=name, status="missing",
            severity="LOW", score_delta=-5,
            summary="Referrer-Policy is missing.",
            detail=("Without an explicit policy, browsers may send the full page "
                    "URL (including query strings with tokens or IDs) as the "
                    "Referer to third parties."),
            fix="Referrer-Policy: strict-origin-when-cross-origin",
        )]
    v = value.strip().lower().split(",")[0].strip()
    if v == "unsafe-url":
        return [Finding(
            check="Referrer-Policy", header=name, status="weak",
            severity="MED", score_delta=-3,
            summary="Referrer-Policy: unsafe-url leaks the full URL everywhere.",
            detail="Full URLs (including query strings with tokens/IDs) are sent "
                   "to every third party the page links to.",
            fix="Referrer-Policy: strict-origin-when-cross-origin",
        )]
    if v == "no-referrer":
        # Deliberately not in _GOOD_REFERRER_POLICIES: it is the strongest
        # privacy setting, but it also sends no Referer at all, which breaks
        # analytics, attribution, and anything else that reads the header.
        # That trade-off deserves a note, not a silent pass — and no penalty,
        # since the header is doing exactly what its author asked for.
        return [Finding(
            check="Referrer-Policy", header=name, status="info",
            severity="INFO", score_delta=0,
            summary="Referrer-Policy: no-referrer sends no referrer at all.",
            detail=("No Referer header is sent to any destination, which breaks "
                    "analytics and attribution that rely on it. Keep this only "
                    "if that trade-off is intentional; otherwise "
                    "strict-origin-when-cross-origin keeps analytics working "
                    "while sending just the origin to cross-origin sites."),
            fix="Referrer-Policy: strict-origin-when-cross-origin",
        )]
    if v == "no-referrer-when-downgrade":
        return [Finding(
            check="Referrer-Policy", header=name, status="weak",
            severity="LOW", score_delta=-2,
            summary="Referrer-Policy is the lax browser default.",
            detail="no-referrer-when-downgrade still sends full URLs to HTTPS "
                   "third parties. Tighten it unless analytics needs it.",
            fix="Referrer-Policy: strict-origin-when-cross-origin",
        )]
    if v in _GOOD_REFERRER_POLICIES:
        return [Finding(
            check="Referrer-Policy", header=name, status="pass",
            severity="OK", score_delta=0,
            summary=f"Referrer-Policy: {v} is set.",
        )]
    return [Finding(
        check="Referrer-Policy", header=name, status="weak",
        severity="LOW", score_delta=-2,
        summary=f"Referrer-Policy has an unrecognized value: {value!r}.",
        fix="Referrer-Policy: strict-origin-when-cross-origin",
    )]


# Permissions-Policy feature names: the standardized set plus the widely
# implemented ones (client-hint features and Chromium extensions). Browsers
# silently ignore unknown directives, so a typo defeats the intended
# restriction — hence unknown names are flagged, not just noted.
_PERMISSIONS_POLICY_FEATURES = frozenset({
    "accelerometer", "ambient-light-sensor", "all-screens-capture",
    "attribution-reporting", "autoplay", "battery", "bluetooth",
    "browsing-topics", "camera", "captive-portal", "ch-ua", "ch-ua-arch",
    "ch-ua-bitness", "ch-ua-full-version", "ch-ua-full-version-list",
    "ch-ua-mobile", "ch-ua-model", "ch-ua-platform", "ch-ua-platform-version",
    "ch-ua-wow64", "clipboard-read", "clipboard-write", "compute-pressure",
    "cross-origin-isolated", "device-memory", "direct-sockets", "display-capture",
    "document-domain", "downlink", "dpr", "ect", "encrypted-media",
    "execution-while-not-rendered", "execution-while-out-of-viewport",
    "focus-without-user-activation", "fullscreen", "gamepad", "geolocation",
    "gyroscope", "hid", "identity-credentials-get", "idle-detection",
    "interest-cohort", "join-ad-interest-group", "keyboard-map", "local-fonts",
    "magnetometer", "media-playback-while-not-visible", "microphone", "midi",
    "otp-credentials", "payment", "picture-in-picture",
    "private-state-token-issuance", "private-state-token-redemption",
    "publickey-credentials-create", "publickey-credentials-get", "rtt",
    "run-ad-auction", "screen-wake-lock", "serial", "shared-storage",
    "shared-storage-select-url", "smart-card", "speaker", "speaker-selection",
    "storage-access", "sync-xhr", "unload", "usb", "vibration", "viewport-width",
    "web-share", "width", "window-management", "xr-spatial-tracking",
})
# Feature names removed from the spec / dropped by browsers: the directive
# is parsed but does nothing.
_PERMISSIONS_POLICY_DEPRECATED = frozenset({
    "animations", "font-display-late-swap", "image-compression",
    "layout-animations", "legacy-image-formats", "lossless-images-max-bpp",
    "lossless-images-strict", "lossy-images-max-bpp", "max-downscaling-image",
    "oversized-images", "unoptimized-images", "unsized-media",
    "vertical-scroll", "window-placement",
})
# Allowlist tokens: the keywords, the "*" wildcard, quoted strings,
# scheme origins, and bare hosts (lenient about bare hosts — some servers
# send them). A lone "*" is valid per the spec — it allows the feature for
# every origin — so it passes here; sensitive features allowed to "*"
# (camera, microphone, geolocation) get their own MED finding in
# check_permissions_policy instead of passing silently.
_PP_TOKEN_RE = re.compile(r"""^(?:
    self | src                        # keywords
  | \*                                # wildcard: every origin
  | "[^"]*"                           # quoted string
  | (?:https?|wss?)://[^\s()/]+       # scheme-qualified origin
  | (?:\*\.?)?[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::\d+)?  # bare host
)$""", re.IGNORECASE | re.VERBOSE)
_PP_DIRECTIVE_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*=\s*\((.*)\)\s*$",
                              re.DOTALL)


# Features whose use by every origin is a real exposure: a camera,
# microphone, or precise location handed to any third-party script on the
# page. Other features (fullscreen, autoplay, ...) are also broad with
# "*", but the exposure is lower and the value is valid per spec, so only
# these three are graded.
_PP_SENSITIVE_FEATURES = frozenset({"camera", "microphone", "geolocation"})


def _split_pp_directives(value: str) -> list[str]:
    """Split a Permissions-Policy value on top-level commas.

    Commas inside parentheses (or quoted strings, rare here) do not split —
    a naive ``value.split(",")`` would tear ``camera=("a,b")``-style
    allowlists apart.
    """
    parts, depth, cur = [], 0, []
    for ch in value:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:  # unbalanced: fall back to naive split
                return value.split(",")
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def check_permissions_policy(headers: Headers) -> list[Finding]:
    name = "Permissions-Policy"
    value = get(headers, name)
    if value is None:
        findings = [Finding(
            check="Permissions-Policy", header=name, status="missing",
            severity="LOW", score_delta=-3,
            summary="Permissions-Policy is missing.",
            detail=("Without it, any third-party script on the page can use the "
                    "camera, microphone, geolocation, etc."),
            fix='Permissions-Policy: camera=(), microphone=(), geolocation=()',
        )]
        if get(headers, "feature-policy") is not None:
            findings.append(Finding(
                check="Permissions-Policy", header="Feature-Policy", status="info",
                severity="INFO", score_delta=0,
                summary="Legacy Feature-Policy header found; migrate to Permissions-Policy.",
                detail="Feature-Policy is deprecated; modern browsers only honor Permissions-Policy.",
            ))
        return findings
    if not value.strip():
        return [Finding(
            check="Permissions-Policy", header=name, status="weak",
            severity="INFO", score_delta=0,
            summary="Permissions-Policy is present but empty; it restricts no features.",
            fix='Permissions-Policy: camera=(), microphone=(), geolocation=()',
        )]
    # Whether the modern Topics API directive is present: it decides what
    # the legacy interest-cohort note below says about the Topics state.
    _directives = _split_pp_directives(value)
    _features_present = set()
    for _d in _directives:
        _m = _PP_DIRECTIVE_RE.match(_d)
        if _m:
            _features_present.add(_m.group(1).lower())
    _topics_present = "browsing-topics" in _features_present
    findings = []
    for directive in _directives:
        if not directive.strip():
            continue  # tolerated trailing comma, e.g. "camera=(),"
        match = _PP_DIRECTIVE_RE.match(directive)
        if match is None:
            findings.append(Finding(
                check="Permissions-Policy", header=name, status="weak",
                severity="LOW", score_delta=-2,
                summary=f"Permissions-Policy directive is malformed: {directive.strip()!r}.",
                detail=("Browsers ignore invalid directives, so this restriction "
                        "is not enforced. Expected form: feature=(allowlist), "
                        "e.g. camera=()."),
                fix='Permissions-Policy: camera=(), microphone=(), geolocation=()',
            ))
            continue
        feature, allowlist = match.group(1).lower(), match.group(2)
        if feature == "interest-cohort":
            # Legacy FLoC opt-out: Chrome removed Federated Learning of
            # Cohorts and this directive now does nothing, whatever its
            # allowlist. Its successor, the Topics API, is gated by
            # browsing-topics instead. INFO only — never graded.
            if allowlist.strip() == "":
                detail = ("interest-cohort=() was the opt-out from FLoC "
                          "cohort computation. FLoC was removed, so this "
                          "directive does nothing now. ")
            else:
                detail = ("interest-cohort gated FLoC cohort computation. "
                          "FLoC was removed, so this directive does nothing "
                          "now, whatever its allowlist. ")
            if _topics_present:
                detail += ("browsing-topics is already present, so the "
                           "Topics API state is covered; this directive "
                           "can simply be removed.")
            else:
                detail += ("To opt out of its successor, the Topics API, "
                           "send browsing-topics=() instead; otherwise this "
                           "directive can simply be removed.")
            findings.append(Finding(
                check="Permissions-Policy", header=name, status="info",
                severity="INFO", score_delta=0,
                summary="Permissions-Policy names the legacy interest-cohort opt-out.",
                detail=detail,
            ))
            continue
        if feature in _PERMISSIONS_POLICY_DEPRECATED:
            findings.append(Finding(
                check="Permissions-Policy", header=name, status="info",
                severity="INFO", score_delta=0,
                summary=f"Permissions-Policy names a deprecated feature: {feature!r}.",
                detail=("This feature was removed from the spec / dropped by "
                        "browsers; the directive does nothing. Remove it."),
            ))
        elif feature not in _PERMISSIONS_POLICY_FEATURES:
            findings.append(Finding(
                check="Permissions-Policy", header=name, status="weak",
                severity="LOW", score_delta=-2,
                summary=f"Permissions-Policy names an unrecognized feature: {feature!r}.",
                detail=("Browsers ignore unknown directives, so the intended "
                        "restriction is not enforced — check for a typo "
                        "(e.g. 'camrea' instead of 'camera')."),
                fix='Permissions-Policy: camera=(), microphone=(), geolocation=()',
            ))
            continue
        bad_tokens = [t for t in allowlist.split()
                      if not _PP_TOKEN_RE.match(t)]
        if bad_tokens:
            findings.append(Finding(
                check="Permissions-Policy", header=name, status="weak",
                severity="LOW", score_delta=-2,
                summary=(f"Permissions-Policy directive {feature!r} has an "
                         f"invalid allowlist token: {bad_tokens[0]!r}."),
                detail=("Browsers ignore invalid allowlist tokens, so this "
                        "restriction is not enforced. Valid tokens: self, "
                        "src, quoted strings, or origins such as "
                        "https://example.com."),
                fix='Permissions-Policy: camera=(), microphone=(), geolocation=()',
            ))
        if feature in _PP_SENSITIVE_FEATURES and "*" in allowlist.split():
            findings.append(Finding(
                check="Permissions-Policy", header=name, status="weak",
                severity="MED", score_delta=-5,
                summary=(f"Permissions-Policy allows {feature!r} to every "
                         "origin (*)."),
                detail=(f"Any third-party script on the page may use the "
                        f"{feature} — an embedded widget or a compromised "
                        "dependency gets the same access as your own code. "
                        "Restrict it to origins you trust."),
                fix=f"Permissions-Policy: {feature}=(self)",
            ))
    if not findings:
        return [Finding(
            check="Permissions-Policy", header=name, status="pass",
            severity="OK", score_delta=0,
            summary="Permissions-Policy is set (restricts powerful browser features).",
        )]
    return findings


def check_cross_origin_policies(headers: Headers) -> list[Finding]:
    """COOP / COEP / CORP isolate the page from cross-origin attackers."""
    findings: list[Finding] = []
    coop = get(headers, "cross-origin-opener-policy")
    if coop is None:
        findings.append(Finding(
            check="Cross-Origin-Opener-Policy",
            header="Cross-Origin-Opener-Policy", status="info",
            severity="INFO", score_delta=0,
            summary="Cross-Origin-Opener-Policy is not set.",
            detail=("COOP: same-origin breaks the window.opener link, blocking "
                    "cross-origin XS-Leak and tab-nabbing style attacks."),
            fix="Cross-Origin-Opener-Policy: same-origin",
        ))
    elif coop.strip().lower() not in ("same-origin", "same-origin-allow-popups"):
        findings.append(Finding(
            check="Cross-Origin-Opener-Policy",
            header="Cross-Origin-Opener-Policy", status="weak",
            severity="LOW", score_delta=-2,
            summary=f"COOP has a weak value: {coop!r}.",
            fix="Cross-Origin-Opener-Policy: same-origin",
        ))
    coep = get(headers, "cross-origin-embedder-policy")
    if coep is None:
        findings.append(Finding(
            check="Cross-Origin-Embedder-Policy",
            header="Cross-Origin-Embedder-Policy", status="info",
            severity="INFO", score_delta=0,
            summary="Cross-Origin-Embedder-Policy is not set.",
            detail="COEP: require-corp blocks no-cors cross-origin loads, a "
                   "prerequisite for crossOriginIsolated (SharedArrayBuffer).",
            fix="Cross-Origin-Embedder-Policy: require-corp",
        ))
    elif coep.strip().lower() not in ("require-corp", "credentialless"):
        # credentialless is the valid modern alternative to require-corp: the
        # page loads cross-origin no-cors resources without credentials, so
        # subresource loads stop depending on CORP — but any load that must
        # carry credentials still needs CORP on the resource.
        findings.append(Finding(
            check="Cross-Origin-Embedder-Policy",
            header="Cross-Origin-Embedder-Policy", status="weak",
            severity="LOW", score_delta=-2,
            summary=f"COEP has an unrecognized value: {coep!r}.",
            detail="Browsers ignore COEP values they do not recognize, so "
                   "the header provides no protection at all. Use "
                   "require-corp, or credentialless to load cross-origin "
                   "no-cors resources without credentials.",
            fix="Cross-Origin-Embedder-Policy: require-corp",
        ))
    credentialless = coep is not None and coep.strip().lower() == "credentialless"
    corp = get(headers, "cross-origin-resource-policy")
    if corp is None:
        detail = ("CORP: same-site stops other sites from loading your "
                  "resources no-cors (Spectre / resource-theft mitigation).")
        if credentialless:
            detail += (" COEP: credentialless only changes how this page "
                       "loads other sites' resources (without credentials) — "
                       "it does not protect this response, and any "
                       "cross-origin load that needs credentials still "
                       "requires CORP on the resource.")
        findings.append(Finding(
            check="Cross-Origin-Resource-Policy",
            header="Cross-Origin-Resource-Policy", status="info",
            severity="INFO", score_delta=0,
            summary="Cross-Origin-Resource-Policy is not set.",
            detail=detail,
            fix="Cross-Origin-Resource-Policy: same-site",
        ))
    elif corp.strip().lower() == "cross-origin":
        findings.append(Finding(
            check="Cross-Origin-Resource-Policy",
            header="Cross-Origin-Resource-Policy", status="weak",
            severity="LOW", score_delta=-2,
            summary="Cross-Origin-Resource-Policy allows any origin to load "
                    "this resource.",
            detail="CORP: cross-origin is the weakest value — every site may "
                   "load your resources no-cors, so the Spectre / "
                   "resource-theft protection the header exists for is off. "
                   "Use same-site (or same-origin for the strictest scope).",
            fix="Cross-Origin-Resource-Policy: same-site",
        ))
    elif corp.strip().lower() not in ("same-origin", "same-site"):
        findings.append(Finding(
            check="Cross-Origin-Resource-Policy",
            header="Cross-Origin-Resource-Policy", status="weak",
            severity="LOW", score_delta=-2,
            summary=f"CORP has an unrecognized value: {corp!r}.",
            detail="Browsers ignore CORP values they do not recognize, so "
                   "the header provides no protection at all.",
            fix="Cross-Origin-Resource-Policy: same-site",
        ))
    if not findings:
        findings.append(Finding(
            check="Cross-origin isolation", header="COOP/COEP/CORP",
            status="pass", severity="OK", score_delta=0,
            summary="Cross-origin isolation headers are present.",
        ))
    return findings


def check_cors(headers: Headers) -> list[Finding]:
    """Flag a wildcard CORS origin combined with credentialed requests.

    ``Access-Control-Allow-Origin: *`` with
    ``Access-Control-Allow-Credentials: true`` is a dead configuration:
    the Fetch spec forbids credentials for a wildcard origin, so browsers
    ignore the credentials flag and credentialed cross-origin requests
    (cookies, Authorization headers) are rejected. A specific origin, or
    a wildcard without credentials, is fine and stays silent.
    """
    origins = all_values(headers, "access-control-allow-origin")
    wildcard = any(value.strip() == "*" for value in origins)
    if not wildcard:
        return []
    credentials = all_values(headers, "access-control-allow-credentials")
    if not any(value.strip().lower() == "true" for value in credentials):
        return []
    return [Finding(
        check="CORS",
        header="Access-Control-Allow-Origin", status="weak",
        severity="MED", score_delta=-5,
        summary=("Access-Control-Allow-Origin: * with "
                 "Access-Control-Allow-Credentials: true — browsers ignore "
                 "the credentials flag for a wildcard origin."),
        detail=("A wildcard origin can never carry credentials: browsers "
                "reject credentialed cross-origin requests (cookies, "
                "Authorization headers) when the origin is '*', so the "
                "credentials flag does nothing as sent. Allow credentials "
                "only for a specific origin."),
        fix=("Access-Control-Allow-Origin: <request Origin> (echo the "
             "requesting Origin, never *) — with Vary: Origin"),
    )]


# Headers where multiple instances with different values are normal (not a
# conflict): each Set-Cookie sets a separate cookie, Vary and Warning combine
# per RFC, and WWW-Authenticate legitimately carries several challenges.
_DUPLICATE_EXEMPT = {"set-cookie", "set-cookie2", "vary", "warning",
                     "www-authenticate"}


def check_conflicting_duplicates(headers: Headers) -> list[Finding]:
    """Flag headers sent more than once with different values.

    fetch() and offline.parse_raw_headers() preserve every instance in order,
    but every other check only looks at the FIRST value. For headers whose
    semantics disagree about which instance wins (RFC 7034 forbids duplicate
    X-Frame-Options precisely because of this), a conflicting duplicate makes
    the enforced policy unpredictable: an attacker or a misconfigured
    proxy/CDN that injects a weaker earlier/later instance can silently win.
    """
    findings: list[Finding] = []
    for name in sorted(headers):
        values = headers[name]
        if len(values) < 2 or name in _DUPLICATE_EXEMPT:
            continue
        normalized = {v.strip().lower() for v in values}
        display_name = "-".join(part.capitalize() for part in name.split("-"))
        if len(normalized) == 1:
            findings.append(Finding(
                check="Duplicate headers", header=display_name, status="info",
                severity="INFO", score_delta=0,
                summary=(f"{display_name} is sent {len(values)} times with the "
                         "same value: harmless duplication."),
                detail=("Identical duplicates have no security impact, but they "
                        "usually mean a header is set in two places (e.g. app "
                        "plus CDN/proxy) and is worth deduplicating."),
            ))
            continue
        distinct = sorted({v.strip() for v in values})
        findings.append(Finding(
            check="Duplicate headers", header=display_name, status="weak",
            severity="MED", score_delta=-5,
            summary=(f"{display_name} is sent {len(values)} times with "
                     f"conflicting values: {', '.join(distinct)}."),
            detail=("Which instance a browser honors varies (first vs. last), "
                    "and HeaderHawk's other checks only evaluate the first, so "
                    "the enforced policy is unpredictable. A misconfigured "
                    "proxy/CDN, or an attacker who can inject a header "
                    "earlier/later in the chain, can silently override the "
                    "intended policy with a weaker one."),
            fix=f"Send {display_name} exactly once, with the intended value.",
        ))
    return findings


def check_redirect_chain(chain: list[RedirectHop]) -> list[Finding]:
    """Audit the redirect chain for HTTPS upgrades, downgrades, and length.

    A plain http:// URL that 301s to https:// is the standard, safe pattern
    (an OK finding confirms it). Any hop that steps DOWN from https:// to
    http:// re-exposes traffic, cookies, and auth tokens to passive network
    attackers, so it is HIGH. Chains longer than 3 redirects add latency and
    give open-redirect bugs more hops to hide behind (LOW). A final response
    still served over plain HTTP means everything is cleartext (MED).
    """
    if len(chain) < 2:
        return []  # served directly; nothing to audit
    findings: list[Finding] = []
    schemes = [urllib.parse.urlsplit(hop.url).scheme.lower() for hop in chain]

    downgraded_at = -1
    for i in range(1, len(schemes)):
        if schemes[i - 1] == "https" and schemes[i] == "http":
            downgraded_at = i
            break
    if downgraded_at != -1:
        findings.append(Finding(
            check="Redirect chain", header="(redirect chain)", status="weak",
            severity="HIGH", score_delta=-10,
            summary=(f"Chain downgrades HTTPS to HTTP at hop {downgraded_at + 1} "
                     f"({chain[downgraded_at].url})."),
            detail=("Everything after the downgrade — page content, cookies, "
                    "auth tokens — travels in cleartext, so a passive network "
                    "attacker can read and modify it. This usually comes from "
                    "a misconfigured redirect rule or a CDN origin set to "
                    "http://."),
            fix="Make every hop in the chain https://; never redirect back to http://.",
        ))
    elif schemes[0] == "http" and "https" in schemes:
        findings.append(Finding(
            check="Redirect chain", header="(redirect chain)", status="pass",
            severity="OK", score_delta=0,
            summary="Chain upgrades plain HTTP to HTTPS before serving content.",
        ))
    if schemes[-1] == "http" and "https" not in schemes:
        findings.append(Finding(
            check="Redirect chain", header="(redirect chain)", status="weak",
            severity="MED", score_delta=-8,
            summary="Entire chain is served over plain HTTP; nothing is encrypted.",
            detail=("No TLS anywhere means passive eavesdropping and active "
                    "content injection by anyone on the path (open Wi-Fi, ISP, "
                    "compromised middlebox)."),
            fix="Serve the site over HTTPS and redirect http:// to https://.",
        ))
    redirects = len(chain) - 1
    if redirects > 3:
        findings.append(Finding(
            check="Redirect chain", header="(redirect chain)", status="weak",
            severity="LOW", score_delta=-2,
            summary=(f"Long redirect chain: {redirects} redirects "
                     f"({len(chain)} hops)."),
            detail=("Each extra hop adds round-trip latency for every visitor "
                    "and gives open-redirect bugs more hops to hide behind. "
                    "Chains this long are usually stacked rules (apex -> www -> "
                    "locale -> trailing slash) that can be collapsed."),
            fix="Collapse the chain so the entry URL lands on the final URL in at most 2-3 redirects.",
        ))
    return findings


def check_disclosure(headers: Headers) -> list[Finding]:
    """Server/software version disclosure helps attackers fingerprint the stack."""
    findings: list[Finding] = []
    server = get(headers, "server")
    if server and _VERSION_RE.search(server):
        findings.append(Finding(
            check="Information disclosure", header="Server",
            status="weak", severity="LOW", score_delta=-2,
            summary=f"Server header discloses software version: {server!r}.",
            detail=("Version strings let attackers pick version-specific "
                    "exploits without probing. Hide or generalize them."),
            fix="Server: <generic>  (e.g. strip the version, keep the product or remove it)",
        ))
    for name in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        value = get(headers, name)
        if value:
            findings.append(Finding(
                check="Information disclosure", header=name,
                status="weak", severity="LOW", score_delta=-2,
                summary=f"{name} header discloses stack details: {value!r}.",
                detail="Framework banners help attackers fingerprint the exact "
                       "stack. They serve no purpose for legitimate clients.",
                fix=f"Remove the {name} header.",
            ))
    return findings


def _parse_set_cookie(value: str) -> tuple[str, dict[str, str]]:
    """Split a Set-Cookie value into (cookie name, {attribute: value}).

    Attribute names are lowercased; valueless flags (Secure, HttpOnly) map
    to the empty string. A malformed cookie with no name gets "<unnamed>"
    so findings stay readable.
    """
    parts = value.split(";")
    name = parts[0].split("=", 1)[0].strip()
    attrs: dict[str, str] = {}
    for part in parts[1:]:
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            key, _, val = part.partition("=")
            attrs[key.strip().lower()] = val.strip()
        else:
            attrs[part.lower()] = ""
    return name or "<unnamed>", attrs


def check_cookie_prefixes(headers: Headers) -> list[Finding]:
    """Validate `__Secure-` / `__Host-` cookie-name prefixes (RFC 6265bis).

    Browsers only honor these prefixes when the cookie follows strict rules —
    they are a claim of stronger-than-usual hardening, so breaking the rules
    means the cookie is silently dropped by the browser (sessions break and
    the name gives false confidence). Prefix matching is case-insensitive.

    - ``__Secure-``: must carry the ``Secure`` attribute (MED when missing).
    - ``__Host-``: must carry ``Secure``, must NOT have a ``Domain``
      attribute (host-only by definition), and must have ``Path=/`` — any
      violation is HIGH.
    """
    findings: list[Finding] = []
    for raw in all_values(headers, "set-cookie"):
        name, attrs = _parse_set_cookie(raw)
        lowered = name.lower()
        if lowered.startswith("__host-"):
            before = len(findings)
            if "secure" not in attrs:
                findings.append(Finding(
                    check="Cookie name prefixes", header="Set-Cookie",
                    status="weak", severity="HIGH", score_delta=-10,
                    summary=(f"Cookie {name!r} uses the __Host- prefix but "
                             "is missing the Secure flag."),
                    detail=("Browsers ignore a __Host- cookie that is not "
                            "marked Secure, so the cookie never reaches the "
                            "server — sessions or preferences relying on it "
                            "silently break."),
                    fix=(f"Set-Cookie: {name}=...; Secure; Path=/ "
                         "(and no Domain attribute)"),
                ))
            if "domain" in attrs:
                findings.append(Finding(
                    check="Cookie name prefixes", header="Set-Cookie",
                    status="weak", severity="HIGH", score_delta=-10,
                    summary=(f"Cookie {name!r} uses the __Host- prefix but "
                             "sets a Domain attribute."),
                    detail=("The __Host- prefix means host-only; any Domain "
                            "attribute violates the rule and browsers ignore "
                            "the cookie entirely."),
                    fix=(f"Remove the Domain attribute: Set-Cookie: {name}=...; "
                         "Secure; Path=/"),
                ))
            if attrs.get("path", "").strip() != "/":
                findings.append(Finding(
                    check="Cookie name prefixes", header="Set-Cookie",
                    status="weak", severity="HIGH", score_delta=-10,
                    summary=(f"Cookie {name!r} uses the __Host- prefix but "
                             "does not scope itself to Path=/."),
                    detail=("The __Host- rules require Path=/; browsers "
                            "ignore the cookie otherwise, breaking whatever "
                            "relies on it."),
                    fix=(f"Set Path=/: Set-Cookie: {name}=...; Secure; Path=/ "
                         "(and no Domain attribute)"),
                ))
            if not any(f.header == "Set-Cookie" for f in findings[before:]):
                findings.append(Finding(
                    check="Cookie name prefixes", header="Set-Cookie",
                    status="pass", severity="OK", score_delta=0,
                    summary=(f"Cookie {name!r} satisfies the __Host- prefix "
                             "rules (Secure, Path=/, no Domain)."),
                ))
        elif lowered.startswith("__secure-"):
            if "secure" not in attrs:
                findings.append(Finding(
                    check="Cookie name prefixes", header="Set-Cookie",
                    status="weak", severity="MED", score_delta=-5,
                    summary=(f"Cookie {name!r} uses the __Secure- prefix but "
                             "is missing the Secure flag."),
                    detail=("The __Secure- prefix requires the Secure "
                            "attribute; browsers ignore the cookie without "
                            "it, so anything relying on it silently breaks."),
                    fix=f"Set-Cookie: {name}=...; Secure",
                ))
            else:
                findings.append(Finding(
                    check="Cookie name prefixes", header="Set-Cookie",
                    status="pass", severity="OK", score_delta=0,
                    summary=(f"Cookie {name!r} satisfies the __Secure- "
                             "prefix rule (Secure flag set)."),
                ))
    return findings


_SESSION_COOKIE_TOKENS = frozenset({
    "session", "sess", "sessid", "sessionid", "jsessionid", "phpsessid",
    "phpsess", "aspsession", "aspsessid", "login", "signin", "auth",
    "authn", "token", "authtoken", "accesstoken", "refreshtoken", "idtoken",
    "sid", "remember", "rememberme", "jwt",
})


def _is_sessionish_cookie(name: str) -> bool:
    """True when the cookie name smells like a session/auth credential.

    Matches the whole name (after stripping a leading ``_``, so ``_session``
    counts) or any token of the name split on ``-``/``_``/``.`` — e.g.
    ``app_session`` or ``auth.token``. Matching is case-insensitive.
    """
    lowered = name.lower().lstrip("_")
    if lowered in _SESSION_COOKIE_TOKENS:
        return True
    return any(tok in _SESSION_COOKIE_TOKENS
               for tok in re.split(r"[-_.]+", lowered))


def check_cookie_prefix_adoption(headers: Headers, scheme: str) -> list[Finding]:
    """Nudge session-ish cookies toward `__Host-`/`__Secure-` prefixes (INFO).

    Cookie-name prefixes (RFC 6265bis) are the only way a server can make a
    cookie's security properties tamper-evident: ``__Host-`` binds the cookie
    to one origin (requires ``Secure`` + ``Path=/`` + no ``Domain``), and
    ``__Secure-`` at least demands ``Secure``. When a cookie whose name looks
    session/auth-related is set on HTTPS without either prefix, this emits an
    INFO finding — a defense-in-depth note with no score penalty. Plain-HTTP
    targets are out of scope (``Secure`` cannot be set there at all), and
    already-prefixed cookies are handled by ``check_cookie_prefixes()``.
    """
    if scheme != "https":
        return []
    findings: list[Finding] = []
    for raw in all_values(headers, "set-cookie"):
        name, _attrs = _parse_set_cookie(raw)
        lowered = name.lower()
        if lowered.startswith("__host-") or lowered.startswith("__secure-"):
            continue
        if not _is_sessionish_cookie(name):
            continue
        findings.append(Finding(
            check="Cookie name prefixes", header="Set-Cookie",
            status="info", severity="INFO", score_delta=0,
            summary=(f"Session cookie {name!r} does not use a __Host- or "
                     "__Secure- name prefix."),
            detail=("Cookie-name prefixes (RFC 6265bis) make a cookie's "
                    "security guarantees tamper-evident: __Host- binds the "
                    "cookie to one origin (Secure + Path=/, no Domain) and "
                    "__Secure- at least demands Secure. Without a prefix, "
                    "nothing stops a network attacker (or a vulnerable "
                    "subdomain cookie jar) from overwriting the session "
                    "cookie's flags."),
            fix=(f"Rename the cookie to __Host-{name} and set it as: "
                 f"Set-Cookie: __Host-{name}=...; Secure; Path=/ "
                 "(no Domain attribute)"),
        ))
    return findings


def check_cookies(headers: Headers) -> list[Finding]:
    """Audit Set-Cookie flags: Secure, HttpOnly, SameSite.

    Three attributes make a cookie meaningfully safer. ``Secure`` stops the
    browser sending it over plain HTTP; ``HttpOnly`` hides it from
    JavaScript, so an XSS bug cannot steal it; ``SameSite`` limits when
    browsers send it on cross-site requests (the CSRF control). Browsers
    now default an absent SameSite to Lax, so a missing attribute is only
    LOW; everything else missing is a real exposure. A cookie carrying all
    three is an OK pass.
    """
    values = all_values(headers, "set-cookie")
    if not values:
        return []  # nothing set; nothing to audit
    findings: list[Finding] = []
    for raw in values:
        name, attrs = _parse_set_cookie(raw)
        before = len(findings)
        if "secure" not in attrs:
            findings.append(Finding(
                check="Cookie flags", header="Set-Cookie", status="weak",
                severity="MED", score_delta=-5,
                summary=f"Cookie {name!r} is missing the Secure flag.",
                detail=("Without Secure, the browser sends this cookie over "
                        "plain HTTP too, so anyone on the network path "
                        "(open Wi-Fi, ISP) can read or steal it."),
                fix=f"Add the Secure attribute: Set-Cookie: {name}=...; Secure",
            ))
        if "httponly" not in attrs:
            findings.append(Finding(
                check="Cookie flags", header="Set-Cookie", status="weak",
                severity="MED", score_delta=-3,
                summary=f"Cookie {name!r} is missing the HttpOnly flag.",
                detail=("Without HttpOnly, JavaScript can read this cookie "
                        "(document.cookie), so a single XSS bug turns into "
                        "session hijacking."),
                fix=f"Add the HttpOnly attribute: Set-Cookie: {name}=...; HttpOnly",
            ))
        samesite = attrs.get("samesite")
        if samesite is None:
            findings.append(Finding(
                check="Cookie flags", header="Set-Cookie", status="weak",
                severity="LOW", score_delta=-2,
                summary=f"Cookie {name!r} has no SameSite attribute.",
                detail=("Browsers currently default to SameSite=Lax, which is "
                        "a reasonable default, but older browsers fall back "
                        "to sending the cookie cross-site. Be explicit: "
                        "SameSite=Lax for logins, Strict for high-value "
                        "sessions."),
                fix=f"Add the attribute: Set-Cookie: {name}=...; SameSite=Lax",
            ))
        elif samesite.lower() == "none":
            if "secure" not in attrs:
                findings.append(Finding(
                    check="Cookie flags", header="Set-Cookie", status="weak",
                    severity="MED", score_delta=-5,
                    summary=(f"Cookie {name!r} uses SameSite=None without "
                             "Secure: browsers will reject the cookie."),
                    detail=("SameSite=None explicitly allows cross-site "
                            "sending, but browsers require the Secure flag "
                            "alongside it; without Secure the cookie is "
                            "dropped entirely, so logins or embeds relying on "
                            "it silently break."),
                    fix=(f"Add the Secure attribute: Set-Cookie: {name}=...; "
                         "Secure; SameSite=None"),
                ))
            else:
                findings.append(Finding(
                    check="Cookie flags", header="Set-Cookie", status="weak",
                    severity="LOW", score_delta=-2,
                    summary=(f"Cookie {name!r} uses SameSite=None: it is sent "
                             "on cross-site requests by design."),
                    detail=("SameSite=None is needed for cookies used in "
                            "third-party contexts (embedded widgets, some "
                            "SSO flows), but it opts out of the browser's "
                            "CSRF protection, so make sure the cookie is "
                            "meant to be cross-site."),
                ))
        elif samesite.lower() not in ("lax", "strict"):
            findings.append(Finding(
                check="Cookie flags", header="Set-Cookie", status="weak",
                severity="LOW", score_delta=-2,
                summary=(f"Cookie {name!r} has an unrecognized SameSite "
                         f"value: {samesite!r}."),
                detail=("Browsers only honor None, Lax, and Strict; anything "
                        "else is ignored and falls back to the Lax default."),
                fix=(f"Use a valid value: Set-Cookie: {name}=...; "
                     "SameSite=Lax"),
            ))
        if len(findings) == before:
            findings.append(Finding(
                check="Cookie flags", header="Set-Cookie", status="pass",
                severity="OK", score_delta=0,
                summary=(f"Cookie {name!r} sets Secure, HttpOnly, and "
                         "SameSite."),
            ))
    return findings


def _parse_cookie_expires(value: str) -> datetime.datetime | None:
    """Parse a Set-Cookie Expires date, tolerating RFC 6265 dash forms.

    ``email.utils.parsedate_to_datetime`` handles RFC 2822 dates; real
    servers also send ``01-Jan-2031`` shapes, which it rejects — retry with
    dashes replaced by spaces before giving up. Returns None when the value
    is not a date in either shape.
    """
    try:
        return parsedate_to_datetime(value)
    except (TypeError, ValueError):
        pass
    try:
        return parsedate_to_datetime(value.replace("-", " "))
    except (TypeError, ValueError):
        return None


def check_cookie_expiry(headers: Headers) -> list[Finding]:
    """Flag session-ish cookies with lifetimes over 365 days (LOW).

    A stolen session cookie stays valid for its whole lifetime, so a
    multi-year expiry turns one leak into years of access. Only
    session-ish cookies are in scope — long-lived preferences are the
    site's own business. Max-Age wins over Expires per RFC 6265, so a
    cookie carrying both is judged on Max-Age alone; exactly 365 days is
    fine, only over a year is flagged.
    """
    max_seconds = 31536000
    max_delta = datetime.timedelta(days=365)
    now = datetime.datetime.now(datetime.timezone.utc)
    findings: list[Finding] = []

    for raw in all_values(headers, "set-cookie"):
        name, attrs = _parse_set_cookie(raw)
        if not _is_sessionish_cookie(name):
            continue

        if "max-age" in attrs:
            try:
                seconds = int(attrs["max-age"].strip())
            except ValueError:
                continue
            if seconds <= 0:
                continue  # non-positive Max-Age deletes the cookie now
            if seconds > max_seconds:
                findings.append(Finding(
                    check="Cookie expiry", header="Set-Cookie",
                    status="weak", severity="LOW", score_delta=-2,
                    summary=(f"Session cookie {name!r} has a Max-Age of "
                             f"{seconds} seconds (over 365 days)."),
                    detail=(f"Cookie {name!r} sets Max-Age={seconds}s, "
                            "exceeding the 365-day (31536000s) limit for "
                            "session-ish cookies."),
                    fix=(f"Set-Cookie: {name}=...; "
                         f"Max-Age={max_seconds}"),
                ))
        elif "expires" in attrs:
            expires_dt = _parse_cookie_expires(attrs["expires"])
            if expires_dt is None:
                continue
            if expires_dt.tzinfo is None:
                expires_dt = expires_dt.replace(tzinfo=datetime.timezone.utc)
            if (expires_dt - now) > max_delta:
                findings.append(Finding(
                    check="Cookie expiry", header="Set-Cookie",
                    status="weak", severity="LOW", score_delta=-2,
                    summary=(f"Session cookie {name!r} expires on "
                             f"{expires_dt.isoformat()} (over 365 days out)."),
                    detail=(f"Cookie {name!r} sets Expires to "
                            f"{expires_dt.isoformat()}, which is more than "
                            "365 days in the future."),
                    fix=(f"Set-Cookie: {name}=...; "
                         f"Max-Age={max_seconds}"),
                ))

    return findings


def check_cookie_partitioned(headers: Headers, scheme: str) -> list[Finding]:
    """Note SameSite=None cookies missing the Partitioned attribute.

    Chrome's CHIPS rollout increasingly restricts unpartitioned
    third-party cookies: a cookie that must be sent cross-site
    (``SameSite=None``) without ``Partitioned`` may stop working in
    embedded contexts. The ``Partitioned`` attribute opts the cookie into
    partitioned storage, so it keeps working per top-level site. This is
    an INFO note only — never graded — and only applies on HTTPS targets:
    third-party cookies are an HTTPS concept, and on plain HTTP the
    missing-Secure finding already owns the cookie. A cookie with
    ``SameSite=None`` but no ``Secure`` still gets the note: once Secure
    is added (the fix for the MED finding), Partitioned is the next step.
    """
    if scheme != "https":
        return []
    findings: list[Finding] = []
    for raw in all_values(headers, "set-cookie"):
        name, attrs = _parse_set_cookie(raw)
        if (attrs.get("samesite", "").lower() == "none"
                and "partitioned" not in attrs):
            findings.append(Finding(
                check="Cookie flags", header="Set-Cookie", status="info",
                severity="INFO", score_delta=0,
                summary=(f"Cookie {name!r} allows cross-site sending but "
                         "has no Partitioned attribute."),
                detail=("This cookie is set with SameSite=None, so browsers "
                        "send it in cross-site (third-party) contexts — and "
                        "Chrome is phasing out unpartitioned third-party "
                        "cookies. Without Partitioned, the cookie may be "
                        "blocked or dropped in embedded contexts; with it, "
                        "the cookie is stored per top-level site (CHIPS) "
                        "and keeps working where it is embedded."),
                fix=(f"Add the Partitioned attribute (alongside Secure, "
                     f"which SameSite=None requires): Set-Cookie: {name}=...; "
                     "Secure; SameSite=None; Partitioned"),
            ))
    return findings


def check_cache_control_cookies(headers: Headers) -> list[Finding]:
    """Flag Cache-Control: public on a response that sets cookies.

    ``public`` tells shared caches (CDNs, proxies) the response may be
    stored and served to other users. Combined with Set-Cookie, the cached
    copy can carry one user's session cookie to the next user — or a
    shared cache can serve a private, cookie-setting response as if it
    were a public asset. Responses that set cookies should be ``private``
    (or ``no-store``). A ``public`` directive on a cookie-free response
    (static assets) is fine and stays silent; so does a cookie-setting
    response without ``public``.
    """
    directives: set[str] = set()
    for value in all_values(headers, "cache-control"):
        for part in value.split(","):
            directives.add(part.strip().split("=", 1)[0].strip().lower())
    if "public" not in directives:
        return []
    cookies = all_values(headers, "set-cookie")
    if not cookies:
        return []
    noun = "cookie" if len(cookies) == 1 else "cookies"
    return [Finding(
        check="Cache-Control", header="Cache-Control", status="weak",
        severity="MED", score_delta=-5,
        summary="Cache-Control: public on a response that sets cookies.",
        detail=(f"This response sets {len(cookies)} {noun} while telling "
                "shared caches it is public: a CDN or proxy may store the "
                "response and serve it — Set-Cookie included — to other "
                "users, leaking session data across accounts."),
        fix=("Cache-Control: private (or no-store) on responses that set "
             "cookies"),
    )]


def check_vary_star(headers: Headers) -> list[Finding]:
    """Note a ``Vary: *`` response, which shared caches cannot reuse.

    ``Vary: *`` tells a shared cache the response varies on request
    headers the cache cannot enumerate, so the response is effectively
    uncacheable: every request becomes a fresh origin hit. On its own
    that is a performance INFO note. When the response also sets cookies
    it is a LOW finding: the origin is paying a full round trip for
    every request while still handing out Set-Cookie headers, which is
    the shape of a misconfigured dynamic response that was meant to be
    cached. The fix in both cases is to name the headers the response
    actually varies on (``Accept-Encoding``, ``Accept-Language``) instead
    of the wildcard.
    """
    vary_tokens: set[str] = set()
    for value in all_values(headers, "vary"):
        for part in value.split(","):
            vary_tokens.add(part.strip().lower())
    if "*" not in vary_tokens:
        return []
    cookies = all_values(headers, "set-cookie")
    if not cookies:
        return [Finding(
            check="Vary", header="Vary", status="info",
            severity="INFO", score_delta=0,
            summary="Vary: * makes the response effectively uncacheable.",
            detail=("This response uses 'Vary: *', which tells shared "
                    "caches the response varies on headers they cannot "
                    "enumerate — so no cache can reuse it for any "
                    "subsequent request and every request hits the origin."),
            fix=("Vary: Accept-Encoding, Accept-Language (list the "
                 "headers the response actually varies on)"),
        )]
    noun = "cookie" if len(cookies) == 1 else "cookies"
    return [Finding(
        check="Vary", header="Vary", status="weak",
        severity="LOW", score_delta=-2,
        summary="Vary: * on a response that sets cookies.",
        detail=(f"This response sets {len(cookies)} {noun} while using "
                "'Vary: *', which makes it uncacheable by shared caches: "
                "every request is a fresh origin hit carrying Set-Cookie, "
                "so the response pays the cost of being dynamic without "
                "any of the caching benefit."),
        fix=("Vary: Accept-Encoding, Accept-Language (list the headers "
             "the response actually varies on)"),
    )]


# Cipher-suite name fragments that indicate broken or obsolete crypto.
# "DES" catches 3DES (DES-CBC3); no modern cipher name contains it otherwise.
_WEAK_CIPHER_TOKENS = ("RC4", "DES", "NULL", "ANON", "EXPORT", "MD5")


def check_tls(tls: TLSInfo | str | None) -> list[Finding]:
    """Audit TLS protocol versions and the negotiated cipher (live audits).

    ``tls`` is a ``TLSInfo`` from ``tls.probe_tls()``, the string
    ``"unchecked"`` when the probe did not run (offline/``--headers``
    analysis, bulk mode, plain-HTTP targets), or None for older callers.
    A probe that failed outright surfaces as informational, never as a hard
    error: handshakes can fail for reasons (SNI quirks, filtering) that say
    nothing about the site's TLS posture.
    """
    if tls is None or tls == "unchecked":
        return []
    if tls.error and not tls.versions and not tls.negotiated:
        return [Finding(
            check="TLS protocol versions", header="(TLS handshake)",
            status="info", severity="INFO", score_delta=0,
            summary=f"TLS probe failed: {tls.error}.",
            detail=("HeaderHawk could not complete a TLS handshake with "
                    f"{tls.host}:{tls.port}, so protocol versions and the "
                    "cipher could not be audited. This does not mean the "
                    "site's TLS is bad — only that the probe could not "
                    "reach it."),
        )]
    findings: list[Finding] = []
    versions = set(tls.versions)
    if "TLSv1" in versions:
        findings.append(Finding(
            check="TLS protocol versions", header="(TLS handshake)",
            status="weak", severity="HIGH", score_delta=-10,
            summary="Server still accepts TLS 1.0.",
            detail=("TLS 1.0's cryptography is broken (BEAST, predictable IVs) "
                    "and every modern browser refuses it; a server that still "
                    "negotiates it lets a downgrade attacker push connections "
                    "onto breakable crypto."),
            fix="Disable TLS 1.0 and 1.1 on the server; keep TLS 1.2 and 1.3 only.",
        ))
    elif "TLSv1.1" in versions:
        findings.append(Finding(
            check="TLS protocol versions", header="(TLS handshake)",
            status="weak", severity="MED", score_delta=-8,
            summary="Server still accepts TLS 1.1.",
            detail=("TLS 1.1 is deprecated (RFC 8996) and disabled in all "
                    "modern browsers; keeping it enabled only serves "
                    "downgrade attacks."),
            fix="Disable TLS 1.0 and 1.1 on the server; keep TLS 1.2 and 1.3 only.",
        ))
    weak = [token for token in _WEAK_CIPHER_TOKENS
            if token in tls.cipher.upper()]
    if weak and tls.cipher:
        findings.append(Finding(
            check="TLS cipher", header="(TLS handshake)",
            status="weak", severity="HIGH", score_delta=-10,
            summary=(f"Negotiated cipher uses weak crypto: {tls.cipher} "
                     f"({', '.join(weak)})."),
            detail=("RC4 is fully broken, 3DES/DES fall to Sweet32 on long "
                    "sessions, and NULL/anon/EXPORT suites offer no (or "
                    "trivially breakable) encryption. A weak negotiated "
                    "cipher means the server's cipher preference list still "
                    "offers these to clients."),
            fix=("Remove weak suites (RC4, 3DES, NULL, anon, EXPORT, MD5) "
                 "from the server's cipher list; prefer "
                 "ECDHE+AESGCM or ChaCha20-Poly1305."),
        ))
    if tls.cert_days_left is not None:
        if tls.cert_days_left < 0:
            days = -tls.cert_days_left
            findings.append(Finding(
                check="TLS certificate", header="(TLS handshake)",
                status="weak", severity="HIGH", score_delta=-10,
                summary=(f"Server certificate expired {days} "
                         f"{'day' if days == 1 else 'days'} ago."),
                detail=("An expired certificate makes browsers show a full "
                        "interstitial warning and trains users to click "
                        "through TLS errors — the habit attackers rely on. "
                        "Automated renewal (ACME/Let's Encrypt) should have "
                        "caught this."),
                fix="Renew the certificate immediately and set up automated renewal.",
            ))
        elif tls.cert_days_left <= 30:
            findings.append(Finding(
                check="TLS certificate", header="(TLS handshake)",
                status="weak", severity="LOW", score_delta=-2,
                summary=(f"Server certificate expires in {tls.cert_days_left} "
                         f"{'day' if tls.cert_days_left == 1 else 'days'}."),
                detail=("Certificates expire without warning pages until the "
                        "day they die; a 30-day horizon is the standard cue "
                        "to renew, especially if renewal is manual."),
                fix="Renew the certificate before it expires; automate renewal if not already.",
            ))
    if not findings:
        if tls.negotiated == "TLSv1.3":
            findings.append(Finding(
                check="TLS protocol versions", header="(TLS handshake)",
                status="pass", severity="OK", score_delta=0,
                summary=("Modern TLS: negotiates TLS 1.3 and rejects legacy "
                         "protocol versions."),
            ))
        elif tls.negotiated:
            findings.append(Finding(
                check="TLS protocol versions", header="(TLS handshake)",
                status="info", severity="INFO", score_delta=0,
                summary=(f"Negotiates {tls.negotiated}; legacy versions "
                         "rejected."),
                detail=("No legacy protocol versions accepted. TLS 1.3 is "
                        "the current recommendation if the server and "
                        "clients support it."),
            ))
    return findings


def check_sri(html: str | None) -> list[Finding]:
    """Audit Subresource Integrity on external scripts/stylesheets (live only).

    ``html`` is the page body fetched by ``sri.fetch_html()``, or None when
    the audit runs without ``--sri`` (headers-only analysis has no HTML to
    inspect, so the check silently opts out). External ``<script src>`` and
    ``<link rel=stylesheet href>`` without an ``integrity=`` attribute are
    flagged MED: a compromised CDN or MITM can replace the file and the
    browser will run it without complaint.
    """
    if html is None:
        return []
    from .sri import count_protected_resources, find_unprotected_resources
    unprotected = find_unprotected_resources(html)
    findings: list[Finding] = []
    for resource in unprotected:
        kind = "preloaded link" if resource.preload else resource.tag
        findings.append(Finding(
            check="Subresource Integrity", header="(page HTML)",
            status="weak", severity="MED", score_delta=-4,
            summary=(f"External {kind} loads without Subresource "
                     f"Integrity: {resource.url}"),
            detail=("Without an integrity= hash, the browser runs whatever "
                    "the third party serves. If the CDN account is "
                    "compromised or the connection is tampered with, every "
                    "visitor executes the attacker's code. SRI pins the file "
                    "to a sha384 hash so tampered content is refused."),
            fix=(f"Add the hash to the tag: integrity=\"sha384-...\" (generate "
                 f"with: openssl dgst -sha384 -binary file.js | openssl "
                 f"base64 -A), plus crossorigin=\"anonymous\"."),
        ))
    protected = count_protected_resources(html)
    if not findings:
        if protected:
            noun = "resource" if protected == 1 else "resources"
            findings.append(Finding(
                check="Subresource Integrity", header="(page HTML)",
                status="pass", severity="OK", score_delta=0,
                summary=(f"All {protected} external {noun} pinned with "
                         "Subresource Integrity."),
            ))
        else:
            findings.append(Finding(
                check="Subresource Integrity", header="(page HTML)",
                status="info", severity="INFO", score_delta=0,
                summary="No external scripts or stylesheets found to audit.",
                detail=("The page loads no cross-origin <script> or "
                        "stylesheet resources, so there is nothing for SRI "
                        "to pin."),
            ))
    return findings


def check_mixed_content(html: str | None, scheme: str) -> list[Finding]:
    """Flag ``http://`` subresources on HTTPS pages (``--sri`` mode, live only).

    ``html`` is the page body fetched by ``sri.fetch_html()``, or None when
    the audit runs without ``--sri`` (silently opts out). On a plain-HTTP
    page there is no "mixed" content, so this only runs for HTTPS targets.
    Scripts/stylesheets are *active* mixed content — browsers block them, so
    the page breaks or loses functionality — while images are *passive* and
    kill the padlock's confidentiality guarantee.
    """
    if html is None or scheme != "https":
        return []
    from .sri import count_external_resources, find_mixed_content
    mixed = find_mixed_content(html)
    findings: list[Finding] = []
    for resource in mixed:
        active = resource.tag in ("script", "link")
        findings.append(Finding(
            check="Mixed content", header="(page HTML)",
            status="weak", severity="HIGH", score_delta=-8,
            summary=(f"HTTPS page loads {resource.tag} over plain HTTP: "
                     f"{resource.url}"),
            detail=("Mixed content: the page is served over HTTPS but this "
                    + ("subresource is *active* mixed content — modern "
                       "browsers block it, so the script or stylesheet may "
                       "silently fail to load" if active else
                       "subresource is *passive* mixed content — an on-path "
                       "attacker can observe or replace the image, and "
                       "browsers mark the page as not fully secure") + "."),
            fix=("Load the resource over HTTPS instead (change http:// to "
                 "https:// and confirm the host serves TLS), or self-host "
                 "it on the same origin."),
        ))
    if not findings:
        if count_external_resources(html):
            findings.append(Finding(
                check="Mixed content", header="(page HTML)",
                status="pass", severity="OK", score_delta=0,
                summary=("No mixed content: every external subresource loads "
                         "over HTTPS."),
            ))
        else:
            findings.append(Finding(
                check="Mixed content", header="(page HTML)",
                status="info", severity="INFO", score_delta=0,
                summary="No external subresources to check for mixed content.",
                detail=("The page loads no cross-origin scripts, stylesheets "
                        "or images, so there is nothing that could be mixed "
                        "content."),
            ))
    return findings


def check_sri_crossorigin(html: str | None) -> list[Finding]:
    """Flag SRI hashes missing ``crossorigin=`` (``--sri`` mode, live only).

    ``html`` is the page body fetched by ``sri.fetch_html()``, or None when
    the audit runs without ``--sri`` (silently opts out). An ``integrity=``
    hash on a cross-origin ``<script>`` or stylesheet is ignored unless the
    resource is fetched with CORS — i.e. the tag carries
    ``crossorigin="anonymous"`` (or the empty / ``use-credentials`` forms).
    Without it the response is opaque to the page, the hash can never be
    verified, and a tampered CDN copy loads anyway — the pin is dead weight.
    """
    if html is None:
        return []
    from .sri import count_protected_resources, find_missing_crossorigin
    missing = find_missing_crossorigin(html)
    findings: list[Finding] = []
    for resource in missing:
        kind = "preloaded link" if resource.preload else resource.tag
        findings.append(Finding(
            check="Subresource Integrity", header="(page HTML)",
            status="weak", severity="LOW", score_delta=-2,
            summary=(f"SRI hash present but crossorigin= missing: "
                     f"{kind} {resource.url}"),
            detail=("The integrity= hash pins this cross-origin file, but "
                    "without a crossorigin attribute the browser fetches it "
                    "without CORS. The response is opaque, so the hash can "
                    "never be checked — browsers ignore the integrity "
                    "attribute and a compromised CDN copy would load "
                    "unchallenged. The hash is present but provides no "
                    "protection."),
            fix=("Add crossorigin=\"anonymous\" to the tag (next to the "
                 "integrity= attribute) so the resource is fetched with CORS "
                 "and the hash is actually verified."),
        ))
    if not findings and count_protected_resources(html):
        findings.append(Finding(
            check="Subresource Integrity", header="(page HTML)",
            status="pass", severity="OK", score_delta=0,
            summary=("Every SRI-pinned resource carries crossorigin=, so the "
                     "hashes are actually verified."),
        ))
    return findings


def check_meta_http_equiv(html: str | None) -> list[Finding]:
    """Flag security-relevant ``<meta http-equiv>`` tags (``--sri`` mode).

    ``html`` is the page body fetched by ``sri.fetch_html()``, or None when
    the audit runs without ``--sri`` (silently opts out). A ``http-equiv``
    pragma only ever approximates a handful of real response headers — and
    some pragmas (like ``set-cookie``) are ignored by every browser. This
    check notes the security-relevant ones and states exactly which real
    headers they can and cannot replace. All INFO: observations about
    developer confusion, never graded.
    """
    if html is None:
        return []
    from .sri import find_meta_http_equiv
    import re
    tags = find_meta_http_equiv(html)
    findings: list[Finding] = []
    for tag in tags:
        if tag.name == "content-security-policy":
            findings.append(Finding(
                check="Meta http-equiv", header="(page HTML)",
                status="info", severity="INFO", score_delta=0,
                summary="CSP is delivered via <meta http-equiv>, not a response header.",
                detail=("A meta-delivered policy only covers the document "
                        "that carries it, and browsers ignore the "
                        "`frame-ancestors` and `sandbox` directives in it — "
                        "a meta tag cannot fully replace a Content-Security-Policy "
                        "response header. If the site also sends the real "
                        "header, this tag is redundant."),
                fix=("Serve the policy as a real Content-Security-Policy "
                     "response header (and drop the meta tag) so every "
                     "directive is enforced on every response."),
            ))
        elif tag.name == "refresh" and re.search(r";\s*url\s*=", tag.content,
                                                  re.IGNORECASE):
            findings.append(Finding(
                check="Meta http-equiv", header="(page HTML)",
                status="info", severity="INFO", score_delta=0,
                summary=(f"Meta refresh redirect: {tag.content.strip()}"),
                detail=("The page redirects via a <meta http-equiv=refresh> "
                        "tag. That redirect happens client-side, so it is "
                        "not part of the HTTP redirect-chain audit above — a "
                        "meta tag cannot replace a real 3xx response, which "
                        "browsers, crawlers, and security scanners all see."),
                fix=("Redirect with an HTTP 3xx status from the server "
                     "instead, so the redirect chain audit (and every client) "
                     "can see and evaluate it."),
            ))
        elif tag.name == "x-ua-compatible":
            findings.append(Finding(
                check="Meta http-equiv", header="(page HTML)",
                status="info", severity="INFO", score_delta=0,
                summary="X-UA-Compatible meta tag is a legacy IE hint only.",
                detail=("This pragma only selects Internet Explorer document "
                        "modes. Modern browsers ignore it entirely, and it "
                        "cannot set, replace, or emulate any security "
                        "response header (HSTS, CSP, X-Frame-Options, ...). "
                        "It is inert markup, not a control."),
                fix=("Remove it unless the site still supports legacy IE; it "
                     "does no security work either way."),
            ))
        elif tag.name == "set-cookie":
            findings.append(Finding(
                check="Meta http-equiv", header="(page HTML)",
                status="info", severity="INFO", score_delta=0,
                summary="<meta http-equiv=set-cookie> is ignored by browsers.",
                detail=("The set-cookie pragma is non-conforming: no browser "
                        "honors it, so no cookie is actually set — a meta tag "
                        "cannot replace the Set-Cookie header, and cannot "
                        "apply Secure, HttpOnly, or SameSite flags to "
                        "anything. Anyone reading this markup would expect "
                        "session cookies that do not exist."),
                fix=("Set the cookie with a real Set-Cookie response header "
                     "instead, with the appropriate Secure/HttpOnly/SameSite "
                     "flags."),
            ))
    return findings


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def grade_for(score: int) -> str:
    if score >= 100:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 55:
        return "D"
    if score >= 40:
        return "E"
    return "F"


GRADES = ["A+", "A", "B", "C", "D", "E", "F"]


def analyze(headers: Headers, scheme: str = "https", meta: dict | None = None) -> Report:
    """Run every check against a header map and return a scored report."""
    meta = meta or {}
    csp_values = all_values(headers, "content-security-policy")
    csp_directives = parse_csp("; ".join(csp_values)) if csp_values else {}

    findings: list[Finding] = []
    findings += check_hsts(headers, scheme)
    findings += check_hsts_preload(headers, scheme,
                                   meta.get("hsts_preload", "unchecked"))
    findings += check_security_txt(meta.get("security_txt", "unchecked"))
    findings += check_csp(headers)
    findings += check_reporting_endpoints_unused(headers, csp_directives)
    findings += check_nel_dangling_report_to(headers)
    findings += check_report_to_unused(headers, csp_directives)
    findings += check_csp_upgrade_insecure_requests(csp_directives, scheme)
    findings += check_x_content_type_options(headers)
    findings += check_x_frame_options(headers, csp_directives)
    findings += check_framing_conflict(headers, csp_directives)
    findings += check_expect_ct(headers)
    findings += check_hpkp(headers)
    findings += check_x_xss_protection(headers)
    findings += check_referrer_policy(headers)
    findings += check_permissions_policy(headers)
    findings += check_cross_origin_policies(headers)
    findings += check_cors(headers)
    findings += check_disclosure(headers)
    findings += check_cookies(headers)
    findings += check_cookie_expiry(headers)
    findings += check_cookie_partitioned(headers, scheme)
    findings += check_cache_control_cookies(headers)
    findings += check_vary_star(headers)
    findings += check_cookie_prefixes(headers)
    findings += check_cookie_prefix_adoption(headers, scheme)
    findings += check_conflicting_duplicates(headers)
    findings += check_redirect_chain(meta.get("redirect_chain", []))
    findings += check_tls(meta.get("tls", "unchecked"))
    sri_html = meta.get("sri_html")  # page body, only when --sri was requested
    findings += check_sri(sri_html)
    findings += check_mixed_content(sri_html, scheme)
    findings += check_sri_crossorigin(sri_html)
    findings += check_meta_http_equiv(sri_html)
    sri_seen = meta.get("sri_seen", 0)  # set by the --sri fetch path

    score = max(0, min(100, 100 + sum(f.score_delta for f in findings)))

    tls_info = meta.get("tls")
    return Report(
        url=meta.get("url", ""),
        final_url=meta.get("final_url", ""),
        status_code=meta.get("status_code", 0),
        redirects=meta.get("redirects", 0),
        elapsed_ms=meta.get("elapsed_ms", 0),
        # Stamp the audit run's time unless the caller pinned one (tests,
        # replays); saved baselines pre-dating the field load as "".
        generated_at=meta.get("generated_at") or _utc_now_iso(),
        scheme=scheme,
        score=score,
        grade=grade_for(score),
        findings=findings,
        headers_seen=len(headers),
        cookies_seen=len(all_values(headers, "set-cookie")),
        sri_seen=sri_seen,
        redirect_chain=list(meta.get("redirect_chain", [])),
        tls_info=tls_info if isinstance(tls_info, TLSInfo) else None,
    )
