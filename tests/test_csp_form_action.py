"""Tests for the CSP ``form-action`` missing-directive INFO hardening note.

An enforcing CSP that omits ``form-action`` lets forms submit to any origin,
which can exfiltrate credentials or tokens to an attacker's server. The check
fires as an INFO note (no score penalty), mirroring the neighbouring
object-src / base-uri missing-directive notes except in severity and score.
"""

from headerhawk.checks import analyze


def _form_action_findings(headers, scheme="https"):
    report = analyze(headers, scheme=scheme)
    return [f for f in report.findings if "form-action" in f.summary]


def test_missing_form_action_gives_one_info_zero_score():
    """A complete policy that omits form-action produces exactly one INFO/0 finding."""
    findings = _form_action_findings({
        "content-security-policy": [
            "default-src 'self'; object-src 'none'; base-uri 'self'"],
    })
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == "INFO"
    assert f.score_delta == 0
    assert f.check == "Content-Security-Policy"
    assert "form-action" in f.summary
    assert "form-action 'self'" in f.fix


def test_form_action_self_present_is_silent():
    """form-action 'self' in the policy produces no form-action finding."""
    findings = _form_action_findings({
        "content-security-policy": [
            "default-src 'self'; form-action 'self'; "
            "object-src 'none'; base-uri 'self'"],
    })
    assert findings == []


def test_missing_form_action_and_object_src_carries_both():
    """A policy missing both form-action and object-src carries both findings."""
    report = analyze({
        "content-security-policy": ["default-src 'self'; base-uri 'self'"],
    })
    form_action_findings = [f for f in report.findings
                            if "form-action" in f.summary]
    object_src_findings = [f for f in report.findings
                           if "object-src" in f.summary]
    assert len(form_action_findings) == 1
    assert form_action_findings[0].severity == "INFO"
    assert form_action_findings[0].score_delta == 0
    assert len(object_src_findings) == 1
    assert object_src_findings[0].severity == "LOW"
    assert object_src_findings[0].score_delta == -2


def test_no_csp_produces_no_form_action_finding():
    """With no CSP at all, only the HIGH missing-policy finding fires."""
    report = analyze({"server": ["nginx"]})
    form_action_findings = [f for f in report.findings
                            if "form-action" in f.summary]
    high_findings = [f for f in report.findings if f.severity == "HIGH"]
    assert form_action_findings == []
    assert len(high_findings) >= 1
    assert any("No Content-Security-Policy" in f.summary for f in high_findings)


def test_form_action_uppercase_directive_is_silent():
    """Directive names are case-insensitive: FORM-ACTION 'self' counts."""
    findings = _form_action_findings({
        "content-security-policy": [
            "default-src 'self'; FORM-ACTION 'self'; "
            "object-src 'none'; base-uri 'self'"],
    })
    assert findings == []


def test_report_uri_containing_form_action_string_still_flagged():
    """A 'form-action' substring inside report-uri is not a directive."""
    findings = _form_action_findings({
        "content-security-policy": [
            "default-src 'self'; object-src 'none'; base-uri 'self'; "
            "report-uri https://example.com/form-action"],
    })
    assert len(findings) == 1
    assert findings[0].severity == "INFO"


def test_score_identical_with_and_without_form_action():
    """The form-action note costs zero points: score is the same either way."""
    policy_without = "default-src 'self'; object-src 'none'; base-uri 'self'"
    policy_with = policy_without + "; form-action 'self'"
    score_without = analyze({
        "content-security-policy": [policy_without],
    }).score
    score_with = analyze({
        "content-security-policy": [policy_with],
    }).score
    assert score_without == score_with
