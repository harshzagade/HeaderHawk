"""Tests for the CORS wildcard + credentials conflict (MED, -5).

``Access-Control-Allow-Origin: *`` with ``Access-Control-Allow-Credentials:
true`` is ignored by browsers: a wildcard origin can never carry
credentials, so credentialed cross-origin requests are rejected.
"""

from headerhawk.checks import analyze


def h(**kwargs):
    """Build a header map: NAME='value' -> {'name': ['value']}."""
    return {k.lower().replace("_", "-"): [v] for k, v in kwargs.items()}


def _cors_findings(report):
    return [f for f in report.findings if f.check == "CORS"]


def test_wildcard_plus_credentials_is_med():
    headers = h(access_control_allow_origin="*",
                access_control_allow_credentials="true")
    report = analyze(headers, scheme="https")
    findings = _cors_findings(report)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "MED"
    assert finding.score_delta == -5
    assert finding.status == "weak"
    assert finding.header == "Access-Control-Allow-Origin"
    assert "wildcard" in finding.summary.lower()
    assert "credentials" in finding.summary.lower()
    assert "never *" in finding.fix


def test_credentials_value_is_case_insensitive_and_trimmed():
    headers = h(access_control_allow_origin=" * ",
                access_control_allow_credentials=" True ")
    report = analyze(headers, scheme="https")
    assert len(_cors_findings(report)) == 1


def test_wildcard_without_credentials_is_silent():
    headers = h(access_control_allow_origin="*")
    report = analyze(headers, scheme="https")
    assert _cors_findings(report) == []


def test_wildcard_with_credentials_false_is_silent():
    headers = h(access_control_allow_origin="*",
                access_control_allow_credentials="false")
    report = analyze(headers, scheme="https")
    assert _cors_findings(report) == []


def test_specific_origin_with_credentials_is_silent():
    headers = h(access_control_allow_origin="https://app.example.com",
                access_control_allow_credentials="true")
    report = analyze(headers, scheme="https")
    assert _cors_findings(report) == []


def test_credentials_without_origin_is_silent():
    headers = h(access_control_allow_credentials="true")
    report = analyze(headers, scheme="https")
    assert _cors_findings(report) == []


def test_duplicate_origin_headers_one_wildcard_flagged_once():
    headers = h(access_control_allow_credentials="true")
    headers["access-control-allow-origin"] = [
        "https://app.example.com", "*"]
    report = analyze(headers, scheme="https")
    assert len(_cors_findings(report)) == 1


def test_conflict_costs_five_points():
    # A fully secure header set drops from 100 to 95 with the conflict.
    headers = h(
        strict_transport_security="max-age=63072000; includeSubDomains; preload",
        content_security_policy=("default-src 'self'; script-src 'self'; "
                                 "object-src 'none'; base-uri 'self'; frame-ancestors 'self'"),
        x_content_type_options="nosniff",
        x_frame_options="SAMEORIGIN",
        referrer_policy="strict-origin-when-cross-origin",
        permissions_policy="camera=(), microphone=(), geolocation=()",
        cross_origin_opener_policy="same-origin",
        cross_origin_embedder_policy="require-corp",
        cross_origin_resource_policy="same-site",
        content_type="text/html",
        access_control_allow_origin="*",
        access_control_allow_credentials="true",
    )
    report = analyze(headers, scheme="https")
    assert report.score == 95
    assert report.grade == "A"
    assert len(_cors_findings(report)) == 1
