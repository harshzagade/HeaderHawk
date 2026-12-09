"""Tests for the X-XSS-Protection value audit."""

from headerhawk.checks import analyze


def h(**kwargs):
    """Build a header map: NAME='value' -> {'name': ['value']}."""
    return {k.lower().replace("_", "-"): [v] for k, v in kwargs.items()}


def _xss_findings(headers):
    report = analyze(headers)
    return [f for f in report.findings if f.check == "X-XSS-Protection"]


def test_x_xss_protection_absent_is_silent():
    assert _xss_findings({}) == []


def test_x_xss_protection_zero_is_info():
    findings = _xss_findings(h(x_xss_protection="0"))
    assert len(findings) == 1
    assert findings[0].severity == "INFO"
    assert findings[0].status == "info"
    assert findings[0].score_delta == 0
    assert "disabled" in findings[0].summary.lower()
    assert "1; mode=block" in findings[0].fix


def test_x_xss_protection_one_mode_block_is_ok_pass():
    findings = _xss_findings(h(x_xss_protection="1; mode=block"))
    assert len(findings) == 1
    assert findings[0].severity == "OK"
    assert findings[0].status == "pass"
    assert findings[0].score_delta == 0


def test_x_xss_protection_one_alone_is_low_weak():
    findings = _xss_findings(h(x_xss_protection="1"))
    assert len(findings) == 1
    assert findings[0].severity == "LOW"
    assert findings[0].status == "weak"
    assert findings[0].score_delta == -2
    assert "mode=block" in findings[0].fix


def test_x_xss_protection_two_is_low_weak():
    findings = _xss_findings(h(x_xss_protection="2"))
    assert len(findings) == 1
    assert findings[0].severity == "LOW"
    assert findings[0].status == "weak"
    assert findings[0].score_delta == -2


def test_x_xss_protection_garbage_is_low_weak():
    findings = _xss_findings(h(x_xss_protection="banana"))
    assert len(findings) == 1
    assert findings[0].severity == "LOW"
    assert findings[0].status == "weak"
    assert findings[0].score_delta == -2


def test_x_xss_protection_case_and_whitespace_tolerance():
    findings = _xss_findings(h(x_xss_protection="  1; MODE=BLOCK  "))
    assert len(findings) == 1
    assert findings[0].severity == "OK"
    assert findings[0].status == "pass"
    assert findings[0].score_delta == 0


def test_x_xss_protection_report_without_mode_block_is_low_weak():
    findings = _xss_findings(
        h(x_xss_protection="1; report=https://example.com/xss")
    )
    assert len(findings) == 1
    assert findings[0].severity == "LOW"
    assert findings[0].status == "weak"
    assert findings[0].score_delta == -2


def test_x_xss_protection_mode_block_with_report_is_ok_pass():
    findings = _xss_findings(
        h(x_xss_protection="1; mode=block; report=https://example.com/xss")
    )
    assert len(findings) == 1
    assert findings[0].severity == "OK"
    assert findings[0].status == "pass"
    assert findings[0].score_delta == 0


def test_x_xss_protection_score_integration_stays_100_a_plus():
    # A fully secure header set stays A+ / 100 with a sane value: the OK
    # pass costs nothing.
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
        x_xss_protection="1; mode=block",
    )
    report = analyze(headers)
    assert report.score == 100
    assert report.grade == "A+"
    assert len(_xss_findings(headers)) == 1
