"""Unit tests for the legacy Report-To present-but-unused note.

A Report-To header defines endpoint groups that only receive reports
when a CSP report-to directive or a NEL header's report_to names them.
An unreferenced group is dead config, so it gets an INFO note (no
penalty); fully-referenced groups earn an OK pass; no header stays
silent. This is the mirror of the Reporting-Endpoints check, for the
legacy header.
"""

from headerhawk.checks import analyze, check_report_to_unused


def h(**kwargs):
    """Build a header map: NAME='value' -> {'name': ['value']}."""
    return {k.lower().replace("_", "-"): [v] for k, v in kwargs.items()}


def _rt_findings(headers, csp=None):
    return [f for f in check_report_to_unused(headers, csp or {})
            if f.check == "Report-To"]


def _report_to(group, **extra):
    extra.setdefault("max_age", 86400)
    extra.setdefault("endpoints", [{"url": "https://example.com/reports"}])
    import json
    return json.dumps({"group": group, **extra})


def test_no_report_to_header_is_silent():
    assert check_report_to_unused({}, {}) == []
    assert _rt_findings(h(content_security_policy="default-src 'self'")) == []


def test_group_referenced_by_csp_report_to_is_pass():
    headers = h(report_to=_report_to("csp-endpoint"))
    (f,) = _rt_findings(headers, {"report-to": ["csp-endpoint"]})
    assert f.status == "pass" and f.severity == "OK" and f.score_delta == 0


def test_group_referenced_by_nel_is_pass():
    headers = h(
        report_to=_report_to("nel-endpoint"),
        nel='{"report_to": "nel-endpoint", "max_age": 86400}',
    )
    (f,) = _rt_findings(headers, {})
    assert f.status == "pass" and f.severity == "OK" and f.score_delta == 0


def test_unreferenced_group_is_info_naming_the_group():
    headers = h(report_to=_report_to("csp-endpoint"))
    (f,) = _rt_findings(headers, {})
    assert f.status == "info" and f.severity == "INFO" and f.score_delta == 0
    assert "csp-endpoint" in f.summary
    assert f.fix  # a fix suggestion is always present


def test_two_groups_one_used_one_unused_names_only_the_unused():
    import json
    headers = h(report_to=json.dumps([
        {"group": "csp-endpoint", "max_age": 86400,
         "endpoints": [{"url": "https://example.com/csp"}]},
        {"group": "nel-endpoint", "max_age": 86400,
         "endpoints": [{"url": "https://example.com/nel"}]},
    ]))
    (f,) = _rt_findings(headers, {"report-to": ["csp-endpoint"]})
    assert f.severity == "INFO" and f.score_delta == 0
    assert "nel-endpoint" in f.summary
    assert "csp-endpoint" not in f.summary


def test_malformed_report_to_json_is_silent_not_an_error():
    headers = h(report_to="{not json")
    assert check_report_to_unused(headers, {}) == []


def test_report_to_without_group_is_silent():
    headers = h(report_to='{"max_age": 86400, "endpoints": []}')
    assert check_report_to_unused(headers, {}) == []


def test_reporting_endpoints_alone_is_not_a_reference():
    # A Reporting-Endpoints header defines its own (modern) groups; it
    # does not consume legacy Report-To groups, so the group stays unused.
    headers = h(
        report_to=_report_to("csp-endpoint"),
        reporting_endpoints='csp-endpoint="https://example.com/csp"',
    )
    (f,) = _rt_findings(headers, {})
    assert f.severity == "INFO" and "csp-endpoint" in f.summary


def test_malformed_nel_json_is_no_reference_not_an_error():
    headers = h(report_to=_report_to("nel-endpoint"), nel="{not json")
    (f,) = _rt_findings(headers, {})
    assert f.severity == "INFO" and "nel-endpoint" in f.summary


def test_nel_without_report_to_is_no_reference():
    headers = h(
        report_to=_report_to("nel-endpoint"),
        nel='{"max_age": 86400}',
    )
    (f,) = _rt_findings(headers, {})
    assert f.severity == "INFO" and "nel-endpoint" in f.summary


def test_group_matching_is_case_insensitive():
    headers = h(report_to=_report_to("CSP-Endpoint"))
    (f,) = _rt_findings(headers, {"report-to": ["csp-endpoint"]})
    assert f.severity == "OK"


def test_unused_group_costs_no_points_through_analyze():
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
        report_to=_report_to("csp-endpoint"),
    )
    report = analyze(headers, scheme="https")
    assert report.score == 100
    assert report.grade == "A+"
    rt_f = [f for f in report.findings if f.check == "Report-To"]
    assert len(rt_f) == 1 and rt_f[0].severity == "INFO"
