"""Tests for the Permissions-Policy sensitive-feature allowlist audit.

A lone "*" is valid per the spec — it allows the feature for every origin
— so it is no longer a syntax error. For the sensitive features (camera,
microphone, geolocation, payment, usb, serial, hid, bluetooth) that breadth
is a real exposure: any third-party script on the page may use the device or
capability, so it is a MED finding. Other features allowed to "*" stay valid
and silent.
"""

from headerhawk.checks import analyze


def h(value):
    return {"permissions-policy": [value]}


def _pp_findings(headers):
    report = analyze(headers, scheme="https")
    return [f for f in report.findings if f.check == "Permissions-Policy"]


def test_camera_star_is_med():
    findings = _pp_findings(h("camera=(*)"))
    med = [f for f in findings if f.severity == "MED"]
    assert len(med) == 1
    assert med[0].score_delta == -5
    assert "camera" in med[0].summary
    assert "*" in med[0].summary
    assert "camera=(self)" in med[0].fix
    assert not [f for f in findings if f.severity == "LOW"]


def test_microphone_and_geolocation_star_each_flagged():
    findings = _pp_findings(h("microphone=(*), geolocation=(*)"))
    med = [f for f in findings if f.severity == "MED"]
    assert len(med) == 2
    assert {m.summary for m in med} == {
        "Permissions-Policy allows 'microphone' to every origin (*).",
        "Permissions-Policy allows 'geolocation' to every origin (*).",
    }
    assert all(m.score_delta == -5 for m in med)


def test_star_mixed_with_self_still_flagged():
    findings = _pp_findings(h("camera=(self *)"))
    med = [f for f in findings if f.severity == "MED"]
    assert len(med) == 1
    assert "camera" in med[0].summary


def test_self_only_is_clean():
    findings = _pp_findings(h("camera=(self), microphone=(self)"))
    assert len(findings) == 1
    assert findings[0].severity == "OK"


def test_empty_allowlist_is_clean():
    findings = _pp_findings(h("camera=(), microphone=(), geolocation=()"))
    assert len(findings) == 1
    assert findings[0].severity == "OK"


def test_specific_origin_is_clean():
    findings = _pp_findings(h('camera=("https://example.com")'))
    assert len(findings) == 1
    assert findings[0].severity == "OK"


def test_star_on_non_sensitive_feature_is_clean():
    findings = _pp_findings(h("fullscreen=(*), autoplay=(*)"))
    assert len(findings) == 1
    assert findings[0].severity == "OK"


def test_only_sensitive_feature_flagged_in_mixed_header():
    findings = _pp_findings(
        h("camera=(*), fullscreen=(*), geolocation=(self)"))
    med = [f for f in findings if f.severity == "MED"]
    assert len(med) == 1
    assert "camera" in med[0].summary


def test_score_drops_by_five_per_feature():
    report = analyze(h("camera=(*), microphone=(*)"), scheme="https")
    baseline = analyze(h("camera=(), microphone=()"), scheme="https")
    assert report.score == baseline.score - 10


# --- New feature tests ---

def test_payment_star_is_med():
    findings = _pp_findings(h("payment=(*)"))
    med = [f for f in findings if f.severity == "MED"]
    assert len(med) == 1
    assert med[0].score_delta == -5
    assert "payment" in med[0].summary
    assert "*" in med[0].summary
    assert "payment=(self)" in med[0].fix


def test_usb_star_is_med():
    findings = _pp_findings(h("usb=(*)"))
    med = [f for f in findings if f.severity == "MED"]
    assert len(med) == 1
    assert med[0].score_delta == -5
    assert "usb" in med[0].summary
    assert "*" in med[0].summary
    assert "usb=(self)" in med[0].fix


def test_serial_star_is_med():
    findings = _pp_findings(h("serial=(*)"))
    med = [f for f in findings if f.severity == "MED"]
    assert len(med) == 1
    assert med[0].score_delta == -5
    assert "serial" in med[0].summary
    assert "*" in med[0].summary
    assert "serial=(self)" in med[0].fix


def test_hid_star_is_med():
    findings = _pp_findings(h("hid=(*)"))
    med = [f for f in findings if f.severity == "MED"]
    assert len(med) == 1
    assert med[0].score_delta == -5
    assert "hid" in med[0].summary
    assert "*" in med[0].summary
    assert "hid=(self)" in med[0].fix


def test_bluetooth_star_is_med():
    findings = _pp_findings(h("bluetooth=(*)"))
    med = [f for f in findings if f.severity == "MED"]
    assert len(med) == 1
    assert med[0].score_delta == -5
    assert "bluetooth" in med[0].summary
    assert "*" in med[0].summary
    assert "bluetooth=(self)" in med[0].fix


def test_all_new_sensitive_features_star_each_flagged():
    """Several new + old sensitive features together each get their own MED finding."""
    value = "payment=(*), usb=(*), serial=(*), hid=(*), bluetooth=(*), camera=(*)"
    findings = _pp_findings(h(value))
    med = [f for f in findings if f.severity == "MED"]
    assert len(med) == 6
    names = {m.summary for m in med}
    for feature in ("payment", "usb", "serial", "hid", "bluetooth", "camera"):
        assert any(feature in s for s in names), f"Expected MED for {feature!r}"
    assert all(m.score_delta == -5 for m in med)


def test_new_sensitive_features_self_only_is_clean():
    value = "payment=(self), usb=(self), serial=(self), hid=(self), bluetooth=(self)"
    findings = _pp_findings(h(value))
    assert all(f.severity != "MED" for f in findings)


def test_new_sensitive_star_mixed_with_non_sensitive_star():
    """Non-sensitive feature with * stays silent; new sensitive ones are flagged."""
    findings = _pp_findings(h("usb=(*), fullscreen=(*)"))
    med = [f for f in findings if f.severity == "MED"]
    assert len(med) == 1
    assert "usb" in med[0].summary
