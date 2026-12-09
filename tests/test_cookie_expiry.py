"""Tests for the Set-Cookie far-future expiry note (session-ish only)."""

import datetime

from headerhawk.checks import analyze


def h(**kwargs):
    """Build a header map: NAME='value' -> {'name': ['value']}."""
    return {k.lower().replace("_", "-"): [v] for k, v in kwargs.items()}


def _future_expires(days: int = 400) -> str:
    """An Expires date `days` in the future, in cookie-date form.

    Computed at run time so the tests stay correct as the calendar moves —
    a hard-coded 2031 date would silently stop flagging once it passes.
    """
    future = (datetime.datetime.now(datetime.timezone.utc)
              + datetime.timedelta(days=days))
    return future.strftime("%a, %d %b %Y %H:%M:%S GMT")


def _expiry_findings(headers):
    report = analyze(headers)
    return [f for f in report.findings if f.check == "Cookie expiry"]


def test_session_cookie_far_future_max_age_is_low():
    findings = _expiry_findings(
        h(set_cookie="sessionid=abc; Max-Age=63072000")
    )
    assert len(findings) == 1
    assert findings[0].severity == "LOW"
    assert findings[0].status == "weak"
    assert findings[0].score_delta == -2
    assert "sessionid" in findings[0].summary


def test_session_cookie_far_future_expires_is_low():
    findings = _expiry_findings(
        h(set_cookie=f"sessionid=abc; Expires={_future_expires()}")
    )
    assert len(findings) == 1
    assert findings[0].severity == "LOW"
    assert findings[0].status == "weak"
    assert findings[0].score_delta == -2
    assert "sessionid" in findings[0].summary


def test_session_cookie_dash_date_expires_is_low():
    # RFC 6265 dash form (01-Jan-2031 shape) must parse too, not stay silent.
    future = (datetime.datetime.now(datetime.timezone.utc)
              + datetime.timedelta(days=400))
    dash_date = future.strftime("%d-%b-%Y %H:%M:%S GMT")
    findings = _expiry_findings(
        h(set_cookie=f"sessionid=abc; Expires={dash_date}")
    )
    assert len(findings) == 1
    assert findings[0].severity == "LOW"
    assert findings[0].score_delta == -2


def test_non_session_cookie_far_future_max_age_is_silent():
    assert _expiry_findings(h(set_cookie="theme=dark; Max-Age=63072000")) == []


def test_session_cookie_30_day_max_age_is_silent():
    assert _expiry_findings(h(set_cookie="sessionid=abc; Max-Age=2592000")) == []


def test_session_cookie_unparseable_expires_is_silent():
    assert _expiry_findings(
        h(set_cookie="sessionid=abc; Expires=not-a-date")
    ) == []


def test_max_age_wins_over_far_future_expires():
    assert _expiry_findings(
        h(
            set_cookie=(
                "sessionid=abc; Max-Age=2592000; "
                f"Expires={_future_expires()}"
            )
        )
    ) == []


def test_session_cookie_exact_365_days_max_age_is_silent():
    assert _expiry_findings(
        h(set_cookie="sessionid=abc; Max-Age=31536000")
    ) == []


def test_session_cookie_non_integer_max_age_is_silent():
    assert _expiry_findings(h(set_cookie="sessionid=abc; Max-Age=abc")) == []


def test_cookie_expiry_score_integration_costs_two_points():
    # The cookie carries all three flags so check_cookies passes it cleanly
    # and only the expiry LOW (-2) applies: 100 -> 98 (grade A).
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
        set_cookie="sessionid=abc; Secure; HttpOnly; SameSite=Lax; Max-Age=63072000",
    )
    report = analyze(headers)
    assert report.score == 98
    assert report.grade == "A"
    assert len(_expiry_findings(headers)) == 1
