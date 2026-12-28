import ssl
from datetime import UTC, datetime

import pytest

from app.checks import website
from app.checks.website import check_certificate, check_headers, check_website
from app.models import Status
from app.network import BlockedAddress, ConnectionFailed, NoConnection, WebResponse

GOOD = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer, strict-origin-when-cross-origin",
}
CERTIFICATE = {"notAfter": "Mar 10 12:00:00 2099 GMT"}


def page(url="https://example.com/", status=200, headers=GOOD):
    return WebResponse(url, status, headers, CERTIFICATE, "TLSv1.3")


def by_key(findings):
    return {f.key: f for f in findings}


@pytest.fixture
def site(dns, monkeypatch):
    """Decides what the website answers over HTTPS and HTTP."""
    dns["example.com", "A"] = ["8.8.8.8"]
    answers = {"https": [page()], "http": [page("http://example.com/", 301), page()]}

    def follow(url):
        answer = answers[url.split(":")[0]]
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(website, "follow", follow)
    return answers


def test_a_good_site_gets_every_point(site):
    findings = check_website("example.com")
    assert {f.status for f in findings} == {Status.PASS}
    assert sum(f.points for f in findings) == sum(f.max_points for f in findings) == 55


def test_no_headers_at_all():
    findings = check_headers({})
    assert {f.status for f in findings} == {Status.WARN}
    assert sum(f.points for f in findings) == 0
    assert all(f.fix for f in findings)


@pytest.mark.parametrize(("value", "status", "points"), [
    ("max-age=31536000", Status.PASS, 6), ('max-age="31536000"', Status.PASS, 6), ("max-age=300", Status.WARN, 3),
    ("max-age=0", Status.WARN, 0), ("nonsense", Status.WARN, 0),
])
def test_hsts(value, status, points):
    finding = by_key(check_headers({"strict-transport-security": value}))["hsts"]
    assert (finding.status, finding.points) == (status, points)


@pytest.mark.parametrize("headers", [
    {"x-frame-options": "SAMEORIGIN"}, {"content-security-policy": "frame-ancestors 'self'"},
])
def test_two_ways_to_block_framing(headers):
    assert by_key(check_headers(headers))["framing"].status is Status.PASS


def test_policy_that_is_only_tested_gets_part_of_the_points():
    finding = by_key(check_headers({"content-security-policy-report-only": "default-src 'self'"}))["csp"]
    assert (finding.status, finding.points) == (Status.WARN, 2)
    assert "testing" in finding.detail


def test_unsafe_referrer_policy():
    assert by_key(check_headers({"referrer-policy": "unsafe-url"}))["referrer"].status is Status.WARN


@pytest.mark.parametrize(("day", "status"), [(1, Status.PASS), (8, Status.WARN)])
def test_certificate_that_expires_soon(day, status):
    finding = check_certificate(page(), now=datetime(2099, 3, day, tzinfo=UTC))
    assert finding.status is status
    assert "10 March 2099" in finding.detail


def test_invalid_certificate(site):
    error = ssl.SSLCertVerificationError("bad")
    error.verify_code = 10
    site["https"] = error
    findings = by_key(check_website("example.com"))
    assert findings["certificate"].status is Status.FAIL
    assert "expired" in findings["certificate"].detail
    assert findings["csp"].status is Status.UNKNOWN


def test_site_without_https(site):
    site["https"] = ConnectionFailed("refused")
    site["http"] = [page("http://example.com/")]
    findings = by_key(check_website("example.com"))
    assert findings["certificate"].status is Status.FAIL
    assert findings["redirect"].status is Status.FAIL


@pytest.mark.parametrize(("error", "text"), [
    (NoConnection("timed out"), "did not accept a connection"), (ConnectionFailed("text from the server"), "no usable answer"),
])
def test_a_site_that_does_not_answer_is_not_blamed(site, error, text):
    site["https"] = site["http"] = error
    findings = check_website("example.com")
    assert {f.status for f in findings} == {Status.UNKNOWN}
    assert text in findings[0].detail and "text from the server" not in findings[0].detail


def test_a_server_that_misses_one_request_gets_a_second_try(site, monkeypatch):
    answers, normal_follow = [NoConnection("timed out")], website.follow

    def follow(url):
        if url.startswith("https") and answers:
            raise answers.pop()
        return normal_follow(url)

    monkeypatch.setattr(website, "follow", follow)
    assert {f.status for f in check_website("example.com")} == {Status.PASS}


@pytest.mark.parametrize("last", [page(status=403), page("http://example.com/")])
def test_headers_of_an_error_page_or_unsafe_page_do_not_count(site, last):
    site["https"] = [page(status=302), last]
    findings = by_key(check_website("example.com"))
    assert findings["certificate"].status is Status.PASS
    assert findings["hsts"].status is Status.UNKNOWN


def test_private_address_and_missing_site_are_unknown(site, dns, monkeypatch):
    dns["router.example", "A"] = ["192.168.1.1"]
    dns["mail.example", "TXT"] = ["x"]
    for domain in ("router.example", "mail.example"):
        assert {f.status for f in check_website(domain)} == {Status.UNKNOWN}
    site["https"] = BlockedAddress("x")
    assert {f.status for f in check_website("example.com")} == {Status.UNKNOWN}


def test_uses_www_when_the_main_name_has_no_site(site, dns):
    dns["only.example", "TXT"] = ["x"]
    dns["www.only.example", "A"] = ["8.8.8.8"]
    assert by_key(check_website("only.example"))["certificate"].status is Status.PASS
