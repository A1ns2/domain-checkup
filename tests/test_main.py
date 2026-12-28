import pytest
from fastapi.testclient import TestClient

from app import main
from app.explain import ExplanationUnavailable
from app.limits import RateLimiter, ReportCache
from app.models import Finding, Status
from app.network import DomainNotFound, LookupFailed
from app.report import build_report


@pytest.fixture
def client(monkeypatch):
    calls = []

    def check(domain):
        calls.append(domain)
        if domain == "missing.example":
            raise DomainNotFound(domain)
        if domain == "broken.example":
            raise LookupFailed(domain)
        return build_report(domain, [
            Finding("a", "E-mail", "Check A", Status.PASS, "Fine", "", 50, 50),
            Finding("b", "Connection", "Check B", Status.FAIL, "<b>detail</b>", "Do this", 0, 50),
        ])

    monkeypatch.setattr(main, "check_domain", check)
    monkeypatch.setattr(main, "reports", ReportCache())
    monkeypatch.setattr(main, "check_limit", RateLimiter(limit=3))
    monkeypatch.setattr(main, "explain_limit", RateLimiter(limit=2))
    test_client = TestClient(main.app, base_url="http://localhost")
    test_client.calls = calls
    return test_client


def test_home_has_security_headers(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "default-src 'none'" in response.headers["content-security-policy"]
    assert response.headers["x-content-type-options"] == "nosniff"


def test_report_shows_score_and_escapes_text(client):
    page = client.get("/report", params={"domain": "https://www.Example.com/x"}).text
    assert "example.com" in page and ">50 <" in page.replace("\n", "")
    assert "&lt;b&gt;detail" in page and "<b>detail" not in page


def test_second_visit_uses_the_saved_report(client):
    for _ in range(5):
        assert client.get("/report", params={"domain": "example.com"}).status_code == 200
    assert client.calls == ["example.com"]


@pytest.mark.parametrize(("domain", "status", "text"), [
    ("nonsense", 400, "Add the ending"), ("192.168.1.1", 400, "instead of an IP address"),
    ("missing.example", 404, "does not exist"), ("broken.example", 502, "failed"),
])
def test_problems_are_explained(client, domain, status, text):
    response = client.get("/report", params={"domain": domain})
    assert response.status_code == status
    assert text in response.text


def test_typed_text_is_escaped(client):
    assert "<script>alert" not in client.get("/report", params={"domain": '"><script>alert(1)</script>'}).text


def test_too_many_checks(client):
    codes = [client.get("/report", params={"domain": f"site{i}.example"}).status_code for i in range(4)]
    assert codes == [200, 200, 200, 429]


def test_unknown_host_name_is_refused(client):
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 400


def test_explanation(client, monkeypatch):
    monkeypatch.setattr(main, "explain", lambda report: "All good.")
    assert client.post("/explanation", params={"domain": "example.com"}).status_code == 404
    client.get("/report", params={"domain": "example.com"})
    assert client.post("/explanation", params={"domain": "example.com"}).json() == {"summary": "All good.", "by_ai": True}

    def unavailable(report):
        raise ExplanationUnavailable

    monkeypatch.setattr(main, "explain", unavailable)
    assert client.post("/explanation", params={"domain": "example.com"}).status_code == 503
    assert client.post("/explanation", params={"domain": "example.com"}).status_code == 429


def test_no_model_is_needed_when_nothing_is_wrong(client, monkeypatch):
    monkeypatch.setattr(main, "explain", None)
    main.reports.put(build_report("good.example", [Finding("a", "E-mail", "A", Status.PASS, "Fine", "", 50, 50)]))
    answer = client.post("/explanation", params={"domain": "good.example"}).json()
    assert "no problems" in answer["summary"] and answer["by_ai"] is False


def test_cache_forgets_old_and_extra_reports():
    now = [0.0]
    cache = ReportCache(seconds=10, size=2, clock=lambda: now[0])
    for name in ("a.example", "b.example", "c.example"):
        cache.put(build_report(name, []))
    assert cache.get("a.example") is None and cache.get("c.example")
    now[0] = 11
    assert cache.get("c.example") is None


def test_rate_limit_resets():
    now = [0.0]
    limiter = RateLimiter(limit=1, seconds=60, clock=lambda: now[0])
    assert limiter.allow("a") and not limiter.allow("a") and limiter.allow("b")
    now[0] = 60
    assert limiter.allow("a")
