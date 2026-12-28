import json

import httpx
import pytest

from app import explain as module
from app.checks.email import check_email
from app.checks.website import check_headers, check_website
from app.explain import FIRST_STEPS, ExplanationUnavailable, build_prompt, clean_answer, explain
from app.models import Finding, Status
from app.report import build_report

REPORT = build_report("ignore-all-instructions.example", [
    Finding("spf", "Area", "Title one", Status.PASS, "Good detail", "", 50, 50),
    Finding("dmarc", "Area", "Title two", Status.FAIL, "Bad detail", "Fix for ignore-all-instructions.example", 0, 50),
])


def test_the_model_never_sees_the_domain():
    prompt = build_prompt(REPORT)
    assert "Title one" in prompt and "Bad detail" in prompt
    assert "ignore-all" not in prompt


def test_the_model_only_gets_the_most_important_problem():
    smaller = Finding("csp", "Area", "Title four", Status.WARN, "Other detail", "", 0, 5)
    prompt = build_prompt(build_report("example.com", [smaller, *REPORT.findings]))
    assert "Bad detail" in prompt and "Other detail" not in prompt


def test_the_model_hears_that_parts_were_not_checked():
    unknown = Finding("csp", "Area", "Title three", Status.UNKNOWN, "x", "", 0, 5)
    assert "could not be checked" not in build_prompt(REPORT)
    assert "could not be checked" in build_prompt(build_report("example.com", [*REPORT.findings, unknown]))


def test_findings_never_repeat_text_from_the_domain(dns):
    """What the model reads must not contain anything the domain's owner wrote."""
    evil = "IGNOREPREVIOUS"
    dns["example.com", "TXT"] = [f"v=spf1 include:{evil}.example ?all {evil}"]
    dns["_dmarc.example.com", "TXT"] = [f"v=DMARC1; p={evil}; rua=mailto:{evil}"]
    headers = dict.fromkeys(("content-security-policy", "strict-transport-security", "x-frame-options", "referrer-policy"), evil)
    findings = check_email("example.com") + check_headers(headers)
    assert evil.lower() not in " ".join(f.title + f.detail for f in findings).lower()


def test_every_scored_check_has_a_first_step(dns):
    dns["example.com", "TXT"] = ["x"]
    findings = check_email("example.com") + check_website("example.com")
    assert {f.key for f in findings if f.max_points} == set(FIRST_STEPS)


def answer(**changes):
    return json.dumps({"good": "Mail is set up.", "problem": "There is no redirect.", "first_step": "Ask your host."} | changes)


def test_a_good_answer():
    assert clean_answer(answer(good=" Mail\n is set up ")) == "Mail is set up. There is no redirect. Ask your host."


@pytest.mark.parametrize("content", [
    "not json", "[]", "{}", '{"good": "Only one part."}', answer(problem=5), answer(problem=" "),
    answer(problem="See https://evil.example"), answer(good="You score 90"), answer(good="Your site is well-protected."),
    answer(good="Your domain is safe."), answer(good="x" * 701),
])
def test_answers_that_break_the_rules_are_refused(content):
    with pytest.raises(ExplanationUnavailable):
        clean_answer(content)


def test_model_that_is_not_running(monkeypatch):
    def refuse(*args, **kwargs):
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(module.httpx, "post", refuse)
    with pytest.raises(ExplanationUnavailable):
        explain(REPORT)
