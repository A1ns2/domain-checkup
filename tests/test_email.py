import pytest

from app.checks.email import check_dkim, check_dmarc, check_email, check_spf
from app.models import Status
from app.network import LookupFailed

D = "example.com"


@pytest.mark.parametrize(("records", "status", "points"), [
    ([], Status.FAIL, 0),
    (["google-site-verification=x"], Status.FAIL, 0),
    (["v=spf10 -all"], Status.FAIL, 0),
    (["v=spf1 -all"], Status.PASS, 20),
    (["V=SPF1 mx ~all"], Status.PASS, 20),
    (["v=spf1 mx ?all"], Status.WARN, 10),
    (["v=spf1 mx"], Status.WARN, 10),
    (["v=spf1 +all"], Status.FAIL, 0),
    (["v=spf1 all"], Status.FAIL, 0),
    (["v=spf1 -all", "v=spf1 ~all"], Status.FAIL, 0),
])
def test_spf(dns, records, status, points):
    dns[D, "TXT"] = records
    finding = check_spf(D)
    assert (finding.status, finding.points) == (status, points)
    assert bool(finding.fix) == (status is not Status.PASS)


def test_spf_follows_a_redirect(dns):
    dns[D, "TXT"] = ["v=spf1 redirect=mail.example"]
    dns["mail.example", "TXT"] = ["v=spf1 ip4:8.8.8.8 -all"]
    assert check_spf(D).status is Status.PASS


def test_spf_does_not_use_the_all_of_an_include(dns):
    dns[D, "TXT"] = ["v=spf1 include:mail.example"]
    dns["mail.example", "TXT"] = ["v=spf1 -all"]
    assert check_spf(D).status is Status.WARN


@pytest.mark.parametrize(("number", "status"), [(10, Status.PASS), (11, Status.FAIL)])
def test_spf_lookup_limit(dns, number, status):
    dns[D, "TXT"] = ["v=spf1 " + " ".join(f"a:host{i}.example" for i in range(number)) + " -all"]
    assert check_spf(D).status is status


def test_spf_counts_lookups_inside_includes(dns):
    dns[D, "TXT"] = ["v=spf1 include:one.example include:two.example -all"]
    for name in ("one.example", "two.example"):
        dns[name, "TXT"] = ["v=spf1 " + "mx " * 5 + "-all"]
    assert check_spf(D).status is Status.FAIL


def test_spf_loop_ends(dns):
    dns[D, "TXT"] = ["v=spf1 include:loop.example -all"]
    dns["loop.example", "TXT"] = ["v=spf1 include:example.com include:loop.example -all"]
    assert check_spf(D).status is Status.PASS


@pytest.mark.parametrize(("record", "status", "points"), [
    ("v=DMARC1; p=reject; rua=mailto:a@example.com", Status.PASS, 25),
    ("v=DMARC1;p=quarantine", Status.PASS, 25),
    ("v=DMARC1; p=reject; pct=20", Status.WARN, 15),
    ("v=DMARC1; p=reject; t=y", Status.WARN, 15),
    ("v=DMARC1; p=none", Status.WARN, 10),
    ("v=DMARC1; p=banana", Status.FAIL, 0),
    ("v=DMARC1", Status.FAIL, 0),
    ("something else", Status.FAIL, 0),
])
def test_dmarc(dns, record, status, points):
    dns[f"_dmarc.{D}", "TXT"] = [record]
    finding = check_dmarc(D)
    assert (finding.status, finding.points) == (status, points)


def test_dmarc_missing_and_double(dns):
    assert check_dmarc(D).status is Status.FAIL
    dns[f"_dmarc.{D}", "TXT"] = ["v=DMARC1; p=none", "v=DMARC1; p=reject"]
    assert check_dmarc(D).status is Status.FAIL


def test_dmarc_uses_the_subdomain_policy_of_the_parent(dns):
    dns[f"_dmarc.{D}", "TXT"] = ["v=DMARC1; p=reject; sp=none"]
    assert check_dmarc(D).status is Status.PASS
    assert check_dmarc(f"shop.{D}").status is Status.WARN


def test_dkim(dns):
    assert check_dkim(D).status is Status.UNKNOWN
    dns[f"google._domainkey.{D}", "TXT"] = ["v=DKIM1; p="]  # a key that was withdrawn
    dns[f"selector1._domainkey.{D}", "TXT"] = ["v=DMARC1; p=reject"]  # a wildcard record
    assert check_dkim(D).status is Status.UNKNOWN
    dns[f"s1._domainkey.{D}", "TXT"] = ["v=DKIM1; k=rsa; p=" + "A" * 200]
    assert check_dkim(D).status is Status.PASS


def test_a_failed_lookup_is_unknown_and_not_a_bad_mark(dns):
    dns[D, "TXT"] = LookupFailed("timeout")
    dns[f"_dmarc.{D}", "TXT"] = LookupFailed("timeout")
    assert {f.status for f in check_email(D)} == {Status.UNKNOWN}
