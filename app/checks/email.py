"""Can someone send e-mail that pretends to come from this domain?

SPF lists the servers that may send mail for the domain.
DKIM signs messages, so receivers can see that they were not changed.
DMARC tells receivers what to do with mail that fails those checks.
"""

import re
from concurrent.futures import ThreadPoolExecutor

from app.models import Finding, Status
from app.network import LookupFailed, txt_records

AREA = "E-mail"
SPF_POINTS = 20
DMARC_POINTS = 25
SPF_LOOKUP_LIMIT = 10  # set by the SPF standard, RFC 7208
# DKIM keys have a name that only the sender knows. These are common ones.
DKIM_SELECTORS = (
    "google", "selector1", "selector2", "k1", "k2", "k3", "s1", "s2",
    "default", "dkim", "mail", "smtp", "transip-a", "protonmail", "fm1", "zoho",
)


def _spf_records(domain: str) -> list[str]:
    return [r for r in txt_records(domain) if re.match(r"v=spf1( |$)", r, re.IGNORECASE)]


def _spf_walk(record: str, seen: set[str]) -> tuple[int, str | None]:
    """Counts the DNS lookups an SPF record needs and finds its final rule.

    The final rule is the sign before "all": "-", "~", "?" or "+".
    """
    lookups, final, redirect = 0, None, None
    for term in record.split()[1:]:
        term = term.lower()
        sign = term[0] if term[0] in "+-~?" else "+"
        name = term.lstrip("+-~?")
        if name == "all":
            final = sign
        elif name.startswith("include:"):
            lookups += 1 + _spf_nested(name.removeprefix("include:"), seen)[0]
        elif name.startswith("redirect="):
            redirect = name.removeprefix("redirect=")
        elif re.match(r"(a|mx|ptr)([:/]|$)|exists:", name):
            lookups += 1
        if lookups > SPF_LOOKUP_LIMIT:
            return lookups, final
    if redirect and final is None:
        nested_lookups, final = _spf_nested(redirect, seen)
        lookups += 1 + nested_lookups
    return lookups, final


def _spf_nested(domain: str, seen: set[str]) -> tuple[int, str | None]:
    # Skip loops, macros and very long chains
    if domain in seen or "%" in domain or len(seen) > SPF_LOOKUP_LIMIT:
        return 0, None
    seen.add(domain)
    records = _spf_records(domain)
    return _spf_walk(records[0], seen) if records else (0, None)


def check_spf(domain: str) -> Finding:
    def finding(status: Status, detail: str, fix: str = "", points: int = 0) -> Finding:
        return Finding("spf", AREA, "Approved mail servers (SPF)", status, detail, fix, points, SPF_POINTS)

    records = _spf_records(domain)
    if not records:
        return finding(
            Status.FAIL,
            "There is no SPF record, so receivers cannot tell which servers may send your mail.",
            "Ask your mail provider for their SPF record and add it as a TXT record in your DNS settings. "
            "If you never send mail from this domain, use: v=spf1 -all",
        )
    if len(records) > 1:
        return finding(
            Status.FAIL,
            f"There are {len(records)} SPF records. Only one is allowed, so receivers ignore them.",
            "Combine them into one TXT record that starts with v=spf1.",
        )

    lookups, final = _spf_walk(records[0], {domain})
    if lookups > SPF_LOOKUP_LIMIT:
        return finding(
            Status.FAIL,
            f"The SPF record needs more than {SPF_LOOKUP_LIMIT} DNS lookups. Receivers stop there and treat it as broken.",
            "Remove services you no longer use from the SPF record.",
        )
    if final == "+":
        return finding(
            Status.FAIL,
            "The SPF record ends in +all, which allows every server in the world to send your mail.",
            "Change +all to ~all, check that your own mail still arrives, and then use -all.",
        )
    if final in ("-", "~"):
        return finding(Status.PASS, "There is an SPF record, and it marks other servers as not approved.", points=SPF_POINTS)
    return finding(
        Status.WARN,
        "There is an SPF record, but it does not say what to do with servers that are not on the list.",
        "End the SPF record with ~all, check that your own mail still arrives, and then use -all.",
        SPF_POINTS // 2,
    )


def _tags(record: str) -> dict[str, str]:
    pairs = (part.split("=", 1) for part in record.split(";") if "=" in part)
    return {name.strip().lower(): value.strip().lower() for name, value in pairs}


def _find_dmarc(domain: str) -> tuple[list[str], bool]:
    """Looks on the domain and then on its parents. Returns the records and if they came from a parent."""
    labels = domain.split(".")
    for start in range(len(labels) - 1):
        name = ".".join(labels[start:])
        records = [r for r in txt_records(f"_dmarc.{name}") if re.match(r"v=DMARC1\s*(;|$)", r)]
        if records:
            return records, start > 0
    return [], False


def check_dmarc(domain: str) -> Finding:
    def finding(status: Status, detail: str, fix: str = "", points: int = 0) -> Finding:
        return Finding("dmarc", AREA, "Rule for fake mail (DMARC)", status, detail, fix, points, DMARC_POINTS)

    records, inherited = _find_dmarc(domain)
    if not records:
        return finding(
            Status.FAIL,
            "There is no DMARC record, so receivers decide for themselves what to do with fake mail in your name.",
            f"Add a TXT record named _dmarc.{domain} with v=DMARC1; p=none; rua=mailto: followed by your own address. "
            "Read the reports for a few weeks, then change p=none to p=quarantine and later to p=reject.",
        )
    if len(records) > 1:
        return finding(
            Status.FAIL,
            f"There are {len(records)} DMARC records. Only one is allowed, so receivers ignore them.",
            "Keep one DMARC record and remove the others.",
        )

    tags = _tags(records[0])
    policy = tags.get("p", "")
    if inherited:
        policy = tags.get("sp", policy)
    if policy in ("reject", "quarantine"):
        if tags.get("pct", "100") != "100" or tags.get("t") == "y":
            return finding(
                Status.WARN,
                f"DMARC is set to {policy}, but only as a test or for part of the mail.",
                "When the reports show no problems, remove pct and t=y so the rule covers all mail.",
                15,
            )
        action = "refuse fake mail" if policy == "reject" else "put fake mail in the spam folder"
        return finding(Status.PASS, f"DMARC asks receivers to {action}.", points=DMARC_POINTS)
    if policy == "none":
        return finding(
            Status.WARN,
            "There is a DMARC record, but it only watches. Fake mail in your name is still delivered.",
            "Check in the DMARC reports that your own mail passes. Then change p=none to p=quarantine and later to p=reject.",
            10,
        )
    return finding(
        Status.FAIL,
        "There is a DMARC record, but it has no valid policy.",
        "Set p to none, quarantine or reject.",
    )


def _has_dkim_key(selector: str, domain: str) -> bool:
    try:
        records = txt_records(f"{selector}._domainkey.{domain}")
    except LookupFailed:
        return False
    # A real key is long. This skips unrelated records from a wildcard.
    return any(len(_tags(record).get("p", "")) > 40 for record in records)


def check_dkim(domain: str) -> Finding:
    """Never scored: not finding a key does not prove that there is none."""
    title = "Signed mail (DKIM)"
    with ThreadPoolExecutor(max_workers=8) as pool:
        found = list(pool.map(lambda selector: _has_dkim_key(selector, domain), DKIM_SELECTORS))
    if any(found):
        selector = DKIM_SELECTORS[found.index(True)]
        return Finding("dkim", AREA, title, Status.PASS, f"Found a signing key named {selector}.")
    return Finding(
        "dkim", AREA, title, Status.UNKNOWN,
        "No key was found under the common names. It may exist under another name, so this does not affect the score.",
        "Ask your mail provider if DKIM is switched on.",
    )


def check_email(domain: str) -> list[Finding]:
    findings = []
    for check, key, title, points in (
        (check_dmarc, "dmarc", "Rule for fake mail (DMARC)", DMARC_POINTS),
        (check_spf, "spf", "Approved mail servers (SPF)", SPF_POINTS),
    ):
        try:
            findings.append(check(domain))
        except LookupFailed:
            findings.append(Finding(key, AREA, title, Status.UNKNOWN, "The DNS lookup failed. Try again later.", max_points=points))
    return [*findings, check_dkim(domain)]
