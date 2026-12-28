"""Runs all checks and turns the results into one report."""

from concurrent.futures import ThreadPoolExecutor

from app.checks.email import check_email
from app.checks.website import check_website
from app.models import Finding, Report, Status
from app.network import query

MIN_POINTS_FOR_SCORE = 50  # at least half of the points, so e-mail alone gives no score


def build_report(domain: str, findings: list[Finding]) -> Report:
    scored = [f for f in findings if f.max_points and f.status is not Status.UNKNOWN]
    points_checked = sum(f.max_points for f in scored)
    score = None
    if points_checked >= MIN_POINTS_FOR_SCORE:
        score = round(100 * sum(f.points for f in scored) / points_checked)
    fixes = [f for f in scored if f.status is not Status.PASS]
    # The fix that wins the most points comes first
    fixes.sort(key=lambda f: f.points - f.max_points)
    return Report(domain, findings, score, points_checked, fixes)


def check_domain(domain: str) -> Report:
    query(domain, "SOA")  # raises DomainNotFound if the domain does not exist
    with ThreadPoolExecutor(max_workers=2) as pool:
        email, website = pool.submit(check_email, domain), pool.submit(check_website, domain)
        return build_report(domain, email.result() + website.result())
