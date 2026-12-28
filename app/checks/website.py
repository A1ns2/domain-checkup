"""Is the connection to the website safe, and does the site use the browser's protections?"""

import re
import ssl
from datetime import UTC, datetime

from app.models import Finding, Status
from app.network import (
    BlockedAddress, ConnectionFailed, DomainNotFound, LookupFailed, NoConnection, WebResponse, follow, public_addresses,
)

CONNECTION = "Connection"
BROWSER = "Browser protection"
CERTIFICATE_POINTS = 25
REDIRECT_POINTS = 10
SIX_MONTHS = 15_552_000
# (key, title, points) of the checks that need a working website
HEADER_CHECKS = (
    ("hsts", "Always use HTTPS (HSTS)", 6),
    ("csp", "Limit what the page may load (CSP)", 5),
    ("framing", "Block embedding in other sites", 4),
    ("nosniff", "Stop browsers guessing file types", 3),
    ("referrer", "Limit what other sites see (Referrer-Policy)", 2),
)
# Error codes from OpenSSL
CERTIFICATE_ERRORS = {
    10: "The certificate has expired, so browsers show a warning.",
    18: "The certificate is self-signed, so browsers do not trust it.",
    19: "The certificate is self-signed, so browsers do not trust it.",
    62: "The certificate belongs to a different name, so browsers show a warning.",
}


def _certificate_finding(status: Status, detail: str, fix: str = "", points: int = 0) -> Finding:
    return Finding("certificate", CONNECTION, "HTTPS certificate", status, detail, fix, points, CERTIFICATE_POINTS)


def check_certificate(response: WebResponse, now: datetime | None = None) -> Finding:
    """The certificate is already known to be valid, so only the end date is left."""
    now = now or datetime.now(UTC)
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(response.certificate["notAfter"]), UTC)
    days = (expires - now).days
    date = f"{expires.day} {expires:%B %Y}"
    if days < 7:
        return _certificate_finding(
            Status.WARN,
            f"The certificate works, but it expires on {date}.",
            "Renew the certificate now and check that automatic renewal works.",
            15,
        )
    return _certificate_finding(Status.PASS, f"The certificate is valid until {date}.", points=CERTIFICATE_POINTS)


def check_redirect(host: str) -> Finding:
    def finding(status: Status, detail: str, fix: str = "", points: int = 0) -> Finding:
        return Finding("redirect", CONNECTION, "Redirect to HTTPS", status, detail, fix, points, REDIRECT_POINTS)

    try:
        steps = follow(f"http://{host}/")
    except (LookupFailed, DomainNotFound, BlockedAddress, ssl.SSLCertVerificationError):
        return finding(Status.UNKNOWN, "This could not be checked.")
    except ConnectionFailed:
        # No answer without encryption is safe, but a timeout looks the same
        return finding(Status.UNKNOWN, "The site did not answer without HTTPS, so there was nothing to check.")
    if steps[-1].url.startswith("https://"):
        return finding(Status.PASS, "Visitors who arrive without HTTPS are sent to the safe version.", points=REDIRECT_POINTS)
    return finding(
        Status.FAIL,
        "The site also opens without HTTPS, so others on the same network could read or change it.",
        "Ask your web host to redirect all HTTP traffic to HTTPS.",
    )


def check_headers(headers: dict[str, str]) -> list[Finding]:
    csp = headers.get("content-security-policy", "").lower()
    csp_test = "content-security-policy-report-only" in headers
    max_age = re.search(r"max-age\s*=\s*\"?(\d+)", headers.get("strict-transport-security", ""), re.IGNORECASE)
    age = int(max_age.group(1)) if max_age else 0
    framing = "frame-ancestors" in csp or headers.get("x-frame-options", "").strip().lower() in ("deny", "sameorigin")
    # With several policies, browsers use the last one they know
    referrer = headers.get("referrer-policy", "").lower().split(",")[-1].strip()

    results = {
        "hsts": (
            age >= SIX_MONTHS, age > 0,
            "Browsers remember to use HTTPS for this site.",
            "Browsers remember to use HTTPS, but only for a short time." if age
            else "Browsers are not told to always use HTTPS for this site.",
            "When every part of the site works over HTTPS, send the header Strict-Transport-Security: max-age=31536000",
        ),
        "csp": (
            bool(csp), csp_test,
            "The site sends a content security policy. This check does not judge how strict it is.",
            "The site is testing a content security policy, but browsers do not enforce it yet." if csp_test
            else "The site does not limit where scripts and other content may come from.",
            "Ask your web developer for a Content-Security-Policy. Test it in report-only mode first, because a wrong policy can break the site.",
        ),
        "framing": (
            framing, False,
            "Other sites cannot show this page inside their own.",
            "Other sites can show this page inside their own and trick visitors into clicking on it.",
            "Send the header X-Frame-Options: SAMEORIGIN",
        ),
        "nosniff": (
            headers.get("x-content-type-options", "").strip().lower() == "nosniff", False,
            "Browsers do not guess what kind of file they receive.",
            "Browsers may guess file types, which can turn an uploaded file into a script.",
            "Send the header X-Content-Type-Options: nosniff",
        ),
        "referrer": (
            bool(referrer) and referrer != "unsafe-url", False,
            "The site controls which address details other sites receive.",
            "The site does not say which address details other sites may receive. Modern browsers use a safe default.",
            "Send the header Referrer-Policy: strict-origin-when-cross-origin",
        ),
    }
    findings = []
    for key, title, points in HEADER_CHECKS:
        good, partly, good_text, bad_text, fix = results[key]
        if good:
            findings.append(Finding(key, BROWSER, title, Status.PASS, good_text, "", points, points))
        else:
            earned = points // 2 if partly else 0
            findings.append(Finding(key, BROWSER, title, Status.WARN, bad_text, fix, earned, points))
    return findings


def _unknown(reason: str, *, certificate: bool = True) -> list[Finding]:
    findings = [_certificate_finding(Status.UNKNOWN, reason)] if certificate else []
    findings.append(Finding("redirect", CONNECTION, "Redirect to HTTPS", Status.UNKNOWN, reason, max_points=REDIRECT_POINTS))
    return findings + _unknown_headers(reason)


def _unknown_headers(reason: str) -> list[Finding]:
    return [Finding(key, BROWSER, title, Status.UNKNOWN, reason, max_points=points) for key, title, points in HEADER_CHECKS]


def _find_host(domain: str) -> str | None:
    """Some sites only exist on www."""
    for host in (domain, f"www.{domain}"):
        try:
            if public_addresses(host):
                return host
        except DomainNotFound:
            continue
    return None


def _open_secure(host: str) -> list[WebResponse]:
    try:
        return follow(f"https://{host}/")
    except ConnectionFailed:
        return follow(f"https://{host}/")  # some servers only miss a request now and then


def check_website(domain: str) -> list[Finding]:
    try:
        host = _find_host(domain)
    except BlockedAddress:
        return _unknown("The domain points to a private address, so the website was not checked.")
    except LookupFailed:
        return _unknown("The DNS lookup failed. Try again later.")
    if host is None:
        return _unknown("No website was found on this domain.")

    try:
        steps = _open_secure(host)
    except ssl.SSLCertVerificationError as error:
        reason = CERTIFICATE_ERRORS.get(error.verify_code, "Browsers do not trust the certificate, so they show a warning.")
        certificate = _certificate_finding(
            Status.FAIL, reason, "Ask your web host to install a valid certificate. Many hosts offer one for free."
        )
        return [certificate, check_redirect(host), *_unknown_headers("Not checked, because the certificate is not valid.")]
    except ConnectionFailed as error:
        redirect = check_redirect(host)
        if redirect.status is Status.UNKNOWN:
            # Nothing answered, so this says nothing about the settings of the site
            reason = "The server did not accept a connection" if isinstance(error, NoConnection) else "The server gave no usable answer"
            return _unknown(f"{reason}. The site may be down, or something may block this check.")
        certificate = _certificate_finding(
            Status.FAIL,
            "The website opens without HTTPS, but not with HTTPS.",
            "Ask your web host to switch on HTTPS. If the site works in your browser, it may block automated checks.",
        )
        return [certificate, redirect, *_unknown_headers("Not checked, because the site did not open over HTTPS.")]
    except (BlockedAddress, LookupFailed, DomainNotFound):
        return _unknown("The site redirects to an address that could not be checked.")

    certificate, redirect = check_certificate(steps[0]), check_redirect(host)
    last = steps[-1]
    if not last.url.startswith("https://"):
        return [certificate, redirect, *_unknown_headers("Not checked, because the site sends visitors to a page without HTTPS.")]
    if last.status >= 400:
        return [certificate, redirect, *_unknown_headers(f"Not checked, because the site answered with error {last.status}.")]
    return [certificate, redirect, *check_headers(last.headers)]
