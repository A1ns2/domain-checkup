"""All DNS lookups and web requests go through this file.

A visitor chooses which domain this server connects to. Without protection,
they could point a domain at a private address and use the server to reach a
router or an internal system. This is called server-side request forgery (SSRF).

The defence: look up the address once, refuse it if it is not public, and then
connect to exactly that address. Looking it up again when connecting would let
an attacker swap the address in between (DNS rebinding).
"""

import http.client
import ipaddress
import os
import socket
import ssl
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

import dns.exception
import dns.message
import dns.rcode
import httpx

TIMEOUT = 6
MAX_REDIRECTS = 5
# Some sites, such as google.com, only send their full security settings to a
# browser. The start looks like one, and the end says honestly who is asking.
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 "
    "domain-checkup/1.0 (+https://github.com/A1ns2/domain-checkup)"
)
# DNS over HTTPS. It is encrypted and has no trouble with large records, which
# some networks block with normal DNS. Public servers also never answer for names
# inside a private network.
DNS_SERVERS = os.environ.get("DNS_SERVERS", "https://1.1.1.1/dns-query,https://8.8.8.8/dns-query").split(",")
dns_client = httpx.Client(timeout=TIMEOUT, headers={"Accept": "application/dns-message"})


class LookupFailed(Exception):
    """DNS did not give a usable answer, so nothing can be concluded."""


class DomainNotFound(Exception):
    """The domain does not exist."""


class BlockedAddress(Exception):
    """The domain points to an address that is not on the public internet."""


class ConnectionFailed(Exception):
    """The web server gave no usable answer."""


class NoConnection(ConnectionFailed):
    """The web server did not even accept a connection."""


@dataclass(frozen=True)
class WebResponse:
    url: str
    status: int
    headers: dict[str, str]  # lower-case names
    certificate: dict | None
    tls_version: str | None


def _ask(server: str, question: dns.message.Message) -> dns.message.Message:
    response = dns_client.post(
        server, content=question.to_wire(), headers={"Content-Type": "application/dns-message"}
    )
    response.raise_for_status()
    answer = dns.message.from_wire(response.content)
    if answer.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
        raise LookupFailed(dns.rcode.to_text(answer.rcode()))
    return answer


def query(name: str, record_type: str) -> list:
    """Returns DNS records, or an empty list if there are none."""
    try:
        question = dns.message.make_query(name, record_type, id=0)
    except dns.exception.DNSException as error:
        raise LookupFailed(f"{name} is not a valid name") from error
    for server in DNS_SERVERS:
        try:
            answer = _ask(server, question)
            if answer.rcode() == dns.rcode.NXDOMAIN:
                raise DomainNotFound(name)
            return list(answer.resolve_chaining().answer or [])  # follows aliases (CNAME)
        except (httpx.HTTPError, dns.exception.DNSException, LookupFailed):
            continue
    raise LookupFailed(f"{record_type} lookup for {name}")


def txt_records(name: str) -> list[str]:
    """Returns TXT records as text. A name that does not exist has none."""
    try:
        answers = query(name, "TXT")
    except DomainNotFound:
        return []
    # Long records are split into parts that belong together
    return [b"".join(record.strings).decode("utf-8", "replace") for record in answers]


def is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address):
        # An IPv4 address can hide inside an IPv6 one
        inner = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
        if inner or ip in ipaddress.ip_network("64:ff9b::/96"):
            return False
    return ip.is_global and not ip.is_multicast


def public_addresses(host: str) -> list[str]:
    """Returns the addresses of a host, or refuses if any of them is private."""
    addresses: list[str] = []
    failure: LookupFailed | None = None
    for record_type in ("A", "AAAA"):
        try:
            addresses += [record.address for record in query(host, record_type)]
        except LookupFailed as error:
            failure = error
    if not addresses and failure:
        raise failure
    if not all(is_public(address) for address in addresses):
        raise BlockedAddress(host)
    return addresses


def _connect(addresses: list[str], port: int) -> socket.socket:
    error: OSError | None = None
    for address in addresses[:4]:
        try:
            return socket.create_connection((address, port), timeout=TIMEOUT)
        except OSError as caught:
            error = caught
    raise NoConnection(str(error or "no address"))


def request(url: str) -> WebResponse:
    """Makes one request without following redirects. Never reads the page itself."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConnectionFailed("unsupported address")
    secure = parts.scheme == "https"
    port = 443 if secure else 80
    try:
        if parts.port not in (None, port):
            raise ConnectionFailed("unusual port")
    except ValueError:
        raise ConnectionFailed("invalid port") from None

    addresses = public_addresses(parts.hostname)
    if not addresses:
        raise ConnectionFailed("no address")
    sock = _connect(addresses, port)
    certificate = tls_version = None
    try:
        if secure:
            context = ssl.create_default_context()
            # The certificate is checked against the name, not the address
            sock = context.wrap_socket(sock, server_hostname=parts.hostname)
            certificate, tls_version = sock.getpeercert(), sock.version()
        connection = http.client.HTTPConnection(parts.hostname, port, timeout=TIMEOUT)
        connection.sock = sock
        path = parts.path or "/"
        if parts.query:
            path += f"?{parts.query}"
        connection.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "text/html", "Accept-Language": "en"})
        response = connection.getresponse()
        headers: dict[str, str] = {}
        for name, value in response.getheaders():
            name = name.lower()
            headers[name] = f"{headers[name]}, {value}" if name in headers else value
        return WebResponse(url, response.status, headers, certificate, tls_version)
    except ssl.SSLCertVerificationError:
        raise
    except (OSError, http.client.HTTPException, ValueError) as error:
        raise ConnectionFailed(str(error)) from error
    finally:
        sock.close()


def follow(url: str) -> list[WebResponse]:
    """Follows redirects. Every step gets the same address check as the first."""
    steps: list[WebResponse] = []
    for _ in range(MAX_REDIRECTS + 1):
        response = request(url)
        steps.append(response)
        location = response.headers.get("location")
        if response.status not in (301, 302, 303, 307, 308) or not location:
            return steps
        try:
            url = urljoin(url, location)
        except ValueError:
            raise ConnectionFailed("invalid redirect") from None
    raise ConnectionFailed("too many redirects")
