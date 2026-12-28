import datetime
import http.server
import socket
import ssl
import threading

import dns.message
import dns.rcode
import dns.rrset
import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app import network
from app.network import BlockedAddress, ConnectionFailed, WebResponse, follow, is_public, public_addresses, request


@pytest.mark.parametrize("address", [
    "127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
    "224.0.0.1", "255.255.255.255", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1", "::ffff:8.8.8.8",
    "64:ff9b::7f00:1", "2002:7f00:1::",
])
def test_private_addresses_are_not_public(address):
    assert not is_public(address)


@pytest.mark.parametrize("address", ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"])
def test_public_addresses_are_public(address):
    assert is_public(address)


def test_one_private_address_blocks_the_whole_host(dns):
    dns["sneaky.example", "A"] = ["8.8.8.8", "192.168.1.1"]
    with pytest.raises(BlockedAddress):
        public_addresses("sneaky.example")


def test_connects_to_the_address_that_was_checked(dns, monkeypatch):
    dns["example.com", "A"] = ["8.8.8.8"]
    used = []

    def refuse(address, timeout):
        used.append(address)
        raise OSError("refused")

    monkeypatch.setattr(socket, "create_connection", refuse)
    with pytest.raises(ConnectionFailed):
        request("http://example.com/")
    assert used == [("8.8.8.8", 80)]


@pytest.mark.parametrize("url", ["ftp://example.com/", "http://example.com:22/", "file:///etc/passwd", "http:///x", "http://example.com:x/"])
def test_refuses_other_protocols_and_ports(dns, url):
    dns["example.com", "A"] = ["8.8.8.8"]
    with pytest.raises(ConnectionFailed):
        request(url)


@pytest.mark.parametrize("target", ["http://127.0.0.1/", "http://169.254.169.254/latest/", "http://router.example/", "//router.example/"])
def test_a_redirect_cannot_reach_a_private_address(dns, monkeypatch, target):
    dns["example.com", "A"] = ["8.8.8.8"]
    dns["router.example", "A"] = ["192.168.1.1"]
    real_request = network.request

    def first_hop_redirects(url):
        if "example.com" in url:
            return WebResponse(url, 302, {"location": target}, None, None)
        return real_request(url)

    def no_connection(*args, **kwargs):
        raise AssertionError("tried to connect")

    monkeypatch.setattr(network, "request", first_hop_redirects)
    monkeypatch.setattr(socket, "create_connection", no_connection)
    with pytest.raises((BlockedAddress, ConnectionFailed, network.DomainNotFound)):
        follow("http://example.com/")


def test_stops_after_too_many_redirects(monkeypatch):
    monkeypatch.setattr(network, "request", lambda url: WebResponse(url, 302, {"location": "/again"}, None, None))
    with pytest.raises(ConnectionFailed):
        follow("https://example.com/")


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Seen-Agent", self.headers["User-Agent"])
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def local_server(dns, monkeypatch):
    """Starts a real server and sends connections for example.com to it."""
    servers = []

    def start(context=None):
        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        if context:
            server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        dns["example.com", "A"] = ["8.8.8.8"]
        real_connect = socket.create_connection
        monkeypatch.setattr(socket, "create_connection", lambda address, timeout: real_connect(server.server_address, timeout))

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def test_reads_status_and_headers_from_a_real_server(local_server):
    local_server()
    response = request("http://example.com/")
    assert response.status == 200
    assert response.headers["x-frame-options"] == "DENY"
    assert response.certificate is None
    # Some sites only send their full settings to a browser
    assert response.headers["x-seen-agent"].startswith("Mozilla/5.0")
    assert "domain-checkup" in response.headers["x-seen-agent"]


def test_a_self_signed_certificate_is_refused(local_server, tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.com")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    file = tmp_path / "server.pem"
    file.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        + certificate.public_bytes(serialization.Encoding.PEM)
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(file)
    local_server(context)
    with pytest.raises(ssl.SSLCertVerificationError) as caught:
        request("https://example.com/")
    assert caught.value.verify_code == 18


def dns_server(monkeypatch, answers):
    """Replaces the DNS servers. Each answer is a record list, an rcode or an HTTP status."""
    asked = []

    def handle(web_request):
        answer = answers[len(asked)]
        asked.append(str(web_request.url))
        if answer == "down":
            raise httpx.ConnectError("down")
        question = dns.message.from_wire(web_request.content)
        reply = dns.message.make_response(question)
        if isinstance(answer, list):
            reply.answer = [dns.rrset.from_text(*record) for record in answer]
        else:
            reply.set_rcode(answer)
        return httpx.Response(200, content=reply.to_wire())

    monkeypatch.setattr(network, "dns_client", httpx.Client(transport=httpx.MockTransport(handle)))
    return asked


def test_dns_joins_long_texts_and_follows_aliases(monkeypatch):
    dns_server(monkeypatch, [
        [("example.com.", 60, "IN", "TXT", '"v=spf1 " "-all"')],
        [("www.example.com.", 60, "IN", "CNAME", "host.example."), ("host.example.", 60, "IN", "A", "8.8.8.8")],
    ])
    assert network.txt_records("example.com") == ["v=spf1 -all"]
    assert [record.address for record in network.query("www.example.com", "A")] == ["8.8.8.8"]


def test_dns_tries_the_second_server(monkeypatch):
    asked = dns_server(monkeypatch, ["down", []])
    assert network.query("example.com", "A") == []
    assert len(asked) == 2


def test_dns_errors(monkeypatch):
    dns_server(monkeypatch, [dns.rcode.NXDOMAIN, dns.rcode.SERVFAIL, dns.rcode.SERVFAIL])
    with pytest.raises(network.DomainNotFound):
        network.query("missing.example", "A")
    with pytest.raises(network.LookupFailed):
        network.query("broken.example", "A")
