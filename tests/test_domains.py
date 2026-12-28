import pytest

from app.domains import InvalidDomain, normalise_domain


@pytest.mark.parametrize(("typed", "expected"), [
    ("example.com", "example.com"),
    ("  EXAMPLE.com. ", "example.com"),
    ("https://www.example.com/contact?x=1#top", "example.com"),
    ("info@example.com", "example.com"),
    ("example.com:8443", "example.com"),
    ("shop.example.co.uk", "shop.example.co.uk"),
    ("www.nl", "www.nl"),
    ("münchen.de", "xn--mnchen-3ya.de"),
])
def test_accepts_common_ways_to_type_a_domain(typed, expected):
    assert normalise_domain(typed) == expected


@pytest.mark.parametrize("typed", [
    "", "   ", "example", "localhost", "127.0.0.1", "http://192.168.1.1/", "[::1]", "::1", "router.local",
    "db.internal", "-bad.com", "bad-.com", "a..com", "exa mple.com", "example.com\nx", "<script>.com",
    "1.2.3.4.5", "a" * 64 + ".com", "x" * 600, "_dmarc.example.com",
])
def test_refuses_everything_else(typed):
    with pytest.raises(InvalidDomain):
        normalise_domain(typed)
