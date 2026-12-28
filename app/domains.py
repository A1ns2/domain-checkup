"""Turns what a visitor types into a clean domain name, or refuses it."""

import ipaddress
import re

import idna

LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
# Names that only exist inside private networks or for testing
RESERVED_SUFFIXES = {
    "local", "localhost", "internal", "intranet", "lan", "home", "corp",
    "test", "invalid", "onion", "arpa",
}


class InvalidDomain(ValueError):
    """The text is not a public domain name. The message is shown to the visitor."""


def normalise_domain(raw: str) -> str:
    text = raw.strip().lower()
    if len(text) > 500:
        raise InvalidDomain("That is too long to be a domain name.")

    # Accept a pasted web address or e-mail address and keep only the domain
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text)
    text = re.split(r"[/?#]", text, maxsplit=1)[0]
    text = text.rsplit("@", 1)[-1]
    text = re.sub(r":\d+$", "", text).rstrip(".")
    if not text:
        raise InvalidDomain("Enter a domain name, such as example.com.")

    try:
        ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        pass
    else:
        raise InvalidDomain("Enter a domain name instead of an IP address.")

    try:
        text = idna.encode(text, uts46=True).decode()
    except idna.IDNAError:
        raise InvalidDomain("That is not a valid domain name.") from None

    # Mail settings live on the main domain, not on www
    if text.startswith("www.") and text.count(".") >= 2:
        text = text[4:]

    labels = text.split(".")
    if len(labels) < 2:
        raise InvalidDomain("Add the ending too, such as .com or .nl.")
    if len(text) > 253 or not all(LABEL.match(label) for label in labels):
        raise InvalidDomain("That is not a valid domain name.")
    if labels[-1] in RESERVED_SUFFIXES or labels[-1].isdigit():
        raise InvalidDomain("Only public domain names can be checked.")
    return text
