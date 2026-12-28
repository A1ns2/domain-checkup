"""Tests never use the internet. DNS answers come from a small table."""

from types import SimpleNamespace

import pytest

from app import network, report


@pytest.fixture
def dns(monkeypatch):
    """Fill it like this: dns["example.com", "TXT"] = ["v=spf1 -all"]"""
    table: dict[tuple[str, str], list[str] | Exception] = {}

    def query(name, record_type):
        answer = table.get((name, record_type))
        if isinstance(answer, Exception):
            raise answer
        if answer is None:
            if not any(known == name for known, _ in table):
                raise network.DomainNotFound(name)
            return []
        if record_type == "TXT":
            return [SimpleNamespace(strings=[text.encode()]) for text in answer]
        return [SimpleNamespace(address=text) for text in answer]

    monkeypatch.setattr(network, "query", query)
    monkeypatch.setattr(report, "query", query)
    return table
