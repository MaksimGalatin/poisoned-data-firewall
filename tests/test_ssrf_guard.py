# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Ссылка из метаданных токена не должна дотянуться до внутренней сети ни одним видом адреса."""
import ipaddress
import socket

import pytest

import pdfw.sources as S
from pdfw.sources import _ip_is_public


def test_internal_addresses_in_every_form_are_refused():
    for a in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "100.64.1.1", "::1", "fe80::1",
              "::ffff:127.0.0.1", "::ffff:169.254.169.254", "2002:7f00:1::", "2002:a9fe:a9fe::"):
        assert not _ip_is_public(ipaddress.ip_address(a)), a


def test_public_addresses_pass():
    for a in ("1.1.1.1", "151.101.1.69", "2606:4700:4700::1111"):
        assert _ip_is_public(ipaddress.ip_address(a)), a


def test_second_dns_answer_cannot_lead_inside(monkeypatch):
    """DNS rebinding: проверка видит открытый адрес, а к соединению имя уже указывает на этот компьютер."""
    door = socket.create_server(("127.0.0.1", 0)); door.settimeout(0.5)
    port, asked = door.getsockname()[1], []

    def dns(host, *_a, **_k):
        asked.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1" if len(asked) == 1 else "127.0.0.1", port))]
    monkeypatch.setattr(S.socket, "getaddrinfo", dns)
    with pytest.raises(S.SourceError, match="unsafe address"):
        S.safe_urlopen(f"https://rebind.example:{port}/", timeout=3)
    with pytest.raises(TimeoutError):     # до внутренней двери соединение не дошло
        door.accept()
    door.close()


def test_connection_goes_to_the_checked_address(monkeypatch):
    seen = []

    class Sock:
        def __init__(self, *a): pass
        def settimeout(self, t): pass
        def connect(self, target): seen.append(target)
        def close(self): pass
    monkeypatch.setattr(S.socket, "getaddrinfo", lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443))])
    monkeypatch.setattr(S.socket, "socket", Sock)
    S._PinnedHTTPSConnection("site.example")._create_connection(("site.example", 443), 5, None)
    assert seen == [("1.1.1.1", 443)]
