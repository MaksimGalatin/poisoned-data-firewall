# SPDX-License-Identifier: MIT
"""Ссылка из метаданных токена не должна дотянуться до внутренней сети ни одним видом адреса."""
import ipaddress

from pdfw.sources import _ip_is_public


def test_internal_addresses_in_every_form_are_refused():
    for a in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "100.64.1.1", "::1", "fe80::1",
              "::ffff:127.0.0.1", "::ffff:169.254.169.254", "2002:7f00:1::", "2002:a9fe:a9fe::"):
        assert not _ip_is_public(ipaddress.ip_address(a)), a


def test_public_addresses_pass():
    for a in ("1.1.1.1", "151.101.1.69", "2606:4700:4700::1111"):
        assert _ip_is_public(ipaddress.ip_address(a)), a
