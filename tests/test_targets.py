"""Tests for target and port expansion."""

from __future__ import annotations

import pytest

from netscan.targets import expand_all_targets, expand_targets, parse_ports


def test_single_ip():
    assert expand_targets("192.168.1.5") == ["192.168.1.5"]


def test_hostname_passthrough():
    assert expand_targets("example.com") == ["example.com"]


def test_cidr_slash_30_expands_hosts():
    # /30 -> 2 usable hosts (network and broadcast dropped).
    assert expand_targets("192.168.1.0/30") == ["192.168.1.1", "192.168.1.2"]


def test_cidr_slash_32_keeps_single_host():
    assert expand_targets("10.0.0.7/32") == ["10.0.0.7"]


def test_cidr_non_strict_host_bits_set():
    # Host bits set with strict=False should not raise.
    assert expand_targets("192.168.1.10/30") == ["192.168.1.9", "192.168.1.10"]


def test_cidr_size():
    hosts = expand_targets("10.0.0.0/24")
    assert len(hosts) == 254
    assert hosts[0] == "10.0.0.1"
    assert hosts[-1] == "10.0.0.254"


def test_empty_target_raises():
    with pytest.raises(ValueError):
        expand_targets("   ")


def test_expand_all_dedupes_preserving_order():
    result = expand_all_targets(["10.0.0.1", "10.0.0.0/30", "10.0.0.1"])
    assert result == ["10.0.0.1", "10.0.0.2"]


def test_parse_ports_list():
    assert parse_ports("22,80,443") == [22, 80, 443]


def test_parse_ports_range():
    assert parse_ports("20-25") == [20, 21, 22, 23, 24, 25]


def test_parse_ports_mixed_and_dedup():
    assert parse_ports("80,20-22,80,21") == [20, 21, 22, 80]


def test_parse_ports_reversed_range():
    assert parse_ports("25-20") == [20, 21, 22, 23, 24, 25]


def test_parse_ports_whitespace():
    assert parse_ports(" 22 , 80 ") == [22, 80]


@pytest.mark.parametrize("bad", ["", "  ", "abc", "0", "70000", "22-", "-80", "1-x"])
def test_parse_ports_invalid(bad):
    with pytest.raises(ValueError):
        parse_ports(bad)


def test_parse_ports_boundaries():
    assert parse_ports("1,65535") == [1, 65535]
