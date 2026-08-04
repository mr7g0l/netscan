"""Tests for the static port tables."""

from __future__ import annotations

import pytest

from netscan.ports import TOP_PORTS, guess_service, top_ports


def test_top_ports_sorted_and_sized():
    result = top_ports(10)
    assert len(result) == 10
    assert result == sorted(result)


def test_top_ports_unique():
    result = top_ports(50)
    assert len(result) == len(set(result))


def test_top_ports_caps_at_table_size():
    result = top_ports(10_000)
    assert len(result) == len(set(TOP_PORTS))


@pytest.mark.parametrize("bad", [0, -1, -100])
def test_top_ports_invalid(bad):
    with pytest.raises(ValueError):
        top_ports(bad)


def test_guess_service_known():
    assert guess_service(22) == "ssh"
    assert guess_service(80) == "http"
    assert guess_service(443) == "https"


def test_guess_service_unknown():
    assert guess_service(64999) is None
