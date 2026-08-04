"""Tests for CLI argument parsing and top-level behaviour."""

from __future__ import annotations

import json

import pytest

from netscan.cli import main, parse_args, resolve_ports
from netscan.ports import top_ports


def test_parse_single_target_with_ports():
    parsed = parse_args(["127.0.0.1", "-p", "22,80,443"])
    assert parsed.hosts == ["127.0.0.1"]
    assert parsed.config.ports == [22, 80, 443]
    assert parsed.as_json is False


def test_parse_port_range():
    parsed = parse_args(["127.0.0.1", "-p", "1-100"])
    assert parsed.config.ports == list(range(1, 101))


def test_top_ports_flag():
    parsed = parse_args(["127.0.0.1", "--top-ports", "10"])
    assert parsed.config.ports == top_ports(10)


def test_default_ports_is_top_100():
    parsed = parse_args(["127.0.0.1"])
    assert parsed.config.ports == top_ports(100)


def test_json_flag():
    parsed = parse_args(["127.0.0.1", "--json"])
    assert parsed.as_json is True


def test_cidr_expansion_in_cli():
    parsed = parse_args(["10.0.0.0/30", "-p", "80"])
    assert parsed.hosts == ["10.0.0.1", "10.0.0.2"]


def test_workers_timeout_rate():
    parsed = parse_args(
        ["127.0.0.1", "-p", "80", "-w", "50", "-t", "0.5", "--rate", "100"]
    )
    assert parsed.config.workers == 50
    assert parsed.config.timeout == 0.5
    assert parsed.config.rate == 100.0


def test_no_banner_flag():
    parsed = parse_args(["127.0.0.1", "-p", "80", "--no-banner"])
    assert parsed.config.grab_banner is False


def test_multiple_targets():
    parsed = parse_args(["127.0.0.1", "10.0.0.1", "-p", "80"])
    assert parsed.hosts == ["127.0.0.1", "10.0.0.1"]


def test_ports_and_top_ports_mutually_exclusive():
    with pytest.raises(SystemExit):
        parse_args(["127.0.0.1", "-p", "80", "--top-ports", "10"])


def test_invalid_ports_exits():
    with pytest.raises(SystemExit):
        parse_args(["127.0.0.1", "-p", "notaport"])


def test_invalid_workers_exits():
    with pytest.raises(SystemExit):
        parse_args(["127.0.0.1", "-p", "80", "-w", "0"])


def test_resolve_ports_precedence(monkeypatch):
    import argparse

    ns = argparse.Namespace(top_ports=5, ports="80")
    # top-ports takes precedence when both somehow set.
    assert resolve_ports(ns) == top_ports(5)


def test_main_json_on_closed_ports(capsys):
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]
    # Port is released and almost certainly closed now.
    code = main(["127.0.0.1", "-p", str(closed_port), "--json", "-t", "1"])
    assert code == 0
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert "results" in payload
    assert payload["results"][0]["host"] == "127.0.0.1"
    assert payload["results"][0]["state"] in {"closed", "filtered"}


def test_main_table_output(capsys):
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]
    code = main(["127.0.0.1", "-p", str(closed_port), "-t", "1"])
    assert code == 0
    out = capsys.readouterr().out
    assert "netscan results for 127.0.0.1" in out
    assert "Scanned 1 host(s)" in out
