"""Tests for JSON and table rendering of scan results."""

from __future__ import annotations

import json

from netscan.fingerprint import ServiceInfo
from netscan.output import render_table, result_to_dict, to_json
from netscan.scanner import PortState, ScanResult


def _sample_results() -> list[ScanResult]:
    return [
        ScanResult(
            host="127.0.0.1",
            port=22,
            state=PortState.OPEN,
            service=ServiceInfo(
                service="ssh",
                product="OpenSSH",
                version="9.6",
                raw_banner="SSH-2.0-OpenSSH_9.6",
            ),
            latency_ms=1.23,
        ),
        ScanResult(
            host="127.0.0.1",
            port=81,
            state=PortState.CLOSED,
            error="refused",
        ),
    ]


def test_result_to_dict_open():
    d = result_to_dict(_sample_results()[0])
    assert d["port"] == 22
    assert d["state"] == "open"
    assert d["service"] == "ssh"
    assert d["product"] == "OpenSSH"
    assert d["version"] == "9.6"


def test_result_to_dict_closed():
    d = result_to_dict(_sample_results()[1])
    assert d["state"] == "closed"
    assert d["service"] is None
    assert d["error"] == "refused"


def test_to_json_is_valid_and_parseable():
    payload = json.loads(to_json(_sample_results()))
    assert payload["summary"]["open"] == 1
    assert payload["summary"]["closed"] == 1
    assert payload["summary"]["hosts"] == 1
    assert len(payload["results"]) == 2


def test_to_json_compact():
    out = to_json(_sample_results(), indent=None)
    assert "\n" not in out
    assert json.loads(out)["summary"]["open"] == 1


def test_render_table_open_only():
    text = render_table(_sample_results())
    assert "22" in text
    assert "ssh" in text
    assert "OpenSSH" in text
    # Closed port hidden by default; a note about hidden ports appears.
    assert "not shown" in text


def test_render_table_show_all():
    text = render_table(_sample_results(), show_all=True)
    assert "81" in text
    assert "closed" in text


def test_render_table_empty():
    text = render_table([])
    assert "Scanned 0 host(s)" in text


def test_render_plain_when_rich_unavailable(monkeypatch):
    import netscan.output as output

    monkeypatch.setattr(output, "_RICH_AVAILABLE", False)
    text = output.render_table(_sample_results())
    assert "PORT" in text
    assert "STATE" in text
    assert "OpenSSH" in text
    assert "not shown" in text


def test_render_plain_show_all(monkeypatch):
    import netscan.output as output

    monkeypatch.setattr(output, "_RICH_AVAILABLE", False)
    text = output.render_table(_sample_results(), show_all=True)
    assert "81" in text
    assert "closed" in text
    assert "refused" in text


def test_render_plain_falls_back_to_banner(monkeypatch):
    import netscan.output as output

    monkeypatch.setattr(output, "_RICH_AVAILABLE", False)
    result = ScanResult(
        host="127.0.0.1",
        port=25,
        state=PortState.OPEN,
        service=ServiceInfo(service="smtp", raw_banner="220 ready to serve"),
    )
    text = output.render_table([result])
    assert "220 ready to serve" in text
