"""Rendering of scan results as a console table or JSON.

The console table uses `rich <https://github.com/Textualize/rich>`_ when it is
installed, and falls back to a dependency-free aligned plain-text table
otherwise. JSON output is always available via the standard library.
"""

from __future__ import annotations

import json
from collections import defaultdict

from .scanner import PortState, ScanResult

try:  # rich is an optional dependency, only used to prettify the table.
    from rich.console import Console
    from rich.table import Table

    _RICH_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only without rich installed
    _RICH_AVAILABLE = False


def result_to_dict(result: ScanResult) -> dict[str, object]:
    """Convert a :class:`ScanResult` into a JSON-serialisable dict."""
    service = result.service
    return {
        "host": result.host,
        "port": result.port,
        "state": result.state.value,
        "service": service.service if service else None,
        "product": service.product if service else None,
        "version": service.version if service else None,
        "banner": service.raw_banner if service else None,
        "latency_ms": result.latency_ms,
        "error": result.error,
    }


def to_json(results: list[ScanResult], *, indent: int | None = 2) -> str:
    """Serialise scan results to a JSON string grouped under ``results``."""
    payload = {
        "results": [result_to_dict(r) for r in results],
        "summary": _summary(results),
    }
    return json.dumps(payload, indent=indent, sort_keys=False)


def _summary(results: list[ScanResult]) -> dict[str, int]:
    """Return counts of hosts scanned and ports by state."""
    hosts = {r.host for r in results}
    open_ports = sum(1 for r in results if r.state is PortState.OPEN)
    closed = sum(1 for r in results if r.state is PortState.CLOSED)
    filtered = sum(1 for r in results if r.state is PortState.FILTERED)
    return {
        "hosts": len(hosts),
        "open": open_ports,
        "closed": closed,
        "filtered": filtered,
    }


def _service_cell(result: ScanResult) -> str:
    """Build the service/version column text for a result."""
    if result.service is None:
        return ""
    return result.service.describe()


def render_table(results: list[ScanResult], *, show_all: bool = False) -> str:
    """Render results as a human-readable table string.

    Args:
        results: The scan results.
        show_all: When ``True``, include closed/filtered ports; otherwise only
            open ports are shown (a per-host count of the rest is appended).

    Returns:
        The formatted table (and summary) as a single string.
    """
    if _RICH_AVAILABLE:
        return _render_rich(results, show_all=show_all)
    return _render_plain(results, show_all=show_all)


def _grouped(results: list[ScanResult]) -> dict[str, list[ScanResult]]:
    grouped: dict[str, list[ScanResult]] = defaultdict(list)
    for r in results:
        grouped[r.host].append(r)
    return grouped


def _render_rich(results: list[ScanResult], *, show_all: bool) -> str:
    console = Console(record=True, width=100)
    for host, host_results in _grouped(results).items():
        shown = [
            r for r in host_results if show_all or r.state is PortState.OPEN
        ]
        hidden = len(host_results) - len(shown)
        table = Table(title=f"netscan results for {host}")
        table.add_column("PORT", justify="right", style="cyan", no_wrap=True)
        table.add_column("STATE", style="green")
        table.add_column("SERVICE")
        table.add_column("VERSION / BANNER", overflow="fold")
        for r in sorted(shown, key=lambda x: x.port):
            table.add_row(
                str(r.port),
                r.state.value,
                _service_name(r),
                _version_cell(r),
            )
        console.print(table)
        if hidden and not show_all:
            console.print(
                f"[dim]  ({hidden} closed/filtered port(s) not shown)[/dim]"
            )
    console.print(_summary_line(results))
    return console.export_text()


def _render_plain(results: list[ScanResult], *, show_all: bool) -> str:
    lines: list[str] = []
    for host, host_results in _grouped(results).items():
        shown = [
            r for r in host_results if show_all or r.state is PortState.OPEN
        ]
        hidden = len(host_results) - len(shown)
        lines.append(f"netscan results for {host}")
        header = f"{'PORT':>7}  {'STATE':<9}  {'SERVICE':<14}  VERSION / BANNER"
        lines.append(header)
        lines.append("-" * len(header))
        for r in sorted(shown, key=lambda x: x.port):
            lines.append(
                f"{r.port:>7}  {r.state.value:<9}  "
                f"{_service_name(r):<14}  {_version_cell(r)}"
            )
        if hidden and not show_all:
            lines.append(f"  ({hidden} closed/filtered port(s) not shown)")
        lines.append("")
    lines.append(_summary_line(results))
    return "\n".join(lines)


def _service_name(result: ScanResult) -> str:
    if result.service and result.service.service:
        return result.service.service
    return ""


def _version_cell(result: ScanResult) -> str:
    if result.service is None:
        return result.error or ""
    parts: list[str] = []
    if result.service.product:
        parts.append(result.service.product)
    if result.service.version:
        parts.append(result.service.version)
    if parts:
        return " ".join(parts)
    if result.service.raw_banner:
        banner = result.service.raw_banner.splitlines()[0]
        return banner[:60]
    return result.error or ""


def _summary_line(results: list[ScanResult]) -> str:
    s = _summary(results)
    return (
        f"Scanned {s['hosts']} host(s): "
        f"{s['open']} open, {s['closed']} closed, {s['filtered']} filtered."
    )
