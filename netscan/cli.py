"""Command-line interface for netscan.

Parses arguments, expands targets and ports, runs the scan and renders the
results as either a console table or JSON.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass

from . import __version__
from .output import render_table, to_json
from .ports import top_ports
from .scanner import DEFAULT_TIMEOUT, DEFAULT_WORKERS, ScanConfig, scan
from .targets import expand_all_targets, parse_ports

ETHICAL_NOTICE = (
    "netscan is for educational use and authorised testing only. Scanning "
    "systems without explicit permission may be illegal. Only scan hosts you "
    "own or have written permission to test."
)


@dataclass
class ParsedArgs:
    """Validated, expanded arguments ready to drive a scan."""

    hosts: list[str]
    config: ScanConfig
    as_json: bool
    show_all: bool


def build_parser() -> argparse.ArgumentParser:
    """Construct the argparse parser for the ``netscan`` command."""
    parser = argparse.ArgumentParser(
        prog="netscan",
        description="A small educational TCP scanner and service fingerprinter.",
        epilog=ETHICAL_NOTICE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "targets",
        nargs="+",
        help="Target(s): IP address, CIDR range (192.168.1.0/24) or hostname.",
    )

    port_group = parser.add_mutually_exclusive_group()
    port_group.add_argument(
        "-p",
        "--ports",
        default=None,
        help="Ports as list and/or ranges, e.g. '22,80,443' or '1-1024'.",
    )
    port_group.add_argument(
        "--top-ports",
        type=int,
        default=None,
        metavar="N",
        help="Scan the N most common TCP ports.",
    )

    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        help=f"Max concurrent connections (default: {DEFAULT_WORKERS}).",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Per-connection timeout in seconds (default: {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "--rate",
        type=float,
        default=None,
        metavar="CPS",
        help="Max new connections per second (default: unlimited).",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Disable banner grabbing / fingerprinting.",
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output results as JSON instead of a table.",
    )
    parser.add_argument(
        "--open",
        dest="open_only",
        action="store_true",
        help="Table output: show only open ports (default).",
    )
    parser.add_argument(
        "--all",
        dest="show_all",
        action="store_true",
        help="Table output: include closed/filtered ports.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def resolve_ports(args: argparse.Namespace) -> list[int]:
    """Resolve the effective port list from parsed arguments.

    Defaults to the top 100 ports when neither ``--ports`` nor ``--top-ports``
    is provided.
    """
    if args.top_ports is not None:
        return top_ports(args.top_ports)
    if args.ports is not None:
        return parse_ports(args.ports)
    return top_ports(100)


def parse_args(argv: list[str] | None = None) -> ParsedArgs:
    """Parse and validate CLI arguments into a :class:`ParsedArgs`.

    Raises:
        SystemExit: On argparse errors or invalid target/port specifications.
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        ports = resolve_ports(args)
        hosts = expand_all_targets(args.targets)
        config = ScanConfig(
            ports=ports,
            workers=args.workers,
            timeout=args.timeout,
            rate=args.rate,
            grab_banner=not args.no_banner,
        )
    except ValueError as exc:
        parser.error(str(exc))

    if not hosts:
        parser.error("no valid targets to scan")

    return ParsedArgs(
        hosts=hosts,
        config=config,
        as_json=args.as_json,
        show_all=args.show_all,
    )


def main(argv: list[str] | None = None) -> int:
    """Entry point for the ``netscan`` command.

    Returns:
        Process exit code (0 on success, non-zero on fatal error).
    """
    parsed = parse_args(argv)

    if not parsed.as_json:
        print(f"# {ETHICAL_NOTICE}", file=sys.stderr)

    try:
        results = scan(parsed.hosts, parsed.config)
    except KeyboardInterrupt:  # pragma: no cover - interactive only
        print("Scan interrupted by user.", file=sys.stderr)
        return 130

    if parsed.as_json:
        print(to_json(results))
    else:
        print(render_table(results, show_all=parsed.show_all))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
