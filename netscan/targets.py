"""Parsing and expansion of scan targets and port specifications.

Supports:
    * Targets: single IPv4/IPv6 address, CIDR range (``192.168.1.0/24``) or a
      hostname (resolved lazily by the scanner, kept as a string here).
    * Ports: comma-separated lists (``22,80,443``), inclusive ranges
      (``1-1024``) and combinations of both (``22,80,8000-8100``).
"""

from __future__ import annotations

import ipaddress

MAX_PORT = 65535
MIN_PORT = 1


def expand_targets(target: str) -> list[str]:
    """Expand a single target specification into concrete host strings.

    A CIDR network is expanded into its usable host addresses. A plain IP
    address or hostname is returned as a single-element list.

    Args:
        target: An IP address, CIDR network, or hostname.

    Returns:
        A list of host strings to scan.

    Raises:
        ValueError: If ``target`` is empty.
    """
    target = target.strip()
    if not target:
        raise ValueError("empty target")

    if "/" in target:
        # Treat as a CIDR network. strict=False allows host bits to be set.
        network = ipaddress.ip_network(target, strict=False)
        if network.num_addresses == 1:
            return [str(network.network_address)]
        hosts = [str(host) for host in network.hosts()]
        # ``hosts()`` drops network/broadcast for IPv4; for a /32 or /31 keep all.
        return hosts if hosts else [str(network.network_address)]

    # Bare IP address: normalise. Anything else is treated as a hostname.
    try:
        return [str(ipaddress.ip_address(target))]
    except ValueError:
        return [target]


def expand_all_targets(targets: list[str]) -> list[str]:
    """Expand and de-duplicate multiple target specifications, preserving order."""
    seen: set[str] = set()
    result: list[str] = []
    for spec in targets:
        for host in expand_targets(spec):
            if host not in seen:
                seen.add(host)
                result.append(host)
    return result


def parse_ports(spec: str) -> list[int]:
    """Parse a port specification into a sorted list of unique port numbers.

    Args:
        spec: A comma-separated list of ports and/or inclusive ranges, e.g.
            ``"22,80,443"``, ``"1-1024"`` or ``"22,80,8000-8100"``.

    Returns:
        A sorted list of unique port numbers.

    Raises:
        ValueError: If the specification is empty, malformed, or contains a
            port outside the valid 1-65535 range.
    """
    spec = spec.strip()
    if not spec:
        raise ValueError("empty port specification")

    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, sep, end_s = part.partition("-")
            start_s, end_s = start_s.strip(), end_s.strip()
            if not start_s or not end_s:
                raise ValueError(f"invalid port range: {part!r}")
            start, end = _to_port(start_s), _to_port(end_s)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(_to_port(part))

    if not ports:
        raise ValueError(f"no valid ports in specification: {spec!r}")
    return sorted(ports)


def _to_port(value: str) -> int:
    """Convert a string to a validated port number."""
    try:
        port = int(value)
    except ValueError as exc:
        raise ValueError(f"invalid port: {value!r}") from exc
    if not MIN_PORT <= port <= MAX_PORT:
        raise ValueError(f"port out of range (1-65535): {port}")
    return port
