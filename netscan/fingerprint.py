"""Service and version identification from network banners.

The scanner grabs a banner (the initial bytes a service sends, optionally after
a small protocol-specific probe). This module turns that banner into a best
effort :class:`ServiceInfo` describing the protocol, product and version.

Protocols with dedicated parsers: HTTP, SSH, FTP, SMTP. Other services fall
back to the registered port->service name from :mod:`netscan.ports`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .ports import guess_service

# Ports for which we should send an HTTP request to elicit a banner, since HTTP
# servers stay silent until they receive a request.
HTTP_PORTS: frozenset[int] = frozenset(
    {80, 81, 591, 2082, 2095, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000}
)
HTTPS_PORTS: frozenset[int] = frozenset({443, 8443})


@dataclass(frozen=True)
class ServiceInfo:
    """Identified service metadata for an open port.

    Attributes:
        service: Protocol/service name (e.g. ``"http"``, ``"ssh"``).
        product: Server product/software name when detected (e.g. ``"nginx"``).
        version: Version string when detected (e.g. ``"1.25.3"``).
        raw_banner: The raw banner text that was analysed, trimmed.
    """

    service: str | None = None
    product: str | None = None
    version: str | None = None
    raw_banner: str | None = None

    def describe(self) -> str:
        """Return a compact human-readable summary of the service."""
        parts: list[str] = []
        if self.service:
            parts.append(self.service)
        if self.product:
            parts.append(self.product)
        if self.version:
            parts.append(self.version)
        return " ".join(parts) if parts else "unknown"


def get_probe(port: int, host: str = "localhost") -> bytes:
    """Return bytes to send after connecting to elicit a banner.

    Most text protocols (SSH, FTP, SMTP) greet the client on connect and need
    no probe. HTTP servers require a request first.

    Args:
        port: The destination port being scanned.
        host: The hostname, used to build a valid HTTP ``Host`` header.

    Returns:
        The probe payload, or empty bytes when no probe is needed.
    """
    if port in HTTP_PORTS or port in HTTPS_PORTS:
        request = (
            f"GET / HTTP/1.0\r\nHost: {host}\r\n"
            "User-Agent: netscan/0.1\r\nAccept: */*\r\n\r\n"
        )
        return request.encode("ascii", errors="ignore")
    return b""


def fingerprint(port: int, banner: bytes | None) -> ServiceInfo:
    """Identify the service and version from a banner.

    Args:
        port: The port the banner was collected from (used for fallback and to
            disambiguate protocols).
        banner: Raw bytes received from the service, or ``None`` if no banner
            could be grabbed.

    Returns:
        A :class:`ServiceInfo`. When nothing can be parsed, the ``service``
        field falls back to the registered name for ``port`` (if any).
    """
    text = _decode(banner)

    if text:
        # SMTP is checked before FTP because both greet with a "220" code;
        # the SMTP parser only matches when an (E)SMTP keyword is present.
        for parser in (_parse_ssh, _parse_http, _parse_smtp, _parse_ftp):
            info = parser(text)
            if info is not None:
                return ServiceInfo(
                    service=info.service,
                    product=info.product,
                    version=info.version,
                    raw_banner=text,
                )

    # No banner or nothing recognised: fall back to the port table.
    return ServiceInfo(service=guess_service(port), raw_banner=text or None)


def _decode(banner: bytes | None) -> str | None:
    """Decode a banner to a trimmed, single-region string, or ``None``."""
    if not banner:
        return None
    text = banner.decode("utf-8", errors="replace").strip()
    return text or None


_SSH_RE = re.compile(r"^SSH-(?P<proto>\d+\.\d+)-(?P<software>\S+)")


def _parse_ssh(text: str) -> ServiceInfo | None:
    """Parse an SSH identification string, e.g. ``SSH-2.0-OpenSSH_8.9p1``."""
    match = _SSH_RE.match(text)
    if not match:
        return None
    software = match.group("software")
    product, version = _split_software_version(software)
    return ServiceInfo(service="ssh", product=product, version=version)


_HTTP_STATUS_RE = re.compile(r"^HTTP/\d\.\d\s+\d{3}")
_HTTP_SERVER_RE = re.compile(
    r"^Server:\s*(?P<server>.+)$", re.IGNORECASE | re.MULTILINE
)


def _parse_http(text: str) -> ServiceInfo | None:
    """Parse an HTTP response, extracting the ``Server`` header if present."""
    if not _HTTP_STATUS_RE.match(text):
        return None
    product: str | None = None
    version: str | None = None
    server_match = _HTTP_SERVER_RE.search(text)
    if server_match:
        server = server_match.group("server").strip()
        # Take the first token, typically "nginx/1.25.3" or "Apache/2.4.58".
        first = server.split()[0] if server.split() else server
        product, version = _split_software_version(first)
    return ServiceInfo(service="http", product=product, version=version)


# FTP and SMTP both greet with a 220 status code, possibly across multiple
# continuation lines ("220-..." then "220 ...").
_GREETING_RE = re.compile(r"^220[- ]")
_CODE_PREFIX_RE = re.compile(r"^\d{3}[- ]?")


def _strip_codes(text: str) -> str:
    """Strip leading numeric reply codes from each line and join them."""
    parts: list[str] = []
    for line in text.splitlines():
        cleaned = _CODE_PREFIX_RE.sub("", line).strip()
        if cleaned:
            parts.append(cleaned)
    return " ".join(parts)


def _parse_ftp(text: str) -> ServiceInfo | None:
    """Parse an FTP greeting, e.g. ``220 (vsFTPd 3.0.5)``."""
    first_line = text.splitlines()[0] if text.splitlines() else text
    if not _GREETING_RE.match(first_line):
        return None
    body = _strip_codes(text).strip().strip("()")
    product, version = _extract_product_version(body)
    return ServiceInfo(service="ftp", product=product, version=version)


def _parse_smtp(text: str) -> ServiceInfo | None:
    """Parse an SMTP greeting, e.g. ``220 mail.example.com ESMTP Postfix``."""
    first_line = text.splitlines()[0] if text.splitlines() else text
    if not _GREETING_RE.match(first_line):
        return None
    body = _strip_codes(text)
    if "SMTP" not in body.upper():
        return None
    # Product commonly follows the ESMTP token: "... ESMTP Postfix".
    upper = body.upper()
    idx = upper.find("ESMTP")
    tail = body[idx + len("ESMTP"):].strip() if idx != -1 else body
    product, version = _extract_product_version(tail)
    return ServiceInfo(service="smtp", product=product, version=version)


_VERSION_TOKEN_RE = re.compile(r"(?P<ver>\d+(?:\.\d+){1,3}[A-Za-z0-9.\-_]*)")


def _split_software_version(token: str) -> tuple[str | None, str | None]:
    """Split ``product/version`` or ``product_version`` into two parts."""
    if not token:
        return None, None
    for sep in ("/", "_"):
        if sep in token:
            product, _, version = token.partition(sep)
            return (product or None), (version or None)
    return token, None


def _extract_product_version(text: str) -> tuple[str | None, str | None]:
    """Extract a product name and version from a free-form banner fragment."""
    text = text.strip()
    if not text:
        return None, None
    version_match = _VERSION_TOKEN_RE.search(text)
    if version_match:
        version = version_match.group("ver")
        before = text[: version_match.start()].strip().strip("/_,")
        # The product name is usually the word immediately before the version.
        product = before.split()[-1] if before.split() else None
    else:
        version = None
        product = text.split()[0] if text.split() else None
    return (product or None), version
