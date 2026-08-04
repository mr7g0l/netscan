"""Asynchronous TCP connect scanner.

Implements a non-privileged TCP *connect* scan using :mod:`asyncio`. Each
target/port pair is probed by completing a full TCP handshake. Concurrency is
bounded by a semaphore, an optional token-bucket rate limiter throttles the
connection rate, and every connection is guarded by a timeout so the scan never
hangs on an unresponsive host.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from dataclasses import dataclass
from enum import StrEnum

from .fingerprint import ServiceInfo, fingerprint, get_probe

DEFAULT_TIMEOUT = 1.0
DEFAULT_WORKERS = 100
BANNER_BYTES = 4096


class PortState(StrEnum):
    """The observed state of a scanned TCP port.

    A :class:`~enum.StrEnum` so members compare and serialise as their value.
    """

    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


@dataclass(frozen=True)
class ScanResult:
    """The outcome of scanning a single host/port pair.

    Attributes:
        host: The scanned host (IP or hostname).
        port: The scanned TCP port.
        state: The observed :class:`PortState`.
        service: Identified service metadata for open ports, else ``None``.
        latency_ms: Connection latency in milliseconds for open ports.
        error: A short error description for closed/filtered ports.
    """

    host: str
    port: int
    state: PortState
    service: ServiceInfo | None = None
    latency_ms: float | None = None
    error: str | None = None


@dataclass
class ScanConfig:
    """Configuration for a scan run.

    Attributes:
        ports: Ports to scan on every host.
        workers: Maximum number of concurrent connection attempts.
        timeout: Per-connection timeout in seconds.
        rate: Maximum new connections per second (``None`` disables limiting).
        grab_banner: Whether to attempt banner grabbing / fingerprinting.
    """

    ports: list[int]
    workers: int = DEFAULT_WORKERS
    timeout: float = DEFAULT_TIMEOUT
    rate: float | None = None
    grab_banner: bool = True

    def __post_init__(self) -> None:
        if self.workers <= 0:
            raise ValueError("workers must be a positive integer")
        if self.timeout <= 0:
            raise ValueError("timeout must be positive")
        if self.rate is not None and self.rate <= 0:
            raise ValueError("rate must be positive when provided")


class RateLimiter:
    """A simple asyncio token-bucket rate limiter.

    Allows at most ``rate`` acquisitions per second on average, smoothing bursts
    by spacing tokens evenly. A ``rate`` of ``None`` makes acquisition a no-op.
    """

    def __init__(self, rate: float | None) -> None:
        self._rate = rate
        self._lock = asyncio.Lock()
        # Time (monotonic) at which the next token becomes available.
        self._next_time = 0.0

    async def acquire(self) -> None:
        """Block until a token is available, honouring the configured rate."""
        if self._rate is None:
            return
        interval = 1.0 / self._rate
        async with self._lock:
            now = time.monotonic()
            wait = self._next_time - now
            if wait > 0:
                await asyncio.sleep(wait)
                self._next_time += interval
            else:
                self._next_time = now + interval


async def _grab_banner(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    host: str,
    port: int,
    timeout: float,
) -> bytes | None:
    """Send an appropriate probe and read the initial service banner.

    Never raises: any I/O error results in ``None`` (no banner).
    """
    try:
        probe = get_probe(port, host)
        if probe:
            writer.write(probe)
            await asyncio.wait_for(writer.drain(), timeout=timeout)
        data = await asyncio.wait_for(reader.read(BANNER_BYTES), timeout=timeout)
        return data or None
    except (TimeoutError, OSError, asyncio.IncompleteReadError):
        return None


async def scan_port(
    host: str,
    port: int,
    config: ScanConfig,
    limiter: RateLimiter,
    semaphore: asyncio.Semaphore,
) -> ScanResult:
    """Scan a single host/port pair and return a :class:`ScanResult`.

    This function is exception-safe: unreachable hosts, refused connections and
    timeouts are all mapped to a result state, never a raised exception.
    """
    async with semaphore:
        await limiter.acquire()
        start = time.monotonic()
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=config.timeout
            )
            latency_ms = (time.monotonic() - start) * 1000.0

            banner: bytes | None = None
            if config.grab_banner:
                banner = await _grab_banner(
                    reader, writer, host, port, config.timeout
                )
            service = fingerprint(port, banner)
            return ScanResult(
                host=host,
                port=port,
                state=PortState.OPEN,
                service=service,
                latency_ms=round(latency_ms, 2),
            )
        except TimeoutError:
            return ScanResult(
                host=host, port=port, state=PortState.FILTERED, error="timeout"
            )
        except ConnectionRefusedError:
            return ScanResult(
                host=host, port=port, state=PortState.CLOSED, error="refused"
            )
        except (OSError, asyncio.IncompleteReadError) as exc:
            # Unreachable host, reset connection, DNS failure, etc.
            return ScanResult(
                host=host,
                port=port,
                state=PortState.FILTERED,
                error=type(exc).__name__,
            )
        finally:
            if writer is not None:
                writer.close()
                with contextlib.suppress(OSError, TimeoutError):
                    await writer.wait_closed()


async def scan_async(hosts: list[str], config: ScanConfig) -> list[ScanResult]:
    """Scan every ``port`` in ``config`` across all ``hosts`` concurrently.

    Args:
        hosts: Host strings (IPs or hostnames) to scan.
        config: The scan configuration.

    Returns:
        Results for every host/port pair, ordered by host then port.
    """
    semaphore = asyncio.Semaphore(config.workers)
    limiter = RateLimiter(config.rate)

    tasks = [
        asyncio.create_task(scan_port(host, port, config, limiter, semaphore))
        for host in hosts
        for port in config.ports
    ]
    results = await asyncio.gather(*tasks)
    return sorted(results, key=lambda r: (r.host, r.port))


def scan(hosts: list[str], config: ScanConfig) -> list[ScanResult]:
    """Synchronous wrapper around :func:`scan_async`."""
    return asyncio.run(scan_async(hosts, config))
