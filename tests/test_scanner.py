"""Tests for the async scanner against local, in-process servers."""

from __future__ import annotations

import asyncio
import time

import pytest

from netscan.scanner import (
    PortState,
    RateLimiter,
    ScanConfig,
    scan,
    scan_async,
)


def _free_port() -> int:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def _start_banner_server(banner: bytes) -> tuple[asyncio.AbstractServer, int]:
    """Start a server that immediately sends ``banner`` then closes."""

    async def handle(reader, writer):
        writer.write(banner)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port


async def _start_http_server() -> tuple[asyncio.AbstractServer, int]:
    """Start a server that replies to a request with an HTTP response."""

    async def handle(reader, writer):
        await reader.read(1024)
        writer.write(
            b"HTTP/1.1 200 OK\r\nServer: nginx/1.27.0\r\n"
            b"Content-Length: 2\r\n\r\nhi"
        )
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port


@pytest.mark.asyncio
async def test_open_port_with_ssh_banner():
    server, port = await _start_banner_server(b"SSH-2.0-OpenSSH_9.6\r\n")
    async with server:
        config = ScanConfig(ports=[port], timeout=2.0)
        results = await scan_async(["127.0.0.1"], config)
    assert len(results) == 1
    r = results[0]
    assert r.state is PortState.OPEN
    assert r.service is not None
    assert r.service.service == "ssh"
    assert r.service.product == "OpenSSH"
    assert r.latency_ms is not None


@pytest.mark.asyncio
async def test_http_banner_requires_probe():
    server, port = await _start_http_server()
    async with server:
        config = ScanConfig(ports=[port], timeout=2.0)
        results = await scan_async(["127.0.0.1"], config)
    r = results[0]
    assert r.state is PortState.OPEN
    # This port is not a well-known HTTP port, but the server still answered
    # our probe; even without a probe on unknown ports the connection is open.
    assert r.service is not None


@pytest.mark.asyncio
async def test_closed_port_is_closed():
    port = _free_port()  # nothing listening here
    config = ScanConfig(ports=[port], timeout=1.0)
    results = await scan_async(["127.0.0.1"], config)
    r = results[0]
    assert r.state is PortState.CLOSED
    assert r.error == "refused"
    assert r.service is None


@pytest.mark.asyncio
async def test_no_banner_flag_skips_grab():
    server, port = await _start_banner_server(b"SSH-2.0-OpenSSH_9.6\r\n")
    async with server:
        config = ScanConfig(ports=[port], timeout=2.0, grab_banner=False)
        results = await scan_async(["127.0.0.1"], config)
    r = results[0]
    assert r.state is PortState.OPEN
    # With banner grabbing disabled, service comes only from the port table.
    assert r.service is not None
    assert r.service.raw_banner is None


@pytest.mark.asyncio
async def test_results_sorted_by_host_then_port():
    server1, port1 = await _start_banner_server(b"A")
    server2, port2 = await _start_banner_server(b"B")
    lo, hi = sorted([port1, port2])
    async with server1, server2:
        config = ScanConfig(ports=[hi, lo], timeout=2.0)
        results = await scan_async(["127.0.0.1"], config)
    assert [r.port for r in results] == [lo, hi]


def test_sync_scan_wrapper():
    async def run():
        return await _start_banner_server(b"SSH-2.0-OpenSSH_9.6\r\n")

    # Use the sync entry point end to end.
    server, port = asyncio.run(run())
    server.close()
    # Port is now closed; sync scan should report closed without raising.
    results = scan(["127.0.0.1"], ScanConfig(ports=[port], timeout=1.0))
    assert results[0].state in {PortState.CLOSED, PortState.FILTERED}


def test_scanconfig_validation():
    with pytest.raises(ValueError):
        ScanConfig(ports=[80], workers=0)
    with pytest.raises(ValueError):
        ScanConfig(ports=[80], timeout=0)
    with pytest.raises(ValueError):
        ScanConfig(ports=[80], rate=-1)


@pytest.mark.asyncio
async def test_rate_limiter_throttles():
    limiter = RateLimiter(rate=20.0)  # 20/s -> ~50ms between tokens
    start = time.monotonic()
    for _ in range(5):
        await limiter.acquire()
    elapsed = time.monotonic() - start
    # 5 tokens at 20/s should take at least ~0.15s (allowing scheduling slack).
    assert elapsed >= 0.15


@pytest.mark.asyncio
async def test_rate_limiter_none_is_noop():
    limiter = RateLimiter(rate=None)
    start = time.monotonic()
    for _ in range(100):
        await limiter.acquire()
    assert time.monotonic() - start < 0.1
