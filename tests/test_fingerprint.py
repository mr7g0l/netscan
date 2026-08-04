"""Tests for banner-based service fingerprinting using simulated banners."""

from __future__ import annotations

import pytest

from netscan.fingerprint import (
    HTTP_PORTS,
    ServiceInfo,
    fingerprint,
    get_probe,
)


def test_ssh_openssh():
    banner = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4\r\n"
    info = fingerprint(22, banner)
    assert info.service == "ssh"
    assert info.product == "OpenSSH"
    assert info.version.startswith("8.9p1")


def test_ssh_dropbear():
    info = fingerprint(22, b"SSH-2.0-dropbear_2022.83\r\n")
    assert info.service == "ssh"
    assert info.product == "dropbear"
    assert info.version == "2022.83"


def test_http_nginx():
    banner = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: nginx/1.25.3\r\n"
        b"Content-Type: text/html\r\n\r\n"
    )
    info = fingerprint(80, banner)
    assert info.service == "http"
    assert info.product == "nginx"
    assert info.version == "1.25.3"


def test_http_apache_with_os():
    banner = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: Apache/2.4.58 (Ubuntu)\r\n\r\n"
    )
    info = fingerprint(8080, banner)
    assert info.service == "http"
    assert info.product == "Apache"
    assert info.version == "2.4.58"


def test_http_no_server_header():
    info = fingerprint(80, b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
    assert info.service == "http"
    assert info.product is None
    assert info.version is None


def test_ftp_vsftpd():
    info = fingerprint(21, b"220 (vsFTPd 3.0.5)\r\n")
    assert info.service == "ftp"
    assert info.product == "vsFTPd"
    assert info.version == "3.0.5"


def test_ftp_proftpd_multiline():
    banner = b"220-Welcome\r\n220 ProFTPD 1.3.7a Server ready\r\n"
    info = fingerprint(21, banner)
    assert info.service == "ftp"
    assert info.product == "ProFTPD"
    assert info.version == "1.3.7a"


def test_smtp_postfix():
    info = fingerprint(25, b"220 mail.example.com ESMTP Postfix\r\n")
    assert info.service == "smtp"
    assert info.product == "Postfix"


def test_smtp_exim_with_version():
    banner = b"220 mx.example.org ESMTP Exim 4.96 Mon, 01 Jan 2024 00:00:00\r\n"
    info = fingerprint(25, banner)
    assert info.service == "smtp"
    assert info.product == "Exim"
    assert info.version == "4.96"


def test_no_banner_falls_back_to_port_table():
    info = fingerprint(3306, None)
    assert info.service == "mysql"
    assert info.product is None
    assert info.raw_banner is None


def test_unknown_port_no_banner():
    info = fingerprint(64999, None)
    assert info == ServiceInfo(service=None, raw_banner=None)


def test_unrecognized_banner_falls_back_to_port():
    info = fingerprint(22, b"random noise data")
    # Banner not matched, but port 22 is registered as ssh.
    assert info.service == "ssh"
    assert info.raw_banner == "random noise data"


def test_describe():
    info = ServiceInfo(service="http", product="nginx", version="1.25.3")
    assert info.describe() == "http nginx 1.25.3"
    assert ServiceInfo().describe() == "unknown"


@pytest.mark.parametrize("port", sorted(HTTP_PORTS))
def test_http_probe_sent_for_http_ports(port):
    probe = get_probe(port, host="example.com")
    assert probe.startswith(b"GET / HTTP/1.0")
    assert b"Host: example.com" in probe


def test_no_probe_for_ssh():
    assert get_probe(22) == b""
