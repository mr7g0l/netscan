# netscan

[![CI](https://github.com/mr7security/netscan/actions/workflows/ci.yml/badge.svg)](https://github.com/mr7security/netscan/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)

A small, educational TCP network scanner and service fingerprinter — a
"mini-nmap" written in pure Python 3.11+ (standard library only; `rich` is an
optional dependency used only to prettify the console table).

netscan performs non-privileged TCP **connect** scans, detects open ports, and
tries to identify the service and its version by grabbing the initial banner
(supported protocols: HTTP, SSH, FTP, SMTP). When no banner is available it
falls back to a well-known port → service table.

> ⚠️ **Ethical & legal notice**
> netscan is provided for **educational purposes and authorised testing only**.
> Scanning hosts or networks without **explicit permission is illegal** in many
> jurisdictions. Only use this tool against systems you **own** or have
> **written authorisation** to test. You are solely responsible for how you use
> it. When in doubt, don't scan.

## Features

- TCP connect scan over one or many hosts.
- Targets as a single **IP**, **CIDR** range (`192.168.1.0/24`) or **hostname**.
- Ports as a **list** (`22,80,443`), **range** (`1-1024`), or `--top-ports N`.
- Configurable **concurrency** (`--workers`) via `asyncio`, with a
  per-connection **timeout** (`--timeout`).
- Optional **rate limiting** (`--rate` connections/second) to avoid saturating
  the network.
- **Banner grabbing** and version fingerprinting for HTTP, SSH, FTP and SMTP.
- Basic service detection by known port when no banner is returned.
- Output as a **readable table** or machine-readable **JSON** (`--json`).
- Robust error handling: unreachable hosts, refused connections and timeouts are
  reported as port states — the scanner never crashes on them.

## Installation

Requires Python **3.11+**.

```bash
# Clone and install (editable) with the optional rich + dev extras
git clone https://github.com/mr7security/netscan.git
cd netscan
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"      # or: make install-dev
```

For a minimal runtime install (plain-text table, no dev tools):

```bash
pip install -e .             # or: make install
```

This installs a `netscan` console entry point.

## Usage

```text
netscan [-h] [-p PORTS | --top-ports N] [-w WORKERS] [-t TIMEOUT]
        [--rate CPS] [--no-banner] [--json] [--open] [--all] [--version]
        targets [targets ...]
```

### Examples

```bash
# Scan ports 1-1024 on localhost (table output)
netscan 127.0.0.1 -p 1-1024

# Scan the 100 most common ports and emit JSON
netscan 127.0.0.1 --top-ports 100 --json

# Scan a specific list of ports on multiple targets
netscan 127.0.0.1 10.0.0.5 -p 22,80,443

# Scan a whole /24, 200 workers, 0.5s timeout, capped at 500 conn/s
netscan 192.168.1.0/24 --top-ports 50 -w 200 -t 0.5 --rate 500

# Show all ports (including closed/filtered) instead of only open ones
netscan 127.0.0.1 -p 20-25 --all

# Disable banner grabbing (faster, service guessed from port only)
netscan 127.0.0.1 --top-ports 100 --no-banner
```

### Example JSON output

```json
{
  "results": [
    {
      "host": "127.0.0.1",
      "port": 22,
      "state": "open",
      "service": "ssh",
      "product": "OpenSSH",
      "version": "8.9p1",
      "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4",
      "latency_ms": 0.42,
      "error": null
    }
  ],
  "summary": { "hosts": 1, "open": 1, "closed": 0, "filtered": 0 }
}
```

## Pruebas locales / Local testing

All testing is meant to run against **localhost** or **Docker containers you
start yourself**. Do **not** point netscan at any host outside this controlled
environment.

A `docker-compose.yml` is provided that brings up a few well-known services,
bound to `127.0.0.1`, so you can validate scanning and fingerprinting
reproducibly:

| Service      | Image                              | Local port | Fingerprint       |
| ------------ | ---------------------------------- | ---------- | ----------------- |
| nginx (HTTP) | `nginx:1.27-alpine`                | `8080`     | `http nginx …`    |
| OpenSSH      | `linuxserver/openssh-server`       | `2222`     | `ssh OpenSSH …`   |
| Juice Shop   | `bkimminich/juice-shop` (optional) | `3000`     | `http` (Node app) |

Bring the environment up and scan it:

```bash
# Start the test services
docker compose up -d          # or: make compose-up

# Scan them (HTTP on 8080, SSH on 2222, Juice Shop on 3000)
netscan 127.0.0.1 -p 2222,3000,8080

# Same, as JSON
netscan 127.0.0.1 -p 2222,3000,8080 --json

# Tear everything down when you're done
docker compose down           # or: make compose-down
```

You should see the HTTP server identified as `nginx` with a version, and the
SSH server identified as `OpenSSH` with a version.

## Development

```bash
make test      # run the pytest suite
make cov       # run tests with a coverage report
make lint      # run ruff
make fmt       # auto-fix + format with ruff
```

The test suite covers:

- CLI argument parsing (ports, top-ports, targets, flags, error cases),
- CIDR and port-range/list expansion,
- fingerprinting logic against simulated/mocked banners,
- the async scanner against in-process localhost servers,
- JSON and table rendering.

## Project layout

```
netscan/
├── netscan/
│   ├── cli.py          # argparse CLI + entry point
│   ├── scanner.py      # async TCP connect scanner (concurrency, timeout, rate)
│   ├── fingerprint.py  # banner grabbing probes + service/version detection
│   ├── output.py       # table (rich or plain) and JSON rendering
│   ├── ports.py        # top-ports list + port→service table
│   └── targets.py      # CIDR / port list & range expansion
├── tests/              # pytest suite
├── docker-compose.yml  # local test services (nginx, ssh, juice-shop)
├── Makefile            # install / test / lint helpers
└── pyproject.toml      # packaging + tooling config
```

## How it works

1. **Targets & ports** are expanded into a flat list of `(host, port)` pairs.
2. The **scanner** opens a full TCP connection to each pair using `asyncio`,
   bounded by a semaphore (`--workers`) and an optional token-bucket rate
   limiter (`--rate`). Every attempt is wrapped in a timeout (`--timeout`).
3. For open ports, a small protocol-aware **probe** is sent when needed (an HTTP
   request for web ports; text protocols like SSH/FTP/SMTP greet on connect),
   and the response **banner** is read.
4. The **fingerprinter** parses the banner to extract the service, product and
   version, falling back to the port table when nothing matches.
5. Results are rendered as a **table** or **JSON**.

## License

MIT. See `pyproject.toml`.
