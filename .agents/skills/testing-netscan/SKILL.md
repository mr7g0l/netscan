---
name: testing-netscan
description: How to run and validate the netscan CLI locally against docker test services. Use when testing netscan scanning/fingerprinting or reproducing scan results.
---

# Testing netscan locally

## Environment
- netscan needs Python 3.11+. A venv is at `.venv` (create with `~/.pyenv/versions/3.11.11/bin/python -m venv .venv`, then `.venv/bin/pip install -e ".[dev]"`).
- Run the CLI as `.venv/bin/netscan ...` (or `source .venv/bin/activate` first).

## Local test services (docker-compose)
`docker compose up -d` starts, bound to 127.0.0.1:
- nginx  -> host port **8080** (fingerprints as `http nginx <ver>`)
- openssh -> host port **2222** (fingerprints as `ssh OpenSSH <ver>`)
- juice-shop -> host port **3000** (fingerprints as `http`, no Server header so no product)

Note: these use non-standard host ports, so they are NOT covered by `--top-ports`. Target them explicitly with `-p 2222,3000,8080`.

## Verification commands
```bash
# Table: expect 2222=ssh OpenSSH, 8080=http nginx, 3000=http; "3 open"
.venv/bin/netscan 127.0.0.1 -p 2222,3000,8080 -t 2

# Valid JSON: json.load must succeed; ssh/nginx product+version populated
.venv/bin/netscan 127.0.0.1 -p 2222,3000,8080 -t 2 --json | python -m json.tool

# Robustness: closed port -> state closed/filtered, exit code 0, no traceback
.venv/bin/netscan 127.0.0.1 -p 9 -t 1 --all; echo $?

# Acceptance: valid JSON with exactly 100 results
.venv/bin/netscan 127.0.0.1 --top-ports 100 --json | python -m json.tool
```

## Gotchas
- The ethical-use notice is printed to **stderr** before table output; it does NOT pollute stdout/JSON. Pipe stdout only (`2>/dev/null`) when parsing JSON.
- `rich` (optional) renders the table; without it a plain-text table is used.

## Unit tests / lint
```bash
.venv/bin/pytest
.venv/bin/ruff check netscan tests
```
