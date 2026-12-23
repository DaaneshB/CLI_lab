# labctl — Session Overview

> **Historical.** The dashboard described here (`dashboard/`, Flask) was removed on
> 2026-12-23. The SIEM's dashboard shows this traffic now, fed by `labctl watch`.

## Goal

labctl is a CLI that spins up intentionally-vulnerable Docker targets (OWASP
Juice Shop, DVWA) for security practice. It had no visibility into what
traffic actually reached those targets. The goal was to add the missing half
— a **live SIEM-style dashboard** monitoring the traffic hitting the lab —
plus a simulator so it demos anywhere, even with Docker stopped. Work was
scoped to the `labctl/` repo, built on the existing history, with the same
guardrails proven on the IPS project.

## How it was executed

The now-public `github.com/DaaneshB/labctl` was cloned fresh and read end to
end (catalog, CLI, docker backend, existing tests, and the README roadmap)
before writing code. The natural "traffic to monitor" was identified as the
HTTP access logs the vulnerable web-app containers already emit. Everything
was built in a sandbox and synced into the Personal Development folder. Each
new or changed file landed in exactly **two focused commits**. The full stack
was smoke-tested live (simulator → access log → SSE → dashboard) before
finalizing. Result: 28 new commits on top of the original, 64 tests passing
(36 original + 28 new).

## Why it was built this way

Two principles drove the design. First, **reuse, don't modify**: the new code
sits beside the existing modules and consumes their real interfaces
(`load_catalog()`, `list_running()`) unchanged — the CLI, catalog, and docker
backend were untouched. Second, **demoable without lying**: the dashboard
reads the standard NCSA combined-format access log that Apache/nginx already
produce, so it works against a real container's log unchanged; the simulator
generates that same format so the SIEM can be shown without Docker. This
mirrors labctl's own existing "offline fallback" philosophy (the native build
already runs without Docker). A test enforces honesty — every attack the
simulator emits must be flagged by the production classifier.

## What each feature does

**Telemetry (`labctl/telemetry.py`)** — Parses combined-format access-log
lines into structured request events, classifies hostile ones (SQL injection,
XSS, path traversal, command injection, LFI/RFI, and automated scanners by
user-agent), tails the log live, and aggregates it server-side (by HTTP
status class, by attack type, per target, top sources, top paths, top
attackers, per-minute timeline). The regex uses non-greedy, anchored fields
so an embedded quote in an attack payload can't corrupt parsing, and request
splitting never raises on the malformed request lines attack traffic loves.
This is deliberately a small signature table, not a full detection engine —
that's the separate IPS project.

**Lab traffic simulator (`tools/lab_traffic_simulator.py`)** — Writes benign
browsing plus attack requests (against Juice Shop / DVWA paths, with real
tool user-agents like sqlmap and Nikto) to the log the dashboard tails, so
the SIEM can be demonstrated with no Docker and no real attackers. The core
generator is pure and seedable for tests; the CLI (`--rate`, `--duration`,
`--attack-ratio`, `--seed`, `--log-file`) flushes each line so the dashboard
sees it instantly. RFC 5737 documentation IPs throughout; write errors are
caught rather than crashing the demo.

**Lab status (`dashboard/lab_status.py`)** — Combines the catalog with
running-container state for the dashboard, reusing the existing docker backend
so the dashboard issues no docker commands itself. It never raises: Docker
being down (the normal case between lab sessions) degrades to "unknown" rather
than falsely reporting targets as stopped — the exact rule `cmd_list` already
follows. Also resolves the shared access-log path via `LABCTL_ACCESS_LOG`.

**Dashboard server (`dashboard/app.py`)** — Flask app with `/api/lab` (status),
`/api/stats` (aggregates), `/api/traffic/recent` (backfill), and
`/api/traffic/stream` (live SSE). Read-only by construction — enforced by a
test asserting the URL map exposes only GET methods — so a monitoring surface
can never become a control plane against the vulnerable apps it watches. Binds
to localhost only.

**Dashboard UI (`dashboard/static/index.html`)** — Single-file SOC-style page:
summary cards (total requests, attack requests, unique sources, targets
running), a lab-status panel with per-target running indicators, a live
traffic feed, requests-over-time and attack-mix charts, and top-attackers /
top-paths tables. Every value is HTML-escaped because the feed renders live
attack payloads aimed at the vulnerable apps — otherwise the SIEM itself would
be XSS-able by the traffic it monitors.

**Tests + `learning.md`** — 28 new tests covering parsing edge cases (quote
injection, dash/missing fields, malformed lines), classification, aggregation,
offline degradation, the read-only route contract, and the simulator honesty
property. `learning.md` documents every decision and closes with how the
pipeline maps to a real SOC data path (log source → collector → detection →
SIEM → analyst view) — the honest, defensible framing for an interview.

## Running it

```bash
pip install -e ".[dashboard]"                  # adds Flask; core stays pyyaml-only
python -m dashboard.app                         # terminal 1
python tools/lab_traffic_simulator.py --rate 5  # terminal 2
# open http://127.0.0.1:5000
```

For real traffic, point `LABCTL_ACCESS_LOG` at a running container's access
log instead of the simulator output — same parser, same code path.

Status: committed locally, **not yet pushed** — run `git push` from the
labctl folder to publish.
