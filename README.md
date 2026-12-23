# labctl

A small CLI for spinning up and tearing down Docker-based vulnerable web
app targets, for personal cybersecurity practice at home. One command to
start a target, one to stop it -- no manual `docker run` flag-juggling
every time you want to practice.

**Status: v0.1 (MVP).** Starts and stops targets, sends attack
traffic at them, and feeds an access log to the SIEM. No findings/notes
tracking, no VM support, no recon integration yet. See "Roadmap" below.

## Requirements

- Python 3.10+
- [Docker](https://docs.docker.com/get-docker/), installed and running,
  with your user able to run `docker` without `sudo`

## Setup

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev,dashboard]"
```

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,dashboard]"
```

Or build this one alongside the other two projects in the workspace:
`..\scripts\setup-venvs.ps1`.

The `pip install -r requirements-dev.txt` fallback that used to be here is
gone, and the reason is worth recording: `pip install -e .` had never
actually worked. This repository has several top-level directories, and
setuptools refuses to guess which is the package in a flat layout with more
than one -- so the install failed with "Multiple top-level packages
discovered" and the fallback quietly covered for it, which also meant the
`labctl` console script below could not be installed. `pyproject.toml` now
declares the package explicitly. Found the first time a virtual environment
was built from that file.

## Usage

```bash
labctl list                   # see available targets
labctl up juice-shop          # start a target (loopback only, no internet)
labctl status                 # what's running, where it is bound, whether it is contained
labctl logs juice-shop        # everything the container has written
labctl attack juice-shop      # send attack requests at it, loopback only
labctl watch                  # push the access log to the SIEM as it grows
labctl down juice-shop        # stop it
labctl down --all             # stop everything named labctl-, asking about strangers
```

Or without installing: `python -m labctl.cli <command>` from the repo root.

## Adding a target

Targets live in `labctl/data/catalog.yaml` -- no code changes needed, just
add an entry:

```yaml
targets:
  - name: my-target
    image: some/vulnerable-image
    description: "What it is and why it's useful to practice against"
    ports:
      80: 8081   # container_port: host_port
    notes: "Any login creds or first-run steps"
```

## Safety note

These are intentionally vulnerable applications.

**Ports bind `127.0.0.1` only.** `labctl up` publishes to loopback, so a
target is reachable from this machine and nowhere else. That used to be a note
asking you to be careful; it is now what the tool does.

There is no option to publish anywhere else. If the lab runs on a VM, reach it
through an SSH tunnel (`ssh -L 3000:127.0.0.1:3000 <vm>`).

**A target cannot call out.** Each one is alone on a network of its own, with
no route to the internet or to another target, no name resolution and no raw
sockets. `up` checks that and stops the target if it is not so.

What it can still reach is the machine docker runs on: services there that
listen on every interface, and ports that other containers publish on every
interface. On Linux that machine is your host, so keep both on `127.0.0.1`. On
Docker Desktop it is docker's own virtual machine. This is a fence around a web
app, not a sandbox for malware.

`labctl status` and `labctl down` ask docker, not the catalog. A container
started by an older version can be on every interface, shown as `EXPOSED`, or on
docker's shared network, shown as `NOT CONTAINED`: run `down` and `up` on it. One
whose catalog entry has since been removed is still listed. If its image is not
in the catalog either, `down` asks before stopping it (`--yes` answers for you).

## Running tests

```bash
pytest
ruff check .
```

Docker-related tests use a fake command runner (see `tests/test_docker_backend.py`)
so the suite doesn't require a real Docker daemon. That means passing
tests confirm the command-building logic is correct, not that Docker
itself is installed/working on your machine -- do one manual
`labctl up juice-shop` after setup to confirm end-to-end.

## SIEM Dashboard (v0.2)

A read-only, SOC-style web dashboard for watching the HTTP traffic hitting
your lab targets: live request feed, attack classification (SQLi, XSS, path
traversal, command injection, scanners), requests-over-time and attack-mix
charts, top attacking sources, and lab status (which catalog targets are
running).

```bash
pip install -e ".[dashboard]"     # adds Flask; core CLI stays pyyaml-only
python -m dashboard.app            # http://127.0.0.1:5000
```

It reads a combined-format access log (the format Apache/DVWA and nginx
emit). Point it at a real container's access log via `LABCTL_ACCESS_LOG`, or
use the bundled simulator below to demo it without Docker. The dashboard is
strictly read-only — it cannot start, stop, or reconfigure a target — and
binds to localhost only.

### Demoing without Docker — traffic simulator

`tools/lab_traffic_simulator.py` writes realistic benign + attack access-log
lines to the log the dashboard tails, so you can show the SIEM live on any
machine — no Docker, no containers, no real attack traffic. Every attack line
it emits is run through the same `labctl.telemetry` classifier the dashboard
uses, so nothing on screen is faked.

```bash
python tools/lab_traffic_simulator.py --rate 5 --attack-ratio 0.3
```

Flags: `--rate` requests/sec, `--duration` seconds (0 = until Ctrl+C),
`--attack-ratio`, `--seed` for reproducible runs, `--log-file` to override the
path (defaults to `LABCTL_ACCESS_LOG` or a bundled location). Simulated
sources use RFC 5737 documentation addresses.

## Roadmap (not in v0.1)

- Findings/notes log tied to each target and session
- VM-based targets (VirtualBox/libvirt), not just Docker
- Recon/scan runner (e.g. store `nmap` output against a target over time)
