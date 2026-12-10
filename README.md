# labctl

A small CLI for spinning up and tearing down Docker-based vulnerable web
app targets, for personal cybersecurity practice at home. One command to
start a target, one to stop it -- no manual `docker run` flag-juggling
every time you want to practice.

**Status: v0.1 (MVP).** Environment control only -- no findings/notes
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
actually worked. This repository has three top-level directories, and
setuptools refuses to guess which is the package in a flat layout with more
than one -- so the install failed with "Multiple top-level packages
discovered" and the fallback quietly covered for it, which also meant the
`labctl` console script below could not be installed. `pyproject.toml` now
declares the package explicitly. Found the first time a virtual environment
was built from that file.

## Usage

```bash
labctl list                   # see available targets
labctl up juice-shop          # start a target (loopback only)
labctl up juice-shop --expose # publish on all interfaces -- warns, and means it
labctl status                 # what's running, and where it is bound
labctl down juice-shop        # stop it
labctl down --all             # stop everything labctl started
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

`--expose` publishes on every interface instead, and prints a warning each
time. It exists for the case where the lab genuinely runs on a VM you reach
over the network. On a shared network it makes a known-exploitable application
reachable by anyone who can route to the host.

`labctl status` reads the bindings back from docker rather than assuming, so a
container started by an older version — or with `--expose` — is shown as
`EXPOSED` rather than taken on trust.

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

## Native build (C++, v0.2 — experimental)

A native C++17 port lives under `cpp/`. It mirrors the Python CLI
(`list`/`up`/`down`/`status`/`logs`) but is built around a shell-free process
runner: `docker` is always launched with an explicit argv vector (POSIX
`fork`/`execvp`, Windows `CreateProcess`), never a command string handed to a
shell. Target names, images and ports read from the catalog therefore cannot
be re-interpreted as shell syntax, so there is no command-injection surface.
The catalog is parsed by a small purpose-built reader, keeping the port
dependency-free (no YAML library on the trusted path).

```bash
cmake -S cpp -B cpp/build
cmake --build cpp/build
ctest --test-dir cpp/build        # runs the unit tests (fake docker runner)
cpp/build/labctl list
```

The build copies `cpp/data/catalog.yaml` next to the binary; set
`LABCTL_CATALOG` to point at a different catalog file.

### Offline mode (no Docker)

If the `docker` CLI isn't installed, the native build falls back to a local
file-backed state store instead of failing: `up`/`down` record which targets
are "running" in a plain-text file, and `status`/`list` read it back. This
keeps labctl usable (and demoable) on a machine without Docker -- no
containers are actually launched, and `logs` returns an offline placeholder.

The state file lives next to the catalog (`data/labctl-state.txt`); override
it with `LABCTL_STATE`. Backend selection is automatic but can be forced:

```bash
LABCTL_BACKEND=local  labctl up juice-shop   # force offline state store
LABCTL_BACKEND=docker labctl up juice-shop   # force real Docker
```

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
- `labctl down --all` / cleanup of anything left running
