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
  with your user able to run `docker` without `sudo`. On Windows and macOS
  that is Docker Desktop; start it before `labctl up`.
- Git

## Setup

On Windows, in PowerShell:

```powershell
git clone https://github.com/DaaneshB/CLI_lab
cd CLI_lab
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

If PowerShell says that running scripts is disabled, allow it for your user
once with `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, then activate
again. Every new terminal needs the `cd` and the activation line.

On Linux or macOS:

```bash
git clone https://github.com/DaaneshB/CLI_lab
cd CLI_lab
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

If this checkout sits inside the [SIEM](https://github.com/DaaneshB/SIEM)'s,
its `scripts\setup-venvs.ps1` sets up all three projects at once.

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

One at a time; `watch` runs until Ctrl+C. The first `up` of a target downloads
its image, which can take minutes and prints nothing until it is done.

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

Or without installing it: `pip install -r requirements.txt`, then
`python -m labctl.cli <command>` from the repo root.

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

## Seeing the traffic

labctl has no dashboard of its own. `labctl watch` follows an access log in the
combined format (what Apache, nginx and DVWA write) and sends each request to
the [SIEM](https://github.com/DaaneshB/SIEM)'s collector on `127.0.0.1:5140`,
and the SIEM's dashboard shows it on <http://127.0.0.1:5100>. Its README says
how to start both. The SIEM is optional: without it, `watch` prints each
request and says that nothing is being sent.

A target started with `labctl up` keeps its log inside its container, so
`watch` does not see it. For now the log is written by the traffic simulator,
which needs no Docker and sends nothing over the network. In two terminals,
both in this folder with the environment active:

```bash
labctl watch                                  # terminal 1
python tools/lab_traffic_simulator.py         # terminal 2
```

`watch` prints a line for each request, with the attack class if it is one. It
starts with what is written from then on; `--from-start` reads the whole log.
Both use `labctl/data/lab-access.log` unless `LABCTL_ACCESS_LOG` names another
file. Every attack the simulator writes is one labctl's classifier recognises.

Flags: `--rate` requests/sec, `--duration` seconds (0 = until Ctrl+C),
`--attack-ratio`, `--seed` for reproducible runs, `--log-file` to override the
path. Simulated sources use RFC 5737 documentation addresses.

## Roadmap (not in v0.1)

- Findings/notes log tied to each target and session
- VM-based targets (VirtualBox/libvirt), not just Docker
- Recon/scan runner (e.g. store `nmap` output against a target over time)
