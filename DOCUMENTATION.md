# labctl — Project Documentation

A deep-dive guide to what labctl is, how to run it, how the code is organized,
and exactly how data flows from a typed command to a running Docker target. It assumes no prior knowledge of the codebase.

---

## 1. What labctl is

**labctl** is a small command-line tool for spinning up and tearing down
**Docker-based, intentionally-vulnerable practice targets** (e.g. OWASP Juice
Shop, DVWA) for a personal cybersecurity home lab. The goal is ergonomics:
instead of remembering and retyping long `docker run` incantations, you keep a
catalog of targets and drive them with a few verbs:

```
labctl list                # what targets exist, and which are running
labctl up   juice-shop     # start one
labctl status              # what's running right now
labctl logs juice-shop     # print its container logs
labctl down juice-shop     # stop it   (or: labctl down --all)
```

The tool itself launches and tracks containers; it does **not** ship the
vulnerable images (Docker pulls those on first `up`). Targets are described in
a plain YAML **catalog**, so adding a new one is a data edit, not a code
change.

---

## 2. Repository layout

```
labctl/
├── README.md                     # quick-start
├── DOCUMENTATION.md              # this file
├── pyproject.toml                # Python packaging + tooling config
├── requirements.txt              # runtime dep (pyyaml)
├── requirements-dev.txt          # dev deps (pytest, ruff, flask)
│
├── labctl/                       # ── the CLI package ──
│   ├── __init__.py               # __version__
│   ├── catalog.py                # Target model + YAML catalog loader
│   ├── docker_backend.py         # thin wrapper over the `docker` CLI
│   ├── cli.py                    # argparse parser + command dispatch
│   ├── attacks.py                # `labctl attack`: loopback-only attack traffic
│   ├── telemetry.py              # access-log parsing and classification
│   ├── siem.py                   # optional push to the SIEM collector
│   ├── generated_signatures.py   # compiled from the SIEM's Sigma rules
│   └── data/
│       └── catalog.yaml          # bundled target catalog
│
├── dashboard/                    # optional read-only Flask dashboard
├── tools/                        # access-log traffic simulator
└── tests/                        # pytest suite
```

---

## 3. How to run it

Requires Python 3.10+ and Docker (for real container operations).

```bash
python3 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e ".[dev,dashboard]"    # pyyaml + pytest + ruff + flask

labctl list                          # or: python -m labctl.cli list
labctl up juice-shop
pytest                               # run the test suite
ruff check .
```

### Environment variables

| Variable | Effect |
|---|---|
| `LABCTL_ACCESS_LOG` | Access log that `watch`, the dashboard and the simulator share. |
| `LABCTL_DASHBOARD_PORT`, `LABCTL_DASHBOARD_MAX_EVENTS` | Dashboard port (5000) and how many requests it keeps (5000). |
| `LABCTL_SIEM_EMIT` | `0` turns the push to the SIEM off. |
| `SOC_INGEST_HOST`, `SOC_INGEST_PORT` | Where the collector listens (default `127.0.0.1:5140`). |

---

## 4. The data model

Everything centers on a **Target** — one entry in the catalog.

### 4.1 catalog.yaml

```yaml
targets:
  - name: juice-shop                        # unique key; also the CLI argument
    image: bkimminich/juice-shop            # Docker image to run
    description: "OWASP Juice Shop ..."      # shown by `list`
    ports:
      3000: 3000                             # container_port: host_port
    notes: "Once running, open http://localhost:3000"
```

- `name` and `image` are **required**; a missing one is a hard error.
- `ports` maps **container port → host port** (note the direction).
- `name` must be **unique** across the catalog (duplicates are rejected).
- Unknown keys are ignored, so the format is forward-compatible.

### 4.2 Target in code

| Field | Type in `catalog.py` |
|---|---|
| name | `str` |
| image | `str` |
| description | `str` |
| ports | `dict[int, int]` (container -> host) |
| notes | `str` |
| **container_name** | `f"labctl-{name}"` |

The **`labctl-` prefix** is important: it namespaces our containers so labctl
can find them (`docker ps --filter name=^labctl-`) and leaves out everything
else on your machine. Do not give a container of your own that prefix.

---

## 5. Architecture: the three layers

A three-layer pipeline. Data flows top to bottom; errors bubble back up as typed exceptions.

```
cli.py              parse argv, dispatch, format output, exit codes
   |  Target / Container
docker_backend.py   what to ask docker, what its answer means
   |  argv vector
subprocess.run      spawn `docker`, no shell
```

### 5.1 Catalog layer — loading & parsing

**Responsibility:** turn `catalog.yaml` into validated `Target` objects.

`catalog.py` uses `yaml.safe_load`, then validates: the root
must be a mapping, `targets` must be non-empty, each entry needs `name` and
`image`, port keys/values are coerced to `int`, duplicate names raise, and
malformed fields raise `CatalogError` rather than leaking a raw exception.

Failures in this layer surface as `CatalogError`.

### 5.2 Backend layer

Free functions in `docker_backend.py`: `is_running`, `start`, `stop`,
`running_containers`, `list_running`, `published_bindings`, `create_network`,
`is_contained`, `logs` and a few helpers. Each one that calls docker takes
an injectable `runner` (a `subprocess.run` wrapper by default) so tests can
pass a fake. `running_containers` returns every container with the `labctl-`
prefix; `list_running` narrows that to catalog names.

### 5.3 Execution layer

`docker` is always spawned with an explicit argument vector, never a string
handed to a shell. Names, images and ports from the catalog therefore cannot
be reinterpreted as shell syntax.

---

## 6. Command workflow (control flow)

Every invocation follows the same skeleton:

```
argv
  │
  ▼
parse command + args ──► (no/unknown command) ──► print usage, exit 2
  │
  ▼
load_catalog()  ──► (missing/malformed) ──► "Error: ...", exit 1
  │
  ▼
dispatch to handler ──► perform backend op ──► (DockerError) ──► "Error: ...", exit 1
  │
  ▼
format result to stdout, exit 0
```

### Per-command behavior and exit codes

| Command | What it does | Exit codes |
|---|---|---|
| `list` | Print every catalog target, marking running ones. Uses **one** `docker ps` for the whole listing. If Docker is unavailable, targets are shown with `[docker unavailable]`. | `0` |
| `up <name>` | Start the target's container (`docker run -d --rm ...`), published on `127.0.0.1` only, alone on a network with no route out, and stop it again if docker did not set that up. | `0` ok · `1` unknown target / already running / docker error · `2` no name given |
| `down <name>` | Stop the container and remove its network. Works for a name `status` shows even if the catalog lost it. | `0` · `1` unknown / not running / declined / error, or no name given · `2` name together with `--all` |
| `down --all` | Stop every running `labctl-` container and remove their networks. One that matches no catalog name or image is asked about first; `--yes` skips the question. | `0` all stopped · `1` docker error, or some failed or were left running |
| `status` | List running `labctl-` containers with the bindings docker reports, and whether each is contained. | `0` · `1` docker error |
| `logs <name>` | Print the container's logs, stdout and stderr. | `0` · `1` unknown / not running / error · `2` no name |
| `watch` | Follow the access log and push each request to the SIEM; says when it is not sending. | `0` on Ctrl+C · `1` log cannot be read · `2` bad `--poll-interval` |
| `attack <name>` | Send the attack payloads to the port docker reports for the target, loopback only. | `0` · `1` unknown / not running / docker error / no loopback port / bad `--count` / nothing delivered · `2` no name |
| (none/unknown) | Print usage. | `2` |

**Mutual exclusivity:** `down --all <name>` is rejected (you can't pass both).

---

## 7. IO pipeline in detail

This section traces the *exact* input → transformation → output path for the
representative commands.

### 7.1 `labctl up juice-shop`

```
INPUT   argv = ["up", "juice-shop"]
  │
  ├─ CLI: command="up", name="juice-shop"
  │
  ├─ load_catalog():
  │     read catalog.yaml (UTF-8) ─► parse ─► { "juice-shop": Target{...}, "dvwa": ... }
  │
  ├─ targets.get("juice-shop") ─► Target{ image=bkimminich/juice-shop,
  │                                        ports=(3000→3000),
  │                                        container_name="labctl-juice-shop" }
  │
  ├─ start(target):
  │     is_running? ── docker ps --filter name=^labctl-juice-shop$ --format {{.Names}}
  │        (empty output → not running)
  │     host port already taken? ─► raise DockerError naming the port
  │     docker network create labctl-juice-shop, with a default route to nowhere,
  │        no masquerading (a throwaway network comes first, to learn a free subnet)
  │     build argv:
  │        ["docker","run","-d","--rm","--name","labctl-juice-shop",
  │         "--network","labctl-juice-shop","--dns","127.0.0.1",
  │         "--cap-drop","NET_RAW",
  │         "-p","127.0.0.1:3000:3000","bkimminich/juice-shop"]
  │     spawn (no shell) ─► capture stdout(container id)/stderr, returncode
  │        returncode != 0 ─► raise DockerError("failed to start ...": <stderr>)
  │     is_contained? ── docker inspect (no ─► remove it, raise DockerError)
  │
OUTPUT  stdout: "Started 'juice-shop' (bound to 127.0.0.1)."
                "  http://localhost:3000  -> container port 3000"
                "  It has no route to the internet or to other targets."
                "  Once running, open http://localhost:3000"     (from notes)
        exit 0
```

Note the **port direction flip**: the catalog stores `container:host`
(`3000:3000`), the `docker run -p` flag wants
`address:host:container` (`127.0.0.1:8080:80` for DVWA), and `list` prints `host->container`.

### 7.2 `labctl list`

```
load_catalog() ─► targets (ordered)
  │
  ├─ list_running(targets):
  │     docker ps --filter name=^labctl- --format "{{.Names}}\t{{.Image}}"   (ONE call)
  │        ─► set of running container names
  │        ─► intersect with catalog container_names ─► ["juice-shop", ...]
  │     (docker error: caught ─► every target flagged [docker unavailable])
  │
  └─ for each target, print:
        "<name>[ status]"
        "  <description>"
        "  image: <image>  ports: <host->container, ...>"
```

---

## 8. Error handling model

Errors are **typed exceptions**, caught at the CLI boundary and turned into a
clean `Error: <message>` on stderr plus a non-zero exit code — never a stack
trace or crash.

```
CatalogError      ← catalog missing / malformed / duplicate / bad port
DockerError       ← docker missing, `docker` command failed, already/not running
```

The `runner` injection point exists precisely so the "docker failed"
and "docker missing" branches are unit-testable without a real daemon.

---

## 9. Testing

`pytest` covers catalog loading, docker command-building against a fake
runner, CLI dispatch and output through `main()`, the SIEM hook against a real
local socket, and the attack payloads against the IPS rules when that checkout
is beside this one. None of it needs Docker. CI runs it on Linux and Windows.
(Do one
manual `labctl up juice-shop` with real Docker to confirm end-to-end.)

---

## 10. Extending labctl

- **Add a target:** append an entry to `catalog.yaml` (`name`, `image`,
  `ports`, and optionally `description`/`notes`). No code change needed.
- **Add a command:** register a subparser in `cli.py`, add a handler, and — if it touches containers —
  a backend function. Keep argv-vector spawning (never build a shell string).

---

## 11. Design principles worth knowing

1. **Data over code.** Targets are a YAML file you can read and edit by hand;
   there is intentionally no database.
2. **Shell-free execution.** `docker` is always launched with an explicit
   argument vector, closing off command injection from catalog-sourced values.
3. **Dependency-minimal.** The CLI needs only `pyyaml`.
4. **Testable seams.** The `runner` injection point lets the whole backend be
   tested without Docker.
5. **Say what is so.** `status` reads bindings back from docker, and `watch`
   reports when nothing is reaching the SIEM.
