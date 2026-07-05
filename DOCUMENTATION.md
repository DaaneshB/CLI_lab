# labctl — Project Documentation

A deep-dive guide to what labctl is, how to run it, how the code is organized,
and exactly how data flows from a typed command to a running (or recorded)
Docker target. It assumes no prior knowledge of the codebase.

---

## 1. What labctl is

**labctl** is a small command-line tool for spinning up and tearing down
**Docker-based, intentionally-vulnerable practice targets** (e.g. OWASP Juice
Shop, DVWA) for a personal cybersecurity home lab. The goal is ergonomics:
instead of remembering and retyping long `docker run` incantations, you keep a
catalog of targets and drive them with four verbs:

```
labctl list                # what targets exist, and which are running
labctl up   juice-shop     # start one
labctl status              # what's running right now
labctl logs juice-shop     # tail its container logs
labctl down juice-shop     # stop it   (or: labctl down --all)
```

The tool itself launches and tracks containers; it does **not** ship the
vulnerable images (Docker pulls those on first `up`). Targets are described in
a plain YAML **catalog**, so adding a new one is a data edit, not a code
change.

### Two implementations in one repo

| | Location | Status | Notes |
|---|---|---|---|
| **Python** | `labctl/` | v0.1, reference | Original implementation. Uses `argparse` + `pyyaml`, shells out to `docker` via `subprocess`. |
| **C++** | `cpp/` | v0.2, native port | Same behavior, built around a **shell-free** process runner and a dependency-free YAML reader. Adds an **offline local-state mode** so the tool works without Docker installed. |

Both implementations share the same catalog format, the same commands, the
same output, and the same exit-code conventions. The C++ port is the active
development line; the Python version remains as the readable reference.

---

## 2. Repository layout

```
labctl/
├── README.md                     # quick-start
├── DOCUMENTATION.md              # this file
├── pyproject.toml                # Python packaging + tooling config
├── requirements.txt              # runtime dep (pyyaml)
├── requirements-dev.txt          # dev deps (pytest, ruff)
│
├── labctl/                       # ── Python implementation ──
│   ├── __init__.py               # __version__
│   ├── catalog.py                # Target model + YAML catalog loader
│   ├── docker_backend.py         # thin wrapper over the `docker` CLI
│   ├── cli.py                    # argparse parser + command dispatch
│   └── data/
│       └── catalog.yaml          # bundled target catalog
│
├── tests/                        # ── Python tests (pytest) ──
│   ├── test_catalog.py
│   ├── test_docker_backend.py
│   └── test_cli.py
│
└── cpp/                          # ── C++ implementation ──
    ├── CMakeLists.txt
    ├── data/catalog.yaml         # copied next to the binary at build time
    ├── include/labctl/           # public headers
    │   ├── target.hpp            # Target struct
    │   ├── process.hpp           # shell-free process runner interface
    │   ├── catalog.hpp           # Catalog + loader/parser
    │   ├── docker_backend.hpp    # DockerError + docker ops
    │   ├── backend.hpp           # Backend interface + make_backend()
    │   ├── store.hpp             # LocalStore (offline state)
    │   └── cli.hpp               # cli_main()
    ├── src/                      # implementations of the above
    │   ├── process.cpp
    │   ├── catalog.cpp
    │   ├── docker_backend.cpp
    │   ├── backend.cpp
    │   ├── store.cpp
    │   ├── cli.cpp
    │   └── main.cpp              # entry point -> labctl::cli_main
    └── tests/
        └── tests_main.cpp        # dependency-free test harness
```

---

## 3. How to run it

### 3.1 Python (v0.1)

Requires Python 3.10+ and Docker (for real container operations).

```bash
python3 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e ".[dev]"              # installs pyyaml + pytest + ruff

labctl list                          # or: python -m labctl.cli list
labctl up juice-shop
pytest                               # run the test suite
ruff check .
```

### 3.2 C++ (v0.2)

Requires a C++17 compiler and CMake. No third-party libraries.

```bash
cmake -S cpp -B cpp/build
cmake --build cpp/build
ctest --test-dir cpp/build           # run unit tests (fake docker runner)

cpp/build/labctl list
cpp/build/labctl up juice-shop
```

The build copies `cpp/data/catalog.yaml` next to the produced binary so the
tool works straight out of the build tree.

### 3.3 Environment variables

| Variable | Applies to | Effect |
|---|---|---|
| `LABCTL_CATALOG` | both | Path to the catalog YAML file (overrides the default). |
| `LABCTL_STATE` | C++ | Path to the offline state file (default: `labctl-state.txt` beside the catalog). |
| `LABCTL_BACKEND` | C++ | Force a backend: `docker` or `local`. Otherwise auto-detected. |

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

| Field | Python (`catalog.py`) | C++ (`target.hpp`) |
|---|---|---|
| name | `str` | `std::string` |
| image | `str` | `std::string` |
| description | `str` | `std::string` |
| ports | `dict[int,int]` (container→host) | `vector<pair<int,int>>` (container,host) |
| notes | `str` | `std::string` |
| **container_name** | `f"labctl-{name}"` | `"labctl-" + name` |

The **`labctl-` prefix** is important: it namespaces our containers so labctl
can find *its own* containers (`docker ps --filter name=labctl-`) without ever
touching unrelated containers on your machine.

---

## 5. Architecture: the three layers

Both implementations are the same three-layer pipeline. Data flows top to
bottom; errors bubble back up as typed exceptions.

```
        ┌─────────────────────────────────────────────┐
        │  CLI layer      (cli.py / cli.cpp)           │  argument parsing,
        │  parse argv → dispatch → format output       │  exit codes, printing
        └───────────────────────┬─────────────────────┘
                                 │ Target(s)
        ┌───────────────────────▼─────────────────────┐
        │  Backend layer                               │  "where do targets
        │  Python: docker_backend functions            │   actually run?"
        │  C++:    Backend = Docker | Local (offline)  │
        └───────────────────────┬─────────────────────┘
                                 │ argv vector / state ops
        ┌───────────────────────▼─────────────────────┐
        │  Execution layer                             │  spawn `docker` with
        │  subprocess.run / run_process                │  NO shell, OR read/
        │  (or) LocalStore file I/O                    │  write the state file
        └──────────────────────────────────────────────┘
                                 │
                    ┌────────────┴────────────┐
                    ▼                          ▼
              `docker` CLI              labctl-state.txt
            (real containers)          (offline record)
```

### 5.1 Catalog layer — loading & parsing

**Responsibility:** turn `catalog.yaml` into validated `Target` objects.

- **Python** (`catalog.py`) uses `yaml.safe_load`, then validates: the root
  must be a mapping, `targets` must be non-empty, each entry needs `name` and
  `image`, port keys/values are coerced to `int`, duplicate names raise, and
  malformed fields raise `CatalogError` rather than leaking a raw exception.
- **C++** (`catalog.cpp`) hand-rolls a **line-oriented parser** for the
  restricted format — deliberately no YAML library, to keep the trusted parsing
  surface tiny and dependency-free. It tracks indentation to associate `ports:`
  children with their target, strips inline `# comments` outside quotes,
  unquotes string values, validates ports are integers in `1..65535`, and
  rejects duplicate names. Results live in a `Catalog` object that preserves
  file order and offers `find(name)` lookup.

Failures in this layer surface as `CatalogError`.

### 5.2 Backend layer — deciding what "run" means

**Python** exposes free functions in `docker_backend.py`:
`is_running`, `start`, `stop`, `list_running`, `logs`. Each takes an injectable
`runner` (defaulting to `subprocess.run`) so tests can pass a fake.

**C++** generalizes this into a `Backend` interface (`backend.hpp`) with two
implementations:

- **`DockerBackend`** — delegates to the `docker_backend.cpp` free functions
  (the real thing).
- **`LocalBackend`** — an **offline** backend that records "running" targets in
  a local file via `LocalStore`, launching nothing. This is what makes labctl
  usable on a machine without Docker.

`make_backend()` chooses at startup: if the `docker` CLI is on `PATH`, use
Docker; otherwise fall back to local. `LABCTL_BACKEND` forces either one.
`DockerError` is a subtype of `BackendError`, so the CLI catches both with one
handler.

### 5.3 Execution layer — the actual side effects

- **Docker path:** build an **argv vector** and spawn `docker` directly.
  - Python: `subprocess.run([...], capture_output=True, text=True, encoding="utf-8")`.
  - C++ (`process.cpp`): POSIX `fork` + `execvp`; Windows `CreateProcess`.
    stdout/stderr are captured on separate reader threads to avoid pipe
    deadlock. A missing binary becomes `ProcessNotFound` → `DockerError`.
  - **Security property:** the program is *always* invoked with an explicit
    argument vector, never a single string handed to a shell. Target names,
    image names and ports from the catalog therefore cannot be reinterpreted as
    shell metacharacters — there is no command-injection surface.
- **Offline path (C++ only):** `LocalStore` reads/writes a plain-text file, one
  running target name per line.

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
select backend        (C++: docker if present else local; Python: docker funcs)
  │
  ▼
dispatch to handler ──► perform backend op ──► (BackendError) ──► "Error: ...", exit 1
  │
  ▼
format result to stdout, exit 0
```

### Per-command behavior and exit codes

| Command | What it does | Exit codes |
|---|---|---|
| `list` | Print every catalog target, marking running ones. Uses **one** `docker ps` for the whole listing. If Docker is unavailable, targets are shown with `[docker unavailable]` (or plain, in offline mode). | `0` |
| `up <name>` | Start the target's container (`docker run -d --rm ...`), or record it in offline mode. | `0` ok · `1` unknown target / already running / docker error · `2` no name given |
| `down <name>` | Stop the container. | `0` · `1` unknown / not running / error · `2` bad args |
| `down --all` | Stop every running labctl target; reports stopped and failed separately. | `0` all stopped · `1` some failed |
| `status` | List currently-running targets. | `0` · `1` docker error |
| `logs <name>` | Print the container's logs (offline: a placeholder line). | `0` · `1` unknown / not running / error · `2` no name |
| (none/unknown) | Print usage. | `2` |

**Mutual exclusivity:** `down --all <name>` is rejected (you can't pass both).

---

## 7. IO pipeline in detail

This section traces the *exact* input → transformation → output path for the
representative commands.

### 7.1 `labctl up juice-shop` (Docker present)

```
INPUT   argv = ["up", "juice-shop"]
  │
  ├─ CLI: command="up", rest=["juice-shop"]
  │
  ├─ load_catalog():
  │     read catalog.yaml (UTF-8) ─► parse ─► { "juice-shop": Target{...}, "dvwa": ... }
  │
  ├─ catalog.find("juice-shop") ─► Target{ image=bkimminich/juice-shop,
  │                                        ports=(3000→3000),
  │                                        container_name="labctl-juice-shop" }
  │
  ├─ backend.start(target):
  │     is_running? ── docker ps --filter name=^labctl-juice-shop$ --format {{.Names}}
  │        (empty output → not running)
  │     build argv:
  │        ["docker","run","-d","--rm","--name","labctl-juice-shop",
  │         "-p","3000:3000","bkimminich/juice-shop"]
  │     spawn (no shell) ─► capture stdout(container id)/stderr, returncode
  │        returncode != 0 ─► throw DockerError("failed to start ...": <stderr>)
  │
OUTPUT  stdout: "Started 'juice-shop'."
                "  Once running, open http://localhost:3000"     (from notes)
        exit 0
```

Note the **port direction flip**: the catalog stores `container:host`
(`3000:3000`), the `docker run -p` flag wants `host:container`
(`3000:3000` here, `8080:80` for DVWA), and `list` prints `host->container`.

### 7.2 `labctl up juice-shop` (Docker absent → offline)

```
argv = ["up","juice-shop"]
  │
  ├─ make_backend(): `docker version` spawn ─► ProcessNotFound ─► LocalBackend
  │     (CLI prints to stderr: "labctl: docker not available -- using local ...")
  │
  ├─ LocalBackend.start(target):
  │     LocalStore.is_running("juice-shop")? read labctl-state.txt ─► not present
  │     LocalStore.mark_running("juice-shop") ─► rewrite file with the name added
  │
OUTPUT  stdout: "Started 'juice-shop'."
                "  Once running, open http://localhost:3000"
                "  (offline: recorded in local state; no container was started)"
        exit 0
```

A later `labctl status` reads the same file back and prints `juice-shop`; `down`
removes it. No Docker daemon is ever contacted.

### 7.3 `labctl list`

```
load_catalog() ─► targets (ordered)
  │
  ├─ backend.list_running(catalog):
  │     docker ps --filter name=^labctl- --format {{.Names}}   (ONE call)
  │        ─► set of running container names
  │        ─► intersect with catalog container_names ─► ["juice-shop", ...]
  │     (offline: read the state file instead)
  │     (docker error: caught ─► every target flagged [docker unavailable])
  │
  └─ for each target, print:
        "<name>[ status]"
        "  <description>"
        "  image: <image>  ports: <host->container, ...>"
```

### 7.4 The process-spawn micro-pipeline (C++ `run_process`)

```
argv vector ("docker", ...)
  │
  ├─ create two OS pipes (stdout, stderr)
  ├─ POSIX:  fork → child dup2 pipes to fd 1/2 → execvp(argv)   [no shell]
  │  Windows: CreateProcess(cmdline, inherit pipe handles)      [no shell]
  ├─ parent: two reader threads drain stdout & stderr concurrently
  │          (concurrent reads avoid a full-pipe deadlock)
  ├─ wait for child (retry on EINTR); read exit code
  └─ exec failure / missing binary ─► ProcessNotFound
     returncode + captured stdout/stderr ─► CommandResult
```

`CommandResult` then flows back into the docker backend, which interprets
`returncode` and `stderr` and raises `DockerError` on failure or returns the
parsed result on success.

---

## 8. Error handling model

Errors are **typed exceptions**, caught at the CLI boundary and turned into a
clean `Error: <message>` on stderr plus a non-zero exit code — never a stack
trace or crash.

```
CatalogError      ← catalog missing / malformed / duplicate / bad port
BackendError      ← base for backend failures (C++)
 └─ DockerError   ← docker missing, `docker` command failed, already/not running
ProcessNotFound   ← the executable itself wasn't found (→ mapped to DockerError)
```

The `runner`/process injection point exists precisely so the "docker failed"
and "docker missing" branches are unit-testable without a real daemon.

---

## 9. Testing

| Suite | Run with | What it covers |
|---|---|---|
| Python | `pytest` | catalog loading/validation, docker command-building against a fake runner, and full CLI dispatch/output via `main()` with monkeypatched backend functions. |
| C++ | `ctest --test-dir cpp/build` | catalog parsing + errors, docker command-building via a `FakeRunner`, `LocalStore` persistence round-trip, and the offline `LocalBackend` through `make_backend()`. |

Neither suite requires Docker: both inject a fake runner so tests exercise the
**command-building and result-parsing logic**, not Docker itself. (Do one
manual `labctl up juice-shop` with real Docker to confirm end-to-end.)

---

## 10. Extending labctl

- **Add a target:** append an entry to `catalog.yaml` (`name`, `image`,
  `ports`, and optionally `description`/`notes`). No code change needed.
- **Add a command:** register a subparser (Python `cli.py`) or a branch in
  `cli_main` (C++ `cli.cpp`), add a handler, and — if it touches containers —
  a backend function. Keep argv-vector spawning (never build a shell string).
- **Add a backend (C++):** implement the `Backend` interface and wire it into
  `make_backend()`.

---

## 11. Design principles worth knowing

1. **Data over code.** Targets are a YAML file you can read and edit by hand;
   there is intentionally no database.
2. **Shell-free execution.** `docker` is always launched with an explicit
   argument vector, closing off command injection from catalog-sourced values.
3. **Dependency-minimal.** Python needs only `pyyaml`; the C++ port has *zero*
   third-party dependencies (its own tiny catalog parser, its own process
   spawner).
4. **Testable seams.** The `runner` injection point lets the whole backend be
   tested without Docker.
5. **Degrade gracefully.** With no Docker installed, the C++ build doesn't fail
   — it switches to a local-state offline mode so the tool stays usable.
