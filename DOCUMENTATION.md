# How labctl works

For changing the code. To install or use labctl, read the
[README](README.md).

| I want to | Go to |
|---|---|
| find the right file | [The modules](#the-modules) |
| add a command | [Add a command](#add-a-command) |
| add a target | [The catalog](#the-catalog) |
| see why a command failed | [Exit codes](#exit-codes) |
| change how containers start | [Docker](#docker) |

## The modules

Each module has one job.

**The command line and what it runs**

| Module | Its job |
|---|---|
| `cli.py` | Arguments in, printed lines and an exit code out |
| `catalog.py` | `data/catalog.yaml` into `Target` objects, or a `CatalogError` |
| `docker_backend.py` | What to ask Docker, and what its answers mean |
| `attacks.py` | The attack payloads, and sending them to a target on loopback |

**Traffic**

| Module | Its job |
|---|---|
| `telemetry.py` | Access-log lines into events, events into attack classes |
| `siem.py` | Handing events to the SIEM's collector, if there is one |
| `generated_signatures.py` | Compiled from the SIEM's Sigma rules. **Never edit it by hand** |
| `tools/lab_traffic_simulator.py` | Writes an access log to follow, with no Docker |

`telemetry` and `siem` do not know each other. `labctl watch` reads from one
and hands to the other.

## Add a command

1. Write its function in `cli.py`. It returns an exit code, and raises
   `LabctlError` for a failure.
2. Register it in `build_parser`.

## A command, start to finish

1. `main` parses the arguments.
2. It calls the command's function.
3. The function returns an exit code, or raises a `LabctlError`.
4. `main` prints that error as one `Error: ...` and turns it into exit code 1.

`CatalogError`, `DockerError` and `AttackError` are kinds of `LabctlError`.

**Three commands carry on past a Docker error** and say so where it belongs:

- `down` goes on to the next container.
- `status` marks what it could not find out.
- `list` marks every target.

**Only commands that need the catalog load it.** `status` and `down` work on
what Docker says is running, and only warn if the catalog cannot be read. A typo
there must not keep a vulnerable container up.

## Exit codes

`0` is success. `2` is wrong arguments, for every command. `1` means:

| Command | `1` means |
|---|---|
| any that needs the catalog | it cannot be read |
| `up <name>` | unknown, already running, port taken, not contained, interrupted, Docker error |
| `down <name>`, `down --all` | unknown, not running, declined, interrupted, or Docker refused for at least one |
| `status` | Docker cannot say what is running |
| `logs <name>` | unknown, not running, Docker error |
| `watch` | the log cannot be read. Ctrl+C is the normal end, `0` |
| `attack <name>` | unknown, not running, no loopback port, bad `--count`, nothing delivered, Docker error |

## The catalog

Add an entry to `labctl/data/catalog.yaml`:

```yaml
targets:
  - name: juice-shop                # required, unique; also the CLI argument
    image: bkimminich/juice-shop    # required
    description: "..."              # shown by `list`
    ports:
      3000: 3000                    # container port: host port
    notes: "..."                    # shown after `up`
```

**Do not name your own containers `labctl-...`.** labctl names its containers
`labctl-<name>` and finds them by that prefix.

## Docker

### What `start` does

1. Checks that the target is not running and its host ports are free.
2. Makes a network for it alone, with a default route to nowhere and no
   masquerading. A throwaway network comes first, to learn a free subnet.
3. Runs `docker run`, published on `127.0.0.1`, with no resolver and no raw
   sockets.
4. Reads the container and network back, and removes the target if Docker did
   not set them up that way.

If any step fails, it removes the container again. At worst an empty network
stays, and the next `up` or `down --all` removes that.

### How it talks to Docker

- **No shell.** `Docker` runs the `docker` program with a list of arguments, so
  nothing in the catalog can be read as shell syntax.
- **Replaceable in tests.** `Docker` takes the function that runs the program.
- **`running()`** lists the containers.
- **`report()`** says how each is set up: where it is published, and whether it
  is contained.

`running()` and `report()` read Docker, not the catalog, because what is running
may be older than the catalog or labctl.

## Attacks

`Payload.wire()` is the whole request. `send_one` sends exactly that, in one
piece. The tests here and in the SIEM give the same text to the IPS's matcher.

## Environment variables

| Variable | Effect |
|---|---|
| `LABCTL_ACCESS_LOG` | Access log that `watch` and the simulator share |
| `LABCTL_SIEM_EMIT` | `0` turns sending to the SIEM off |
| `SOC_INGEST_HOST`, `SOC_INGEST_PORT` | Where the collector listens (default `127.0.0.1:5140`) |
