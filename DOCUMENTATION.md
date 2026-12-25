# How labctl works

For someone about to change the code. The [README](README.md) covers setup,
usage and what a target can and cannot reach.

## The modules

| Module | Its one job |
|---|---|
| `cli.py` | Arguments in, printed lines and an exit code out |
| `catalog.py` | `data/catalog.yaml` into `Target` objects, or a `CatalogError` |
| `docker_backend.py` | What to ask docker, and what its answers mean |
| `attacks.py` | The attack payloads, and sending them to a target on loopback |
| `telemetry.py` | Access-log lines into events, events into attack classes |
| `siem.py` | Handing events to the SIEM's collector, if there is one |
| `generated_signatures.py` | Compiled from the SIEM's Sigma rules; never edited by hand |
| `tools/lab_traffic_simulator.py` | Writes an access log to follow, with no Docker |

`telemetry` and `siem` do not know each other. `labctl watch` reads from one
and hands to the other.

## A command, start to finish

`main` parses the arguments and calls the command's function. That returns an
exit code, or raises a `LabctlError` (`CatalogError`, `DockerError` and
`AttackError` are kinds of it), which `main` prints as one `Error: ...`
and turns into exit code 1. Three commands carry on past a docker error and
say so where it belongs: `down` goes on to the next container, `status` marks
what it could not find out, and `list` marks every target.

Only commands that need the catalog load it. `status` and `down` work on what
docker says is running and only warn if the catalog cannot be read, because a
typo there must not keep a vulnerable container up.

| Command | Exit codes besides `0` |
|---|---|
| any that needs the catalog | `1` it cannot be read |
| `up <name>` | `1` unknown, already running, port taken, not contained, interrupted, docker error |
| `down <name>`, `down --all` | `1` unknown, not running, declined, interrupted, or docker refused for at least one |
| `status` | `1` docker cannot say what is running |
| `logs <name>` | `1` unknown, not running, docker error |
| `watch` | `1` log cannot be read. Ctrl+C is the normal end, `0` |
| `attack <name>` | `1` unknown, not running, no loopback port, bad `--count`, nothing delivered, docker error |
| all | `2` wrong arguments |

## The catalog

```yaml
targets:
  - name: juice-shop                # required, unique; also the CLI argument
    image: bkimminich/juice-shop    # required
    description: "..."              # shown by `list`
    ports:
      3000: 3000                    # container port: host port
    notes: "..."                    # shown after `up`
```

The container is named `labctl-<name>`. That prefix is how labctl finds its
containers, so do not give it to one of your own.

## Docker

`Docker` runs the `docker` program with a list of arguments, never a shell
string, so nothing in the catalog can be read as shell syntax. It takes the
function that runs the program, which is how the tests replace it.

`running()` lists the containers. `report()` says how each is set up: where it
is published, and whether it is contained. Both read docker, not the catalog,
because what is running may be older than either the catalog or labctl.

`start` does this, and removes the container again if any step fails. At worst
an empty network stays, which the next `up` or `down --all` removes:

1. Check that the target is not running and its host ports are free.
2. Make a network for it alone, with a default route to nowhere and no
   masquerading. A throwaway network comes first, to learn a free subnet.
3. `docker run`, published on `127.0.0.1`, with no resolver and no raw sockets.
4. Read the container and network back, and remove the target if docker did
   not set them up that way.

## Attacks

`Payload.wire()` is the whole request. `send_one` sends exactly that, in one
piece, and the tests here and in the SIEM give the same text to the IPS's
matcher.

## Environment variables

| Variable | Effect |
|---|---|
| `LABCTL_ACCESS_LOG` | Access log that `watch` and the simulator share |
| `LABCTL_SIEM_EMIT` | `0` turns sending to the SIEM off |
| `SOC_INGEST_HOST`, `SOC_INGEST_PORT` | Where the collector listens (default `127.0.0.1:5140`) |

## Adding a command

Write its function in `cli.py`, returning an exit code and raising
`LabctlError` for a failure, and register it in `build_parser`.
