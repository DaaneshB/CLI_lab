"""The `labctl` command: arguments in, printed lines and an exit code out.

A command returns its exit code, or raises LabctlError for `main` to report.
"""

from __future__ import annotations

import argparse
import sys

from labctl import LabctlError, attacks, siem, telemetry
from labctl.catalog import CatalogError, Target, load_catalog
from labctl.docker_backend import LOOPBACK, Container, Docker, DockerError


def _seconds(text: str) -> float:
    """A polling interval: more than nothing, at most an hour."""
    value = float(text)
    if not 0 < value <= 3600:
        raise argparse.ArgumentTypeError("must be above 0 and at most 3600")
    return value


def _delay(text: str) -> float:
    value = float(text)
    if not 0 <= value <= 3600:
        raise argparse.ArgumentTypeError("must be from 0 to 3600")
    return max(value, attacks.MIN_DELAY_SECONDS)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="labctl",
        description="Spin up and tear down Docker-based vulnerable practice targets.")
    sub = parser.add_subparsers(dest="command", required=True)

    def command(run, name: str, summary: str) -> argparse.ArgumentParser:
        added = sub.add_parser(name, help=summary)
        added.set_defaults(run=run)
        return added

    command(cmd_list, "list", "List all targets in the catalog")

    up = command(cmd_up, "up", "Start a target")
    up.add_argument("name", help="Target name (see `labctl list`)")
    up.add_argument("--no-port-check", action="store_true",
                    help="skip the host-port conflict probe and let docker report it")

    down = command(cmd_down, "down", "Stop a target")
    which = down.add_mutually_exclusive_group()
    which.add_argument("name", nargs="?",
                       help="Target name (see `labctl list` or `labctl status`)")
    which.add_argument("--all", action="store_true",
                       help="Stop every running labctl- container, in the catalog or not")
    down.add_argument("--yes", action="store_true",
                      help="do not ask before stopping a container the catalog does not know")

    command(cmd_status, "status",
            "Show what is running, where it is bound and whether it is contained")

    logs = command(cmd_logs, "logs", "Show a running target's container logs")
    logs.add_argument("name", help="Target name (see `labctl list`)")

    watch = command(cmd_watch, "watch",
                    "Follow the access log and push each request to the SIEM")
    watch.add_argument("--log-file",
                       help="access log to follow (default: $LABCTL_ACCESS_LOG, "
                            "else the bundled labctl/data/lab-access.log)")
    watch.add_argument("--target", help="tag the events with this target name")
    watch.add_argument("--from-start", action="store_true",
                       help="replay the whole file first, then follow. Safe to repeat: "
                            "the SIEM does not count the same request twice")
    watch.add_argument("--poll-interval", type=_seconds, default=0.5,
                       help="seconds between checks (default 0.5)")

    attack = command(cmd_attack, "attack",
                     "Send real attack traffic at a running target, for the IPS to capture")
    attack.add_argument("name", help="Target name (see `labctl list`)")
    attack.add_argument("--count", type=int, default=len(attacks.PAYLOADS),
                        help="requests to send, cycling the payload set "
                             f"(default {len(attacks.PAYLOADS)}, max {attacks.MAX_COUNT})")
    attack.add_argument("--delay", type=_delay, default=0.2,
                        help="seconds between requests (default 0.2, minimum "
                             f"{attacks.MIN_DELAY_SECONDS})")
    attack.add_argument("--list", action="store_true",
                        help="print the payloads and the pattern each carries, send nothing")
    return parser


def _target(name: str) -> Target:
    target = load_catalog().get(name)
    if target is None:
        raise LabctlError(f"Unknown target '{name}'. Run `labctl list` to see available targets.")
    return target


def _catalog_if_readable() -> dict[str, Target] | None:
    """For the commands that work on what is running. A typo in the catalog
    must not keep anyone from seeing or stopping a vulnerable container."""
    try:
        return load_catalog()
    except CatalogError as exc:
        print(f"Warning: going on without the catalog. {exc}", file=sys.stderr)
        return None


def cmd_list(args: argparse.Namespace) -> int:
    targets = load_catalog()
    try:
        running = {c.name for c in Docker().running()}
        unknown = ""
    except DockerError:
        running, unknown = set(), " [docker unavailable]"
    for name, target in targets.items():
        print(f"{name}{' [running]' if name in running else unknown}")
        print(f"  {target.description}")
        ports = ", ".join(f"{h}->{c}" for c, h in target.ports.items())
        print(f"  image: {target.image}  ports: {ports}")
    return 0


def cmd_up(args: argparse.Namespace) -> int:
    target = _target(args.name)
    Docker().start(target, check_ports=not args.no_port_check)
    print(f"Started '{target.name}' (bound to {LOOPBACK}).")
    for container_port, host_port in target.ports.items():
        print(f"  http://localhost:{host_port}  -> container port {container_port}")
    print("  It has no route to the internet or to other targets.")
    if target.notes:
        print(f"  {target.notes}")
    return 0


def _confirm_stop(container: Container) -> bool:
    """Ask before stopping a container only its name ties to labctl."""
    try:
        reply = input(f"'{container.name}' ({container.image}) is not in the catalog. "
                      f"Stop it? [y/N] ")
        return reply.strip().lower() in ("y", "yes")
    except (EOFError, OSError, RuntimeError):  # stdin empty, unreadable, closed
        print()
        return False  # nobody there to answer, which is not a yes


def _known(containers: list[Container]) -> list[Container]:
    """Those the catalog accounts for, by name or by image.

    By image too, so that renaming an entry does not make its running
    container look like somebody else's.
    """
    targets = _catalog_if_readable() or {}
    images = {t.image for t in targets.values()}
    return [c for c in containers if c.name in targets or c.image in images]


def cmd_down(args: argparse.Namespace) -> int:
    if not args.all and not args.name:
        raise LabctlError("specify a target name or use --all.")
    docker = Docker()
    chosen = [c for c in docker.running() if args.all or c.name == args.name]
    if args.name and not chosen:
        target = _target(args.name)
        raise LabctlError(f"'{target.name}' is not running")
    if not chosen:
        print("No labctl targets currently running.")

    known = chosen if args.yes or not chosen else _known(chosen)
    # Known ones first, so that an unanswered question leaves none of them up.
    ordered = known + [c for c in chosen if c not in known]
    done = failed = 0
    try:
        for container in ordered:
            if container in known or _confirm_stop(container):
                try:
                    docker.stop(container)
                    print(f"Stopped '{container.name}'.")
                except DockerError as exc:
                    print(f"Error: {exc}", file=sys.stderr)
                    failed += 1
            else:
                print(f"Left '{container.name}' running (--yes stops it without asking).",
                      file=sys.stderr)
                failed += 1
            done += 1
    except KeyboardInterrupt:
        names = ", ".join(c.name for c in ordered[done:])
        print(f"\nInterrupted; may still be running (see `labctl status`): {names}",
              file=sys.stderr)
        failed += 1
    if args.all:
        docker.remove_idle_networks()
    return 1 if failed else 0


def cmd_status(args: argparse.Namespace) -> int:
    docker = Docker()
    running = docker.running()
    if not running:
        print("No labctl targets currently running.")
        return 0
    targets = _catalog_if_readable()
    reports = docker.report(running)
    print("Running:")
    for container in running:
        stray = targets is not None and container.name not in targets
        print(f"  {container.name}"
              + (f"  (name not in the catalog, image {container.image})" if stray else ""))
        report = reports[container.container_name]
        if isinstance(report.bindings, DockerError):
            print(f"      (ports unknown: {report.bindings})")
        else:
            for binding in report.bindings:
                print(f"      {binding}"
                      + ("  <-- EXPOSED beyond this machine" if binding.exposed else ""))
            if not report.bindings:
                print("      (no published ports reported by docker)")
        if isinstance(report.contained, DockerError):
            print(f"      network: unknown ({report.contained})")
        elif report.contained:
            print("      network: contained")
        else:
            print("      network: NOT CONTAINED  <-- may reach the internet or "
                  "other containers")
    return 0


def cmd_logs(args: argparse.Namespace) -> int:
    print(Docker().logs(_target(args.name)), end="")
    return 0


def cmd_watch(args: argparse.Namespace) -> int:
    """Follow the access log, pushing each request to the SIEM as it arrives.

    A SIEM that is down is not this sensor's problem, so requests are read and
    counted either way. It must not look the same, though: each change is
    printed, and the summary counts what was really handed over.
    """
    path = args.log_file or telemetry.default_log_path()
    collector = siem.Collector()
    print(f"watching {path}")
    sending = collector.connected()
    print(f"  SIEM: {collector.status()}")
    print("  Ctrl+C to stop", flush=True)

    seen = hostile = sent = 0
    try:
        for event in telemetry.follow(path, target=args.target, from_start=args.from_start,
                                      poll_interval=args.poll_interval):
            taken = collector.send(event)
            if taken != sending:
                sending = taken
                print(f"  SIEM: {collector.status()}", flush=True)
            seen += 1
            sent += taken
            hostile += event["attack"] is not None
            print(f"  {seen:>6}  {event['method']:<6} {event['path'][:48]:<48} "
                  f"{event['attack'] or ''}", flush=True)
    except KeyboardInterrupt:
        print()
    except OSError as exc:
        raise LabctlError(f"watch stopped: {exc}") from exc
    finally:
        collector.close()
    print(f"stopped: {seen} request(s) seen, {hostile} classified as attacks, "
          f"{sent} handed to the SIEM")
    return 0


def cmd_attack(args: argparse.Namespace) -> int:
    target = _target(args.name)
    if args.list:
        print(f"{len(attacks.PAYLOADS)} payloads, drawn from the IPS signature set:\n")
        for payload in attacks.PAYLOADS:
            print(f"  {payload.label:<22} {payload.method:<5} {payload.path[:58]}")
            print(f"  {'':<22} carries: {payload.expects_pattern!r}")
        print("\nEach carries a pattern from rules.json. The rule that fires may be a\n"
              "different one: the matcher returns whichever pattern ends earliest.")
        return 0

    port, attempts = attacks.run(Docker(), target, count=args.count, delay=args.delay)
    print(f"attacking {LOOPBACK}:{port} ({target.name})")
    print(f"  {args.count} request(s), {args.delay}s apart, loopback only")
    print("  for the IPS to see it, this must already be running, in IPS/: "
          f"python tools/watch_lab.py {target.name}\n")

    delivered = 0
    errors: list[str] = []
    try:
        for index, attempt in enumerate(attempts, start=1):
            if attempt.delivered:
                delivered += 1
                outcome = repr(attempt.payload.expects_pattern)
            else:
                outcome = attempt.error
                errors.append(outcome)
            print(f"  {index:>4}  {attempt.status or '---'}  {attempt.payload.label:<22} "
                  f"{outcome}", flush=True)
    except KeyboardInterrupt:
        print()

    print(f"\nsent {delivered} request(s), {len(errors)} failed")
    if delivered and not errors:
        print("Every request reached the target. If the IPS still reports 0 captured,\n"
              "the capture is the problem, not the traffic.")
    if errors and not delivered:
        raise LabctlError(f"nothing reached {LOOPBACK}:{port}. First error: {errors[0]}\n"
                          "Check that the container is still up with `labctl status`.")
    return 0


def main(argv: list[str] | None = None) -> int:
    # Container logs and request paths hold whatever someone sent. A Windows
    # console or pipe on a legacy code page cannot print all of it, and that
    # should cost a character, not the command.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")

    args = build_parser().parse_args(argv)
    try:
        return args.run(args)
    except LabctlError as exc:
        print(f"Error: {exc}", file=sys.stderr)
    except KeyboardInterrupt:
        print("\nInterrupted; see `labctl status`.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
