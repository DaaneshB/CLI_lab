"""Command-line entry point for labctl."""

from __future__ import annotations

import argparse
import os
import pathlib
import sys

from labctl import attacks
from labctl.catalog import CatalogError, Target, load_catalog
from labctl.docker_backend import (
    LOOPBACK,
    DockerError,
    is_running,
    list_running,
    logs,
    published_bindings,
    start,
    stop,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="labctl",
        description="Spin up and tear down Docker-based vulnerable practice targets.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="List all targets in the catalog")

    up = sub.add_parser("up", help="Start a target")
    up.add_argument("name", help="Target name (see `labctl list`)")
    up.add_argument(
        "--expose", action="store_true",
        help="publish on every interface instead of localhost only. These "
             "targets are deliberately vulnerable -- only do this on a network "
             "you control.",
    )
    up.add_argument(
        "--no-port-check", action="store_true",
        help="skip the host-port conflict probe and let docker report it",
    )

    down = sub.add_parser("down", help="Stop a target")
    down_group = down.add_mutually_exclusive_group()
    down_group.add_argument("name", nargs="?", default=None, help="Target name (see `labctl list`)")
    down_group.add_argument(
        "--all", action="store_true", help="Stop every currently-running labctl-managed target"
    )

    sub.add_parser("status", help="Show which targets are currently running")

    watch = sub.add_parser(
        "watch",
        help="Follow the access log and push each request to the SIEM")
    watch.add_argument("--log-file", default=None,
                       help="access log to follow (default: $LABCTL_ACCESS_LOG, "
                            "else the bundled labctl/data/lab-access.log)")
    watch.add_argument("--target", default=None,
                       help="tag the events with this target name")
    watch.add_argument("--from-start", action="store_true",
                       help="replay the whole file first, then follow. Safe to "
                            "repeat: the SIEM derives event ids from content, "
                            "so a replay is deduplicated rather than doubled")
    watch.add_argument("--poll-interval", type=float, default=0.5,
                       help="seconds between checks (default 0.5)")

    logs_parser = sub.add_parser("logs", help="Show a running target's container logs")
    logs_parser.add_argument("name", help="Target name (see `labctl list`)")

    attack = sub.add_parser(
        "attack",
        help="Send real attack traffic at a running target, for the IPS to capture")
    attack.add_argument("name", help="Target name (see `labctl list`)")
    attack.add_argument("--count", type=int, default=len(attacks.PAYLOADS),
                        help=f"requests to send, cycling the payload set "
                             f"(default {len(attacks.PAYLOADS)}, max {attacks.MAX_COUNT})")
    attack.add_argument("--delay", type=float, default=0.2,
                        help="seconds between requests (default 0.2, minimum "
                             f"{attacks.MIN_DELAY_SECONDS})")
    attack.add_argument("--list", action="store_true",
                        help="print the payloads and the signature each should "
                             "trip, send nothing")

    return parser


def cmd_list(args: argparse.Namespace, targets: dict[str, Target]) -> int:
    if not targets:
        print("No targets in catalog.")
        return 0

    docker_unavailable = False
    try:
        running_names = set(list_running(targets))
    except DockerError:
        running_names = set()
        docker_unavailable = True

    for name, target in targets.items():
        if docker_unavailable:
            running = " [docker unavailable]"
        else:
            running = " [running]" if name in running_names else ""
        print(f"{target.name}{running}")
        print(f"  {target.description}")
        ports = ", ".join(f"{h}->{c}" for c, h in target.ports.items())
        print(f"  image: {target.image}  ports: {ports}")
    return 0


def cmd_up(args: argparse.Namespace, targets: dict[str, Target]) -> int:
    target = targets.get(args.name)
    if target is None:
        print(f"Unknown target '{args.name}'. Run `labctl list` to see available targets.", file=sys.stderr)
        return 1
    if args.expose:
        # Loud, on stderr, every time. The flag exists for the genuine
        # remote-VM case; it should never become a habit someone picks up
        # from a shell history without reading this.
        print(
            f"WARNING: publishing '{target.name}' on ALL interfaces. "
            f"{target.image} is intentionally vulnerable and will be reachable "
            f"by anyone who can route to this machine.",
            file=sys.stderr,
        )
    try:
        start(target, expose=args.expose, check_ports=not args.no_port_check)
    except DockerError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    where = "all interfaces" if args.expose else LOOPBACK
    print(f"Started '{target.name}' (bound to {where}).")
    for container_port, host_port in target.ports.items():
        host = "<this machine>" if args.expose else "localhost"
        print(f"  http://{host}:{host_port}  -> container port {container_port}")
    if target.notes:
        print(f"  {target.notes}")
    return 0


def cmd_down(args: argparse.Namespace, targets: dict[str, Target]) -> int:
    if not args.all and not args.name:
        print("Error: specify a target name or use --all.", file=sys.stderr)
        return 1

    if args.all:
        try:
            running = list_running(targets)
        except DockerError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        if not running:
            print("No labctl targets currently running.")
            return 0

        stopped: list[str] = []
        failed: list[tuple[str, str]] = []
        for name in running:
            target = targets[name]
            try:
                stop(target)
            except DockerError as exc:
                failed.append((name, str(exc)))
            else:
                stopped.append(name)

        if stopped:
            print("Stopped:")
            for name in stopped:
                print(f"  {name}")
        if failed:
            print("Failed to stop:", file=sys.stderr)
            for name, reason in failed:
                print(f"  {name}: {reason}", file=sys.stderr)
            return 1
        return 0

    target = targets.get(args.name)
    if target is None:
        print(f"Unknown target '{args.name}'. Run `labctl list` to see available targets.", file=sys.stderr)
        return 1
    try:
        stop(target)
    except DockerError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"Stopped '{target.name}'.")
    return 0


def cmd_status(args: argparse.Namespace, targets: dict[str, Target]) -> int:
    try:
        running = list_running(targets)
    except DockerError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if not running:
        print("No labctl targets currently running.")
        return 0
    print("Running:")
    for name in running:
        target = targets[name]
        bindings = published_bindings(target)
        print(f"  {name}")
        for container_port, binding in sorted(bindings.items()):
            # Read back from docker, not inferred: a container started by an
            # older labctl -- or with --expose -- is still on 0.0.0.0, and the
            # only honest way to answer "is this exposed?" is to look.
            exposed = not binding.startswith(f"{LOOPBACK}:")
            flag = "  <-- EXPOSED to all interfaces" if exposed else ""
            print(f"      {container_port} -> {binding}{flag}")
        if not bindings:
            print("      (no published ports reported by docker)")
    return 0


def cmd_logs(args: argparse.Namespace, targets: dict[str, Target]) -> int:
    target = targets.get(args.name)
    if target is None:
        print(f"Unknown target '{args.name}'. Run `labctl list` to see available targets.", file=sys.stderr)
        return 1
    try:
        output = logs(target)
    except DockerError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(output, end="")
    return 0


def default_access_log() -> str:
    """The access log `watch` follows when none is given.

    Resolved inside the package, deliberately. This was first written to
    import `default_log_path` from `tools/`, which is not part of the
    installed distribution -- so `labctl watch` raised ModuleNotFoundError
    everywhere except a source checkout, which is the one place it had been
    tried.

    A named function rather than an expression inside `cmd_watch`, so the
    property can be tested directly without starting the follow loop and
    without depending on how the package happens to be installed.
    """
    return (os.environ.get("LABCTL_ACCESS_LOG")
            or str(pathlib.Path(__file__).resolve().parent / "data"
                   / "lab-access.log"))


def cmd_watch(args: argparse.Namespace, targets: dict[str, Target]) -> int:
    """Follow the access log, pushing each request to the SIEM as it arrives.

    `telemetry.follow()` is where the SIEM emit happens, and before this
    command nothing could run it -- so the live half of this project's SIEM
    integration had no entry point. The dashboard still filled up, because
    the SIEM can also read the log file directly, which is exactly why the
    gap was easy to miss.

    Runs until interrupted. A SIEM that is down is not this sensor's problem:
    the emit is fire-and-forget, so requests keep being parsed and counted
    either way.
    """
    from labctl import siem, telemetry

    path = args.log_file or default_access_log()
    print(f"watching {path}")
    print(f"  SIEM transport: {siem.transport()}")
    if not siem.enabled():
        print("  note: emit is disabled (LABCTL_SIEM_EMIT=0); "
              "parsing only, nothing will be pushed")
    print("  Ctrl+C to stop")

    seen = attacks = 0
    try:
        for event in telemetry.follow(path, target=args.target,
                                      poll_interval=args.poll_interval,
                                      from_start=args.from_start):
            seen += 1
            if event.get("attack_class"):
                attacks += 1
            print(f"  {seen:>6}  {event.get('method','?'):<6} "
                  f"{str(event.get('path',''))[:48]:<48} "
                  f"{event.get('attack_class') or ''}", flush=True)
    except KeyboardInterrupt:
        print()
    print(f"stopped: {seen} request(s) seen, {attacks} classified as attacks")
    return 0


def cmd_attack(args: argparse.Namespace, targets: dict[str, Target]) -> int:
    """Send real attack requests at a running target.

    The point is the IPS, not the target: these cross the loopback interface
    as packets, which is the only way anything in this project exercises live
    capture. Before this, `labctl up` started a container that fed the SIEM
    nothing at all.
    """
    target = targets.get(args.name)
    if target is None:
        print(f"Unknown target '{args.name}'. Run `labctl list` to see "
              f"available targets.", file=sys.stderr)
        return 1

    if args.list:
        print(f"{len(attacks.PAYLOADS)} payloads, drawn from the IPS signature set:\n")
        for payload in attacks.PAYLOADS:
            print(f"  {payload.label:<22} {payload.method:<5} {payload.path[:58]}")
            print(f"  {'':<22} carries: {payload.expects_pattern!r}")
        print("\nEach carries a pattern from rules.json. The rule that fires "
              "may be a\ndifferent one -- the matcher returns whichever "
              "pattern ends earliest.")
        return 0

    try:
        host, port = attacks.resolve_endpoint(target)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    try:
        running = is_running(target)
    except DockerError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if not running:
        print(f"Error: '{target.name}' is not running. Start it with "
              f"`labctl up {target.name}`.", file=sys.stderr)
        return 1

    print(f"attacking {host}:{port} ({target.name})")
    print(f"  {args.count} request(s), {args.delay}s apart")
    print("  loopback only -- the host is not configurable")
    print("  the IPS needs IPS_EXTRA_PORTS to cover this port; "
          f"for {port} that is IPS_EXTRA_PORTS={port}\n")

    delivered = failed = 0
    first_error: str | None = None
    try:
        for index, attempt in enumerate(
                attacks.run(target, count=args.count, delay=args.delay), start=1):
            if attempt.delivered:
                delivered += 1
                print(f"  {index:>4}  {attempt.status}  {attempt.payload.label:<22} "
                      f"{attempt.payload.expects_pattern!r}", flush=True)
            else:
                failed += 1
                if first_error is None:
                    first_error = attempt.error
                print(f"  {index:>4}  ---  {attempt.payload.label:<22} "
                      f"{attempt.error}", flush=True)
    except KeyboardInterrupt:
        print()
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"\nsent {delivered} request(s), {failed} failed")
    if delivered and failed == 0:
        print("Every request reached the target. If the IPS still reports 0 "
              "packets,\nthe capture is the problem, not the traffic -- check "
              f"IPS_EXTRA_PORTS covers {port}.")
    if failed and not delivered:
        print(f"Nothing reached {host}:{port}. First error: {first_error}\n"
              f"The container reports as running, so check the published port "
              f"with `labctl status`.", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        targets = load_catalog()
    except CatalogError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    handlers = {
        "list": cmd_list,
        "up": cmd_up,
        "down": cmd_down,
        "status": cmd_status,
        "logs": cmd_logs,
        "watch": cmd_watch,
        "attack": cmd_attack,
    }
    return handlers[args.command](args, targets)


if __name__ == "__main__":
    raise SystemExit(main())
