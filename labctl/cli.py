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
    Container,
    DockerError,
    is_contained,
    is_running,
    list_running,
    logs,
    published_bindings,
    remove_idle_networks,
    running_containers,
    start,
    stop,
)


def _seconds(text: str) -> float:
    """A polling interval: more than nothing, at most an hour."""
    value = float(text)
    if not 0 < value <= 3600:
        raise argparse.ArgumentTypeError("must be above 0 and at most 3600")
    return value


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
        "--no-port-check", action="store_true",
        help="skip the host-port conflict probe and let docker report it",
    )

    down = sub.add_parser("down", help="Stop a target")
    down_group = down.add_mutually_exclusive_group()
    down_group.add_argument("name", nargs="?", default=None,
                            help="Target name (see `labctl list` or `labctl status`)")
    down_group.add_argument(
        "--all", action="store_true",
        help="Stop every running labctl- container, in the catalog or not"
    )
    down.add_argument(
        "--yes", action="store_true",
        help="do not ask before stopping a container the catalog does not know"
    )

    sub.add_parser("status", help="Show what is running, where it is bound and "
                                  "whether it is contained")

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
    watch.add_argument("--poll-interval", type=_seconds, default=0.5,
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
    try:
        start(target, check_ports=not args.no_port_check)
    except DockerError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(f"\nInterrupted; see `labctl status` for '{target.name}'.", file=sys.stderr)
        return 1

    print(f"Started '{target.name}' (bound to {LOOPBACK}).")
    for container_port, host_port in target.ports.items():
        print(f"  http://localhost:{host_port}  -> container port {container_port}")
    print("  It has no route to the internet or to other targets.")
    if target.notes:
        print(f"  {target.notes}")
    return 0


def _in_catalog(container: Container, targets: dict[str, Target]) -> bool:
    """Whether the catalog accounts for a container, by name or by image.

    By image too, so that renaming an entry does not make its running
    container look like somebody else's.
    """
    return (container.name in targets
            or any(container.image == t.image for t in targets.values()))


def _confirm_stop(container: Container) -> bool:
    """Ask before stopping a container only its name ties to labctl."""
    prompt = (f"'{container.name}' ({container.image}) is not in the catalog. "
              f"Stop it? [y/N] ")
    try:
        return input(prompt).strip().lower() in ("y", "yes")
    except (EOFError, OSError, RuntimeError):  # stdin empty, unreadable, closed
        # Nobody there to answer, which is not a yes.
        print()
        return False


def cmd_down(args: argparse.Namespace, targets: dict[str, Target]) -> int:
    if not args.all and not args.name:
        print("Error: specify a target name or use --all.", file=sys.stderr)
        return 1

    if args.all:
        try:
            running = running_containers()
        except DockerError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        if not running:
            remove_idle_networks()
            print("No labctl targets currently running.")
            return 0

        stopped: list[str] = []
        kept: list[str] = []
        failed: list[tuple[str, str]] = []
        unsure: list[str] = []
        # Known targets first, so an unanswered question about a stranger
        # never leaves one of them up.
        ordered = sorted(running, key=lambda c: not _in_catalog(c, targets))
        for index, container in enumerate(ordered):
            try:
                if (args.yes or _in_catalog(container, targets)
                        or _confirm_stop(container)):
                    stop(container)
                    stopped.append(container.name)
                else:
                    kept.append(container.name)
            except DockerError as exc:
                failed.append((container.name, str(exc)))
            except KeyboardInterrupt:
                # No to every question after it as well. The summary still has
                # to say what was already stopped.
                print()
                unsure = [c.name for c in ordered[index:]]
                break

        remove_idle_networks()
        if stopped:
            print("Stopped:")
            for name in stopped:
                print(f"  {name}")
        if failed:
            print("Failed to stop:", file=sys.stderr)
            for name, reason in failed:
                print(f"  {name}: {reason}", file=sys.stderr)
        if kept:
            print("Still running (not in the catalog; --yes stops these too):",
                  file=sys.stderr)
            for name in kept:
                print(f"  {name}", file=sys.stderr)
        if unsure:
            print("Interrupted; these may still be running (see `labctl status`):",
                  file=sys.stderr)
            for name in unsure:
                print(f"  {name}", file=sys.stderr)
        return 1 if failed or kept or unsure else 0

    target: Target | Container | None = targets.get(args.name)
    if target is None:
        # Its entry may have been removed while it ran. `status` lists it, so
        # the name it is listed under has to work here.
        try:
            target = next((c for c in running_containers() if c.name == args.name), None)
        except DockerError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        if target is None:
            print(f"Unknown target '{args.name}'. Run `labctl list` to see "
                  f"available targets.", file=sys.stderr)
            return 1
        try:
            agreed = args.yes or _in_catalog(target, targets) or _confirm_stop(target)
        except KeyboardInterrupt:
            print()
            agreed = False
        if not agreed:
            print(f"Left '{target.name}' running.", file=sys.stderr)
            return 1
    try:
        stop(target)
    except DockerError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(f"\nInterrupted; see `labctl status` for '{target.name}'.", file=sys.stderr)
        return 1
    print(f"Stopped '{target.name}'.")
    return 0


def cmd_status(args: argparse.Namespace, targets: dict[str, Target]) -> int:
    try:
        running = running_containers()
    except DockerError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if not running:
        print("No labctl targets currently running.")
        return 0
    print("Running:")
    for container in running:
        note = ("" if container.name in targets
                else f"  (name not in the catalog, image {container.image})")
        print(f"  {container.name}{note}")
        try:
            bindings = published_bindings(container)
        except DockerError as exc:
            # One container that just went away should not hide the others.
            print(f"      (ports unknown: {exc})")
            continue
        for container_port, hosts in sorted(bindings.items()):
            for binding in hosts:
                # Read back from docker, not inferred: a container started by
                # an older labctl can still be on 0.0.0.0, and the only honest
                # way to answer "is this exposed?" is to look.
                exposed = not binding.startswith((f"{LOOPBACK}:", "[::1]:"))
                flag = "  <-- EXPOSED beyond this machine" if exposed else ""
                print(f"      {container_port} -> {binding}{flag}")
        if not bindings:
            print("      (no published ports reported by docker)")
        try:
            contained = is_contained(container)
        except DockerError as exc:
            print(f"      network: unknown ({exc})")
            continue
        if contained:
            print("      network: contained")
        else:
            print("      network: NOT CONTAINED  <-- may reach the internet or "
                  "other containers")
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


def _collector_port_is_valid(siem) -> bool:
    try:
        siem.endpoint()
    except ValueError:
        return False
    return True


def cmd_watch(args: argparse.Namespace, targets: dict[str, Target]) -> int:
    """Follow the access log, pushing each request to the SIEM as it arrives.

    `telemetry.follow()` is where the SIEM emit happens, and before this
    command nothing could run it -- so the live half of this project's SIEM
    integration had no entry point. The SIEM's dashboard still filled up, because
    the SIEM can also read the log file directly, which is exactly why the
    gap was easy to miss.

    Runs until interrupted. A SIEM that is down is not this sensor's problem:
    the emit is fire-and-forget, so requests keep being parsed and counted
    either way. What it must not do is look the same in both cases, so each
    change is printed and the summary counts what was really handed over.
    """
    from labctl import siem, telemetry

    path = args.log_file or default_access_log()
    print(f"watching {path}")
    print(f"  SIEM transport: {siem.transport()}")
    if siem.disabled():
        print("  note: emit is disabled (LABCTL_SIEM_EMIT=0); "
              "parsing only, nothing will be pushed")
    elif not _collector_port_is_valid(siem):
        print("  note: SOC_INGEST_PORT is not a port number; nothing will be "
              "pushed")
    elif siem.transport() == "import":
        print("  note: no collector is answering. Until one does, soc_core "
              "writes to\n        "
              f"{os.environ.get('SOC_STORE_PATH', 'soc_events.db')} directly")
    elif not siem.enabled():
        print("  note: no collector is answering yet. It is tried again as "
              "requests arrive;\n        those seen before it answers are not "
              "sent (--from-start replays them)")
    print("  Ctrl+C to stop", flush=True)

    seen = attacks = sent = 0
    sending = siem.enabled()
    try:
        for event in telemetry.follow(path, target=args.target,
                                      poll_interval=args.poll_interval,
                                      from_start=args.from_start, emit=True):
            seen += 1
            if event.get("attack"):
                attacks += 1
            if event["siem_sent"]:
                sent += 1
            if event["siem_sent"] != sending:
                sending = event["siem_sent"]
                print("  SIEM: " + ("connected, sending from here on" if sending else
                                    "not reachable, requests are not being sent"),
                      flush=True)
            print(f"  {seen:>6}  {event.get('method','?'):<6} "
                  f"{str(event.get('path',''))[:48]:<48} "
                  f"{event.get('attack') or ''}", flush=True)
    except KeyboardInterrupt:
        print()
    except OSError as exc:
        print(f"Error: watch stopped: {exc}", file=sys.stderr)
        return 1
    print(f"stopped: {seen} request(s) seen, {attacks} classified as attacks, "
          f"{sent} handed to the SIEM")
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
        running = is_running(target)
    except DockerError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if not running:
        print(f"Error: '{target.name}' is not running. Start it with "
              f"`labctl up {target.name}`.", file=sys.stderr)
        return 1

    try:
        host, port = attacks.resolve_endpoint(target)
    except (DockerError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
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
    except (DockerError, ValueError) as exc:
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
    # Container logs and request paths hold whatever someone sent. A Windows
    # console or pipe on a legacy code page cannot print all of it, and that
    # should cost a character, not the command.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")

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
