"""Command-line entry point for labctl."""

from __future__ import annotations

import argparse
import sys

from labctl.catalog import CatalogError, Target, load_catalog
from labctl.docker_backend import DockerError, list_running, logs, start, stop


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="labctl",
        description="Spin up and tear down Docker-based vulnerable practice targets.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="List all targets in the catalog")

    up = sub.add_parser("up", help="Start a target")
    up.add_argument("name", help="Target name (see `labctl list`)")

    down = sub.add_parser("down", help="Stop a target")
    down_group = down.add_mutually_exclusive_group()
    down_group.add_argument("name", nargs="?", default=None, help="Target name (see `labctl list`)")
    down_group.add_argument(
        "--all", action="store_true", help="Stop every currently-running labctl-managed target"
    )

    sub.add_parser("status", help="Show which targets are currently running")

    logs_parser = sub.add_parser("logs", help="Show a running target's container logs")
    logs_parser.add_argument("name", help="Target name (see `labctl list`)")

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
        start(target)
    except DockerError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"Started '{target.name}'.")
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
        print(f"  {name}")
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
    }
    return handlers[args.command](args, targets)


if __name__ == "__main__":
    raise SystemExit(main())
