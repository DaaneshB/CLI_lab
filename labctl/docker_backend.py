"""Thin wrapper around the `docker` CLI.

Deliberately shells out to the `docker` binary via subprocess rather than
depending on the `docker` Python SDK. That keeps labctl dependency-free
(stdlib + pyyaml only) and means it behaves exactly like typing the
commands yourself would -- easy to debug by hand if something goes wrong.

Every function here takes an explicit `runner` callable (defaulting to
subprocess.run) so tests can substitute a fake runner and exercise the
command-building logic without needing a real Docker daemon.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from typing import Callable

from labctl.catalog import Target

Runner = Callable[..., "subprocess.CompletedProcess[str]"]


class DockerError(Exception):
    """Raised when a docker command fails or docker isn't available."""


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


def _default_runner(args: list[str]) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8")


def _run(args: list[str], runner: Runner = _default_runner) -> CommandResult:
    try:
        proc = runner(args)
    except FileNotFoundError as exc:
        raise DockerError(
            "docker command not found -- install Docker and make sure it's on your PATH"
        ) from exc
    return CommandResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


def is_running(target: Target, runner: Runner = _default_runner) -> bool:
    """Return True if a labctl-managed container for this target is running."""
    result = _run(
        ["docker", "ps", "--filter", f"name=^{target.container_name}$", "--format", "{{.Names}}"],
        runner,
    )
    if result.returncode != 0:
        raise DockerError(f"docker ps failed: {result.stderr.strip()}")
    return target.container_name in result.stdout.splitlines()


def start(target: Target, runner: Runner = _default_runner) -> None:
    """Start a target's container. Raises DockerError if already running or on failure."""
    if is_running(target, runner):
        raise DockerError(f"'{target.name}' is already running")

    args = ["docker", "run", "-d", "--rm", "--name", target.container_name]
    for container_port, host_port in target.ports.items():
        args += ["-p", f"{host_port}:{container_port}"]
    args.append(target.image)

    result = _run(args, runner)
    if result.returncode != 0:
        raise DockerError(f"failed to start '{target.name}': {result.stderr.strip()}")


def stop(target: Target, runner: Runner = _default_runner) -> None:
    """Stop a target's container. Raises DockerError if it isn't running or on failure."""
    if not is_running(target, runner):
        raise DockerError(f"'{target.name}' is not running")

    result = _run(["docker", "stop", target.container_name], runner)
    if result.returncode != 0:
        raise DockerError(f"failed to stop '{target.name}': {result.stderr.strip()}")


def list_running(targets: dict[str, Target], runner: Runner = _default_runner) -> list[str]:
    """Return the names of catalog targets that currently have a running container."""
    result = _run(
        ["docker", "ps", "--filter", "name=^labctl-", "--format", "{{.Names}}"],
        runner,
    )
    if result.returncode != 0:
        raise DockerError(f"docker ps failed: {result.stderr.strip()}")
    running_container_names = set(result.stdout.splitlines())
    return [
        name
        for name, target in targets.items()
        if target.container_name in running_container_names
    ]


def logs(target: Target, runner: Runner = _default_runner) -> str:
    """Return the logs for a target's running container.

    Raises DockerError if the target isn't currently running or the
    underlying `docker logs` command fails.
    """
    if not is_running(target, runner):
        raise DockerError(f"'{target.name}' is not running")

    result = _run(["docker", "logs", target.container_name], runner)
    if result.returncode != 0:
        raise DockerError(f"failed to get logs for '{target.name}': {result.stderr.strip()}")
    return result.stdout
