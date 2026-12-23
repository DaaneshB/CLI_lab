"""Thin wrapper around the `docker` CLI.

Deliberately shells out to the `docker` binary via subprocess rather than
depending on the `docker` Python SDK. That keeps labctl dependency-free
(stdlib + pyyaml only) and means it behaves exactly like typing the
commands yourself would -- easy to debug by hand if something goes wrong.

Every function that calls docker takes an explicit `runner` callable (defaulting to
subprocess.run) so tests can substitute a fake runner and exercise the
command-building logic without needing a real Docker daemon.
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from dataclasses import dataclass

from labctl.catalog import Target

Runner = Callable[..., "subprocess.CompletedProcess[str]"]

#: Every container labctl starts has this in front of its name.
PREFIX = "labctl-"

#: Interface published ports are bound to.
#:
#: Loopback, not 0.0.0.0. The targets labctl runs are deliberately vulnerable
#: -- Juice Shop, DVWA -- and `docker run -p 8080:80` publishes them on every
#: interface. The README already said "don't expose the mapped ports beyond
#: localhost"; this makes the tool obey its own rule instead of describing it.
#: There is no option to publish anywhere else (AGENTS.md, hard rule 5).
LOOPBACK = "127.0.0.1"


class DockerError(Exception):
    """Raised when a docker command fails or docker isn't available."""


@dataclass(frozen=True)
class Container:
    """A running container with labctl's name prefix, in the catalog or not."""

    container_name: str
    image: str

    @property
    def name(self) -> str:
        return self.container_name.removeprefix(PREFIX)


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


def _default_runner(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", check=False)


def _merged_runner(args: list[str]) -> subprocess.CompletedProcess[str]:
    """Like the default runner, with stderr folded into stdout in order.

    `errors="replace"` because a container may write any bytes it likes, and
    one bad byte should not turn `labctl logs` into a traceback.
    """
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, encoding="utf-8", errors="replace", check=False)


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


def port_in_use(port: int) -> bool:
    """Is something already listening on this host port?

    Checked before calling docker, because `docker run` on a taken port fails
    with a wall of daemon text that does not say which port or what holds it.
    """
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(0.3)
        return probe.connect_ex((LOOPBACK, port)) == 0


def conflicting_ports(target: Target) -> list[int]:
    return [host for host in target.ports.values() if port_in_use(host)]


def start(target: Target, runner: Runner = _default_runner,
          check_ports: bool = True) -> None:
    """Start a target's container, published on loopback only.

    Args:
        check_ports: probe host ports first so a conflict is reported in
            terms of the port rather than a docker daemon error.

    Raises DockerError if already running, on a port conflict, or on failure.
    """
    if is_running(target, runner):
        raise DockerError(f"'{target.name}' is already running")

    if check_ports:
        taken = conflicting_ports(target)
        if taken:
            ports = ", ".join(str(p) for p in taken)
            raise DockerError(
                f"cannot start '{target.name}': host port(s) {ports} already in "
                f"use. Stop whatever is listening, or change the host port in "
                f"the catalog entry."
            )

    args = ["docker", "run", "-d", "--rm", "--name", target.container_name]
    for container_port, host_port in target.ports.items():
        # The bind address is the point. Without it docker publishes on
        # 0.0.0.0 and a known-exploitable app is reachable by anyone on the
        # same network.
        args += ["-p", f"{LOOPBACK}:{host_port}:{container_port}"]
    args.append(target.image)

    result = _run(args, runner)
    if result.returncode != 0:
        raise DockerError(f"failed to start '{target.name}': {result.stderr.strip()}")


def stop(target: Target | Container, runner: Runner = _default_runner) -> None:
    """Stop a target's container. Raises DockerError if it isn't running or on failure."""
    if not is_running(target, runner):
        raise DockerError(f"'{target.name}' is not running")

    result = _run(["docker", "stop", target.container_name], runner)
    if result.returncode != 0:
        raise DockerError(f"failed to stop '{target.name}': {result.stderr.strip()}")


def published_bindings(target: Target | Container,
                       runner: Runner = _default_runner) -> dict[str, list[str]]:
    """container port -> host bindings, as docker actually has them.

    A list, because one container port can be published more than once, and a
    loopback binding must not hide a public one beside it.

    Read back from the daemon rather than inferred from the catalog, so
    "is this exposed?" is answered by what is running, not by what was asked
    for. A container started by an older labctl is still on 0.0.0.0.
    """
    result = _run(["docker", "port", target.container_name], runner)
    if result.returncode != 0:
        raise DockerError(f"docker port failed: {result.stderr.strip()}")
    bindings: dict[str, list[str]] = {}
    for line in result.stdout.splitlines():
        # "80/tcp -> 127.0.0.1:8080"
        left, sep, right = line.partition(" -> ")
        if sep:
            bindings.setdefault(left.strip(), []).append(right.strip())
    return bindings


def running_containers(runner: Runner = _default_runner) -> list[Container]:
    """Every running container with labctl's prefix, whatever the catalog says.

    The catalog is a file people edit. Asking it what is running lost track of
    a vulnerable container as soon as its entry was renamed or removed.
    """
    result = _run(
        ["docker", "ps", "--filter", f"name=^{PREFIX}", "--format",
         "{{.Names}}\t{{.Image}}"],
        runner,
    )
    if result.returncode != 0:
        raise DockerError(f"docker ps failed: {result.stderr.strip()}")
    containers = []
    for line in result.stdout.splitlines():
        name, _, image = line.partition("\t")
        if name.startswith(PREFIX):
            containers.append(Container(name, image))
    return sorted(containers, key=lambda c: c.container_name)


def list_running(targets: dict[str, Target], runner: Runner = _default_runner) -> list[str]:
    """Return the names of catalog targets that currently have a running container."""
    running_container_names = {c.container_name for c in running_containers(runner)}
    return [
        name
        for name, target in targets.items()
        if target.container_name in running_container_names
    ]


def logs(target: Target, runner: Runner | None = None) -> str:
    """Return everything a target's running container has written.

    Both of its streams, in the order they were written: servers commonly
    log errors to stderr, and returning stdout alone dropped those lines.

    Raises DockerError if the target isn't currently running or the
    underlying `docker logs` command fails.
    """
    if not is_running(target, runner or _default_runner):
        raise DockerError(f"'{target.name}' is not running")

    result = _run(["docker", "logs", target.container_name], runner or _merged_runner)
    if result.returncode != 0:
        reason = (result.stderr or result.stdout or "").strip()
        raise DockerError(f"failed to get logs for '{target.name}': {reason}")
    return result.stdout
