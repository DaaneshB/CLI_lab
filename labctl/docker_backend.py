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

import ipaddress
import json
import secrets
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass

from labctl.catalog import Target

Runner = Callable[..., "subprocess.CompletedProcess[str]"]

#: Every container labctl starts has this in front of its name, and so has the
#: network made for it.
PREFIX = "labctl-"

#: On every network labctl makes, so that leftovers can be told from others.
NETWORK_LABEL = "labctl.target"
MASQUERADE = "com.docker.network.bridge.enable_ip_masquerade"
DEFAULT_GATEWAY = "DefaultGatewayIPv4"

#: The upstream resolver a target is given: itself, where nothing listens. Docker's own
#: resolver answers from the host's side of the wall, so a target that cannot
#: send a packet out could still send names out.
NO_DNS = "127.0.0.1"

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


def _docker(args: list[str], runner: Runner, what: str) -> str:
    """Run a docker command that has to work, and return what it printed."""
    result = _run(["docker", *args], runner)
    if result.returncode != 0:
        raise DockerError(f"{what}: {result.stderr.strip()}")
    return result.stdout


def create_network(name: str, runner: Runner = _default_runner) -> None:
    """Make a network whose one container can be reached but cannot call out.

    A target only has to answer connections docker brings to it, and those
    arrive from the gateway address on its own subnet. So its default route is
    pointed at an address nobody has. Turning masquerading off is a second
    obstacle: a packet that got out anyway would carry an address that replies
    cannot be sent to. `start` takes away the raw sockets that could ignore
    the route.

    Not `--internal`: docker does not publish ports from such a network.

    What stays reachable is the gateway address itself, which is the machine
    docker runs on: the host on Linux, a virtual machine on Docker Desktop.
    That includes ports other containers publish on every interface.
    """
    for attempts_left in reversed(range(5)):
        try:
            return _create_network(name, runner)
        except DockerError as exc:
            # Between learning a free subnet and taking it, another `up` was
            # faster. Anything else will not be better the second time.
            if "overlap" not in str(exc) or not attempts_left:
                raise


def _create_network(name: str, runner: Runner) -> None:
    failed = f"failed to create network '{name}'"
    label = f"{NETWORK_LABEL}={name}"
    # Naming the default route needs an explicit subnet, and only docker knows
    # which are free here. Let it pick one, then ask for that one. The first
    # network is an ordinary one, so it must never carry the target's name.
    probe = f"{PREFIX}probe-{secrets.token_hex(4)}"
    _docker(["network", "create", "--ipv6=false", "--label", label, probe], runner, failed)
    try:
        listed = _docker(["network", "inspect", "--format",
                          "{{range .IPAM.Config}}{{.Subnet}} {{end}}", probe], runner, failed)
        subnet = ipaddress.IPv4Network(listed.strip())
    except ValueError as exc:
        raise DockerError(f"{failed}: unexpected subnet ({exc})") from exc
    finally:
        _docker(["network", "rm", probe], runner, failed)
    if subnet.prefixlen > 29:
        raise DockerError(f"{failed}: docker's address pool gives {subnet}, too small")
    if subnet.prefixlen < 28:
        subnet = next(subnet.subnets(new_prefix=28))
    # DefaultGatewayIPv4 is the bridge driver's own name for the address it
    # writes into the container's default route.
    _docker(["network", "create", "--ipv6=false", "--label", label,
             "--subnet", str(subnet), "--gateway", str(subnet[1]),
             "--aux-address", f"{DEFAULT_GATEWAY}={subnet[2]}",
             "--opt", f"{MASQUERADE}=false", name], runner, failed)


def remove_idle_networks(name: str | None = None, runner: Runner = _default_runner) -> str:
    """Remove labctl's networks that no container uses: one target's, or all.

    By label, so a network somebody else made is left alone whatever its name.
    Returns what docker said it removed. A failure is not reported: an empty
    network does no harm, and the next `up` or `down --all` tries again.
    """
    label = NETWORK_LABEL if name is None else f"{NETWORK_LABEL}={name}"
    for _ in range(10):
        result = _run(["docker", "network", "prune", "--force", "--filter",
                       f"label={label}"], runner)
        # Docker refuses a prune while another one runs.
        if "already running" not in result.stderr:
            break
        time.sleep(0.2)
    return result.stdout


def is_contained(target: Target | Container, runner: Runner = _default_runner) -> bool:
    """Whether docker has this container set up the way `start` does it.

    Read back, like the port bindings: a container started by an older labctl
    sits on docker's shared default network and can reach the internet.
    """
    name = target.container_name
    failed = f"failed to inspect '{name}'"
    try:
        container = json.loads(_docker(["inspect", "--format", "{{json .}}", name],
                                       runner, failed))
        host = container["HostConfig"]
        if (list(container["NetworkSettings"]["Networks"]) != [name]
                or host["Dns"] != [NO_DNS]
                or host["Privileged"]
                or host["CapAdd"]
                or not {"NET_RAW", "CAP_NET_RAW"} & set(host["CapDrop"] or [])):
            return False
        network = json.loads(_docker(["network", "inspect", "--format", "{{json .}}", name],
                                     runner, failed))
        configs = network["IPAM"]["Config"]
        return (network["Options"].get(MASQUERADE) == "false"
                and not network["EnableIPv6"]
                and len(network["Containers"]) == 1
                and len(configs) == 1
                and DEFAULT_GATEWAY in (configs[0].get("AuxiliaryAddresses") or {}))
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise DockerError(f"{failed}: unexpected answer from docker ({exc!r})") from exc


def start(target: Target, runner: Runner = _default_runner,
          check_ports: bool = True) -> None:
    """Start a target's container, published on loopback only and cut off from
    the internet (see `create_network`).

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

    network = target.container_name
    remove_idle_networks(network, runner)  # left behind if the target last crashed
    create_network(network, runner)
    args = ["run", "-d", "--rm", "--name", target.container_name,
            "--network", network, "--dns", NO_DNS, "--cap-drop", "NET_RAW"]
    for container_port, host_port in target.ports.items():
        # The bind address is the point. Without it docker publishes on
        # 0.0.0.0 and a known-exploitable app is reachable by anyone on the
        # same network.
        args += ["-p", f"{LOOPBACK}:{host_port}:{container_port}"]
    args.append(target.image)

    container_id = ""
    try:
        container_id = _docker(args, runner, f"failed to start '{target.name}'").strip()
        if not is_contained(target, runner):
            if not is_running(target, runner):
                raise DockerError(f"'{target.name}' exited right after starting")
            raise DockerError(f"'{target.name}' came up without its network "
                              f"containment and is not left running")
    except (DockerError, KeyboardInterrupt):
        # By id: under the name there may be one that a second `up` started.
        if container_id:
            gone = _run(["docker", "rm", "--force", container_id], runner)
            if gone.returncode != 0 and "no such container" not in gone.stderr.lower():
                raise DockerError(f"could not remove '{target.name}', it may STILL BE "
                                  f"RUNNING: {gone.stderr.strip()}") from None
        remove_idle_networks(network, runner)
        raise


def stop(target: Target | Container, runner: Runner = _default_runner) -> None:
    """Stop a target's container and remove its network.

    Raises DockerError if it isn't running or on failure.
    """
    if not is_running(target, runner):
        raise DockerError(f"'{target.name}' is not running")

    result = _run(["docker", "stop", target.container_name], runner)
    if result.returncode != 0:
        raise DockerError(f"failed to stop '{target.name}': {result.stderr.strip()}")
    # `--rm` removes the container a moment after `stop` returns, and until
    # then the network counts as used.
    for _ in range(4):
        if target.container_name in remove_idle_networks(target.container_name, runner):
            break
        time.sleep(0.3)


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
