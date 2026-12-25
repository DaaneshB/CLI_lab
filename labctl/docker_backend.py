"""What labctl asks docker, and what the answers mean.

It runs the `docker` program rather than using docker's Python SDK, so labctl
needs nothing but pyyaml and does what you could type yourself. Tests give
`Docker` a runner of their own in place of the program.
"""

from __future__ import annotations

import ipaddress
import json
import secrets
import socket
import subprocess
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from labctl import LabctlError
from labctl.catalog import PREFIX, Target

#: On every network labctl makes, so that leftovers can be told from others.
NETWORK_LABEL = "labctl.target"
#: On every container, with a value of its own for each `start`.
RUN_LABEL = "labctl.run"
MASQUERADE = "com.docker.network.bridge.enable_ip_masquerade"
DEFAULT_GATEWAY = "DefaultGatewayIPv4"

#: The upstream resolver a target is given: itself, where nothing listens.
#: Docker's own resolver answers from the host's side of the wall, so a target
#: that cannot send a packet out could still send names out.
NO_DNS = "127.0.0.1"

#: Where ports are published. The targets are vulnerable on purpose, so there
#: is no option to publish anywhere else (AGENTS.md, hard rule 5).
LOOPBACK = "127.0.0.1"


class DockerError(LabctlError):
    """Docker is missing, or a docker command failed."""


@dataclass(frozen=True)
class Container:
    """A running container with labctl's name prefix, in the catalog or not."""

    container_name: str
    image: str

    @property
    def name(self) -> str:
        return self.container_name.removeprefix(PREFIX)


@dataclass(frozen=True)
class Binding:
    """One place on this machine where a container's port is published."""

    container_port: str  # "80/tcp"
    address: str
    host_port: int

    @property
    def exposed(self) -> bool:
        return not ipaddress.ip_address(self.address).is_loopback

    def __str__(self) -> str:
        address = f"[{self.address}]" if ":" in self.address else self.address
        return f"{self.container_port} -> {address}:{self.host_port}"


@dataclass(frozen=True)
class Report:
    """How docker has a container set up, read back rather than assumed.

    A container started by an older labctl can be published on every interface
    or sit on docker's shared network. What docker did not say is an error
    message in place of the answer.
    """

    bindings: list[Binding] | DockerError
    contained: bool | DockerError


def _run_docker(args: list[str], merge: bool = False) -> subprocess.CompletedProcess[str]:
    """Run docker. `merge` puts stderr into stdout, in the order written."""
    return subprocess.run(
        ["docker", *args], stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT if merge else subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace", check=False)


def port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(0.3)
        return probe.connect_ex((LOOPBACK, port)) == 0


class Docker:
    def __init__(self, runner: Callable[..., subprocess.CompletedProcess[str]] = _run_docker):
        self._runner = runner

    def _try(self, *args: str, **options) -> subprocess.CompletedProcess[str]:
        try:
            return self._runner(list(args), **options)
        except FileNotFoundError as exc:
            raise DockerError("docker command not found -- install Docker and make sure "
                              "it's on your PATH") from exc

    def _run(self, failed: str, *args: str, **options) -> str:
        """Run a command that has to work, and return what it printed."""
        result = self._try(*args, **options)
        if result.returncode != 0:
            raise DockerError(f"{failed}: {(result.stderr or result.stdout or '').strip()}")
        return result.stdout

    # --- what is running ---------------------------------------------------

    def running(self) -> list[Container]:
        """Every running container with labctl's prefix, whatever the catalog says."""
        listed = self._run("docker ps failed", "ps", "--filter", f"name=^{PREFIX}",
                           "--format", "{{.Names}}\t{{.Image}}")
        rows = (line.partition("\t") for line in listed.splitlines())
        return sorted((Container(name, image) for name, _, image in rows
                       if name.startswith(PREFIX)), key=lambda c: c.container_name)

    def _is_running(self, target: Target) -> bool:
        return any(c.container_name == target.container_name for c in self.running())

    def _inspect(self, kind: str, names: list[str]) -> dict[str, dict | DockerError]:
        """name -> what docker knows. One that does not exist is left out."""
        result = self._try(kind, "inspect", "--format", "{{json .}}", *names)
        complaint = result.stderr.strip()
        try:
            if result.returncode == 0 or complaint and all(
                    "no such" in line or "not found" in line
                    for line in complaint.lower().splitlines()):
                found = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
                return {one["Name"].removeprefix("/"): one for one in found}
            error = DockerError(f"docker {kind} inspect failed: {complaint}")
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            error = DockerError(f"unexpected answer from docker ({exc!r})")
        if len(names) == 1:
            return {names[0]: error}
        # One that docker cannot inspect must not hide the others.
        return {k: v for name in names for k, v in self._inspect(kind, [name]).items()}

    def report(self, targets: Iterable[Target | Container]) -> dict[str, Report]:
        """container name -> how it is set up, in two docker calls for all of them."""
        names = [t.container_name for t in targets]
        containers = self._inspect("container", names)
        networks = self._inspect("network", names)
        return {name: Report(_answer(containers.get(name), _bindings),
                             _answer(containers.get(name), _contained, name, networks.get(name)))
                for name in names}

    def bindings(self, target: Target) -> list[Binding]:
        """Where a running target is published."""
        name = target.container_name
        found = self._inspect("container", [name]).get(name)
        running = found is not None and _answer(found, lambda one: one["State"]["Running"])
        if running is False:
            raise _not_running(target)
        bindings = _answer(found, _bindings)
        for answer in (running, bindings):
            if isinstance(answer, DockerError):
                raise answer
        return bindings

    def logs(self, target: Target) -> str:
        """Everything the container has written, stdout and stderr in order."""
        if not self._is_running(target):
            raise _not_running(target)
        return self._run(f"failed to get logs for '{target.name}'",
                         "logs", target.container_name, merge=True)

    # --- starting and stopping ---------------------------------------------

    def start(self, target: Target, check_ports: bool = True) -> None:
        """Start a target, published on loopback only and cut off from the
        internet (see `_create_network`), or raise and leave nothing behind.

        `check_ports` looks at the host ports first, because docker's own
        message does not say which one is taken.
        """
        name = target.container_name
        if self._is_running(target):
            raise DockerError(f"'{target.name}' is already running")
        taken = [str(p) for p in target.ports.values() if check_ports and port_in_use(p)]
        if taken:
            raise DockerError(
                f"cannot start '{target.name}': host port(s) {', '.join(taken)} already in "
                f"use. Stop whatever is listening, or change the host port in the catalog entry.")

        self.remove_idle_networks(name)  # left behind if the target last crashed
        self._create_network(name)
        # Without an address docker publishes on every interface.
        publish = [arg for container_port, host_port in target.ports.items()
                   for arg in ("-p", f"{LOOPBACK}:{host_port}:{container_port}")]
        run = f"{RUN_LABEL}={secrets.token_hex(8)}"
        try:
            self._run(f"failed to start '{target.name}'", "run", "-d", "--rm", "--name", name,
                      "--label", run, "--network", name, "--dns", NO_DNS,
                      "--cap-drop", "NET_RAW", *publish, target.image)
            contained = self.report([target])[name].contained
            if contained is not True:
                if not self._is_running(target):
                    raise DockerError(f"'{target.name}' exited right after starting")
                if contained is not False:
                    raise contained
                raise DockerError(f"'{target.name}' came up without its network "
                                  f"containment and is not left running")
        except (DockerError, KeyboardInterrupt) as exc:
            self._remove(target, run, exc)
            self.remove_idle_networks(name)
            raise

    def _remove(self, target: Target, run: str, why: BaseException) -> None:
        """Remove what one `docker run` made, if it made anything.

        By its label: under the name there may be one that a second `up`
        started. After Ctrl+C docker may still be making it, so wait for it.
        """
        wait = isinstance(why, KeyboardInterrupt)
        for _ in range(8 if wait else 1):
            found = self._try("ps", "--all", "--quiet", "--filter", f"label={run}")
            gone = self._try("rm", "--force", *found.stdout.split()) if found.stdout else found
            if gone.returncode != 0 and "no such container" not in gone.stderr.lower():
                raise DockerError(f"could not remove '{target.name}', it may STILL BE "
                                  f"RUNNING: {gone.stderr.strip()} (after: {why or 'Ctrl+C'})") from None
            if found.stdout:
                return
            if wait:
                time.sleep(0.25)

    def stop(self, container: Container) -> None:
        """Stop a container and remove its network."""
        name = container.container_name
        self._run(f"failed to stop '{container.name}'", "stop", name)
        # `--rm` removes the container a moment after `stop` returns, and until
        # then the network counts as used.
        for _ in range(4):
            if name in self.remove_idle_networks(name):
                break
            time.sleep(0.3)

    def _create_network(self, name: str) -> None:
        """Make a network whose one container can be reached but cannot call out.

        A target only has to answer connections docker brings to it, and those
        arrive from the gateway address on its own subnet. So its default route
        points at an address nobody has. Turning masquerading off is a second
        obstacle: a packet that got out anyway would carry an address that
        replies cannot be sent to. `start` takes away the raw sockets that could
        ignore the route.

        Not `--internal`: docker does not publish ports from such a network.

        What stays reachable is the gateway address itself, which is the machine
        docker runs on: the host on Linux, a virtual machine on Docker Desktop.
        That includes ports other containers publish on every interface.
        """
        for attempts_left in reversed(range(5)):
            try:
                return self._try_create_network(name)
            except DockerError as exc:
                # Between learning a free subnet and taking it, another `up` was
                # faster. Anything else will not be better the second time.
                if "overlap" not in str(exc) or not attempts_left:
                    raise

    def _try_create_network(self, name: str) -> None:
        failed = f"failed to create network '{name}'"
        create = ("network", "create", "--ipv6=false", "--label", f"{NETWORK_LABEL}={name}")
        # Naming the default route needs an explicit subnet, and only docker knows
        # which are free here. Let it pick one, then ask for that one. The first
        # network is an ordinary one, so it must never carry the target's name.
        probe = f"{PREFIX}probe-{secrets.token_hex(4)}"
        self._run(failed, *create, probe)
        try:
            subnet = ipaddress.IPv4Network(self._run(
                failed, "network", "inspect", "--format",
                "{{range .IPAM.Config}}{{.Subnet}} {{end}}", probe).strip())
        except ValueError as exc:
            raise DockerError(f"{failed}: unexpected subnet ({exc})") from exc
        finally:
            self._run(failed, "network", "rm", probe)
        if subnet.prefixlen > 29:
            raise DockerError(f"{failed}: docker's address pool gives {subnet}, too small")
        if subnet.prefixlen < 28:
            subnet = next(subnet.subnets(new_prefix=28))
        # DefaultGatewayIPv4 is the bridge driver's own name for the address it
        # writes into the container's default route.
        self._run(failed, *create, "--subnet", str(subnet), "--gateway", str(subnet[1]),
                  "--aux-address", f"{DEFAULT_GATEWAY}={subnet[2]}",
                  "--opt", f"{MASQUERADE}=false", name)

    def remove_idle_networks(self, name: str | None = None) -> str:
        """Remove labctl's networks that no container uses: one target's, or all.

        By label, so a network somebody else made is left alone whatever its name.
        Returns what docker said it removed. A failure is not reported: an empty
        network does no harm, and the next `up` or `down --all` tries again.
        """
        label = NETWORK_LABEL if name is None else f"{NETWORK_LABEL}={name}"
        for _ in range(10):
            result = self._try("network", "prune", "--force", "--filter", f"label={label}")
            # Docker refuses a prune while another one runs.
            if "already running" not in result.stderr:
                break
            time.sleep(0.2)
        return result.stdout


def _not_running(target: Target) -> DockerError:
    return DockerError(f"'{target.name}' is not running. Start it with "
                       f"`labctl up {target.name}`.")


def _answer(record: dict | DockerError | None, read: Callable, *more):
    """What `read` makes of docker's record of a container, or why it cannot."""
    if record is None:
        return DockerError("the container is gone")
    if isinstance(record, DockerError):
        return record
    try:
        return read(record, *more)
    except DockerError as exc:
        return exc
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        return DockerError(f"unexpected answer from docker ({exc!r})")


def _bindings(container: dict) -> list[Binding]:
    # A port that is exposed but not published has None here. A container port
    # can be published twice, and a public binding must not hide behind a
    # loopback one. No address means every interface.
    ports = container["NetworkSettings"]["Ports"]
    return [Binding(port, one["HostIp"] or "0.0.0.0", int(one["HostPort"]))
            for port, published in sorted(ports.items()) for one in published or []]


def _contained(container: dict, name: str, network: dict | DockerError | None) -> bool:
    """Whether docker has this container set up the way `start` does it."""
    host = container["HostConfig"]
    if (list(container["NetworkSettings"]["Networks"]) != [name]
            or host["Dns"] != [NO_DNS]
            or host["Privileged"]
            or host["CapAdd"]
            or not {"NET_RAW", "CAP_NET_RAW"} & set(host["CapDrop"] or [])):
        return False
    if isinstance(network, DockerError):
        raise network
    configs = network["IPAM"]["Config"]
    return (network["Options"].get(MASQUERADE) == "false"
            and not network["EnableIPv6"]
            and len(network["Containers"]) == 1
            and len(configs) == 1
            and DEFAULT_GATEWAY in (configs[0].get("AuxiliaryAddresses") or {}))
