"""Tests for the docker_backend module.

These use a fake `runner` callable instead of a real Docker daemon --
the suite must not need Docker or touch the one on this machine, and the whole
point of the Runner injection point in docker_backend.py is to make this
testable without one. A human with Docker installed should still do a
one-time manual smoke test (`labctl up juice-shop`) before trusting this
in anger; these tests only prove the command-building and result-parsing
logic is correct, not that Docker itself behaves as documented.
"""

from __future__ import annotations

import inspect
import json
import subprocess
import sys

import pytest

from labctl import docker_backend
from labctl.catalog import Target
from labctl.docker_backend import (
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

TARGET = Target(
    name="juice-shop",
    image="bkimminich/juice-shop",
    description="test",
    ports={3000: 3000},
)


class FakeRunner:
    """Records every docker invocation and returns a scripted response."""

    def __init__(self, responses=None):
        self.calls: list[list[str]] = []
        self.responses = responses or {}

    def __call__(self, args: list[str]) -> subprocess.CompletedProcess:
        self.calls.append(args)
        key = args[1] if len(args) > 1 else args[0]  # docker subcommand, e.g. 'ps'/'run'/'stop'
        stdout, returncode = self.responses.get(key, ("", 0))
        return subprocess.CompletedProcess(args, returncode=returncode, stdout=stdout, stderr="")


def test_is_running_true_when_name_present():
    runner = FakeRunner({"ps": ("labctl-juice-shop\n", 0)})
    assert is_running(TARGET, runner) is True


def test_is_running_false_when_name_absent():
    runner = FakeRunner({"ps": ("some-other-container\n", 0)})
    assert is_running(TARGET, runner) is False


def test_start_raises_if_already_running():
    runner = FakeRunner({"ps": ("labctl-juice-shop\n", 0)})
    with pytest.raises(DockerError, match="already running"):
        start(TARGET, runner)


def test_stop_raises_if_not_running():
    runner = FakeRunner({"ps": ("", 0)})
    with pytest.raises(DockerError, match="not running"):
        stop(TARGET, runner)


def test_stop_succeeds_when_running():
    runner = FakeRunner({"ps": ("labctl-juice-shop\n", 0), "stop": ("labctl-juice-shop\n", 0)})
    stop(TARGET, runner)  # should not raise
    stop_call = [c for c in runner.calls if c[1] == "stop"][0]
    assert stop_call == ["docker", "stop", "labctl-juice-shop"]


def test_list_running_filters_to_catalog_targets():
    targets = {"juice-shop": TARGET}
    runner = FakeRunner({"ps": ("labctl-juice-shop\nlabctl-unrelated\n", 0)})
    assert list_running(targets, runner) == ["juice-shop"]


def test_docker_not_found_raises_dockererror():
    def missing_runner(args):
        raise FileNotFoundError()

    with pytest.raises(DockerError, match="not found"):
        is_running(TARGET, missing_runner)


def test_logs_returns_stdout_when_running():
    runner = FakeRunner({"ps": ("labctl-juice-shop\n", 0), "logs": ("some log output\n", 0)})
    assert logs(TARGET, runner) == "some log output\n"


def test_logs_builds_correct_docker_logs_command():
    runner = FakeRunner({"ps": ("labctl-juice-shop\n", 0), "logs": ("output\n", 0)})
    logs(TARGET, runner)
    logs_call = [c for c in runner.calls if c[1] == "logs"][0]
    assert logs_call == ["docker", "logs", "labctl-juice-shop"]


def test_logs_raises_if_not_running():
    runner = FakeRunner({"ps": ("", 0)})
    with pytest.raises(DockerError, match="not running"):
        logs(TARGET, runner)


def test_logs_raises_on_docker_failure():
    runner = FakeRunner({"ps": ("labctl-juice-shop\n", 0), "logs": ("", 1)})
    with pytest.raises(DockerError):
        logs(TARGET, runner)


def test_there_is_no_way_to_publish_beyond_loopback():
    """These images are vulnerable on purpose. `start` once took `expose=True`;
    AGENTS.md hard rule 5 says nothing may bind beyond localhost."""
    assert set(inspect.signature(start).parameters) == {"target", "runner", "check_ports"}


def test_port_conflict_is_reported_before_docker_is_called(monkeypatch):
    """`docker run` on a taken port fails with a wall of daemon text that does
    not name the port. Say which one, and do not start anything."""
    import labctl.docker_backend as backend

    monkeypatch.setattr(backend, "port_in_use", lambda port: port == 8080)
    calls: list[list[str]] = []

    def fake_runner(args):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, "", "")

    target = Target(name="dvwa", image="x", description="",
                    ports={80: 8080}, notes="")
    with pytest.raises(DockerError, match="8080"):
        start(target, fake_runner)
    assert not any(c[:2] == ["docker", "run"] for c in calls), \
        "nothing should have been started"


def test_published_bindings_parses_docker_port_output():
    def fake_runner(args):
        return subprocess.CompletedProcess(
            args, 0, "80/tcp -> 127.0.0.1:8080\n80/tcp -> 0.0.0.0:8081\n443/tcp -> 0.0.0.0:8443\n", "")

    target = Target(name="x", image="y", description="", ports={}, notes="")
    bindings = published_bindings(target, fake_runner)
    assert bindings == {"80/tcp": ["127.0.0.1:8080", "0.0.0.0:8081"],
                        "443/tcp": ["0.0.0.0:8443"]}


def test_a_failing_docker_port_is_not_an_absence_of_ports():
    """`attack` would otherwise blame the container for docker's problem."""
    with pytest.raises(DockerError, match="docker port failed"):
        published_bindings(TARGET, FakeRunner({"port": ("", 1)}))


def test_running_containers_reports_what_the_catalog_does_not_know():
    runner = FakeRunner({"ps": ("labctl-old\tsome/image:1\n"
                                "labctl-juice-shop\tbkimminich/juice-shop\n", 0)})
    assert running_containers(runner) == [
        Container("labctl-juice-shop", "bkimminich/juice-shop"),
        Container("labctl-old", "some/image:1"),
    ]
    assert running_containers(runner)[1].name == "old"


def test_logs_keeps_stderr_in_order_and_survives_bad_bytes(monkeypatch):
    """Through a real process: a fake runner cannot show that a stream was
    dropped. DVWA lost 17 of 46 log lines this way."""
    script = ("import sys\n"
              "for i in range(3):\n"
              "    sys.stdout.buffer.write(b'out\\xff\\n'); sys.stdout.flush()\n"
              "    sys.stderr.write('err\\n'); sys.stderr.flush()\n")
    merged = docker_backend._merged_runner
    monkeypatch.setattr(docker_backend, "is_running", lambda target, runner: True)
    monkeypatch.setattr(docker_backend, "_merged_runner",
                        lambda args: merged([sys.executable, "-c", script]))
    assert logs(TARGET).splitlines() == ["out\ufffd", "err"] * 3


def test_logs_failure_says_why():
    def runner(args):
        if args[1] == "ps":
            return subprocess.CompletedProcess(args, 0, "labctl-juice-shop\n", "")
        return subprocess.CompletedProcess(args, 1, "no such container\n", None)

    with pytest.raises(DockerError, match="no such container"):
        logs(TARGET, runner)


def test_stop_reports_docker_refusing():
    runner = FakeRunner({"ps": ("labctl-juice-shop\n", 0), "stop": ("", 1)})
    with pytest.raises(DockerError, match="failed to stop"):
        stop(TARGET, runner)


@pytest.mark.parametrize("ask", [
    lambda runner: is_running(TARGET, runner), running_containers])
def test_a_failing_docker_ps_is_an_error_not_an_empty_lab(ask):
    with pytest.raises(DockerError, match="docker ps failed"):
        ask(FakeRunner({"ps": ("", 1)}))


def test_running_containers_asks_for_the_image_and_ignores_other_names():
    runner = FakeRunner({"ps": ("my-labctl-thing\tx\n", 0)})
    assert running_containers(runner) == []
    assert "{{.Names}}\t{{.Image}}" in runner.calls[0]


# ---------------------------------------------------------------------------
# the network a target is alone on
# ---------------------------------------------------------------------------

NAME = "labctl-juice-shop"
LABEL = f"labctl.target={NAME}"


def _container(**changes):
    host = {"Dns": ["127.0.0.1"], "Privileged": False, "CapAdd": None,
            "CapDrop": ["CAP_NET_RAW"]}
    networks = changes.pop("networks", [NAME])
    return {"HostConfig": {**host, **changes},
            "NetworkSettings": {"Networks": dict.fromkeys(networks, {})}}


def _network(**changes):
    config = {"Subnet": "172.30.0.0/28", "Gateway": "172.30.0.1",
              "AuxiliaryAddresses": {"DefaultGatewayIPv4": "172.30.0.2"}}
    return {"EnableIPv6": False, "Options": {docker_backend.MASQUERADE: "false"},
            "IPAM": {"Config": [config]}, "Containers": {"id": {}}, **changes}


class FakeDocker:
    """Answers like a daemon where everything works, and records the calls."""

    def __init__(self, running=False, subnet="172.30.0.0/16 ", container=None,
                 network=None, fail=None):
        self.calls: list[list[str]] = []
        self.running, self.subnet, self.fail = running, subnet, fail
        self.container = container or _container()
        self.network = network or _network()

    def __call__(self, args):
        self.calls.append(args)
        command = " ".join(args[1:3] if args[1] == "network" else args[1:2])
        if command == self.fail:
            return subprocess.CompletedProcess(args, 1, "", "it broke")
        out = ""
        if command == "ps" and self.running:
            out = NAME
        elif command == "inspect":
            assert args[-1] == NAME
            out = json.dumps(self.container)
        elif command == "network inspect":
            if "Subnet" in args[4]:
                out = self.subnet
            else:
                assert args[-1] == NAME
                out = json.dumps(self.network)
        elif command == "run":
            out = "c0ffee"
        elif command == "network prune":
            out = f"Deleted Networks:\n{NAME}\n"
        return subprocess.CompletedProcess(args, 0, out + "\n", "")

    def verbs(self):
        return [" ".join(c[1:3] if c[1] == "network" else c[1:2]) for c in self.calls]


PRUNE = ["docker", "network", "prune", "--force", "--filter", f"label={LABEL}"]


def test_start_puts_the_target_alone_on_a_network_with_no_way_out():
    """Compared whole. Losing any one flag still gives a working target, so
    no other test would say that it is no longer contained."""
    docker = FakeDocker()
    start(TARGET, docker, check_ports=False)
    assert docker.verbs() == [
        "ps", "network prune", "network create", "network inspect", "network rm",
        "network create", "run", "inspect", "network inspect"]
    _, prune, probe, _, unprobe, create, run, _, _ = docker.calls
    assert prune == PRUNE
    # The first network is an ordinary one. Under the target's name, a second
    # `up` at the wrong moment would start the target on it.
    assert probe[:-1] == ["docker", "network", "create", "--ipv6=false", "--label", LABEL]
    assert probe[-1].startswith("labctl-probe-")
    assert unprobe == ["docker", "network", "rm", probe[-1]]
    assert create == [
        "docker", "network", "create", "--ipv6=false", "--label", LABEL,
        "--subnet", "172.30.0.0/28", "--gateway", "172.30.0.1",
        "--aux-address", "DefaultGatewayIPv4=172.30.0.2",
        "--opt", "com.docker.network.bridge.enable_ip_masquerade=false", NAME]
    assert run == [
        "docker", "run", "-d", "--rm", "--name", NAME, "--network", NAME,
        "--dns", "127.0.0.1", "--cap-drop", "NET_RAW",
        "-p", "127.0.0.1:3000:3000", "bkimminich/juice-shop"]


def test_a_small_subnet_is_used_whole():
    docker = FakeDocker(subnet="10.9.0.8/29 ")
    start(TARGET, docker, check_ports=False)
    assert "10.9.0.8/29" in docker.calls[5]


@pytest.mark.parametrize("subnet", ["", "fd00::/64 ", "junk", "10.0.0.0/30 "])
def test_an_unusable_subnet_starts_nothing_and_leaves_nothing(subnet):
    docker = FakeDocker(subnet=subnet)
    with pytest.raises(DockerError, match="failed to create network"):
        start(TARGET, docker, check_ports=False)
    assert docker.verbs()[-1] == "network rm"


def test_nothing_starts_without_its_network():
    docker = FakeDocker(fail="network create")
    with pytest.raises(DockerError, match="network.*it broke"):
        start(TARGET, docker, check_ports=False)
    assert "run" not in docker.verbs()


class RunningOnceStarted(FakeDocker):
    def __call__(self, args):
        self.running = "run" in self.verbs()
        return super().__call__(args)


def test_a_target_that_came_up_uncontained_is_removed():
    docker = RunningOnceStarted(container=_container(networks=["bridge"]))
    with pytest.raises(DockerError, match="without its network containment"):
        start(TARGET, docker, check_ports=False)
    assert docker.calls[-2:] == [["docker", "rm", "--force", "c0ffee"], PRUNE]


def test_an_uncontained_target_that_cannot_be_removed_is_shouted_about():
    docker = RunningOnceStarted(container=_container(networks=["bridge"]), fail="rm")
    with pytest.raises(DockerError, match="STILL BE RUNNING: it broke"):
        start(TARGET, docker, check_ports=False)


def test_a_target_that_exits_at_once_is_not_called_uncontained():
    docker = FakeDocker(network=_network(Containers={}))
    with pytest.raises(DockerError, match="exited right after starting"):
        start(TARGET, docker, check_ports=False)


@pytest.mark.parametrize("losses, starts", [(2, True), (9, False)])
def test_losing_the_race_for_a_subnet_is_retried_a_few_times(losses, starts):
    docker = FakeDocker()
    left = [losses]

    def runner(args):
        result = docker(args)
        if "--subnet" in args and left[0]:
            left[0] -= 1
            return subprocess.CompletedProcess(args, 1, "", "Pool overlaps with other one")
        return result

    if starts:
        start(TARGET, runner, check_ports=False)
        assert docker.verbs().count("network create") == 6
    else:
        with pytest.raises(DockerError, match="overlaps"):
            start(TARGET, runner, check_ports=False)
        assert "run" not in docker.verbs()


def test_a_failed_start_removes_its_network_but_nobody_elses_container():
    """`docker run` also fails because a second `up` got the name first."""
    docker = FakeDocker(fail="run")
    with pytest.raises(DockerError, match="failed to start"):
        start(TARGET, docker, check_ports=False)
    assert docker.verbs()[-2:] == ["run", "network prune"]


def test_an_interrupted_check_does_not_leave_the_target_running():
    docker = FakeDocker()

    def interrupted(args):
        if args[1] == "inspect":
            raise KeyboardInterrupt
        return docker(args)

    with pytest.raises(KeyboardInterrupt):
        start(TARGET, interrupted, check_ports=False)
    assert docker.calls[-2:] == [["docker", "rm", "--force", "c0ffee"], PRUNE]


def test_stop_waits_for_the_container_to_leave_the_network(monkeypatch):
    naps = []
    monkeypatch.setattr("time.sleep", naps.append)
    docker = FakeDocker(running=True)
    in_use = iter([True, True, False])

    def runner(args):
        result = docker(args)
        if args[1:3] == ["network", "prune"] and next(in_use):
            result.stdout = ""
        return result

    stop(TARGET, runner)
    assert docker.calls[1:] == [["docker", "stop", NAME]] + [PRUNE] * 3
    assert len(naps) == 2


def test_down_all_prunes_only_networks_with_the_label():
    docker = FakeDocker()
    remove_idle_networks(runner=docker)
    assert docker.calls == [["docker", "network", "prune", "--force",
                             "--filter", "label=labctl.target"]]


def test_is_contained_accepts_what_start_makes():
    assert is_contained(TARGET, FakeDocker()) is True
    older = FakeDocker(container=_container(CapDrop=["NET_RAW"]))   # docker's older spelling
    assert is_contained(TARGET, older) is True


@pytest.mark.parametrize("changes", [
    {"networks": ["bridge"]},            # started by an older labctl
    {"networks": [NAME, "bridge"]},      # connected to a second one by hand
    {"networks": []},
    {"Dns": None},
    {"Dns": []},
    {"Dns": ["192.0.2.53"]},
    {"Dns": ["127.0.0.1", "192.0.2.53"]},
    {"CapDrop": None},
    {"CapAdd": ["CAP_NET_ADMIN"]},
    {"Privileged": True},
])
def test_is_contained_notices_a_container_set_up_differently(changes):
    assert is_contained(TARGET, FakeDocker(container=_container(**changes))) is False


@pytest.mark.parametrize("changes", [
    {"Options": {}},                     # docker leaves out what was not set
    {"Options": {docker_backend.MASQUERADE: "true"}},
    {"IPAM": {"Config": [{"Subnet": "172.30.0.0/28"}]}},
    {"IPAM": {"Config": _network()["IPAM"]["Config"] * 2}},
    {"EnableIPv6": True},
    {"Containers": {"id": {}, "other": {}}},   # somebody connected another
])
def test_is_contained_notices_a_network_set_up_differently(changes):
    assert is_contained(TARGET, FakeDocker(network=_network(**changes))) is False


@pytest.mark.parametrize("answer", [None, [], {}])
def test_is_contained_does_not_guess(answer):
    docker = FakeDocker()
    docker.container = answer
    with pytest.raises(DockerError, match="unexpected answer"):
        is_contained(TARGET, docker)

    with pytest.raises(DockerError, match="unexpected answer"):
        is_contained(TARGET, FakeRunner({"inspect": ("not json", 0)}))
    with pytest.raises(DockerError, match="unexpected answer"):
        is_contained(TARGET, FakeDocker(network=_network(Options=None)))


def test_pruning_waits_for_another_prune_to_finish(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda _: None)
    docker, busy = FakeDocker(), [2]

    def runner(args):
        result = docker(args)
        if busy[0]:
            busy[0] -= 1
            return subprocess.CompletedProcess(
                args, 1, "", "Error: a prune operation is already running")
        return result

    assert NAME in remove_idle_networks(NAME, runner)
    assert docker.calls == [PRUNE] * 3
