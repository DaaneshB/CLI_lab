"""Tests for the docker module, through `Docker` and a fake docker program."""

from __future__ import annotations

import inspect
import socket
import subprocess
import sys

import pytest

from labctl import docker_backend
from labctl.catalog import Target
from labctl.docker_backend import MASQUERADE, Binding, Container, Docker, DockerError
from tests.fake_docker import FakeDocker, container, network, published

NAME = "labctl-juice-shop"
IMAGE = "bkimminich/juice-shop"
UP = [(NAME, IMAGE)]
TARGET = Target(name="juice-shop", image=IMAGE, description="test", ports={3000: 3000})
JUICE = Container(NAME, IMAGE)


def report(fake: FakeDocker):
    return Docker(fake).report([TARGET])[NAME]


# --- what is running ---------------------------------------------------------

def test_running_reports_what_the_catalog_does_not_know():
    fake = FakeDocker(running=[("labctl-old", "some/image:1"), *UP, ("my-labctl-thing", "x")])
    assert Docker(fake).running() == [JUICE, Container("labctl-old", "some/image:1")]
    assert Container("labctl-old", "x").name == "old"
    assert "{{.Names}}\t{{.Image}}" in fake.calls[0]


def test_a_failing_docker_ps_is_an_error_not_an_empty_lab():
    with pytest.raises(DockerError, match="docker ps failed: it broke"):
        Docker(FakeDocker(fail="ps")).running()


def test_docker_not_installed_is_said_in_words():
    def missing(args):
        raise FileNotFoundError

    with pytest.raises(DockerError, match="not found"):
        Docker(missing).running()


def test_logs_are_the_containers_own():
    fake = FakeDocker(running=UP)
    Docker(fake).logs(TARGET)
    assert fake.calls[-1] == ["logs", NAME]


def test_logs_raises_if_not_running():
    with pytest.raises(DockerError, match="not running"):
        Docker(FakeDocker()).logs(TARGET)


def test_logs_failure_says_why():
    """With stderr folded into stdout, the reason is in stdout."""
    class Gone(FakeDocker):
        def __call__(self, args, merge=False):
            if args[0] == "logs":
                assert merge
                return subprocess.CompletedProcess(args, 1, "no such container\n", None)
            return super().__call__(args)

    with pytest.raises(DockerError, match="no such container"):
        Docker(Gone(running=UP)).logs(TARGET)


def test_merged_output_keeps_the_order_and_survives_bad_bytes(monkeypatch):
    """Through a real process: a fake cannot show that a stream was dropped."""
    script = ("import sys\n"
              "for i in range(3):\n"
              "    sys.stdout.buffer.write(b'out\\xff\\n'); sys.stdout.flush()\n"
              "    sys.stderr.write('err\\n'); sys.stderr.flush()\n")
    real = subprocess.run
    monkeypatch.setattr(docker_backend.subprocess, "run",
                        lambda args, **kw: real([sys.executable, "-c", script], **kw))
    merged = docker_backend._run_docker(["logs"], merge=True)
    assert merged.stdout.splitlines() == ["out\ufffd", "err"] * 3
    apart = docker_backend._run_docker(["logs"])
    assert apart.stderr.splitlines() == ["err"] * 3


# --- how a container is set up -----------------------------------------------

def test_a_report_takes_two_calls_however_many_containers():
    fake = FakeDocker(containers=[container(), container("labctl-dvwa")],
                      networks=[network(), network("labctl-dvwa")])
    reports = Docker(fake).report([JUICE, Container("labctl-dvwa", "x")])
    assert [r.contained for r in reports.values()] == [True, True]
    assert fake.verbs() == ["container inspect", "network inspect"]


def test_bindings_are_all_read_back():
    ports = {**published("127.0.0.1:8080", "0.0.0.0:8081", ":::8082", port="80/tcp"),
             "443/tcp": None, **published(":8443", port="8443/tcp")}
    found = report(FakeDocker(containers=[container(ports=ports)])).bindings
    assert [str(b) for b in found] == [
        "80/tcp -> 127.0.0.1:8080", "80/tcp -> 0.0.0.0:8081", "80/tcp -> [::]:8082",
        "8443/tcp -> 0.0.0.0:8443"]
    assert [b.exposed for b in found] == [False, True, True, True]


@pytest.mark.parametrize("address, exposed", [
    ("127.0.0.1", False), ("::1", False), ("0.0.0.0", True), ("::", True), ("192.0.2.1", True)])
def test_only_loopback_is_not_exposed(address, exposed):
    assert Binding("80/tcp", address, 80).exposed is exposed


def test_a_container_that_went_away_does_not_hide_the_others():
    reports = Docker(FakeDocker()).report([JUICE, Container("labctl-gone", "x")])
    assert reports[NAME].contained is True
    assert "gone" in str(reports["labctl-gone"].bindings)
    assert "gone" in str(reports["labctl-gone"].contained)


def test_a_failing_network_inspect_keeps_the_bindings():
    found = report(FakeDocker(fail="network inspect"))
    assert len(found.bindings) == 1
    assert "it broke" in str(found.contained)


@pytest.mark.parametrize("kind", ["container", "network"])
def test_one_that_docker_cannot_inspect_does_not_hide_the_others(kind):
    """The hidden one could be the one that is exposed."""
    class OneBad(FakeDocker):
        def __call__(self, args, merge=False):
            if args[0] == kind and "labctl-bad" in args:
                self.calls.append(args)
                return self.reply(args, code=1, err="it broke")
            return super().__call__(args)

    fake = OneBad(containers=[container(), container("labctl-bad")])
    reports = Docker(fake).report([JUICE, Container("labctl-bad", "x")])
    assert reports[NAME].contained is True and len(reports[NAME].bindings) == 1
    assert "it broke" in str(reports["labctl-bad"].contained)


@pytest.mark.parametrize("gone", ["No such container: x", "network x not found"])
def test_every_way_docker_says_it_does_not_exist(gone):
    runner = FakeDocker.reply([], code=1, err=f"Error response from daemon: {gone}")
    assert "gone" in str(Docker(lambda args: runner).report([TARGET])[NAME].bindings)


def test_the_bindings_of_a_target_that_is_not_running():
    with pytest.raises(DockerError, match="'juice-shop' is not running"):
        Docker(FakeDocker(containers=[])).bindings(TARGET)


def test_what_start_makes_is_contained():
    assert report(FakeDocker()).contained is True
    older = container(CapDrop=["NET_RAW"])   # docker's older spelling
    assert report(FakeDocker(containers=[older])).contained is True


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
def test_a_container_set_up_differently_is_not_contained(changes):
    fake = FakeDocker(containers=[container(**changes)])
    assert report(fake).contained is False


def test_an_old_container_has_no_network_of_its_own_to_inspect():
    fake = FakeDocker(containers=[container(networks=["bridge"])], networks=[])
    assert report(fake).contained is False


@pytest.mark.parametrize("changes", [
    {"Options": {}},                     # docker leaves out what was not set
    {"Options": {MASQUERADE: "true"}},
    {"IPAM": {"Config": [{"Subnet": "172.30.0.0/28"}]}},
    {"IPAM": {"Config": network()["IPAM"]["Config"] * 2}},
    {"EnableIPv6": True},
    {"Containers": {"id": {}, "other": {}}},   # somebody connected another
])
def test_a_network_set_up_differently_does_not_contain(changes):
    assert report(FakeDocker(networks=[network(**changes)])).contained is False


def test_one_missing_does_not_make_the_broken_one_missing_too():
    """Both complaints come in one answer. "Gone" would be a false all-clear."""
    def runner(args):
        asked = {"labctl-gone": "Error: No such container: labctl-gone",
                 "labctl-bad": "Error: layer broke"}
        return FakeDocker.reply(args, code=1, err="\n".join(
            text for name, text in asked.items() if name in args))

    reports = Docker(runner).report([Container("labctl-gone", "x"), Container("labctl-bad", "x")])
    assert "gone" in str(reports["labctl-gone"].bindings)
    assert "layer broke" in str(reports["labctl-bad"].bindings)


def test_a_failure_without_a_reason_is_not_an_absence():
    answered = report(lambda args: FakeDocker.reply(args, code=1))
    assert "inspect failed" in str(answered.bindings)


def test_a_record_without_a_state_is_an_error():
    with pytest.raises(DockerError, match="unexpected answer"):
        Docker(FakeDocker(containers=[{"Name": NAME}])).bindings(TARGET)


def test_a_container_that_exited_is_not_running():
    exited = {**container(), "State": {"Running": False}}
    with pytest.raises(DockerError, match="is not running. Start it with `labctl up juice-shop`"):
        Docker(FakeDocker(containers=[exited])).bindings(TARGET)


@pytest.mark.parametrize("fake", [
    FakeDocker(containers=[{"Name": NAME}]),
    FakeDocker(containers=[{"Name": NAME, "HostConfig": [], "NetworkSettings": None}]),
    FakeDocker(networks=[network(Options=None)]),
    FakeDocker(networks=[]),
])
def test_containment_is_never_guessed(fake):
    assert "unexpected answer" in str(report(fake).contained)


def test_an_answer_that_is_not_json_is_an_error():
    answered = report(lambda args: FakeDocker.reply(args, "not json"))
    assert "unexpected answer" in str(answered.bindings)
    assert "unexpected answer" in str(answered.contained)


# --- starting and stopping ---------------------------------------------------

PRUNE = ["network", "prune", "--force", "--filter", f"label=labctl.target={NAME}"]


def start(runner) -> None:
    Docker(runner).start(TARGET, check_ports=False)


def test_there_is_no_way_to_publish_beyond_loopback():
    """AGENTS.md hard rule 5: nothing may bind beyond localhost."""
    assert list(inspect.signature(Docker.start).parameters) == ["self", "target", "check_ports"]


def test_start_puts_the_target_alone_on_a_network_with_no_way_out():
    """Compared whole. Losing any one flag still gives a working target, so
    no other test would say that it is no longer contained."""
    fake = FakeDocker()
    start(fake)
    assert fake.verbs() == [
        "ps", "network prune", "network create", "network inspect", "network rm",
        "network create", "run", "container inspect", "network inspect"]
    _, prune, probe, _, unprobe, create, run, _, _ = fake.calls
    assert prune == PRUNE
    # The first network is an ordinary one. Under the target's name, a second
    # `up` at the wrong moment would start the target on it.
    label = f"labctl.target={NAME}"
    assert probe[:-1] == ["network", "create", "--ipv6=false", "--label", label]
    assert probe[-1].startswith("labctl-probe-")
    assert unprobe == ["network", "rm", probe[-1]]
    assert create == [
        "network", "create", "--ipv6=false", "--label", label,
        "--subnet", "172.30.0.0/28", "--gateway", "172.30.0.1",
        "--aux-address", "DefaultGatewayIPv4=172.30.0.2",
        "--opt", "com.docker.network.bridge.enable_ip_masquerade=false", NAME]
    assert run == [
        "run", "-d", "--rm", "--name", NAME, "--label", run[6], "--network", NAME,
        "--dns", "127.0.0.1", "--cap-drop", "NET_RAW",
        "-p", "127.0.0.1:3000:3000", IMAGE]
    assert len(run[6]) > len("labctl.run=")


def test_start_refuses_a_target_that_is_running():
    with pytest.raises(DockerError, match="already running"):
        start(FakeDocker(running=UP))


def test_a_port_conflict_names_the_port_and_starts_nothing(monkeypatch):
    monkeypatch.setattr(docker_backend, "port_in_use", lambda port: port == 8080)
    fake = FakeDocker()
    target = Target(name="dvwa", image="x", description="", ports={80: 8080})
    with pytest.raises(DockerError, match="8080"):
        Docker(fake).start(target)
    assert fake.verbs() == ["ps"]


def test_a_small_subnet_is_used_whole():
    fake = FakeDocker(subnet="10.9.0.8/29 ")
    start(fake)
    assert "10.9.0.8/29" in fake.calls[5]


@pytest.mark.parametrize("subnet", ["", "fd00::/64 ", "junk", "10.0.0.0/30 "])
def test_an_unusable_subnet_starts_nothing_and_leaves_nothing(subnet):
    fake = FakeDocker(subnet=subnet)
    with pytest.raises(DockerError, match="failed to create network"):
        start(fake)
    assert fake.verbs()[-1] == "network rm"


def test_nothing_starts_without_its_network():
    fake = FakeDocker(fail="network create")
    with pytest.raises(DockerError, match="network.*it broke"):
        start(fake)
    assert "run" not in fake.verbs()


class RunningOnceStarted(FakeDocker):
    def __call__(self, args, merge=False):
        self.running = UP if "run" in self.verbs() else []
        return super().__call__(args)


def uncontained(**kwargs):
    return RunningOnceStarted(containers=[container(networks=["bridge"])], **kwargs)


def test_a_target_that_came_up_uncontained_is_removed():
    fake = uncontained()
    with pytest.raises(DockerError, match="without its network containment"):
        start(fake)
    assert fake.calls[-2:] == [["rm", "--force", "c0ffee"], PRUNE]


@pytest.mark.parametrize("broken", [
    {"networks": []}, {"containers": [{"Name": NAME}]}, {"fail": "container inspect"}])
def test_a_target_whose_containment_is_unknown_is_removed(broken):
    fake = RunningOnceStarted(**broken)
    with pytest.raises(DockerError, match="unexpected answer|it broke"):
        start(fake)
    assert fake.calls[-2:] == [["rm", "--force", "c0ffee"], PRUNE]


def test_an_uncontained_target_that_cannot_be_removed_is_shouted_about():
    with pytest.raises(DockerError, match="STILL BE RUNNING: it broke .after: .*containment"):
        start(uncontained(fail="rm"))


@pytest.mark.parametrize("gone", [{"networks": [network(Containers={})]}, {"containers": []}])
def test_a_target_that_exits_at_once_is_not_called_uncontained(gone):
    with pytest.raises(DockerError, match="exited right after starting"):
        start(FakeDocker(**gone))


@pytest.mark.parametrize("losses, starts", [(2, True), (9, False)])
def test_losing_the_race_for_a_subnet_is_retried_a_few_times(losses, starts):
    fake = FakeDocker()
    left = [losses]

    def runner(args):
        result = fake(args)
        if "--subnet" in args and left[0]:
            left[0] -= 1
            return fake.reply(args, code=1, err="Pool overlaps with other one")
        return result

    if starts:
        start(runner)
        assert fake.verbs().count("network create") == 6
    else:
        with pytest.raises(DockerError, match="overlaps"):
            start(runner)
        assert "run" not in fake.verbs()


def test_a_failed_start_removes_its_network_but_nobody_elses_container():
    """`docker run` also fails because a second `up` got the name first."""
    fake = FakeDocker(fail="run")
    with pytest.raises(DockerError, match="failed to start"):
        start(fake)
    assert fake.verbs()[-3:] == ["run", "ps", "network prune"]


@pytest.mark.parametrize("moment", ["run", "container"])
def test_ctrl_c_during_a_start_leaves_nothing_running(monkeypatch, moment):
    """During `docker run` there is no id yet, and docker may still be at work."""
    naps = []
    monkeypatch.setattr("time.sleep", naps.append)
    fake = FakeDocker()

    def interrupted(args):
        if args[0] == moment:
            fake.calls.append(args)
            raise KeyboardInterrupt
        if "--all" in args and len(naps) < 2:
            return fake.reply(args)   # not there yet
        return fake(args)

    with pytest.raises(KeyboardInterrupt):
        start(interrupted)
    assert fake.calls[-2:] == [["rm", "--force", "c0ffee"], PRUNE]


def test_one_that_is_already_gone_needs_no_shouting():
    class Gone(RunningOnceStarted):
        def __call__(self, args, merge=False):
            if args[0] == "rm":
                return self.reply(args, code=1, err="Error: No such container: c0ffee")
            return super().__call__(args)

    with pytest.raises(DockerError, match="without its network containment"):
        start(Gone(containers=[container(networks=["bridge"])]))


def test_port_in_use_looks_at_the_port():
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        assert docker_backend.port_in_use(port) is True
    assert docker_backend.port_in_use(port) is False


def test_stop_reports_docker_refusing():
    with pytest.raises(DockerError, match="failed to stop 'juice-shop': it broke"):
        Docker(FakeDocker(fail="stop")).stop(JUICE)


def test_stop_waits_for_the_container_to_leave_the_network(monkeypatch):
    naps = []
    monkeypatch.setattr("time.sleep", naps.append)
    fake = FakeDocker()
    in_use = iter([True, True, False])

    def runner(args):
        result = fake(args)
        return fake.reply(args) if args[1:2] == ["prune"] and next(in_use) else result

    Docker(runner).stop(JUICE)
    assert fake.calls == [["stop", NAME]] + [PRUNE] * 3
    assert len(naps) == 2


def test_down_all_prunes_only_networks_with_the_label():
    fake = FakeDocker()
    Docker(fake).remove_idle_networks()
    assert fake.calls == [["network", "prune", "--force", "--filter", "label=labctl.target"]]


def test_pruning_waits_for_another_prune_to_finish(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda _: None)
    fake, busy = FakeDocker(), [2]

    def runner(args):
        result = fake(args)
        if busy[0]:
            busy[0] -= 1
            return fake.reply(args, code=1, err="Error: a prune operation is already running")
        return result

    assert NAME in Docker(runner).remove_idle_networks(NAME)
    assert fake.calls == [PRUNE] * 3
