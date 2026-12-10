"""Tests for the docker_backend module.

These use a fake `runner` callable instead of a real Docker daemon --
there's no Docker available in CI/sandbox environments, and the whole
point of the Runner injection point in docker_backend.py is to make this
testable without one. A human with Docker installed should still do a
one-time manual smoke test (`labctl up juice-shop`) before trusting this
in anger; these tests only prove the command-building and result-parsing
logic is correct, not that Docker itself behaves as documented.
"""

from __future__ import annotations

import subprocess

import pytest

from labctl.catalog import Target
from labctl.docker_backend import published_bindings, DockerError, is_running, list_running, logs, start, stop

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


def test_start_builds_correct_docker_run_command():
    """Published ports bind loopback, not 0.0.0.0.

    These images are intentionally vulnerable. `-p 3000:3000` publishes them
    on every interface, which is what the README tells users not to do -- so
    the tool should not do it on their behalf.
    """
    calls: list[list[str]] = []

    def fake_runner(args):
        calls.append(args)
        if args[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(args, 0, "", "")
        return subprocess.CompletedProcess(args, 0, "container-id", "")

    target = Target(name="juice-shop", image="bkimminich/juice-shop",
                    description="", ports={3000: 3000}, notes="")
    start(target, fake_runner, check_ports=False)

    run_cmd = [c for c in calls if c[:2] == ["docker", "run"]][0]
    assert "-p" in run_cmd
    assert "127.0.0.1:3000:3000" in run_cmd
    assert "3000:3000" not in run_cmd, "a bare mapping publishes on 0.0.0.0"

def test_start_raises_if_already_running():
    runner = FakeRunner({"ps": ("labctl-juice-shop\n", 0)})
    with pytest.raises(DockerError, match="already running"):
        start(TARGET, runner)


def test_start_raises_on_docker_failure():
    runner = FakeRunner({"ps": ("", 0), "run": ("", 1)})
    with pytest.raises(DockerError):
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


def test_expose_restores_the_all_interfaces_binding():
    """The opt-out has to actually opt out -- the genuine remote-VM case."""
    calls: list[list[str]] = []

    def fake_runner(args):
        calls.append(args)
        if args[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(args, 0, "", "")
        return subprocess.CompletedProcess(args, 0, "id", "")

    target = Target(name="dvwa", image="vulnerables/web-dvwa",
                    description="", ports={80: 8080}, notes="")
    start(target, fake_runner, expose=True, check_ports=False)
    run_cmd = [c for c in calls if c[:2] == ["docker", "run"]][0]
    assert "8080:80" in run_cmd
    assert "127.0.0.1:8080:80" not in run_cmd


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
            args, 0, "80/tcp -> 127.0.0.1:8080\n443/tcp -> 0.0.0.0:8443\n", "")

    target = Target(name="x", image="y", description="", ports={}, notes="")
    bindings = published_bindings(target, fake_runner)
    assert bindings == {"80/tcp": "127.0.0.1:8080", "443/tcp": "0.0.0.0:8443"}


def test_published_bindings_is_never_the_reason_status_fails():
    """It decorates `status`. If docker is gone the caller already knows."""
    def missing_docker(args):
        raise FileNotFoundError("docker")

    target = Target(name="x", image="y", description="", ports={}, notes="")
    assert published_bindings(target, missing_docker) == {}
