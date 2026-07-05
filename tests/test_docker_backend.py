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
from labctl.docker_backend import DockerError, is_running, list_running, logs, start, stop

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
    runner = FakeRunner({"ps": ("", 0), "run": ("containerid123\n", 0)})
    start(TARGET, runner)
    run_call = [c for c in runner.calls if c[1] == "run"][0]
    assert run_call[0] == "docker"
    assert "--name" in run_call and "labctl-juice-shop" in run_call
    assert "-p" in run_call and "3000:3000" in run_call
    assert run_call[-1] == "bkimminich/juice-shop"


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
