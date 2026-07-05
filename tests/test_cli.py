"""End-to-end tests for the CLI dispatch layer.

These call labctl.cli.main() directly (rather than spawning a subprocess)
and monkeypatch the docker_backend functions, so they exercise argument
parsing, catalog lookup, and output formatting without touching Docker.
"""

from __future__ import annotations

import labctl.cli as cli_module
from labctl.docker_backend import DockerError


def test_list_unknown_target_returns_error(capsys):
    exit_code = cli_module.main(["up", "not-a-real-target"])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "Unknown target" in captured.err


def test_up_success(monkeypatch, capsys):
    monkeypatch.setattr(cli_module, "start", lambda target: None)
    exit_code = cli_module.main(["up", "juice-shop"])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "Started 'juice-shop'" in captured.out
    assert "localhost:3000" in captured.out  # from the catalog's notes field


def test_up_propagates_docker_error(monkeypatch, capsys):
    def fake_start(target):
        raise DockerError("already running")

    monkeypatch.setattr(cli_module, "start", fake_start)
    exit_code = cli_module.main(["up", "juice-shop"])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "already running" in captured.err


def test_down_success(monkeypatch, capsys):
    monkeypatch.setattr(cli_module, "stop", lambda target: None)
    exit_code = cli_module.main(["down", "dvwa"])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "Stopped 'dvwa'" in captured.out


def test_down_all_stops_all_running_targets(monkeypatch, capsys):
    stopped_names = []

    def fake_list_running(targets):
        return ["juice-shop", "dvwa"]

    def fake_stop(target):
        stopped_names.append(target.name)

    monkeypatch.setattr(cli_module, "list_running", fake_list_running)
    monkeypatch.setattr(cli_module, "stop", fake_stop)

    exit_code = cli_module.main(["down", "--all"])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert stopped_names == ["juice-shop", "dvwa"]
    assert "Stopped:" in captured.out
    assert "juice-shop" in captured.out
    assert "dvwa" in captured.out


def test_down_all_nothing_running(monkeypatch, capsys):
    monkeypatch.setattr(cli_module, "list_running", lambda targets: [])
    exit_code = cli_module.main(["down", "--all"])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "No labctl targets currently running" in captured.out
    assert captured.err == ""


def test_down_single_target_still_works(monkeypatch, capsys):
    monkeypatch.setattr(cli_module, "stop", lambda target: None)
    exit_code = cli_module.main(["down", "juice-shop"])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "Stopped 'juice-shop'" in captured.out


def test_down_all_and_name_mutually_exclusive():
    try:
        cli_module.main(["down", "--all", "juice-shop"])
        assert False, "expected argparse to exit"
    except SystemExit as exc:
        assert exc.code == 2


def test_down_neither_all_nor_name_errors_cleanly(capsys):
    exit_code = cli_module.main(["down"])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert captured.err  # some clear error message, not a traceback


def test_down_all_partial_failure_reports_both_and_exits_nonzero(monkeypatch, capsys):
    monkeypatch.setattr(cli_module, "list_running", lambda targets: ["juice-shop", "dvwa"])

    def fake_stop(target):
        if target.name == "dvwa":
            raise DockerError("boom")

    monkeypatch.setattr(cli_module, "stop", fake_stop)

    exit_code = cli_module.main(["down", "--all"])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "juice-shop" in captured.out
    assert "Stopped:" in captured.out
    assert "dvwa" in captured.err
    assert "boom" in captured.err


def test_status_no_targets_running(monkeypatch, capsys):
    monkeypatch.setattr(cli_module, "list_running", lambda targets: [])
    exit_code = cli_module.main(["status"])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "No labctl targets currently running" in captured.out


def test_status_some_targets_running(monkeypatch, capsys):
    monkeypatch.setattr(cli_module, "list_running", lambda targets: ["juice-shop"])
    exit_code = cli_module.main(["status"])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "juice-shop" in captured.out


def test_list_shows_all_catalog_targets(monkeypatch, capsys):
    monkeypatch.setattr(cli_module, "list_running", lambda targets: [])
    exit_code = cli_module.main(["list"])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "juice-shop" in captured.out
    assert "dvwa" in captured.out


def test_no_command_exits_nonzero():
    try:
        cli_module.main([])
        assert False, "expected argparse to exit"
    except SystemExit as exc:
        assert exc.code != 0


def test_logs_unknown_target_returns_error(capsys):
    exit_code = cli_module.main(["logs", "not-a-real-target"])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "Unknown target" in captured.err


def test_logs_success(monkeypatch, capsys):
    monkeypatch.setattr(cli_module, "logs", lambda target: "log line 1\nlog line 2\n")
    exit_code = cli_module.main(["logs", "juice-shop"])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "log line 1" in captured.out
    assert "log line 2" in captured.out


def test_logs_not_running_reports_error(monkeypatch, capsys):
    def fake_logs(target):
        raise DockerError(f"'{target.name}' is not running")

    monkeypatch.setattr(cli_module, "logs", fake_logs)
    exit_code = cli_module.main(["logs", "juice-shop"])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "not running" in captured.err


def test_logs_propagates_docker_error(monkeypatch, capsys):
    def fake_logs(target):
        raise DockerError("boom")

    monkeypatch.setattr(cli_module, "logs", fake_logs)
    exit_code = cli_module.main(["logs", "juice-shop"])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "boom" in captured.err
