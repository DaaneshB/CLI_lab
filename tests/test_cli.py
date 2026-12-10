"""End-to-end tests for the CLI dispatch layer.

These call labctl.cli.main() directly (rather than spawning a subprocess)
and monkeypatch the docker_backend functions, so they exercise argument
parsing, catalog lookup, and output formatting without touching Docker.
"""

from __future__ import annotations

import sys

import labctl.cli as cli_module
from labctl.docker_backend import DockerError


def test_list_unknown_target_returns_error(capsys):
    exit_code = cli_module.main(["up", "not-a-real-target"])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "Unknown target" in captured.err


def test_up_success(monkeypatch, capsys):
    monkeypatch.setattr(cli_module, "start", lambda target, **kwargs: None)
    exit_code = cli_module.main(["up", "juice-shop"])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "Started 'juice-shop'" in captured.out
    assert "localhost:3000" in captured.out  # from the catalog's notes field


def test_up_propagates_docker_error(monkeypatch, capsys):
    def fake_start(target, **kwargs):
        raise DockerError("already running")

    monkeypatch.setattr(cli_module, "start", fake_start)
    exit_code = cli_module.main(["up", "juice-shop"])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "already running" in captured.err


def test_down_success(monkeypatch, capsys):
    monkeypatch.setattr(cli_module, "stop", lambda target, **kwargs: None)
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
    monkeypatch.setattr(cli_module, "stop", lambda target, **kwargs: None)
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


# ---------------------------------------------------------------------------
# `labctl watch` -- the live push path's entry point
# ---------------------------------------------------------------------------

def test_watch_is_a_registered_command():
    """`telemetry.follow()` is where the SIEM emit happens, and nothing could
    run it before this command existed -- so the live half of the SIEM
    integration had no entry point. The dashboard still filled up, because
    the SIEM can read the access log directly, which is why it was easy to
    miss."""
    from labctl import cli

    parser = cli.build_parser()
    args = parser.parse_args(["watch"])
    assert args.command == "watch"
    assert args.log_file is None
    assert args.from_start is False


def test_watch_resolves_its_default_log_without_importing_tools(monkeypatch):
    """The default path must resolve with `tools` unimportable.

    `cmd_watch` was first written to import `default_log_path` from `tools/`,
    which is not part of the installed distribution -- so `labctl watch`
    raised ModuleNotFoundError everywhere except a source checkout, the one
    place it had been tried.

    Tested by blocking the import and calling the function, rather than by
    launching a subprocess. The subprocess version assumed `labctl` was
    installed in `sys.executable`, which is false whenever the suite is run
    with another project's interpreter -- it failed on Windows for that
    reason and not for the reason it was written to catch.
    """
    import importlib.abc

    class Blocked(importlib.abc.MetaPathFinder):
        def find_spec(self, fullname, path=None, target=None):
            if fullname == "tools" or fullname.startswith("tools."):
                raise ImportError(
                    f"{fullname} is not importable from an installed package")
            return None

    monkeypatch.delitem(sys.modules, "tools", raising=False)
    sys.meta_path.insert(0, Blocked())
    try:
        from labctl import cli

        path = cli.default_access_log()
        assert path, "no default access log resolved"
        assert path.endswith("lab-access.log"), path
    finally:
        sys.meta_path.pop(0)


def test_watch_default_log_honours_the_environment(monkeypatch):
    """Operators point both halves at one path with LABCTL_ACCESS_LOG."""
    from labctl import cli

    monkeypatch.setenv("LABCTL_ACCESS_LOG", "somewhere/custom.log")
    assert cli.default_access_log() == "somewhere/custom.log"
    monkeypatch.delenv("LABCTL_ACCESS_LOG")
    assert cli.default_access_log().endswith("lab-access.log")
