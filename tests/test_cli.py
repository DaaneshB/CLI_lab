"""End-to-end tests for the CLI dispatch layer.

These call labctl.cli.main() directly (rather than spawning a subprocess)
and monkeypatch the docker_backend functions, so they exercise argument
parsing, catalog lookup, and output formatting without touching Docker.
"""

from __future__ import annotations

import sys

import pytest

import labctl.cli as cli_module
from labctl import attacks, siem, telemetry
from labctl.docker_backend import Container, DockerError

JUICE = Container("labctl-juice-shop", "bkimminich/juice-shop")
DVWA = Container("labctl-dvwa", "vulnerables/web-dvwa")
STRANGER = Container("labctl-old-app", "example/old-app:1")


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


def test_up_reports_ctrl_c(monkeypatch, capsys):
    def interrupted(target, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli_module, "start", interrupted)
    assert cli_module.main(["up", "juice-shop"]) == 1
    assert "Interrupted" in capsys.readouterr().err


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

    def fake_running():
        return [JUICE, DVWA]

    def fake_stop(target):
        stopped_names.append(target.name)

    monkeypatch.setattr(cli_module, "running_containers", fake_running)
    monkeypatch.setattr(cli_module, "stop", fake_stop)

    exit_code = cli_module.main(["down", "--all"])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert stopped_names == ["juice-shop", "dvwa"]
    assert "Stopped:" in captured.out
    assert "juice-shop" in captured.out
    assert "dvwa" in captured.out


def test_down_all_nothing_running(monkeypatch, capsys):
    monkeypatch.setattr(cli_module, "running_containers", lambda: [])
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
        raise AssertionError("expected argparse to exit")
    except SystemExit as exc:
        assert exc.code == 2


def test_down_neither_all_nor_name_errors_cleanly(capsys):
    exit_code = cli_module.main(["down"])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert captured.err  # some clear error message, not a traceback


def test_down_all_partial_failure_reports_both_and_exits_nonzero(monkeypatch, capsys):
    monkeypatch.setattr(cli_module, "running_containers", lambda: [JUICE, DVWA])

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
    monkeypatch.setattr(cli_module, "running_containers", lambda: [])
    exit_code = cli_module.main(["status"])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "No labctl targets currently running" in captured.out


def test_status_some_targets_running(monkeypatch, capsys):
    monkeypatch.setattr(cli_module, "running_containers", lambda: [JUICE])
    monkeypatch.setattr(cli_module, "published_bindings", lambda c: {})
    monkeypatch.setattr(cli_module, "is_contained", lambda c: True)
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
        raise AssertionError("expected argparse to exit")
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

    monkeypatch.delenv("LABCTL_ACCESS_LOG", raising=False)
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


@pytest.fixture(autouse=True)
def pruned(monkeypatch):
    """`down --all` also clears idle networks. Not on this machine's docker."""
    calls: list[int] = []
    monkeypatch.setattr(cli_module, "remove_idle_networks", lambda: calls.append(1))
    return calls


def test_down_all_clears_leftover_networks_even_with_nothing_running(monkeypatch, pruned):
    monkeypatch.setattr(cli_module, "running_containers", lambda: [])
    assert cli_module.main(["down", "--all"]) == 0
    assert pruned == [1]


# ---------------------------------------------------------------------------
# containers the catalog no longer accounts for
# ---------------------------------------------------------------------------

@pytest.fixture
def stopped(monkeypatch):
    """Two containers up, one of them unknown. Yields the names stopped."""
    names: list[str] = []
    monkeypatch.setattr(cli_module, "running_containers", lambda: [STRANGER, JUICE])
    monkeypatch.setattr(cli_module, "published_bindings",
                        lambda c: {"80/tcp": ["127.0.0.1:8081", "0.0.0.0:8082"]})
    monkeypatch.setattr(cli_module, "stop", lambda c: names.append(c.name))
    monkeypatch.setattr(cli_module, "is_contained", lambda c: c is not STRANGER)
    return names


def test_status_says_which_container_is_not_contained(stopped, capsys):
    assert cli_module.main(["status"]) == 0
    stranger, juice = capsys.readouterr().out.split("  juice-shop")
    assert "network: contained" in juice
    assert "NOT CONTAINED" in stranger


def test_status_keeps_the_bindings_when_the_network_is_unknown(
        stopped, monkeypatch, capsys):
    def broken(container):
        raise DockerError("gone")

    monkeypatch.setattr(cli_module, "is_contained", broken)
    assert cli_module.main(["status"]) == 0
    out = capsys.readouterr().out
    assert out.count("0.0.0.0:8082  <-- EXPOSED") == 2
    assert out.count("network: unknown (gone)") == 2


def _answer(monkeypatch, reply):
    def fake_input(prompt):
        if not isinstance(reply, str):
            raise reply
        return reply
    monkeypatch.setattr("builtins.input", fake_input)


def test_status_shows_a_container_whose_entry_is_gone(stopped, capsys):
    assert cli_module.main(["status"]) == 0
    out = capsys.readouterr().out
    assert "old-app  (name not in the catalog, image example/old-app:1)" in out
    # one loopback binding must not hide the public one beside it
    assert "80/tcp -> 127.0.0.1:8081\n" in out
    assert "80/tcp -> 0.0.0.0:8082  <-- EXPOSED" in out


@pytest.mark.parametrize("reply, expected, code", [
    ("y", ["juice-shop", "old-app"], 0),
    ("", ["juice-shop"], 1),
    ("n", ["juice-shop"], 1),
    (EOFError, ["juice-shop"], 1),            # no terminal to ask
    (RuntimeError, ["juice-shop"], 1),        # stdin closed outright
    (OSError, ["juice-shop"], 1),             # stdin open for writing only
])
def test_down_all_asks_about_an_unknown_container(
        stopped, monkeypatch, capsys, reply, expected, code):
    _answer(monkeypatch, reply)
    assert cli_module.main(["down", "--all"]) == code
    assert stopped == expected
    captured = capsys.readouterr()
    assert "Stopped:" in captured.out
    assert ("Still running" in captured.err) is (code == 1)


def test_down_all_yes_does_not_ask(stopped, monkeypatch, pruned):
    monkeypatch.setattr("builtins.input", lambda prompt: pytest.fail("asked"))
    assert cli_module.main(["down", "--all", "--yes"]) == 0
    assert pruned == [1]
    assert stopped == ["juice-shop", "old-app"]


@pytest.mark.parametrize("binding, exposed", [
    ("127.0.0.1:80", False), ("[::1]:80", False),
    ("0.0.0.0:80", True), ("[::]:80", True), ("192.0.2.10:80", True)])
def test_status_flags_every_binding_beyond_this_machine(
        stopped, monkeypatch, capsys, binding, exposed):
    monkeypatch.setattr(cli_module, "published_bindings", lambda c: {"80/tcp": [binding]})
    assert cli_module.main(["status"]) == 0
    assert ("EXPOSED" in capsys.readouterr().out) is exposed


def test_ctrl_c_answers_every_remaining_question(stopped, monkeypatch, capsys):
    other = Container("labctl-other", "example/other:1")
    monkeypatch.setattr(cli_module, "running_containers", lambda: [STRANGER, other, JUICE])
    asked = []

    def interrupt(prompt):
        asked.append(prompt)
        raise KeyboardInterrupt

    monkeypatch.setattr("builtins.input", interrupt)
    assert cli_module.main(["down", "--all"]) == 1
    assert (stopped, len(asked)) == (["juice-shop"], 1)
    captured = capsys.readouterr()
    assert "Stopped:\n  juice-shop" in captured.out
    assert captured.err.count("old-app") == captured.err.count("other") == 1

    assert cli_module.main(["down", "old-app"]) == 1
    assert stopped == ["juice-shop"]


@pytest.mark.parametrize("argv", [["down", "--all"], ["down", "juice-shop"]])
def test_ctrl_c_while_docker_is_stopping_is_reported(stopped, monkeypatch, capsys, argv):
    def interrupted(container):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli_module, "stop", interrupted)
    assert cli_module.main(argv) == 1
    err = capsys.readouterr().err
    assert "nterrupted" in err and "juice-shop" in err


@pytest.mark.parametrize("function, argv", [
    ("running_containers", ["status"]),
    ("running_containers", ["down", "--all"]),
    ("running_containers", ["down", "old-app"]),
    ("stop", ["down", "juice-shop"]),
    ("is_running", ["attack", "juice-shop"]),
])
def test_a_docker_failure_is_one_line_and_exit_1(monkeypatch, capsys, function, argv):
    def broken(*args, **kwargs):
        raise DockerError("daemon is gone")

    monkeypatch.setattr(cli_module, function, broken)
    assert cli_module.main(argv) == 1
    assert capsys.readouterr().err == "Error: daemon is gone\n"


def test_attack_reports_docker_failing_to_name_the_port(monkeypatch, capsys):
    def broken(target):
        raise DockerError("docker port failed")

    monkeypatch.setattr(cli_module, "is_running", lambda target: True)
    monkeypatch.setattr(attacks, "resolve_endpoint", broken)
    assert cli_module.main(["attack", "juice-shop"]) == 1
    assert capsys.readouterr().err == "Error: docker port failed\n"


def test_status_survives_a_container_that_just_went_away(stopped, monkeypatch, capsys):
    def ports(container):
        if container is STRANGER:
            raise DockerError("no such container")
        return {"80/tcp": ["127.0.0.1:8080"]}

    monkeypatch.setattr(cli_module, "published_bindings", ports)
    assert cli_module.main(["status"]) == 0
    out = capsys.readouterr().out
    assert "ports unknown: no such container" in out
    assert "80/tcp -> 127.0.0.1:8080" in out


def test_down_by_name_reaches_an_unknown_container(stopped, monkeypatch):
    _answer(monkeypatch, "n")
    assert cli_module.main(["down", "old-app"]) == 1
    assert stopped == []
    assert cli_module.main(["down", "old-app", "--yes"]) == 0
    assert stopped == ["old-app"]


def test_a_renamed_entry_is_still_recognised_by_its_image(stopped, monkeypatch):
    monkeypatch.setattr(cli_module, "running_containers", lambda: [
        Container("labctl-juice", "bkimminich/juice-shop")])
    monkeypatch.setattr("builtins.input", lambda prompt: pytest.fail("asked"))
    assert cli_module.main(["down", "--all"]) == 0
    assert stopped == ["juice"]


def test_expose_is_gone(capsys):
    with pytest.raises(SystemExit) as exc:
        cli_module.main(["up", "juice-shop", "--expose"])
    assert exc.value.code == 2


# ---------------------------------------------------------------------------
# what `watch` says about the SIEM, and what `attack` checks first
# ---------------------------------------------------------------------------

def test_watch_reports_a_log_it_cannot_read(monkeypatch, capsys):
    def unreadable(path, **kwargs):
        raise PermissionError(13, "Permission denied", path)
        yield

    monkeypatch.setenv("LABCTL_SIEM_EMIT", "0")
    monkeypatch.setattr(telemetry, "follow", unreadable)
    assert cli_module.main(["watch", "--log-file", "a.log"]) == 1
    err = capsys.readouterr().err
    assert "Permission denied" in err and "a.log" in err


def test_watch_refuses_a_poll_interval_it_cannot_sleep(capsys):
    with pytest.raises(SystemExit) as exc:
        cli_module.main(["watch", "--poll-interval", "-1"])
    assert exc.value.code == 2


def _watch(monkeypatch, sent, enabled):
    """Run cmd_watch over one event per flag in `sent`."""
    def fake_follow(path, **kwargs):
        assert path == "a.log"
        assert kwargs == {"target": "dvwa", "from_start": True,
                          "poll_interval": 0.2, "emit": True}
        for flag in sent:
            yield {"method": "GET", "path": "/", "attack": None, "siem_sent": flag}
        raise KeyboardInterrupt

    monkeypatch.setattr(telemetry, "follow", fake_follow)
    monkeypatch.setattr(siem, "enabled", lambda: enabled)
    monkeypatch.setattr(siem, "transport", lambda: "socket" if enabled else "none")
    assert cli_module.main(["watch", "--log-file", "a.log", "--target", "dvwa",
                            "--from-start", "--poll-interval", "0.2"]) == 0


def test_watch_does_not_call_a_missing_collector_disabled(monkeypatch, capsys):
    monkeypatch.delenv("LABCTL_SIEM_EMIT", raising=False)
    monkeypatch.delenv("SOC_INGEST_PORT", raising=False)
    _watch(monkeypatch, [False, True, True, False], enabled=False)
    out = capsys.readouterr().out
    assert "disabled" not in out
    assert "no collector is answering yet" in out
    assert out.count("SIEM: connected") == 1
    assert out.count("SIEM: not reachable") == 1
    assert "4 request(s) seen, 0 classified as attacks, 2 handed" in out


def test_watch_says_disabled_when_it_is(monkeypatch, capsys):
    monkeypatch.setenv("LABCTL_SIEM_EMIT", "0")
    _watch(monkeypatch, [False], enabled=False)
    out = capsys.readouterr().out
    assert "emit is disabled (LABCTL_SIEM_EMIT=0)" in out
    assert "no collector" not in out


@pytest.mark.parametrize("port", ["abc", "0", "70000"])
def test_watch_names_a_bad_port_setting(monkeypatch, capsys, port):
    monkeypatch.delenv("LABCTL_SIEM_EMIT", raising=False)
    monkeypatch.setenv("SOC_INGEST_PORT", port)
    _watch(monkeypatch, [False], enabled=False)
    out = capsys.readouterr().out
    assert "SOC_INGEST_PORT is not a port number" in out
    assert "no collector" not in out


def test_attack_sends_nothing_when_the_target_is_down(monkeypatch, capsys):
    monkeypatch.setattr(cli_module, "is_running", lambda target: False)
    monkeypatch.setattr(attacks, "run", lambda *a, **k: pytest.fail("sent traffic"))
    assert cli_module.main(["attack", "juice-shop"]) == 1
    assert "is not running" in capsys.readouterr().err
