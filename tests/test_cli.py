"""The commands, run through `main()` against a fake docker."""

from __future__ import annotations

import pytest

import labctl.cli as cli
from labctl import attacks, catalog, telemetry
from labctl.docker_backend import Docker
from tests.fake_docker import FakeDocker, container, network, published

JUICE = ("labctl-juice-shop", "bkimminich/juice-shop")
DVWA = ("labctl-dvwa", "vulnerables/web-dvwa")
STRANGER = ("labctl-old-app", "example/old-app:1")


@pytest.fixture
def lab(monkeypatch):
    """Call it with the containers that are up. Returns the fake docker."""
    def up(*running, **kwargs):
        names = [name for name, _ in running]
        kwargs.setdefault("containers", [container(n) for n in names])
        kwargs.setdefault("networks", [network(n) for n in names])
        fake = FakeDocker(running, **kwargs)
        monkeypatch.setattr(cli, "Docker", lambda: Docker(fake))
        return fake
    up()   # nothing here may reach this machine's docker
    return up


@pytest.fixture(autouse=True)
def _never_real(lab, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda prompt: pytest.fail("asked"))


def stopped(fake) -> list[str]:
    return [call[1].removeprefix("labctl-") for call in fake.calls if call[0] == "stop"]


def pruned_all(fake) -> bool:
    return fake.calls[-1][-1] == "label=labctl.target"


def answer(monkeypatch, reply):
    asked = []

    def fake_input(prompt):
        asked.append(prompt)
        if not isinstance(reply, str):
            raise reply
        return reply
    monkeypatch.setattr("builtins.input", fake_input)
    return asked


@pytest.fixture(params=["targets: [", None, "targets: [{name: a, image: [b]}]"])
def broken_catalog(monkeypatch, tmp_path, request):
    path = tmp_path / "catalog.yaml"
    if request.param is not None:   # None: the file is not there
        path.write_text(request.param)
    monkeypatch.setattr(catalog, "DEFAULT_CATALOG_PATH", path)


# --- arguments and failures --------------------------------------------------

@pytest.mark.parametrize("argv", [
    [], ["down", "--all", "juice-shop"], ["up", "juice-shop", "--expose"],
    ["watch", "--poll-interval", "-1"],
    ["attack", "juice-shop", "--delay", "nan"], ["attack", "juice-shop", "--delay", "-1"]])
def test_bad_usage_exits_2(argv):
    with pytest.raises(SystemExit) as exc:
        cli.main(argv)
    assert exc.value.code == 2


@pytest.mark.parametrize("command", ["up", "down", "logs", "attack"])
def test_an_unknown_target_is_said_so(capsys, command):
    assert cli.main([command, "nope"]) == 1
    assert capsys.readouterr().err == (
        "Error: Unknown target 'nope'. Run `labctl list` to see available targets.\n")


@pytest.mark.parametrize("fail, argv", [
    ("ps", ["status"]), ("ps", ["down", "--all"]), ("ps", ["down", "juice-shop"]),
    ("ps", ["up", "juice-shop"]), ("ps", ["logs", "juice-shop"]),
    ("logs", ["logs", "juice-shop"]), ("stop", ["down", "juice-shop"]),
    ("container inspect", ["attack", "juice-shop"]),
])
def test_a_docker_failure_is_one_line_and_exit_1(lab, capsys, fail, argv):
    lab(JUICE, fail=fail)
    assert cli.main(argv) == 1
    err = capsys.readouterr().err
    assert err.startswith("Error: ") and err.endswith(": it broke\n") and err.count("\n") == 1


@pytest.mark.parametrize("argv", [["up", "juice-shop"], ["list"], ["logs", "juice-shop"]])
def test_a_broken_catalog_stops_what_needs_it(broken_catalog, capsys, argv):
    assert cli.main(argv) == 1
    assert "Error: Catalog " in capsys.readouterr().err


# --- list, up, logs ----------------------------------------------------------

def test_list_marks_what_is_running(lab, capsys):
    lab(JUICE)
    assert cli.main(["list"]) == 0
    out = capsys.readouterr().out
    assert "juice-shop [running]\n" in out and "dvwa\n" in out
    assert "ports: 8080->80" in out


def test_list_works_without_docker(lab, capsys):
    lab(fail="ps")
    assert cli.main(["list"]) == 0
    assert capsys.readouterr().out.count("[docker unavailable]") == 2


def test_up_says_where_the_target_is(lab, capsys):
    fake = lab(containers=[container()], networks=[network()])
    assert cli.main(["up", "juice-shop", "--no-port-check"]) == 0
    assert "run" in fake.verbs()
    out = capsys.readouterr().out
    assert "Started 'juice-shop' (bound to 127.0.0.1)" in out
    assert "http://localhost:3000  -> container port 3000" in out
    assert "Once running, open" in out   # the entry's notes


def test_up_checks_the_port_unless_told_not_to(lab, monkeypatch, capsys):
    lab(containers=[container()], networks=[network()])
    monkeypatch.setattr("labctl.docker_backend.port_in_use", lambda port: True)
    assert cli.main(["up", "juice-shop"]) == 1
    assert "host port(s) 3000 already in use" in capsys.readouterr().err
    assert cli.main(["up", "juice-shop", "--no-port-check"]) == 0


def test_up_reports_ctrl_c(monkeypatch, capsys):
    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(Docker, "start", interrupted)
    assert cli.main(["up", "juice-shop"]) == 1
    assert "Interrupted" in capsys.readouterr().err


def test_logs_prints_them_as_they_are(monkeypatch, capsys):
    monkeypatch.setattr(Docker, "logs", lambda self, target: "line 1\nline 2\n")
    assert cli.main(["logs", "juice-shop"]) == 0
    assert capsys.readouterr().out == "line 1\nline 2\n"


# --- down --------------------------------------------------------------------

def test_down_stops_the_one_named(lab, capsys):
    fake = lab(JUICE, DVWA)
    assert cli.main(["down", "dvwa"]) == 0
    assert stopped(fake) == ["dvwa"]
    assert not pruned_all(fake)
    assert capsys.readouterr().out == "Stopped 'dvwa'.\n"


def test_down_needs_a_name_or_all(capsys):
    assert cli.main(["down"]) == 1
    assert "specify a target name or use --all" in capsys.readouterr().err


def test_down_says_when_the_target_is_not_running(capsys):
    assert cli.main(["down", "dvwa"]) == 1
    assert capsys.readouterr().err == "Error: 'dvwa' is not running\n"


def test_down_all_with_nothing_running_clears_leftover_networks(lab, capsys):
    fake = lab()
    assert cli.main(["down", "--all"]) == 0
    assert "No labctl targets currently running" in capsys.readouterr().out
    assert pruned_all(fake)


def test_down_all_goes_on_after_a_failure(lab, capsys):
    fake = lab(DVWA, JUICE, fail=["stop", "labctl-dvwa"])
    assert cli.main(["down", "--all"]) == 1
    captured = capsys.readouterr()
    assert captured.out == "Stopped 'juice-shop'.\n"
    assert captured.err == "Error: failed to stop 'dvwa': it broke\n"
    assert pruned_all(fake)


@pytest.mark.parametrize("reply, agreed", [
    ("y", True), ("YES ", True), ("", False), ("n", False),
    (EOFError, False),            # no terminal to ask
    (RuntimeError, False),        # stdin closed outright
    (OSError, False),             # stdin open for writing only
])
@pytest.mark.parametrize("which", ["--all", "old-app"])
def test_down_asks_about_a_container_not_in_the_catalog(
        lab, monkeypatch, capsys, which, reply, agreed):
    fake = lab(JUICE, STRANGER)
    asked = answer(monkeypatch, reply)
    assert cli.main(["down", which]) == int(not agreed)
    known = ["juice-shop"] if which == "--all" else []
    assert stopped(fake) == known + ["old-app"] * agreed
    assert len(asked) == 1
    assert ("Left 'old-app' running" in capsys.readouterr().err) is not agreed


@pytest.mark.parametrize("which", ["--all", "old-app"])
def test_down_yes_does_not_ask(lab, which):
    fake = lab(STRANGER)
    assert cli.main(["down", which, "--yes"]) == 0
    assert stopped(fake) == ["old-app"]


def test_known_containers_go_before_any_question(lab, monkeypatch):
    """So that Ctrl+C at a question leaves none of them up."""
    fake = lab(("labctl-a-stranger", "x"), JUICE)
    answer(monkeypatch, "y")
    assert cli.main(["down", "--all"]) == 0
    assert stopped(fake) == ["juice-shop", "a-stranger"]


def test_an_entry_whose_image_changed_is_recognised_by_its_name(lab):
    fake = lab(("labctl-juice-shop", "bkimminich/juice-shop:old"))
    assert cli.main(["down", "--all"]) == 0
    assert stopped(fake) == ["juice-shop"]


def test_a_renamed_entry_is_recognised_by_its_image(lab):
    fake = lab(("labctl-juice", "bkimminich/juice-shop"))
    assert cli.main(["down", "--all"]) == 0
    assert stopped(fake) == ["juice"]


def test_ctrl_c_answers_every_remaining_question(lab, monkeypatch, capsys):
    fake = lab(JUICE, STRANGER, ("labctl-other", "example/other:1"))
    asked = answer(monkeypatch, KeyboardInterrupt)
    assert cli.main(["down", "--all"]) == 1
    assert (stopped(fake), len(asked)) == (["juice-shop"], 1)
    captured = capsys.readouterr()
    assert captured.out == "Stopped 'juice-shop'.\n"
    assert "may still be running (see `labctl status`): old-app, other" in captured.err
    assert pruned_all(fake)


@pytest.mark.parametrize("which", ["--all", "juice-shop"])
def test_ctrl_c_while_docker_is_stopping_is_reported(lab, monkeypatch, capsys, which):
    lab(JUICE)

    def interrupted(self, container):
        raise KeyboardInterrupt

    monkeypatch.setattr(Docker, "stop", interrupted)
    assert cli.main(["down", which]) == 1
    assert "may still be running (see `labctl status`): juice-shop" in capsys.readouterr().err


@pytest.mark.parametrize("argv, reply", [
    (["down", "--all", "--yes"], None), (["down", "juice-shop", "--yes"], None),
    (["down", "--all"], "y"), (["down", "juice-shop"], "y")])
def test_a_typo_in_the_catalog_does_not_keep_a_target_running(
        lab, broken_catalog, monkeypatch, capsys, argv, reply):
    fake = lab(JUICE)
    if reply:
        answer(monkeypatch, reply)
    assert cli.main(argv) == 0
    assert stopped(fake) == ["juice-shop"]
    assert ("going on without the catalog" in capsys.readouterr().err) is bool(reply)


# --- status ------------------------------------------------------------------

def test_status_with_nothing_running(capsys):
    assert cli.main(["status"]) == 0
    assert "No labctl targets currently running" in capsys.readouterr().out


def test_status_shows_what_docker_reports(lab, capsys):
    ports = published("127.0.0.1:8081", "0.0.0.0:8082", port="80/tcp")
    lab(JUICE, STRANGER, containers=[
        container(), container(STRANGER[0], networks=["bridge"], ports=ports)])
    assert cli.main(["status"]) == 0
    assert capsys.readouterr().out == (
        "Running:\n"
        "  juice-shop\n"
        "      3000/tcp -> 127.0.0.1:3000\n"
        "      network: contained\n"
        "  old-app  (name not in the catalog, image example/old-app:1)\n"
        "      80/tcp -> 127.0.0.1:8081\n"
        "      80/tcp -> 0.0.0.0:8082  <-- EXPOSED beyond this machine\n"
        "      network: NOT CONTAINED  <-- may reach the internet or other containers\n")


def test_status_says_what_it_could_not_find_out(lab, capsys):
    lab(JUICE, DVWA, containers=[container(ports={})], networks=[])
    assert cli.main(["status"]) == 0
    dvwa, juice = capsys.readouterr().out.split("  juice-shop\n")
    assert "ports unknown: the container is gone" in dvwa
    assert "network: unknown" in dvwa
    assert "no published ports reported by docker" in juice
    assert "network: unknown (unexpected answer" in juice


def test_status_works_with_a_broken_catalog(lab, broken_catalog, capsys):
    lab(JUICE)
    assert cli.main(["status"]) == 0
    captured = capsys.readouterr()
    assert "  juice-shop\n" in captured.out   # and no claim that it is a stranger
    assert "going on without the catalog" in captured.err


# --- watch -------------------------------------------------------------------

EVENT = telemetry.read_event(
    '192.0.2.1 - - [03/Jul/2026:12:00:00 +0000] "GET /x HTTP/1.1" 200 1 "-" "-"')


def watch(monkeypatch, taken, *argv, events=None):
    """Run `watch` over one event for each answer the collector gives."""
    answers = iter(taken)

    class Collector(cli.siem.Collector):
        connected = staticmethod(lambda: state[0])

        def send(self, event):
            state[0] = next(answers)
            return state[0]

    def follow(path, **kwargs):
        assert (path, kwargs) == ("a.log", {"target": "dvwa", "from_start": True,
                                            "poll_interval": 0.2})
        yield from events or [EVENT] * len(taken)
        raise KeyboardInterrupt

    state = [False]
    monkeypatch.setattr(cli.siem, "Collector", Collector)
    monkeypatch.setattr(telemetry, "follow", follow)
    assert cli.main(["watch", "--log-file", "a.log", "--target", "dvwa", "--from-start",
                     "--poll-interval", "0.2", *argv]) == 0


@pytest.fixture
def siem_env(monkeypatch):
    for name in ("LABCTL_SIEM_EMIT", "SOC_INGEST_HOST", "SOC_INGEST_PORT"):
        monkeypatch.delenv(name, raising=False)


def test_watch_says_when_it_starts_and_stops_sending(siem_env, monkeypatch, capsys):
    watch(monkeypatch, [False, True, True, False])
    out = capsys.readouterr().out
    assert out.count("SIEM: no collector answers at 127.0.0.1:5140") == 2
    assert out.count("SIEM: connected to 127.0.0.1:5140") == 1
    assert "4 request(s) seen, 0 classified as attacks, 2 handed to the SIEM" in out


def test_watch_follows_the_shared_log_by_default(monkeypatch, capsys):
    def follow(path, **kwargs):
        assert path == "shared.log"
        raise KeyboardInterrupt
        yield

    monkeypatch.setenv("LABCTL_ACCESS_LOG", "shared.log")
    monkeypatch.setenv("LABCTL_SIEM_EMIT", "0")
    monkeypatch.setattr(telemetry, "follow", follow)
    assert cli.main(["watch"]) == 0


def test_watch_counts_attacks(siem_env, monkeypatch, capsys):
    watch(monkeypatch, [False, False], events=[EVENT, {**EVENT, "attack": "Some Attack"}])
    out = capsys.readouterr().out
    assert "Some Attack" in out and "2 request(s) seen, 1 classified" in out


def test_watch_reports_a_log_it_cannot_read(monkeypatch, capsys):
    def unreadable(path, **kwargs):
        raise PermissionError(13, "Permission denied", path)
        yield

    monkeypatch.setenv("LABCTL_SIEM_EMIT", "0")
    monkeypatch.setattr(telemetry, "follow", unreadable)
    assert cli.main(["watch", "--log-file", "a.log"]) == 1
    captured = capsys.readouterr()
    assert "turned off (LABCTL_SIEM_EMIT=0)" in captured.out
    assert "Permission denied" in captured.err and "a.log" in captured.err


# --- attack ------------------------------------------------------------------

@pytest.fixture
def sent(monkeypatch):
    """What `attack` sent, as (port, label). Nothing leaves the process."""
    calls = []

    def send_one(port, payload):
        calls.append((port, payload.label))
        return attacks.Attempt(payload, 200)

    monkeypatch.setattr(attacks, "send_one", send_one)
    return calls


def test_attack_goes_to_the_port_docker_reports(lab, sent, capsys):
    fake = lab(JUICE, containers=[container(ports=published("127.0.0.1:3999"))])
    assert cli.main(["attack", "juice-shop", "--count", "2", "--delay", "0"]) == 0
    assert [port for port, _ in sent] == [3999, 3999]
    assert fake.verbs() == ["container inspect"]
    out = capsys.readouterr().out
    assert "attacking 127.0.0.1:3999 (juice-shop)" in out
    assert "sent 2 request(s), 0 failed\nEvery request reached the target." in out


def test_attack_sends_nothing_when_the_target_is_down(sent, capsys):
    assert cli.main(["attack", "juice-shop"]) == 1
    assert "'juice-shop' is not running" in capsys.readouterr().err
    assert sent == []


def test_attack_reports_a_run_that_got_through_in_part(lab, monkeypatch, capsys):
    lab(JUICE)
    answers = iter([(200, None), (None, "TimeoutError: slow")])
    naps = []
    monkeypatch.setattr("time.sleep", naps.append)
    monkeypatch.setattr(attacks, "send_one", lambda port, p: attacks.Attempt(p, *next(answers)))
    assert cli.main(["attack", "juice-shop", "--count", "2", "--delay", "1.5"]) == 0
    captured = capsys.readouterr()
    assert "sent 1 request(s), 1 failed" in captured.out
    assert "TimeoutError: slow" in captured.out
    assert "Every request reached" not in captured.out and captured.err == ""
    assert naps == [1.5]


def test_attack_that_reaches_nothing_says_why(lab, monkeypatch, capsys):
    lab(JUICE)
    monkeypatch.setattr(attacks, "send_one", lambda port, payload: attacks.Attempt(
        payload, None, error="ConnectionRefusedError: no"))
    assert cli.main(["attack", "juice-shop", "--count", "2", "--delay", "0"]) == 1
    captured = capsys.readouterr()
    assert "sent 0 request(s), 2 failed" in captured.out
    assert "nothing reached 127.0.0.1:3000. First error: ConnectionRefusedError" in captured.err


def test_attack_ctrl_c_still_gives_the_summary(lab, monkeypatch, capsys):
    lab(JUICE)

    def interrupted(port, payload):
        raise KeyboardInterrupt

    monkeypatch.setattr(attacks, "send_one", interrupted)
    assert cli.main(["attack", "juice-shop"]) == 0
    assert "sent 0 request(s), 0 failed" in capsys.readouterr().out


def test_attack_list_sends_nothing(sent, capsys):
    assert cli.main(["attack", "juice-shop", "--list"]) == 0
    assert sent == []
    out = capsys.readouterr().out
    assert all(p.label in out for p in attacks.PAYLOADS)
