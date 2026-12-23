"""labctl must run identically with no soc_core installed.

The core CLI is deliberately pyyaml-only. This hook is additive and optional,
and these tests are what keep that true.
"""
from __future__ import annotations

import contextlib
import json
import os
import socket
import subprocess
import sys
import threading
import time
import types

import pytest

from labctl import siem, telemetry


@pytest.fixture(autouse=True)
def _clean_hook(monkeypatch):
    # CI runs the suite with the kill switch set; these tests are about the hook
    monkeypatch.delenv("LABCTL_SIEM_EMIT", raising=False)
    monkeypatch.delenv("SOC_INGEST_HOST", raising=False)
    monkeypatch.delenv("SOC_INGEST_PORT", raising=False)
    siem.reset()
    yield
    siem.reset()


def test_env_var_disables_the_hook(monkeypatch):
    monkeypatch.setenv("LABCTL_SIEM_EMIT", "0")
    siem.reset()
    assert siem.enabled() is False


def test_emit_failure_is_swallowed_and_warned_once(monkeypatch, capsys):
    def boom(**kwargs):
        raise RuntimeError("database is locked")

    siem.reset()
    monkeypatch.setattr(siem, "_emit_fn", boom)
    monkeypatch.setattr(siem, "_next_try", float("inf"))
    for _ in range(4):
        siem.emit_request({"src_ip": "192.0.2.1", "method": "GET", "path": "/"})
    assert capsys.readouterr().out.count("[siem]") == 1


def test_hook_passes_the_log_timestamp_not_wall_clock(monkeypatch):
    """soc_core derives event identity partly from time, so replaying a
    rotated log must reproduce the same ids and stay idempotent."""
    captured = {}
    siem.reset()
    monkeypatch.setattr(siem, "_emit_fn", lambda **kw: captured.update(kw))
    monkeypatch.setattr(siem, "_next_try", float("inf"))

    line = ('198.51.100.23 - - [03/Jul/2026:12:00:05 +0000] '
            '"GET /s?q=1 union select 1 HTTP/1.1" 500 244 "-" "sqlmap/1.7"')
    event = telemetry.annotate(telemetry.parse_line(line, target="juice-shop"))
    siem.emit_request(event, target="juice-shop")

    assert captured["time_ms"] == int(event["epoch"] * 1000)
    assert captured["attack_label"] == telemetry.classify(
        telemetry.parse_line(line, target="juice-shop")
    )
    assert captured["target"] == "juice-shop"


def test_annotate_does_not_emit(monkeypatch):
    """annotate() is on the dashboard's per-request read path. Emitting there
    would re-send the whole log on every page refresh."""
    calls = []
    siem.reset()
    monkeypatch.setattr(siem, "_emit_fn", lambda **kw: calls.append(kw))
    monkeypatch.setattr(siem, "_next_try", float("inf"))

    line = '192.0.2.1 - - [03/Jul/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "-"'
    for _ in range(3):
        telemetry.annotate(telemetry.parse_line(line))
    assert calls == []


def test_follow_emits_exactly_once_per_line(monkeypatch, tmp_path):
    calls = []
    siem.reset()
    monkeypatch.setattr(siem, "_emit_fn", lambda **kw: calls.append(kw))
    monkeypatch.setattr(siem, "_next_try", float("inf"))

    log = tmp_path / "access.log"
    log.write_text(
        '192.0.2.1 - - [03/Jul/2026:12:00:00 +0000] "GET /a HTTP/1.1" 200 1 "-" "-"\n'
        '192.0.2.2 - - [03/Jul/2026:12:00:01 +0000] "GET /b HTTP/1.1" 200 1 "-" "-"\n'
    )
    gen = telemetry.follow(str(log), target="t", from_start=True,
                           poll_interval=0.01, emit=True)
    next(gen)
    next(gen)
    gen.close()
    assert len(calls) == 2
    assert [c["path"] for c in calls] == ["/a", "/b"]


def test_follow_does_not_emit_unless_asked(monkeypatch, tmp_path):
    """Every dashboard tab runs its own follow(); each one used to re-emit
    every request to the SIEM."""
    calls = []
    siem.reset()
    monkeypatch.setattr(siem, "_emit_fn", lambda **kw: calls.append(kw))
    monkeypatch.setattr(siem, "_next_try", float("inf"))
    log = tmp_path / "access.log"
    log.write_text(
        '192.0.2.1 - - [03/Jul/2026:12:00:00 +0000] "GET /a HTTP/1.1" 200 1 "-" "-"\n')
    gen = telemetry.follow(str(log), from_start=True, poll_interval=0.01)
    next(gen)
    gen.close()
    assert calls == []


def test_follow_waits_for_a_whole_line(tmp_path):
    """A line caught mid-write was parsed as a fragment and skipped."""
    import threading
    import time
    log = tmp_path / "access.log"
    line = '192.0.2.1 - - [03/Jul/2026:12:00:00 +0000] "GET /a HTTP/1.1" 200 1 "-" "-"\n'
    log.write_text(line[:30])

    def finish():
        time.sleep(0.1)
        with open(log, "a") as f:
            f.write(line[30:])

    threading.Thread(target=finish).start()
    gen = telemetry.follow(str(log), from_start=True, poll_interval=0.02)
    event = next(gen)
    gen.close()
    assert event["path"] == "/a"


def test_telemetry_imports_without_soc_core():
    code = (
        "from labctl import telemetry, siem;"
        "assert siem.enabled() is False;"
        "e = telemetry.parse_line('192.0.2.1 - - [03/Jul/2026:12:00:00 +0000] "
        "\\\"GET /x HTTP/1.1\\\" 200 1 \\\"-\\\" \\\"-\\\"');"
        "assert e['path'] == '/x';"
        "print('OK')"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True, text=True,
        # The environment is inherited and then overridden, not replaced.
        # Replacing it with {"PATH": "/usr/bin:/bin", ...} pinned a POSIX
        # PATH and dropped SYSTEMROOT, so on Windows the subprocess could not
        # start Python at all. Only the variable under test needs setting.
        env={**os.environ, "LABCTL_SIEM_EMIT": "0"},
    )
    assert result.returncode == 0, result.stderr
    assert "OK" in result.stdout


# --------------------------------------------------------------------------
# socket transport (Week 4)
# --------------------------------------------------------------------------

def test_socket_is_preferred_and_carries_the_target(monkeypatch):
    import json
    import socket as sk
    import threading

    server = sk.socket(sk.AF_INET, sk.SOCK_STREAM)
    server.setsockopt(sk.SOL_SOCKET, sk.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    received: list[dict] = []

    def serve():
        conn, _ = server.accept()
        buf = b""
        try:
            conn.settimeout(2.0)
            while len(received) < 2:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if line.strip():
                        received.append(json.loads(line))
        except Exception:
            pass
        finally:
            conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    monkeypatch.delenv("LABCTL_SIEM_EMIT", raising=False)
    monkeypatch.setenv("SOC_INGEST_PORT", str(port))
    siem.reset()
    try:
        assert siem.transport() == "socket"
        line = ('198.51.100.23 - - [03/Jul/2026:12:00:05 +0000] '
                '"GET /s?q=1 union select 1 HTTP/1.1" 500 244 "-" "sqlmap/1.7"')
        event = telemetry.annotate(telemetry.parse_line(line, target="juice-shop"))
        siem.emit_request(event, target_name="juice-shop")
        thread.join(timeout=2)
    finally:
        siem.reset()
        server.close()

    assert received[0]["sensor"] == "labctl"
    activity = received[1]
    assert activity["kind"] == "http_activity"
    assert activity["target"] == "juice-shop"
    assert (activity["src_ip"], activity["method"], activity["status_code"],
            activity["response_size"], activity["user_agent"]) == (
        "198.51.100.23", "GET", 500, 244, "sqlmap/1.7")
    assert activity["attack_label"] is not None
    assert activity["time_ms"] == int(event["epoch"] * 1000)


def test_legacy_target_keyword_still_works(monkeypatch):
    """telemetry.follow() calls emit_request(event, target=...). Renaming the
    parameter without keeping the old name would break the live path silently."""
    captured: list[dict] = []
    monkeypatch.delenv("LABCTL_SIEM_EMIT", raising=False)
    siem.reset()

    class FakeClient:
        def send(self, message):
            captured.append(message)
            return True

        def connected(self):
            return True

        def close(self):
            pass

    monkeypatch.setattr(siem, "_client", FakeClient())
    siem.emit_request({"src_ip": "192.0.2.7", "method": "GET", "path": "/",
                       "epoch": 1_780_000_000.0}, target="juice-shop")
    assert captured[0]["target"] == "juice-shop"
    siem.reset()


# --------------------------------------------------------------------------
# a collector that comes, goes, and comes back
# --------------------------------------------------------------------------

EVENT = {"src_ip": "192.0.2.1", "method": "GET", "path": "/x",
         "epoch": 1_780_000_000.0}


class _Collector:
    """A listener that keeps what it receives, and can be shut down."""

    def __init__(self, port: int = 0):
        self.lines: list[dict] = []
        self._server = socket.create_server(("127.0.0.1", port))
        self.port = self._server.getsockname()[1]
        self._conns: list[socket.socket] = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self._server.accept()
            except OSError:
                return
            self._conns.append(conn)
            threading.Thread(target=self._read, args=(conn,), daemon=True).start()

    def _read(self, conn):
        try:
            for line in conn.makefile("rb"):
                self.lines.append(json.loads(line))
        except OSError:
            pass

    def paths(self, expected: int) -> list[str]:
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            found = [m["path"] for m in list(self.lines) if m["kind"] == "http_activity"]
            if len(found) >= expected:
                break
            time.sleep(0.01)
        return found

    def drop_connections(self):
        while self._conns:
            conn = self._conns.pop()
            conn.shutdown(socket.SHUT_RDWR)
            conn.close()

    def close(self):
        # On Linux a blocked accept() takes one more client after close();
        # shutdown() wakes it. Windows refuses that call and does not need it.
        with contextlib.suppress(OSError):
            self._server.shutdown(socket.SHUT_RDWR)
        self._server.close()
        self.drop_connections()


@pytest.fixture
def no_import_hook(monkeypatch):
    """Socket only, whether or not soc_core happens to be importable here."""
    monkeypatch.setitem(sys.modules, "soc_core.emit", None)
    monkeypatch.delenv("LABCTL_SIEM_EMIT", raising=False)
    monkeypatch.delenv("SOC_INGEST_HOST", raising=False)


def _free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as probe:
        return probe.getsockname()[1]


def test_a_collector_started_late_is_found(monkeypatch, no_import_hook):
    """The first failure used to be remembered for the life of the process."""
    port = _free_port()
    monkeypatch.setenv("SOC_INGEST_PORT", str(port))
    monkeypatch.setattr(siem, "RETRY_SECONDS", 0.0)
    assert siem.emit_request(EVENT) is False
    assert siem.transport() == "none"

    collector = _Collector(port)
    try:
        assert all(siem.emit_request({**EVENT, "path": f"/{i}"}) for i in range(5))
        assert collector.paths(5) == ["/0", "/1", "/2", "/3", "/4"]
        assert siem.transport() == "socket"
    finally:
        collector.close()


def test_a_missing_collector_is_not_retried_on_every_event(monkeypatch, no_import_hook):
    attempts = []

    class Refusing(siem._SocketClient):
        def connect(self):
            attempts.append(1)
            return False

    monkeypatch.setattr(siem, "_SocketClient", Refusing)
    monkeypatch.setattr(siem, "RETRY_SECONDS", 60.0)
    for _ in range(50):
        assert siem.emit_request(EVENT) is False
    assert len(attempts) == 1


def test_an_event_after_a_dropped_connection_is_not_lost(monkeypatch, no_import_hook):
    """The first write after the collector closes succeeds and goes nowhere."""
    monkeypatch.setattr(siem, "RETRY_SECONDS", 0.0)
    collector = _Collector()
    monkeypatch.setenv("SOC_INGEST_PORT", str(collector.port))
    try:
        assert siem.emit_request({**EVENT, "path": "/before"})
        assert collector.paths(1) == ["/before"]
        collector.drop_connections()
        time.sleep(0.1)
        assert siem.emit_request({**EVENT, "path": "/after"})
        assert collector.paths(2) == ["/before", "/after"]
    finally:
        collector.close()


@pytest.fixture
def import_hook(monkeypatch):
    """A soc_core that is importable here. Yields what was written to it."""
    written: list[dict] = []
    hook = types.ModuleType("soc_core.emit")
    hook.emit_http_activity = lambda **kw: written.append(kw)
    monkeypatch.setitem(sys.modules, "soc_core", types.ModuleType("soc_core"))
    monkeypatch.setitem(sys.modules, "soc_core.emit", hook)
    monkeypatch.setattr(siem, "RETRY_SECONDS", 0.0)
    return written


@pytest.mark.parametrize("port", ["not-a-port", "0", "70000"])
def test_a_bad_port_setting_sends_nothing_anywhere(monkeypatch, import_hook, port):
    monkeypatch.setenv("SOC_INGEST_PORT", port)
    assert siem.emit_request(EVENT) is False
    assert import_hook == []


@pytest.mark.parametrize("host", ["bad..host", ".x", "a" * 70])
def test_a_host_name_that_cannot_exist_does_not_raise(monkeypatch, no_import_hook, host):
    monkeypatch.setenv("SOC_INGEST_HOST", host)
    assert siem.emit_request(EVENT) is False


def test_a_broken_soc_core_does_not_raise(monkeypatch):
    class Broken:
        def __getattr__(self, name):
            raise RuntimeError("half installed")

    monkeypatch.setitem(sys.modules, "soc_core", types.ModuleType("soc_core"))
    monkeypatch.setitem(sys.modules, "soc_core.emit", Broken())
    monkeypatch.setenv("SOC_INGEST_PORT", str(_free_port()))
    assert siem.emit_request(EVENT) is False


def test_disabled_and_unreachable_are_different_answers(monkeypatch, no_import_hook):
    monkeypatch.setenv("SOC_INGEST_PORT", str(_free_port()))
    assert siem.enabled() is False
    assert siem.disabled() is False
    monkeypatch.setenv("LABCTL_SIEM_EMIT", "0")
    assert siem.enabled() is False
    assert siem.disabled() is True


def test_a_collector_that_accepts_and_refuses_is_not_a_delivery(
        monkeypatch, import_hook):
    """What the real one does when its client slots are full. Nor may the
    events go to a private database: there is a collector, it is busy."""
    server = socket.create_server(("127.0.0.1", 0))

    def refuse():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            conn.recv(4096)   # read the hello, so this is a clean close, not a reset
            time.sleep(0.02)
            conn.close()

    threading.Thread(target=refuse, daemon=True).start()
    monkeypatch.setenv("SOC_INGEST_PORT", str(server.getsockname()[1]))
    # Long, so a slow machine cannot fail this; the close ends the wait early.
    monkeypatch.setattr(siem, "SETTLE_SECONDS", 5.0)
    try:
        assert not any(siem.emit_request(EVENT) for _ in range(5))
        assert import_hook == []
    finally:
        with contextlib.suppress(OSError):
            server.shutdown(socket.SHUT_RDWR)
        server.close()


def test_a_flapping_collector_is_not_reconnected_for_every_event(
        monkeypatch, no_import_hook):
    collector = _Collector()
    monkeypatch.setenv("SOC_INGEST_PORT", str(collector.port))
    monkeypatch.setattr(siem, "RETRY_SECONDS", 60.0)
    try:
        assert siem.emit_request(EVENT)
        collector.paths(1)
        collector.drop_connections()
        time.sleep(0.1)
        assert not any(siem.emit_request(EVENT) for _ in range(5))
    finally:
        collector.close()


def test_a_lost_collector_is_not_replaced_by_a_private_database(monkeypatch, import_hook):
    """With soc_core importable, losing the socket used to switch to the import
    hook, which writes ./soc_events.db, while `watch` went on saying "sent"."""
    collector = _Collector()
    monkeypatch.setenv("SOC_INGEST_PORT", str(collector.port))
    assert siem.emit_request(EVENT) is True
    assert collector.paths(1) == ["/x"]
    collector.close()
    time.sleep(0.1)
    assert siem.emit_request(EVENT) is False
    assert import_hook == []

    siem.reset()   # a process that never had a collector still gets the hook
    assert siem.emit_request(EVENT) is True
    assert len(import_hook) == 1


def test_follow_reports_whether_the_siem_took_each_event(monkeypatch, tmp_path):
    answers = iter([True, False])
    monkeypatch.setattr(siem, "emit_request", lambda event, target=None: next(answers))
    log = tmp_path / "access.log"
    log.write_text('192.0.2.1 - - [03/Jul/2026:12:00:00 +0000] "GET /a HTTP/1.1" 200 1 "-" "-"\n' * 2)
    gen = telemetry.follow(str(log), from_start=True, poll_interval=0.01, emit=True)
    assert [next(gen)["siem_sent"], next(gen)["siem_sent"]] == [True, False]
    gen.close()
