"""Sending to the collector, against real sockets.

labctl must run the same with no SIEM anywhere; these keep that true.
"""
from __future__ import annotations

import contextlib
import json
import socket
import subprocess
import sys
import threading
import time

import pytest

from labctl import siem, telemetry

LINE = ('198.51.100.23 - - [03/Jul/2026:12:00:05 +0000] '
        '"GET /s?q=1 union select 1 HTTP/1.1" 500 244 "http://a/" "sqlmap/1.7"')
EVENT = telemetry.read_event(LINE, target="juice-shop")


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    # CI runs the suite with the kill switch set; these tests are about sending
    for name in ("LABCTL_SIEM_EMIT", "SOC_INGEST_HOST"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SOC_INGEST_PORT", str(_free_port()))
    monkeypatch.setattr(siem, "RETRY_SECONDS", 0.0)


def _free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as probe:
        return probe.getsockname()[1]


class Listener:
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
def listener(monkeypatch):
    server = Listener()
    monkeypatch.setenv("SOC_INGEST_PORT", str(server.port))
    yield server
    server.close()


def event(path: str) -> dict:
    return {**EVENT, "path": path}


def test_what_the_collector_receives(listener):
    """The whole message. The time is the log's own, not the clock's: the SIEM
    derives identity from it, so a replay must not count twice."""
    assert siem.Collector().send(EVENT) is True
    listener.paths(1)
    assert listener.lines == [
        {"kind": "hello", "protocol": 1, "sensor": "labctl"},
        {"kind": "http_activity", "src_ip": "198.51.100.23", "method": "GET",
         "path": "/s?q=1 union select 1", "status_code": 500, "response_size": 244,
         "user_agent": "sqlmap/1.7", "referrer": "http://a/", "target": "juice-shop",
         "attack_label": "SQL Injection Attempt", "time_ms": 1783080005000}]


def test_an_event_without_a_time_says_so(listener):
    assert siem.Collector().send({**EVENT, "epoch": None})
    listener.paths(1)
    assert listener.lines[1]["time_ms"] is None


def test_the_off_switch_opens_no_connection(listener, monkeypatch):
    monkeypatch.setenv("LABCTL_SIEM_EMIT", "0")
    collector = siem.Collector()
    assert collector.send(EVENT) is False
    assert "turned off" in collector.status()
    time.sleep(0.05)
    assert listener.lines == []


@pytest.mark.parametrize("port", ["not-a-port", "0", "70000"])
def test_a_bad_port_setting_is_named(monkeypatch, port):
    monkeypatch.setenv("SOC_INGEST_PORT", port)
    collector = siem.Collector()
    assert collector.send(EVENT) is False
    assert "SOC_INGEST_PORT is not a port number" in collector.status()


@pytest.mark.parametrize("host", ["bad..host", ".x", "a" * 70])
def test_a_host_name_that_cannot_exist_does_not_raise(monkeypatch, host):
    monkeypatch.setenv("SOC_INGEST_HOST", host)
    assert siem.Collector().send(EVENT) is False


def test_a_collector_started_late_is_found(monkeypatch):
    port = _free_port()
    monkeypatch.setenv("SOC_INGEST_PORT", str(port))
    collector = siem.Collector()
    assert collector.send(EVENT) is False
    assert "no collector answers" in collector.status()

    server = Listener(port)
    try:
        assert all(collector.send(event(f"/{i}")) for i in range(5))
        assert server.paths(5) == ["/0", "/1", "/2", "/3", "/4"]
        assert collector.status() == f"connected to 127.0.0.1:{port}"
    finally:
        server.close()


def test_a_missing_collector_is_not_retried_on_every_event(monkeypatch):
    attempts = []

    def refuse(*args, **kwargs):
        attempts.append(1)
        raise ConnectionRefusedError

    monkeypatch.setattr(siem.socket, "create_connection", refuse)
    monkeypatch.setattr(siem, "RETRY_SECONDS", 60.0)
    collector = siem.Collector()
    assert not any(collector.send(EVENT) for _ in range(50))
    assert len(attempts) == 1


def test_an_event_after_a_dropped_connection_is_not_lost(listener):
    """The first write after the collector closes succeeds and goes nowhere."""
    collector = siem.Collector()
    assert collector.send(event("/before"))
    assert listener.paths(1) == ["/before"]
    listener.drop_connections()
    time.sleep(0.1)
    assert collector.send(event("/after"))
    assert listener.paths(2) == ["/before", "/after"]


def test_an_event_whose_write_fails_is_sent_again(listener, monkeypatch):
    """At once, whatever the retry gap: a slow collector must not cost the
    events of a whole second."""
    monkeypatch.setattr(siem, "RETRY_SECONDS", 60.0)
    collector = siem.Collector()
    assert collector.connected()
    write, failures = collector._write, [TimeoutError]

    def flaky(message):
        if message["kind"] == "http_activity" and failures:
            raise failures.pop()
        write(message)

    collector._write = flaky
    assert collector.send(event("/again")) is True
    assert listener.paths(1) == ["/again"]


def test_a_flapping_collector_is_not_reconnected_for_every_event(listener, monkeypatch):
    monkeypatch.setattr(siem, "RETRY_SECONDS", 60.0)
    collector = siem.Collector()
    assert collector.send(EVENT)
    listener.paths(1)
    listener.drop_connections()
    time.sleep(0.1)
    assert not any(collector.send(EVENT) for _ in range(5))


def test_a_collector_that_accepts_and_refuses_is_not_a_delivery(monkeypatch):
    """What the real one does when its client slots are full."""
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
    collector = siem.Collector()
    try:
        assert not any(collector.send(EVENT) for _ in range(5))
    finally:
        with contextlib.suppress(OSError):
            server.shutdown(socket.SHUT_RDWR)
        server.close()


def test_labctl_never_imports_the_siem(monkeypatch, tmp_path):
    """With a soc_core that is there to be found, and nothing listening."""
    (tmp_path / "soc_core.py").write_text("raise SystemExit('imported')")
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    code = ("import sys; from labctl import cli, siem;"
            "assert siem.Collector().connected() is False;"
            "assert 'soc_core' not in sys.modules; print('OK')")
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert (result.returncode, result.stdout.strip()) == (0, "OK"), result.stderr
