"""Sends parsed requests to the SIEM's collector, when there is one.

labctl must run the same with no SIEM anywhere (AGENTS.md, hard rule 1), so
this is a plain socket, needs nothing installed, and never raises.
"""
from __future__ import annotations

import contextlib
import json
import os
import select
import socket
import time

#: Shortest gap between two attempts to connect. Replaying a long log with no
#: collector must not pay a connect timeout on every line.
RETRY_SECONDS = 1.0

#: How long a new connection is watched for an immediate close. The wait ends
#: as soon as the close arrives; an accepted connection waits all of it, once.
SETTLE_SECONDS = 0.05

CONNECT_TIMEOUT_SECONDS = 0.25


class Collector:
    """The connection to the collector: found late, lost, and found again."""

    def __init__(self) -> None:
        self.disabled = os.environ.get("LABCTL_SIEM_EMIT", "1") == "0"
        self._host = os.environ.get("SOC_INGEST_HOST", "127.0.0.1")
        try:
            port = int(os.environ.get("SOC_INGEST_PORT", "5140"))
        except ValueError:
            port = 0
        self._port = port if 0 < port < 65536 else None
        self._sock: socket.socket | None = None
        self._next_try = 0.0

    def status(self) -> str:
        """Where requests are going, for a person to read."""
        if self.disabled:
            return "turned off (LABCTL_SIEM_EMIT=0), nothing is sent"
        if self._port is None:
            return "SOC_INGEST_PORT is not a port number, nothing is sent"
        if self.connected():
            return f"connected to {self._host}:{self._port}"
        return f"no collector answers at {self._host}:{self._port}, requests are not being sent"

    def connected(self) -> bool:
        """Whether a collector holds its end open, trying to find one if not."""
        if self.disabled or self._port is None:
            return False
        if self._sock is not None and self._still_open():
            return True
        if time.monotonic() < self._next_try:
            return False
        try:
            self._sock = socket.create_connection((self._host, self._port),
                                                  timeout=CONNECT_TIMEOUT_SECONDS)
            self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self._write({"kind": "hello", "protocol": 1, "sensor": "labctl"})
            # A collector with no free slot accepts and then closes. Give that
            # a moment to arrive, or the next write counts as a delivery.
            select.select([self._sock], [], [], SETTLE_SECONDS)
            return self._still_open()
        except (OSError, ValueError):  # ValueError: a host name that cannot exist
            self.close()
            return False
        finally:
            # After a success too: a collector that keeps closing on us must
            # not cost a reconnect per event.
            self._next_try = time.monotonic() + RETRY_SECONDS

    def _still_open(self) -> bool:
        """Look for a close before writing: the first write after one succeeds
        and goes nowhere. The collector sends nothing back, so anything to read
        here is an end of stream or an error."""
        try:
            readable, _, _ = select.select([self._sock], [], [], 0)
            if not readable or self._sock.recv(4096):
                return True
        except (OSError, ValueError):
            pass
        self.close()
        return False

    def _write(self, message: dict) -> None:
        self._sock.sendall(json.dumps(message, separators=(",", ":")).encode() + b"\n")

    def close(self) -> None:
        if self._sock is not None:
            with contextlib.suppress(OSError):
                self._sock.close()
            self._sock = None

    def send(self, event: dict) -> bool:
        """Hand over one event from `telemetry`; whether the collector took it.

        The time is the access log's own. The SIEM derives an event's identity
        from it, so replaying a log does not count a request twice.
        """
        epoch = event["epoch"]
        message = {
            "kind": "http_activity",
            "src_ip": event["src_ip"],
            "method": event["method"],
            "path": event["path"],
            "status_code": event["status"],
            "response_size": event["size"],
            "user_agent": event["user_agent"],
            "referrer": event["referer"],
            "target": event["target"],
            "attack_label": event["attack"],
            "time_ms": int(epoch * 1000) if epoch else None,
        }
        for retry in (True, False):
            if not self.connected():
                return False
            try:
                self._write(message)
                return True
            except OSError:
                self.close()
                if retry:
                    self._next_try = 0.0  # a slow collector costs a reconnect, not an event
        return False
