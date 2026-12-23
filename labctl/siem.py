"""Optional SIEM emit hook.

labctl writes nothing of its own -- it reads the target container's access
log. soc-platform can ingest that same file from the outside with no changes
here. This module exists so the *live* path (telemetry.follow) can hand the
SIEM a structured event directly instead of round-tripping through a regex,
which keeps labctl's target attribution and avoids re-parsing.

Two transports, tried in order: a socket to the collector on 127.0.0.1:5140,
then the `soc_core.emit` import hook. The socket is preferred because the
production collector (`socd`) is Rust, and a Python import hook cannot reach
it. Both are optional; neither is a dependency.

Hard rule: labctl must run identically when soc_core is not installed. The
core CLI stays pyyaml-only; this is strictly additive and entirely optional.

Disable explicitly with LABCTL_SIEM_EMIT=0.
"""
from __future__ import annotations

import os
import time
from typing import Any

#: Shortest gap between two attempts to connect to the collector.
RETRY_SECONDS = 1.0

#: How long a new connection is watched for an immediate close. The wait ends
#: as soon as the close arrives; an accepted connection waits all of it, once.
SETTLE_SECONDS = 0.05

_emit_fn = None
_client = None
_import_tried = False
_next_try = 0.0
_warned = False
#: Set once a collector has accepted a connection. From then on this process waits for that
#: collector instead of falling back to writing a database of its own.
_had_socket = False


def endpoint() -> tuple[str, int]:
    """Collector address, read at resolve time rather than import time.

    Reading it at import froze the value before anything could configure it --
    including the operator, not just the tests. Raises ValueError when
    SOC_INGEST_PORT is not a port number.
    """
    port = int(os.environ.get("SOC_INGEST_PORT", "5140"))
    if not 0 < port < 65536:
        raise ValueError(f"port out of range: {port}")
    return os.environ.get("SOC_INGEST_HOST", "127.0.0.1"), port


class _SocketClient:
    """Minimal NDJSON client. Deliberately not importing soc_core.

    Duplicating a little socket code is the right call here: taking the
    client from soc_core would make the socket path -- the one that exists to
    remove a Python dependency -- depend on Python soc_core being installed.
    """

    def __init__(self, host: str, port: int, timeout: float = 0.25) -> None:
        self.host, self.port, self.timeout = host, port, timeout
        self._sock = None
        self.accepted = False

    def connect(self) -> bool:
        import json
        import select
        import socket

        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            self.accepted = True
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.sendall(
                json.dumps({"kind": "hello", "protocol": 1, "sensor": "labctl"}).encode()
                + b"\n"
            )
            self._sock = sock
            # A collector with no free slot accepts and then closes. Give that
            # a moment to arrive, or the next write counts as a delivery.
            select.select([sock], [], [], SETTLE_SECONDS)
            return self.connected()
        except (OSError, ValueError):  # ValueError: a host name that cannot exist
            self._sock = None
            return False

    def connected(self) -> bool:
        """Whether the collector still holds its end open.

        A write to a connection the other side has closed succeeds once and
        the event is gone, so look for the close before writing. The collector
        sends nothing back, which makes any readable state here an end of
        stream or an error.
        """
        import select

        if self._sock is None:
            return False
        try:
            readable, _, _ = select.select([self._sock], [], [], 0)
            if readable and not self._sock.recv(4096):
                self.close()
        except (OSError, ValueError):
            self.close()
        return self._sock is not None

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def send(self, message: dict) -> bool:
        import json

        line = json.dumps(message, separators=(",", ":")).encode() + b"\n"
        for attempt in (1, 2):
            if self._sock is None and not self.connect():
                return False
            try:
                self._sock.sendall(line)
                return True
            except OSError:
                self.close()
                if attempt == 2:
                    return False
        return False


def reset() -> None:
    """Forget every connection and lookup. For tests that toggle the environment."""
    global _emit_fn, _client, _import_tried, _next_try, _warned, _had_socket
    if _client is not None:
        _client.close()
    _emit_fn, _client = None, None
    _import_tried, _next_try, _warned, _had_socket = False, 0.0, False, False


def disabled() -> bool:
    """Whether the operator turned the hook off, as opposed to it finding nobody."""
    return os.environ.get("LABCTL_SIEM_EMIT", "1") == "0"


def enabled() -> bool:
    return _resolve() is not None


def _resolve():
    """The transport to use for the next event, or None.

    A failed connection is not remembered as the answer. It used to be, so a
    `labctl watch` started before the collector stayed silent for its whole
    life, and nothing said so. Now the socket is tried again, at most once per
    RETRY_SECONDS so that replaying a long log with no collector does not pay
    a connect timeout on every line.
    """
    global _emit_fn, _client, _import_tried, _next_try, _had_socket
    if disabled():
        return None
    if _client is not None and _client.connected():
        return _client

    now = time.monotonic()
    if now >= _next_try:
        try:
            client = _SocketClient(*endpoint())
        except ValueError:
            # Somebody asked for a collector and mistyped it. Writing the
            # events somewhere else instead would hide that.
            return None
        connected = client.connect()
        _client = client if connected else None
        _had_socket = _had_socket or client.accepted
        # After a success too: a collector that keeps closing on us must not
        # cost a reconnect per event.
        _next_try = time.monotonic() + RETRY_SECONDS
        if connected:
            return client

    if _had_socket:
        return None
    if _emit_fn is None and not _import_tried:
        _import_tried = True
        try:
            from soc_core.emit import emit_http_activity

            _emit_fn = emit_http_activity
        except Exception:  # noqa: BLE001 - absent or broken, labctl runs without it
            pass
    return _emit_fn


def transport() -> str:
    """Which path is in use: 'socket', 'import', or 'none'."""
    active = _resolve()
    if active is None:
        return "none"
    return "socket" if active is _client else "import"


def emit_request(event: dict[str, Any], target_name: str | None = None,
                 target: str | None = None) -> bool:
    """Best-effort structured emit of one parsed+annotated request event.

    Returns whether the event was handed over. Callers may ignore that, and
    nothing here raises; `labctl watch` uses it to report what it really sent.

    `target_name` is the labctl target. The legacy `target=` keyword is still
    accepted so telemetry.follow() -- and anyone who already calls this --
    keeps working unchanged.

    The access log's own timestamp is passed through rather than wall clock.
    soc_core derives event identity from those fields, so re-following a
    rotated or replayed log produces the same ids and the store stays
    idempotent -- ingesting the same request twice must not double a count.
    """
    target_name = target_name or target
    active = _resolve()
    if active is None:
        return False

    epoch = event.get("epoch")
    try:
        if active is _client:
            return _client.send({
                "kind": "http_activity",
                "src_ip": event.get("src_ip"),
                "method": event.get("method"),
                "path": event.get("path"),
                "status_code": event.get("status"),
                "response_size": event.get("size", 0) or 0,
                "user_agent": event.get("user_agent", "") or "",
                "referrer": event.get("referer", "") or "",
                "target": target_name or event.get("target"),
                "attack_label": event.get("attack"),
                "time_ms": int(epoch * 1000) if epoch else None,
            })

        _emit_fn(
            src_ip=event.get("src_ip"),
            method=event.get("method"),
            path=event.get("path"),
            status_code=event.get("status"),
            response_size=event.get("size", 0) or 0,
            user_agent=event.get("user_agent", "") or "",
            referrer=event.get("referer", "") or "",
            target=target_name or event.get("target"),
            attack_label=event.get("attack"),
            time_ms=int(epoch * 1000) if epoch else None,
        )
        return True
    except Exception as exc:  # noqa: BLE001
        global _warned
        if not _warned:
            _warned = True
            print(f"[siem] structured emit failed, said once: {exc}")
        return False
