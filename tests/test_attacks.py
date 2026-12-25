"""Tests for the attack generator.

The one that earns its keep is
`test_every_payload_trips_its_signature_in_the_real_ips_matcher`: it drives
each payload's wire bytes through the IPS's own matcher, `ipsd match`, built in
the sibling checkout. Everything else here could pass while the feature
quietly detected nothing.
"""

from __future__ import annotations

import json
import os
import pathlib
import socket
import subprocess
import threading

import pytest

from labctl import attacks
from labctl.catalog import Target
from labctl.docker_backend import Docker
from tests.fake_docker import FakeDocker, container, published

IPS_ROOT = pathlib.Path(__file__).resolve().parents[2] / "IPS"
RULES_PATH = IPS_ROOT / "Configurations" / "rules.json"
IPSD = pathlib.Path(os.environ.get("IPSD_BIN") or IPS_ROOT / "ipsd" / "target" / "release"
                    / ("ipsd.exe" if os.name == "nt" else "ipsd"))


@pytest.fixture(scope="module")
def fired() -> dict[str, list[dict]]:
    """What the IPS says about each payload: its label -> the rules that fire,
    the one that names the alert first."""
    if not IPSD.exists():
        missing = f"{IPSD} is not built (cargo build --release, in IPS/ipsd)"
        if os.environ.get("LABCTL_REQUIRE_IPS"):
            pytest.fail(missing)
        pytest.skip(missing)
    asked = "".join(json.dumps({"payload": p.wire(), "port": 80}) + "\n" for p in attacks.PAYLOADS)
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("IPS_", "SOC_"))}
    answer = subprocess.run([str(IPSD), "match", "--rules", str(RULES_PATH)], input=asked,
                            env=clean, capture_output=True, text=True, encoding="utf-8")
    assert answer.returncode == 0, answer.stderr
    found = [json.loads(line) for line in answer.stdout.splitlines()]
    assert len(found) == len(attacks.PAYLOADS)
    return {p.label: rules for p, rules in zip(attacks.PAYLOADS, found, strict=True)}


def _target(ports=None) -> Target:
    return Target(name="juice-shop", image="x", description="",
                  ports=ports if ports is not None else {3000: 3000})


def _docker(ports=None) -> Docker:
    return Docker(FakeDocker(containers=[container(ports=ports)]))


# --- the payload set actually matches signatures --------------------------

@pytest.mark.skipif(not RULES_PATH.exists(),
                    reason="IPS checkout not beside this one")
def test_every_payload_pattern_is_a_real_signature():
    """Guards against a renamed or deleted rule leaving a payload aimed at
    nothing."""
    rules = json.loads(RULES_PATH.read_text(encoding="utf-8"))
    patterns = {r["pattern"] for r in rules}
    pairs = {(r["name"], r["pattern"]) for r in rules}
    for payload in attacks.PAYLOADS:
        assert payload.expects_pattern in patterns, (
            f"{payload.label}: pattern {payload.expects_pattern!r} is not in "
            f"rules.json")
        # The name and the pattern must belong to the *same* entry. Generated
        # names carry a positional suffix ("[9]") that shifts when a pattern
        # is added or removed above it, so checking the name on its own
        # passed while pointing at a different signature.
        assert (payload.expects_rule, payload.expects_pattern) in pairs, (
            f"{payload.label}: rule {payload.expects_rule!r} does not own "
            f"pattern {payload.expects_pattern!r} in rules.json")


def test_every_payload_puts_its_pattern_on_the_wire():
    """The matcher compares casefolded text and does not URL-decode, so an
    encoded payload is real traffic, really captured, and never detected."""
    for payload in attacks.PAYLOADS:
        assert payload.expects_pattern.casefold() in payload.wire().casefold(), payload.label


def test_no_payload_puts_a_space_in_the_request_line():
    """A space terminates the request target. A payload with one in the URL
    is a malformed request the server rejects before the IPS sees anything
    useful."""
    for payload in attacks.PAYLOADS:
        assert " " not in payload.path, (
            f"{payload.label}: space in request target {payload.path!r}; "
            f"put this payload in a body instead")


def test_every_payload_trips_its_signature_in_the_real_ips_matcher(fired):
    """End to end against the IPS's own matcher, not a reimplementation.

    A local copy of the matching rule would pass happily while the real one
    disagreed -- which is the failure this whole exercise keeps producing.
    """
    for label, rules in fired.items():
        assert rules, f"{label}: no signature matched"


# --- where it goes ---------------------------------------------------------

def test_a_target_with_no_ports_is_refused():
    with pytest.raises(attacks.AttackError, match="no port"):
        attacks.run(_docker(), _target(ports={}))


def test_the_port_is_the_one_docker_reports_not_the_catalog():
    """The catalog can be edited while the container runs. Its new port may be
    another service on this machine."""
    port, _ = attacks.run(_docker(published("127.0.0.1:8080", port="80/tcp")),
                          _target(ports={80: 9999}))
    assert port == 8080


def test_a_target_an_old_labctl_left_on_every_interface_is_reached_by_loopback():
    assert attacks.run(_docker(published("0.0.0.0:8080", port="80/tcp")),
                       _target(ports={80: 1}))[0] == 8080


def test_the_limits_are_low():
    """So that a mistyped option is not a flood."""
    assert attacks.MAX_COUNT <= 2000 and attacks.MIN_DELAY_SECONDS >= 0.02


def test_the_first_catalog_port_wins():
    ports = {**published("127.0.0.1:81", port="443/tcp"),
             **published("127.0.0.1:82", port="80/tcp")}
    assert attacks.run(_docker(ports), _target(ports={80: 1, 443: 2}))[0] == 82


@pytest.mark.parametrize("ports", [
    {},                                          # nothing published
    published("127.0.0.1:8443", port="443/tcp"),   # a port the catalog does not name
    published("192.0.2.10:8080", port="80/tcp"),   # not reachable through loopback
])
def test_no_loopback_binding_means_no_attack(ports):
    with pytest.raises(attacks.AttackError, match="no port"):
        attacks.run(_docker(ports), _target(ports={80: 8080}))


def test_there_is_no_way_to_set_the_host():
    """An attack generator that can be aimed is a scanner. If anyone adds a
    host parameter, this fails."""
    import inspect
    assert attacks.LOOPBACK == "127.0.0.1"
    assert list(inspect.signature(attacks.run).parameters) == [
        "docker", "target", "count", "delay"]
    assert list(inspect.signature(attacks.send_one).parameters) == ["port", "payload"]


# --- sending ---------------------------------------------------------------

@pytest.fixture
def server():
    """A server on loopback that answers 404. Yields its port and what it got."""
    received: list[bytes] = []
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                received.append(conn.recv(65536))   # one read: one packet, or it is short
                conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno")

    threading.Thread(target=serve, daemon=True).start()
    yield listener.getsockname()[1], received
    listener.close()


def test_what_is_sent_is_what_the_tests_inspect(server):
    """Every payload, through a real socket. A 404 counts as delivered: the
    IPS inspects packets, not answers."""
    port, received = server
    results = [attacks.send_one(port, payload) for payload in attacks.PAYLOADS]
    assert [(r.status, r.delivered, r.error) for r in results] == [(404, True, None)] * len(results)
    assert received == [p.wire().encode() for p in attacks.PAYLOADS]


def test_every_request_is_valid_http():
    """Read back by a parser that did not write it."""
    import http.client
    import io
    for payload in attacks.PAYLOADS:
        line, _, rest = payload.wire().encode().partition(b"\r\n")
        assert line.decode().split(" ") == [payload.method, payload.path, "HTTP/1.1"]
        stream = io.BytesIO(rest)
        headers = http.client.parse_headers(stream)
        assert headers["Host"]
        assert stream.read(int(headers["Content-Length"] or 0)).decode() == (payload.body or "")
        assert stream.read() == b""


def test_a_connection_failure_is_reported_not_raised():
    with socket.create_server(("127.0.0.1", 0)) as probe:
        port = probe.getsockname()[1]
    attempt = attacks.send_one(port, attacks.PAYLOADS[0])
    assert not attempt.delivered
    assert "Error" in attempt.error


@pytest.mark.parametrize("answer", [b"", b"nonsense\r\n\r\n"])
def test_a_server_that_talks_nonsense_is_reported_not_raised(answer):
    with socket.create_server(("127.0.0.1", 0)) as listener:
        def serve():
            conn, _ = listener.accept()
            with conn:
                conn.recv(65536)
                conn.sendall(answer)

        threading.Thread(target=serve, daemon=True).start()
        attempt = attacks.send_one(listener.getsockname()[1], attacks.PAYLOADS[0])
    assert attempt.error


def test_run_cycles_the_payload_set_and_never_floods(monkeypatch):
    monkeypatch.setattr(attacks, "send_one", lambda port, p: attacks.Attempt(p, 200))
    slept = []
    monkeypatch.setattr("time.sleep", slept.append)
    size = len(attacks.PAYLOADS)
    port, attempts = attacks.run(_docker(), _target(), count=size + 2, delay=0)
    assert port == 3000
    assert [a.payload for a in attempts] == [*attacks.PAYLOADS, *attacks.PAYLOADS[:2]]
    assert slept == [attacks.MIN_DELAY_SECONDS] * (size + 1)


@pytest.mark.parametrize("count", [0, -1, attacks.MAX_COUNT + 1])
def test_an_out_of_range_count_is_refused(count):
    with pytest.raises(attacks.AttackError):
        attacks.run(_docker(), _target(), count=count)


def test_the_rule_that_fires_need_not_be_the_one_written_for(fired):
    """Documents a real property rather than asserting a wrong one.

    Aho-Corasick returns the pattern that ends earliest in the payload, so a
    traversal URL carrying `id_rsa` trips the `../../` rule first. The
    reporting says which *pattern* a payload carries, not which rule will
    win, because the latter would be wrong for roughly half the set.
    """
    payload = next(p for p in attacks.PAYLOADS if p.label == "secret-id-rsa")
    assert fired[payload.label]
    assert fired[payload.label][0]["name"] != payload.expects_rule, (
        "if this now matches, the earliest-ending-pattern behaviour changed "
        "and the reporting can be made more specific")
