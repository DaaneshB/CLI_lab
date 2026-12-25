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
import subprocess

import pytest

from labctl import attacks
from labctl.catalog import Target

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


@pytest.fixture(autouse=True)
def _published_as_the_catalog_says(monkeypatch):
    """No docker here: answer as if each target runs where its entry says."""
    monkeypatch.setattr(attacks, "published_bindings", lambda target: {
        f"{c}/tcp": [f"127.0.0.1:{h}"] for c, h in target.ports.items()})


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
    """The substance of the whole feature.

    The matcher compares casefolded substrings against raw packet bytes and
    does NOT URL-decode. An earlier version of this set ran payloads through
    `urlencode`, so "' OR 1=1--" went out as "%27+OR+1%3D1--" and matched
    nothing at all -- real traffic, real capture, zero detections.
    """
    for payload in attacks.PAYLOADS:
        wire = payload.wire().casefold()
        assert payload.expects_pattern.casefold() in wire, (
            f"{payload.label}: {payload.expects_pattern!r} is absent from the "
            f"bytes this payload sends:\n{payload.wire()!r}")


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


# --- safety ---------------------------------------------------------------

def test_the_endpoint_is_always_loopback():
    host, port = attacks.resolve_endpoint(_target())
    assert host == "127.0.0.1"
    assert port == 3000


def test_a_target_with_no_ports_is_refused():
    with pytest.raises(ValueError, match="publishes no ports"):
        attacks.resolve_endpoint(_target(ports={}))


def test_the_port_is_the_one_docker_reports_not_the_catalog(monkeypatch):
    """The catalog can be edited while the container runs. Its new port may be
    another service on this machine, and that is where the attacks went."""
    monkeypatch.setattr(attacks, "published_bindings",
                        lambda target: {"80/tcp": ["127.0.0.1:8080"]})
    assert attacks.resolve_endpoint(_target(ports={80: 9999})) == ("127.0.0.1", 8080)


@pytest.mark.parametrize("bindings", [
    {},                                  # nothing published
    {"443/tcp": ["127.0.0.1:8443"]},     # a port the catalog does not name
    {"80/tcp": ["192.0.2.10:8080"]},     # not reachable through loopback
])
def test_no_loopback_binding_means_no_attack(monkeypatch, bindings):
    monkeypatch.setattr(attacks, "published_bindings", lambda target: bindings)
    with pytest.raises(ValueError, match="no port"):
        attacks.resolve_endpoint(_target(ports={80: 8080}))


def test_there_is_no_way_to_set_the_host():
    """The safety property worth pinning: an attack generator that can be
    aimed is a port scanner. If anyone adds a host parameter, this fails."""
    import inspect
    signature = inspect.signature(attacks.resolve_endpoint)
    assert list(signature.parameters) == ["target"]
    assert "host" not in inspect.signature(attacks.run).parameters


# --- run loop -------------------------------------------------------------

class _FakeResponse:
    status = 200

    def read(self):
        return b""


class _FakeConn:
    def __init__(self, *args, **kwargs):
        self.sent = []

    def request(self, method, path, body=None, headers=None):
        self.sent.append((method, path, body))

    def getresponse(self):
        return _FakeResponse()

    def close(self):
        pass


def test_run_cycles_the_payload_set():
    sent = []

    def opener(*args, **kwargs):
        assert args == ("127.0.0.1", 3000)
        conn = _FakeConn()
        sent.append(conn)
        return conn

    results = list(attacks.run(_target(), count=len(attacks.PAYLOADS) + 2,
                               delay=0, opener=opener, sleeper=lambda s: None))
    assert len(results) == len(attacks.PAYLOADS) + 2
    assert all(r.delivered for r in results)
    assert results[0].payload.label == results[len(attacks.PAYLOADS)].payload.label
    for conn, result in zip(sent, results, strict=True):
        payload = result.payload
        assert conn.sent == [(payload.method, payload.path, payload.body)]


def test_a_connection_failure_is_reported_not_raised():
    """A container that dies halfway should produce a partial report, not a
    traceback and no summary."""
    def opener(*args, **kwargs):
        raise ConnectionRefusedError("nothing listening")

    results = list(attacks.run(_target(), count=3, delay=0, opener=opener,
                               sleeper=lambda s: None))
    assert len(results) == 3
    assert not any(r.delivered for r in results)
    assert "ConnectionRefusedError" in results[0].error


def test_any_http_status_counts_as_delivered():
    """The IPS inspects packets, not responses. A 404 still crossed the wire,
    and calling it a failure sends someone hunting a capture problem that
    does not exist."""
    attempt = attacks.Attempt(attacks.PAYLOADS[0], 404)
    assert attempt.delivered


@pytest.mark.parametrize("count", [0, -1, attacks.MAX_COUNT + 1])
def test_an_out_of_range_count_is_refused(count):
    with pytest.raises(ValueError):
        list(attacks.run(_target(), count=count, delay=0,
                         sleeper=lambda s: None))


def test_the_delay_has_a_floor():
    """A mistyped --delay 0 should not turn this into a flood against a
    container that is also being inspected packet by packet."""
    slept = []
    def opener(*args, **kwargs):
        return _FakeConn()

    list(attacks.run(_target(), count=3, delay=0.0, opener=opener,
                     sleeper=slept.append))
    assert all(s >= attacks.MIN_DELAY_SECONDS for s in slept)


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
