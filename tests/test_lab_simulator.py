"""Tests for the demo lab traffic simulator."""
import random

import pytest

from labctl import telemetry
from tools import lab_traffic_simulator
from tools.lab_traffic_simulator import LabTrafficSimulator, _apache_timestamp, random_ip


def test_random_ip_stays_in_documentation_ranges():
    rng = random.Random(0)
    for _ in range(50):
        assert random_ip(rng).startswith(("203.0.113.", "198.51.100.", "192.0.2."))


def test_rejects_invalid_attack_ratio():
    with pytest.raises(ValueError):
        LabTrafficSimulator(attack_ratio=1.5)


def test_seeded_runs_are_reproducible():
    a = LabTrafficSimulator(attack_ratio=0.5, seed=42)
    b = LabTrafficSimulator(attack_ratio=0.5, seed=42)
    ts = 1_783_000_000.0
    assert [a.next_line(ts) for _ in range(20)] == [b.next_line(ts) for _ in range(20)]


def test_lines_are_valid_combined_format():
    sim = LabTrafficSimulator(attack_ratio=0.5, seed=7)
    ts = 1_783_000_000.0
    for _ in range(100):
        line, _ = sim.next_line(ts)
        ev = telemetry.parse_line(line)
        assert ev is not None, f"unparseable line: {line}"
        assert ev["src_ip"] and ev["status"] is not None


def test_every_generated_attack_is_flagged_by_the_real_classifier():
    """The demo must not show attacks the lab would miss."""
    sim = LabTrafficSimulator(attack_ratio=1.0, seed=3)
    ts = 1_783_000_000.0
    for _ in range(150):
        line, is_attack = sim.next_line(ts)
        assert is_attack
        ev = telemetry.read_event(line)
        assert ev["attack"] is not None, f"attack not classified: {line}"


def test_end_to_end_run_writes_parseable_log(tmp_path):
    """main() must produce a log the telemetry parser reads back cleanly."""
    log_file = tmp_path / "access.log"
    rc = lab_traffic_simulator.main(
        ["--rate", "80", "--duration", "1", "--seed", "9", "--log-file", str(log_file)]
    )
    assert rc == 0

    events = [telemetry.parse_line(line)
              for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert events and all(events), "simulator wrote a line that does not parse"
    for ev in events:
        assert ev["src_ip"] and ev["method"]


def test_the_timestamp_is_really_utc():
    """It is labelled +0000. Local time under that label lands in the SIEM
    hours away, with no error anywhere."""
    epoch = 1796871939.0
    line = f'192.0.2.10 - - [{_apache_timestamp(epoch)}] "GET / HTTP/1.1" 200 1 "-" "-"'
    assert telemetry.parse_line(line)["epoch"] == epoch
