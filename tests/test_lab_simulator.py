"""Tests for the demo lab traffic simulator."""
import random

import pytest

from tools.lab_traffic_simulator import (
    LabTrafficSimulator,
    random_ip,
)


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
    from labctl import telemetry
    sim = LabTrafficSimulator(attack_ratio=0.5, seed=7)
    ts = 1_783_000_000.0
    for _ in range(100):
        line, target, _ = sim.next_line(ts)
        ev = telemetry.parse_line(line, target=target)
        assert ev is not None, f"unparseable line: {line}"
        assert ev["src_ip"] and ev["status"] is not None


def test_every_generated_attack_is_flagged_by_the_real_classifier():
    """Honesty property: the demo must not show attacks the lab SIEM misses.

    If a simulated attack line ever failed telemetry.classify(), the demo
    would be inventing threats its own parser can't detect — the whole point
    of routing simulated traffic through the production classifier is that it
    can't.
    """
    from labctl import telemetry
    sim = LabTrafficSimulator(attack_ratio=1.0, seed=3)
    ts = 1_783_000_000.0
    for _ in range(150):
        line, target, is_attack = sim.next_line(ts)
        assert is_attack
        ev = telemetry.annotate(telemetry.parse_line(line, target=target))
        assert ev["attack"] is not None, f"attack not classified: {line}"


def test_end_to_end_run_writes_parseable_log(tmp_path):
    """main() must produce a log the telemetry parser reads back cleanly."""
    from labctl import telemetry
    from tools import lab_traffic_simulator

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
