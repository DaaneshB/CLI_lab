"""Generate realistic access-log traffic for the labctl targets.

The labctl SIEM dashboard reads the access logs its vulnerable-app
containers emit. That's great when Docker is running a target and someone is
actually attacking it — but useless for a quick demo, an interview, or a
machine without Docker. This simulator writes combined-format access-log
lines (benign browsing plus attacks against the lab apps) so the dashboard
can be shown live anywhere.

It mirrors labctl's existing "offline fallback" philosophy: no Docker, no
containers, no real network — just the same log format a real target would
produce, run through the same telemetry parser the dashboard uses. Nothing
is faked downstream: a test pins that every attack line this simulator emits
is actually flagged by telemetry.classify().

Source IPs come from RFC 5737 documentation ranges so simulated logs can
never be mistaken for, or collide with, real hosts.
"""
from __future__ import annotations

import os
import random
import sys

# Allow `python tools/lab_traffic_simulator.py` from the repo root.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Benign browsing paths for the two bundled targets.
BENIGN_PATHS = [
    "GET /", "GET /index.html", "GET /rest/products/search?q=apple",
    "GET /assets/public/images/logo.png", "GET /api/Products",
    "GET /login.php", "GET /vulnerabilities/", "GET /favicon.ico",
    "POST /rest/user/login", "GET /dvwa/css/main.css",
]

# Attack requests keyed by class. Each embeds a payload telemetry.classify()
# recognises, on a path/UA a real attacker would use against these apps.
ATTACK_REQUESTS = [
    ("GET /rest/products/search?q=apple')) UNION SELECT username,password FROM Users--", "Mozilla/5.0"),
    ("GET /vulnerabilities/sqli/?id=1' OR '1'='1&Submit=Submit", "Mozilla/5.0"),
    ("GET /search?q=<script>alert(document.cookie)</script>", "Mozilla/5.0"),
    ("GET /page?img=<svg onload=alert(1)>", "Mozilla/5.0"),
    ("GET /../../../../etc/passwd", "curl/8.4.0"),
    ("GET /vulnerabilities/fi/?page=/etc/shadow", "Mozilla/5.0"),
    ("GET /?cmd=;cat /etc/passwd", "Mozilla/5.0"),
    ("GET /vulnerabilities/exec/?ip=127.0.0.1&&whoami", "Mozilla/5.0"),
    ("GET /?page=php://filter/convert.base64-encode/resource=index", "Mozilla/5.0"),
]

# Scanner traffic: ordinary-looking path, tell-tale user-agent.
SCANNER_REQUESTS = [
    ("GET /", "sqlmap/1.7.11#stable"),
    ("GET /admin", "Nikto/2.5.0"),
    ("GET /.git/config", "gobuster/3.6"),
    ("GET /", "Nmap Scripting Engine"),
]

TARGETS = ["juice-shop", "dvwa"]
ATTACKER_POOL = ["203.0.113.7", "198.51.100.23", "192.0.2.99"]
STATUS_BENIGN = [200, 200, 200, 302, 304, 404]
STATUS_ATTACK = [200, 403, 404, 500]

_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def random_ip(rng: random.Random) -> str:
    block = rng.choice(["203.0.113", "198.51.100", "192.0.2"])
    return f"{block}.{rng.randint(1, 254)}"


def _apache_timestamp(epoch: float) -> str:
    """Combined-log-format timestamp, in UTC, labelled +0000.

    `gmtime`, not `localtime`. This used to split the fields with
    `time.localtime()` and then label them `+0000`, with a comment claiming
    that made the format timezone-independent -- which was exactly backwards:
    it was the one thing that made the output depend on the writer's
    timezone, and be wrong anywhere but UTC.

    Every line claimed a UTC time that was really local, so on a machine at
    UTC-8 each event landed in the store eight hours in the past, and
    `soc-ingest health` reported a sensor that was receiving traffic as
    "stale". Nothing errored; the timestamps were simply wrong. Found by
    running the whole stack and noticing a live sensor described as silent
    for eight hours.
    """
    import time
    ut = time.gmtime(epoch)
    return (f"{ut.tm_mday:02d}/{_MONTHS[ut.tm_mon - 1]}/{ut.tm_year}:"
            f"{ut.tm_hour:02d}:{ut.tm_min:02d}:{ut.tm_sec:02d} +0000")


class LabTrafficSimulator:
    """Produces combined-format access-log lines. Pure and seedable for tests."""

    def __init__(self, attack_ratio: float = 0.3, seed: int | None = None) -> None:
        if not 0.0 <= attack_ratio <= 1.0:
            raise ValueError("attack_ratio must be between 0 and 1")
        self.attack_ratio = attack_ratio
        self.rng = random.Random(seed)

    def next_line(self, epoch: float) -> tuple[str, str, bool]:
        """Return (log_line, target, is_attack) for one simulated request."""
        rng = self.rng
        target = rng.choice(TARGETS)

        if rng.random() < self.attack_ratio:
            if rng.random() < 0.25:
                request, ua = rng.choice(SCANNER_REQUESTS)
            else:
                request, ua = rng.choice(ATTACK_REQUESTS)
            src_ip = rng.choice(ATTACKER_POOL) if rng.random() < 0.7 else random_ip(rng)
            status = rng.choice(STATUS_ATTACK)
            is_attack = True
        else:
            request = rng.choice(BENIGN_PATHS)
            ua = "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/128.0"
            src_ip = random_ip(rng)
            status = rng.choice(STATUS_BENIGN)
            is_attack = False

        if " " in request and not request.endswith("HTTP/1.1"):
            request = f"{request} HTTP/1.1"
        size = rng.choice([0, 90, 512, 1024, 4096]) if status != 304 else 0
        line = (f'{src_ip} - - [{_apache_timestamp(epoch)}] '
                f'"{request}" {status} {size} "-" "{ua}"')
        return line, target, is_attack


def default_log_path() -> str:
    """Where the simulator writes and the dashboard reads by default.

    Honours LABCTL_ACCESS_LOG so operators can point both halves at one path.
    Falls back to labctl/data/lab-access.log inside the package, alongside the
    catalog and the offline state file the native build already uses.
    """
    override = os.environ.get("LABCTL_ACCESS_LOG")
    if override:
        return override
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(os.path.dirname(here), "labctl", "data", "lab-access.log")


def parse_args(argv: list[str] | None = None):
    import argparse

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rate", type=float, default=4.0, help="requests per second (default 4)")
    parser.add_argument("--duration", type=float, default=0, help="seconds to run; 0 = until Ctrl+C")
    parser.add_argument("--attack-ratio", type=float, default=0.3, help="fraction of attack requests")
    parser.add_argument("--seed", type=int, default=None, help="RNG seed for reproducible runs")
    parser.add_argument("--log-file", default=None, help="access log path (default: LABCTL_ACCESS_LOG or bundled)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    import time

    args = parse_args(argv)
    log_path = args.log_file or default_log_path()
    os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)

    sim = LabTrafficSimulator(attack_ratio=args.attack_ratio, seed=args.seed)
    interval = 1.0 / args.rate if args.rate > 0 else 0.25
    start = time.time()
    written = attacks = 0

    print(f"lab traffic simulator -> {log_path} "
          f"(rate={args.rate}/s attack_ratio={args.attack_ratio}); Ctrl+C to stop")
    try:
        with open(log_path, "a", encoding="utf-8") as fh:
            while True:
                if args.duration and time.time() - start >= args.duration:
                    break
                line, _target, is_attack = sim.next_line(time.time())
                # Line-buffered append + flush so the dashboard's tail sees each
                # request the instant it's generated, like a live server would.
                fh.write(line + "\n")
                fh.flush()
                written += 1
                attacks += int(is_attack)
                time.sleep(interval)
    except KeyboardInterrupt:
        pass
    except OSError as exc:
        # Never crash the demo on a transient write error; report and stop.
        print(f"error writing access log: {exc}", file=sys.stderr)
        return 1
    finally:
        print(f"\nwrote {written} requests ({attacks} attacks) to {log_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
