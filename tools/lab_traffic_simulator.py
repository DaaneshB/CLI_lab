"""Generate realistic access-log traffic for the labctl targets.

Writes the access log `labctl watch` follows: ordinary browsing plus attacks,
in the combined format, so the SIEM can be shown live with no Docker and no
attacker. Source addresses are from the RFC 5737 documentation ranges.
"""
from __future__ import annotations

import argparse
import os
import random
import sys
import time

# Allow `python tools/lab_traffic_simulator.py` from the repo root.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from labctl.telemetry import default_log_path  # noqa: E402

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

ATTACKER_POOL = ["203.0.113.7", "198.51.100.23", "192.0.2.99"]
STATUS_BENIGN = [200, 200, 200, 302, 304, 404]
STATUS_ATTACK = [200, 403, 404, 500]


def random_ip(rng: random.Random) -> str:
    block = rng.choice(["203.0.113", "198.51.100", "192.0.2"])
    return f"{block}.{rng.randint(1, 254)}"


def _apache_timestamp(epoch: float) -> str:
    return time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime(epoch))


class LabTrafficSimulator:
    """Produces combined-format access-log lines. Pure and seedable for tests."""

    def __init__(self, attack_ratio: float = 0.3, seed: int | None = None) -> None:
        if not 0.0 <= attack_ratio <= 1.0:
            raise ValueError("attack_ratio must be between 0 and 1")
        self.attack_ratio = attack_ratio
        self.rng = random.Random(seed)

    def next_line(self, epoch: float) -> tuple[str, bool]:
        """Return (log_line, is_attack) for one simulated request."""
        rng = self.rng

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

        size = rng.choice([0, 90, 512, 1024, 4096]) if status != 304 else 0
        line = (f'{src_ip} - - [{_apache_timestamp(epoch)}] '
                f'"{request} HTTP/1.1" {status} {size} "-" "{ua}"')
        return line, is_attack


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rate", type=float, default=4.0, help="requests per second (default 4)")
    parser.add_argument("--duration", type=float, default=0, help="seconds to run; 0 = until Ctrl+C")
    parser.add_argument("--attack-ratio", type=float, default=0.3, help="fraction of attack requests")
    parser.add_argument("--seed", type=int, default=None, help="RNG seed for reproducible runs")
    parser.add_argument("--log-file", default=None, help="access log path (default: LABCTL_ACCESS_LOG or bundled)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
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
                line, is_attack = sim.next_line(time.time())
                # Line-buffered append + flush so `labctl watch` sees each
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
