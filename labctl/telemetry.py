"""Parse and classify HTTP access-log traffic hitting lab targets.

labctl spins up intentionally-vulnerable web apps (Juice Shop, DVWA, ...).
This module turns the access logs those containers emit into structured
request events so the dashboard can show what traffic — benign and
malicious — is actually reaching the practice range.

Input format: the NCSA "combined" log format that Apache (DVWA) and nginx
emit and that most web front-ends can be configured to produce:

    IP - - [10/Jul/2026:12:00:00 +0000] "GET /path HTTP/1.1" 200 1234 "ref" "ua"

Choosing the combined format (rather than a labctl-specific format) means
the parser works against real container logs unchanged — labctl reads what
the target already writes, and adds no logging requirement to the target.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import datetime
from urllib.parse import unquote_plus as _unquote_plus

from labctl import siem

# One regex for the whole combined line. Non-greedy request/UA fields so an
# embedded quote (attack payloads love quotes) can't swallow later fields;
# the surrounding literal `" ` / ` "` anchors keep each field bounded.
_COMBINED_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<request>(?:[^"\\]|\\.)*)" '
    r'(?P<status>\d{3}|-) (?P<size>\d+|-)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?\s*$'
)

_TS_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def parse_line(line: str, target: str | None = None) -> dict | None:
    """Parse one combined-format access-log line into a dict, or None.

    Args:
        line: the raw log line.
        target: optional labctl target name this log belongs to, so the
            dashboard can attribute traffic per target.
    """
    m = _COMBINED_RE.match(line.strip())
    if not m:
        return None

    ts_str = m.group("ts")
    try:
        epoch = datetime.strptime(ts_str, _TS_FORMAT).timestamp()
    except ValueError:
        # A malformed timestamp shouldn't discard an otherwise-useful line.
        # The event keeps its raw `timestamp` string and is flagged by
        # `epoch` being None.
        epoch = None

    request = m.group("request")
    method, path, protocol = _split_request(request)

    status = m.group("status")
    size = m.group("size")

    return {
        "target": target,
        "src_ip": m.group("ip"),
        "timestamp": ts_str,
        "epoch": epoch,
        "method": method,
        "path": path,
        "protocol": protocol,
        "status": int(status) if status.isdigit() else None,
        "size": int(size) if size.isdigit() else 0,
        "referer": m.group("referer") or "",
        "user_agent": m.group("ua") or "",
        "raw_request": request,
    }


def _split_request(request: str) -> tuple[str, str, str]:
    """Split a request line 'METHOD path HTTP/x.y' defensively.

    Malformed request lines are common in attack traffic (that's often the
    point), so anything that doesn't split cleanly is returned as an unknown
    method with the whole string as the path rather than raising.
    """
    parts = request.split(" ")
    if len(parts) >= 3:
        return parts[0], " ".join(parts[1:-1]), parts[-1]
    if len(parts) == 2:
        return parts[0], parts[1], ""
    return "-", request, ""


def read_events(path: str, target: str | None = None, limit: int | None = None) -> list[dict]:
    """Parse a whole access-log file, skipping malformed lines.

    limit keeps only the last N parsed events, bounding memory on busy logs.
    """
    # A bounded deque, so `limit` bounds memory as the docstring says; the
    # list-then-slice it replaced parsed the whole file into memory first.
    from collections import deque
    events: deque[dict] = deque(maxlen=limit) if limit is not None else deque()
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                parsed = parse_line(line, target=target)
                if parsed:
                    events.append(parsed)
    except FileNotFoundError:
        return []
    return list(events)


# Signature table. Generated from the soc-platform Sigma rule set -- see
# labctl/generated_signatures.py. Hand-editing this table is
# no longer the right move: edit the Sigma rule and recompile, so the IPS gets
# the same change from the same source.
#
# The literal fallback keeps the classifier working, with the original
# hand-written signatures, if the generated module is ever missing.
try:
    from labctl.generated_signatures import ATTACK_CLASSES as _ATTACK_CLASSES
    from labctl.generated_signatures import SCANNER_UAS as _GENERATED_UAS
    from labctl.generated_signatures import SIGNATURES as _GENERATED_SIGNATURES
    _SIGNATURES = [(label, patterns) for label, patterns in _GENERATED_SIGNATURES]
    try:
        # Regex-shaped rules (remote file inclusion, AWS keys). A module
        # generated before they existed has no such table.
        from labctl.generated_signatures import REGEX_SIGNATURES as _GENERATED_REGEX
    except ImportError:
        _GENERATED_REGEX = []
    _REGEX_SIGNATURES = [(label, tuple(re.compile(p) for p in patterns))
                         for label, patterns in _GENERATED_REGEX]
    _SCANNER_UAS = tuple(_GENERATED_UAS)
    ATTACK_CLASSES = dict(_ATTACK_CLASSES)
    SIGNATURES_SOURCE = "generated"
except ImportError:  # pragma: no cover
    _SIGNATURES = [
        ("SQL Injection", ("' or '1'='1", "union select", " or 1=1", "'--",
                           "waitfor delay", "; drop table")),
        ("Cross-Site Scripting", ("<script", "javascript:", "onerror=", "onload=", "<svg")),
        ("Path Traversal", ("../", "..\\", "/etc/passwd", "/etc/shadow",
                            "\\windows\\system32")),
        ("Command Injection", (";id", "|id", "$(", "&&whoami", ";cat ")),
        ("Local/Remote File Include", ("php://", "file://", "=http://", "=https://")),
    ]
    _REGEX_SIGNATURES = []
    _SCANNER_UAS = ("sqlmap", "nikto", "nmap", "nuclei", "dirbuster",
                    "gobuster", "wpscan", "masscan", "hydra")
    ATTACK_CLASSES = {}
    SIGNATURES_SOURCE = "builtin"


def _normalize(text: str) -> str:
    """Return the searchable form of a request string.

    Percent-decodes **once**, then keeps both the raw and decoded forms so a
    pattern matches whether or not the client encoded it. This closes the gap
    found in Week 2: sqlmap sends `1%27%20OR%20%271%27=%271`, which never hit
    the SQLi table because matching ran against the raw path.

    Decoding once rather than recursively is deliberate. Recursive decoding
    invents attacks that were never sent -- `%2525` collapses to `%`, and the
    matcher ends up inspecting a string the client never transmitted.
    """
    if not text:
        return ""
    try:
        decoded = _unquote_plus(text)
    except Exception:  # noqa: BLE001 - malformed encoding must not kill matching
        return text
    return text if decoded == text else f"{text}\n{decoded}"


def classify(event: dict) -> str | None:
    """Return an attack-class label for a request event, or None if benign.

    Scanner user-agents are reported even when the path looks benign, because
    an automated scanner hitting the lab is itself the signal worth surfacing.
    """
    searchable = _normalize(
        f"{event.get('path', '')} {event.get('raw_request', '')}"
    )
    # An attack can sit in a header as well. The SIEM searches these two, but
    # its Python collector takes no label from `labctl watch` to mean harmless.
    # The price: what a browser loads after an attack (stylesheets, images)
    # names the attacked page as its referer, and counts as an attack too.
    headers = _normalize(f"{event.get('user_agent', '')}\n{event.get('referer', '')}")
    haystack = f"{searchable}\n{headers}".casefold()
    for label, needles in _SIGNATURES:
        if any(n in haystack for n in needles):
            return label
    # Case-sensitive, as Sigma's `re` is: an AWS key ID is upper case.
    for label, patterns in _REGEX_SIGNATURES:
        if any(p.search(searchable) for p in patterns):
            return label

    ua = event.get("user_agent", "").casefold()
    if any(tool in ua for tool in _SCANNER_UAS):
        return "Automated Scanner"
    return None


def annotate(event: dict) -> dict:
    """Attach an 'attack' classification field to an event in place."""
    event["attack"] = classify(event)
    return event


def follow(path: str, target: str | None = None, poll_interval: float = 0.5,
           from_start: bool = False, emit: bool = False) -> Iterator[dict]:
    """Yield parsed+annotated events as they're appended (like `tail -f`).

    Polls rather than using inotify so behaviour matches everywhere labctl
    already runs (Linux/macOS/Windows). Starts at end-of-file by default so a
    dashboard that has already backfilled history doesn't replay it; handles
    the file not existing yet and truncation/rotation (size shrinks -> rewind).

    `emit=True` also pushes each event to the SIEM. Off by default: the
    comment here used to call follow() "the one place a line is seen exactly
    once", but every open dashboard tab runs its own follow(), so each tab
    re-emitted every request. `labctl watch` is the one caller that emits.
    Each event then carries `siem_sent`, whether the SIEM took it.

    Only whole lines are consumed. A line caught mid-write used to be parsed
    as a fragment (and dropped) with the offset moved past it.
    """
    import os
    import time

    position: int | None = None
    refused = 0
    while True:
        try:
            size = os.path.getsize(path)
            if position is None:
                with open(path, "rb"):
                    pass  # say now if it cannot be read, not when it grows
                position = 0 if from_start else size
            if size < position:  # rotated or truncated
                position = 0
            chunk = b""
            if size > position:
                with open(path, "rb") as f:
                    f.seek(position)
                    chunk = f.read(size - position)
        except FileNotFoundError:
            position = 0  # whatever appears here next is new from its start
            time.sleep(poll_interval)
            continue
        except OSError:
            # Windows refuses a file that is being rotated, for a moment. One
            # that stays unreadable is the caller's problem to hear about.
            refused += 1
            if refused >= 5:
                raise
            time.sleep(poll_interval)
            continue
        refused = 0

        if chunk:
            consumed = chunk.rfind(b"\n") + 1
            position += consumed
            for raw in chunk[:consumed].splitlines():
                parsed = parse_line(raw.decode("utf-8", errors="replace"),
                                    target=target)
                if parsed:
                    event = annotate(parsed)
                    if emit:
                        event["siem_sent"] = siem.emit_request(event, target=target)
                    yield event
        time.sleep(poll_interval)


def aggregate(events: list[dict], timeline_bucket_seconds: int = 60) -> dict:
    """Reduce request events to the aggregates the dashboard renders.

    Done server-side so the numbers are computed once, in one auditable place,
    regardless of client.
    """
    from datetime import datetime as _dt

    by_status_class: dict[str, int] = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "other": 0}
    by_attack: dict[str, int] = {}
    by_target: dict[str, int] = {}
    source_counts: dict[str, int] = {}
    path_counts: dict[str, int] = {}
    attacker_ips: dict[str, int] = {}
    timeline: dict[str, dict[str, int]] = {}
    total_bytes = 0
    attack_total = 0

    for ev in events:
        status = ev.get("status")
        bucket_name = f"{status // 100}xx" if isinstance(status, int) and 100 <= status < 600 else "other"
        by_status_class[bucket_name] = by_status_class.get(bucket_name, 0) + 1

        total_bytes += ev.get("size", 0) or 0

        if ev.get("target"):
            by_target[ev["target"]] = by_target.get(ev["target"], 0) + 1

        if ev.get("src_ip"):
            source_counts[ev["src_ip"]] = source_counts.get(ev["src_ip"], 0) + 1

        if ev.get("path"):
            key = ev["path"].split("?", 1)[0][:80]
            path_counts[key] = path_counts.get(key, 0) + 1

        attack = ev.get("attack") if "attack" in ev else classify(ev)
        if attack:
            attack_total += 1
            by_attack[attack] = by_attack.get(attack, 0) + 1
            if ev.get("src_ip"):
                attacker_ips[ev["src_ip"]] = attacker_ips.get(ev["src_ip"], 0) + 1

        epoch = ev.get("epoch")
        if epoch:
            bucket_epoch = int(epoch // timeline_bucket_seconds) * timeline_bucket_seconds
            bucket_key = _dt.fromtimestamp(bucket_epoch).strftime("%H:%M")
            b = timeline.setdefault(bucket_key, {"total": 0, "attacks": 0})
            b["total"] += 1
            if attack:
                b["attacks"] += 1

    top_sources = sorted(source_counts.items(), key=lambda kv: kv[1], reverse=True)[:10]
    top_paths = sorted(path_counts.items(), key=lambda kv: kv[1], reverse=True)[:10]
    top_attackers = sorted(attacker_ips.items(), key=lambda kv: kv[1], reverse=True)[:10]

    return {
        "total_requests": len(events),
        "attack_requests": attack_total,
        "total_bytes": total_bytes,
        "by_status_class": by_status_class,
        "by_attack": by_attack,
        "by_target": by_target,
        "top_sources": [{"ip": ip, "requests": n} for ip, n in top_sources],
        "top_paths": [{"path": p, "requests": n} for p, n in top_paths],
        "top_attackers": [{"ip": ip, "attacks": n} for ip, n in top_attackers],
        "timeline": [{"time": k, **v} for k, v in sorted(timeline.items())],
    }
