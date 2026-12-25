"""Reads a web access log: lines into events, events into attack classes.

The format is the NCSA "combined" one that Apache (DVWA) and nginx write:

    IP - - [10/Jul/2026:12:00:00 +0000] "GET /path HTTP/1.1" 200 1234 "ref" "ua"
"""
from __future__ import annotations

import os
import re
import time
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote_plus

from labctl.generated_signatures import REGEX_SIGNATURES, SCANNER_UAS, SIGNATURES

_REGEXES = [(label, [re.compile(p) for p in patterns]) for label, patterns in REGEX_SIGNATURES]

# A quoted field ends at the first quote that is not escaped, so a quote inside
# an attack cannot swallow the fields after it.
_COMBINED_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<request>(?:[^"\\]|\\.)*)" '
    r'(?P<status>\d{3}|-) (?P<size>\d+|-)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?\s*$'
)

_TS_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def default_log_path() -> str:
    """The access log `labctl watch` reads and the traffic simulator writes."""
    return (os.environ.get("LABCTL_ACCESS_LOG")
            or str(Path(__file__).resolve().parent / "data" / "lab-access.log"))


def parse_line(line: str, target: str | None = None) -> dict | None:
    """One log line as an event of `target`'s, or None if it is not one."""
    m = _COMBINED_RE.match(line.strip())
    if not m:
        return None
    try:
        epoch = datetime.strptime(m["ts"], _TS_FORMAT).timestamp()
    except ValueError:
        epoch = None  # the rest of the line is still worth having
    method, path, protocol = _split_request(m["request"])
    return {
        "target": target,
        "src_ip": m["ip"],
        "timestamp": m["ts"],
        "epoch": epoch,
        "method": method,
        "path": path,
        "protocol": protocol,
        "status": int(m["status"]) if m["status"].isdigit() else None,
        "size": int(m["size"]) if m["size"].isdigit() else 0,
        "referer": m["referer"] or "",
        "user_agent": m["ua"] or "",
        "raw_request": m["request"],
    }


def _split_request(request: str) -> tuple[str, str, str]:
    """Split 'METHOD path HTTP/x.y'. Attacks often send a malformed one: that
    becomes an unknown method with the whole string as its path."""
    parts = request.split(" ")
    if len(parts) >= 3:
        return parts[0], " ".join(parts[1:-1]), parts[-1]
    if len(parts) == 2:
        return parts[0], parts[1], ""
    return "-", request, ""


def _normalize(text: str) -> str:
    """The text, and its percent-decoded form if that differs.

    Decoded once, not repeatedly: `%2525` would collapse to `%`, and the
    matcher would inspect a string the client never sent.
    """
    decoded = unquote_plus(text)
    return text if decoded == text else f"{text}\n{decoded}"


def classify(event: dict) -> str | None:
    """The attack class of a request, or None if it looks harmless.

    The signatures are compiled from the SIEM's Sigma rules; to change one,
    edit the rule and recompile.
    """
    searchable = _normalize(f"{event['path']} {event['raw_request']}")
    # An attack can sit in a header as well. The SIEM searches these two, but
    # its Python collector takes no label from `labctl watch` to mean harmless.
    # The price: what a browser loads after an attack (stylesheets, images)
    # names the attacked page as its referer, and counts as an attack too.
    headers = _normalize(f"{event['user_agent']}\n{event['referer']}")
    haystack = f"{searchable}\n{headers}".casefold()
    for label, needles in SIGNATURES:
        if any(n in haystack for n in needles):
            return label
    # Case-sensitive, as Sigma's `re` is: an AWS key ID is upper case.
    for label, patterns in _REGEXES:
        if any(p.search(searchable) for p in patterns):
            return label
    # A scanner is worth reporting even when the path looks harmless.
    agent = event["user_agent"].casefold()
    return "Automated Scanner" if any(tool in agent for tool in SCANNER_UAS) else None


def read_event(line: str, target: str | None = None) -> dict | None:
    """`parse_line`, with the attack class under "attack"."""
    event = parse_line(line, target)
    if event:
        event["attack"] = classify(event)
    return event


def follow(path: str, target: str | None = None, poll_interval: float = 0.5,
           from_start: bool = False) -> Iterator[dict]:
    """Yield events as they are appended to the log, like `tail -f`.

    Polls, so that it behaves the same on every system. Starts at the end of
    the file unless `from_start`; a file that appears later or shrinks is read
    from its first line. A line is taken only once it is whole.
    """
    position: int | None = None
    refused = 0
    while True:
        chunk = b""
        try:
            size = os.path.getsize(path)
            if position is None:
                with open(path, "rb"):
                    pass  # say now if it cannot be read, not when it grows
                position = 0 if from_start else size
            if size < position:  # rotated or truncated
                position = 0
            if size > position:
                with open(path, "rb") as f:
                    f.seek(position)
                    chunk = f.read(size - position)
            refused = 0
        except FileNotFoundError:
            position = 0
        except OSError:
            # Windows refuses a file that is being rotated, for a moment. One
            # that stays unreadable is the caller's problem to hear about.
            refused += 1
            if refused >= 5:
                raise

        whole = chunk[:chunk.rfind(b"\n") + 1]
        if whole:
            position += len(whole)
            for raw in whole.splitlines():
                event = read_event(raw.decode("utf-8", errors="replace"), target)
                if event:
                    yield event
        time.sleep(poll_interval)
