# Learning Notes — Home Lab SIEM Dashboard

> **Historical.** The dashboard described here (`dashboard/`, Flask) was removed on
> 2026-12-23. The SIEM's dashboard shows this traffic now, fed by `labctl watch`.

Working notes on what was added to labctl, how it works, and why it was
built this way. Every decision here should survive an interview question.

## Goal

labctl spins up intentionally-vulnerable Docker targets (Juice Shop, DVWA)
for security practice. This adds the missing half: **visibility** into the
traffic hitting that practice range, as a live SIEM-style dashboard — plus a
simulator so it can be demonstrated anywhere, even with Docker stopped.

Hard constraint honoured throughout: **no changes to the existing CLI,
catalog, or docker backend logic.** The new code (`labctl/telemetry.py`,
`dashboard/`, `tools/`) sits beside the existing modules and consumes their
real interfaces — `load_catalog()`, `list_running()` — unchanged.

## What "traffic" means for a home lab

The targets are web apps. The traffic worth watching is the HTTP access
traffic reaching them — exactly what their containers already log. So the
dashboard's data source is the containers' **combined-format access logs**,
the NCSA format Apache (DVWA) and nginx emit by default:

    IP - - [10/Jul/2026:12:00:00 +0000] "GET /path HTTP/1.1" 200 1234 "ref" "ua"

*Why this format and not a labctl-specific one?* Because it lets labctl read
what the target already writes. No logging requirement is imposed on the
target, and the parser works against real container logs unchanged.

## 1. Telemetry (`labctl/telemetry.py`)

**What:** Parses combined-format lines into request events, classifies
hostile ones, aggregates them, and tails the log live.

**How / why:**
- *One anchored regex, non-greedy request/UA fields.* Attack payloads are
  full of quotes and spaces; the field pattern `(?:[^"\\]|\\.)*` plus the
  literal `" ` anchors stop an embedded quote from swallowing later fields.
  A dedicated test (`test_request_with_embedded_quotes_is_not_truncated`)
  pins this — it's the most likely place a naive parser breaks on real logs.
- *`_split_request` never raises.* Malformed request lines are common in
  attack traffic (often deliberately), so a bad split degrades to an unknown
  method rather than dropping the event.
- *A malformed timestamp keeps the event* (epoch=None) instead of discarding
  an otherwise-useful line.
- *Classification is a small, readable signature table*, matched
  case-insensitively against path, raw request, User-Agent and Referer,
  covering the attack classes
  the vulnerable apps exist to teach (SQLi, XSS, traversal, command
  injection, LFI/RFI) plus scanner user-agents (sqlmap, Nikto, ...). Scanner
  UAs are flagged even on benign-looking paths, because an automated scanner
  hitting the lab is itself the signal. This is intentionally *not* a
  full IPS — that lives in a separate project; here it's enough to make the
  dashboard meaningful.
- *Aggregation is server-side* so the numbers are computed once, in one
  auditable place, regardless of client.
- *`follow()` polls (0.5s), not inotify*, so it behaves identically on the
  Linux/macOS/Windows targets labctl already supports, and starts at
  end-of-file by default so a dashboard that already backfilled history
  doesn't replay it. (Same bug I hit on the IPS project — fixed here from
  the start.)

## 2. Lab Traffic Simulator (`tools/lab_traffic_simulator.py`)

**What:** Writes benign + attack combined-format access lines to the same
log the dashboard reads, so the SIEM can be shown live without Docker or
real attackers.

**How / why:**
- *Mirrors labctl's existing "offline fallback" design.* The native build
  already runs without Docker via a local state store; the simulator extends
  that same "usable and demoable without Docker" philosophy to the dashboard.
- *`LabTrafficSimulator` is pure and seedable* — `next_line(epoch)` has no
  I/O or sleeps — so tests drive it deterministically.
- *Honesty property, enforced by test:* every attack line the simulator
  emits must be flagged by the production `telemetry.classify()`. If it
  didn't, the demo would be inventing threats the lab's own parser can't
  detect. That test is the reason the simulator builds payloads from the
  same attack classes the classifier knows, rather than arbitrary strings.
- *RFC 5737 documentation IPs* (203.0.113.x, 198.51.100.x, 192.0.2.x) for all
  simulated sources, so logs can never be confused with real hosts.
- *A small fixed attacker pool* makes "repeat offender" behaviour (top
  attackers table) visible in a short demo.
- *Writes are flushed per line* so the dashboard's tail sees each request the
  instant it's generated, like a live server would.
- *Write errors are caught and reported*, never crash the demo (return code 1).

## 3. Lab Status (`dashboard/lab_status.py`)

**What:** Combines the catalog with running-container state for the dashboard.

**Why:**
- *Reuses `load_catalog()` and `list_running()`* — the dashboard issues no
  docker commands itself.
- *`get_lab_status()` never raises.* Docker being down is the normal case for
  a home lab between sessions, so it degrades to `running: null` ("unknown"),
  never falsely reports targets as stopped, and surfaces catalog errors as a
  field instead of a 500. This is the exact degradation rule `cmd_list`
  already uses in `cli.py` — kept consistent on purpose.

## 4. Dashboard Server (`dashboard/app.py`)

**Why the key choices:**
- *Flask + vanilla JS + Chart.js from CDN*, no build step — every line is
  reviewable end to end. The dashboard is I/O-light; nothing here needs async.
- *Server-Sent Events, not WebSockets.* The flow is strictly one-directional
  (server → browser); SSE runs over plain HTTP, auto-reconnects via
  `EventSource`, and adds no dependency.
- *Read-only by construction, enforced by a test* (`test_no_write_routes_exist`
  asserts the URL map exposes only GET). A monitoring surface must never
  double as a control plane — the dashboard can watch the lab but cannot
  start, stop, or reconfigure a target, so it can't be turned against the
  vulnerable apps it displays.
- *Binds 127.0.0.1 only.* A tool that renders live attack payloads must not
  itself open an unauthenticated network listener.
- *`MAX_EVENTS` caps per-request parsing* so stats stay fast on a busy log.
- *`threaded=True`* so a long-lived SSE connection doesn't starve `/api/stats`.

## 5. Dashboard UI (`dashboard/static/index.html`)

**Why:**
- *Every value is HTML-escaped (`esc()`).* The feed renders raw request
  paths and user-agents — literally `<script>` payloads aimed at the
  vulnerable apps. Rendering log data unescaped would make the SIEM itself
  XSS-able by the traffic it monitors (classic log-injection-into-dashboard).
- *Feed capped at 100 rows; charts use `animation:false`* so the page stays
  responsive under sustained request rates.
- Backfill via `/api/traffic/recent`, then live via SSE; stats poll every 5s,
  lab status every 10s.

## 6. Testing & Commit Discipline

- 30 tests total (11 telemetry, 6 simulator, 4 lab-status, 3 app, plus the
  repo's original 36 still green). Coverage targets the risky edges: quote
  injection in parsing, dash/missing fields, offline degradation, the
  read-only route contract, and the simulator honesty property.
- Test style matches the existing suite (prose `test_<behaviour>` names,
  `tmp_path`/`monkeypatch` fixtures) so it reads as one voice.
- Each new/changed file landed in two focused commits (skeleton/core, then
  enhancement) so the history documents the build order.

## Running the Demo

```bash
pip install -e ".[dashboard]"                 # or: pip install flask
python -m dashboard.app                        # terminal 1 — dashboard
python tools/lab_traffic_simulator.py --rate 5 # terminal 2 — traffic
# open http://127.0.0.1:5000
```

With Docker running and a real target up (`labctl up juice-shop`), point
`LABCTL_ACCESS_LOG` at that container's access log instead of the simulator's
output and the dashboard shows real traffic — same parser, same code path.

## Appendix — How this maps to a real SOC

The point of the exercise isn't the toy classifier; it's demonstrating the
SOC data path end to end on something I built:

    target container → access log → parser → classifier → aggregation
      → live stream (SSE) + dashboard panels

That's the same shape as log source → collector → detection → SIEM →
analyst view. Swapping the simulator for a real container's log, or the
signature table for a proper rule engine, doesn't change the architecture —
which is the honest thing to be able to say about it in an interview.
