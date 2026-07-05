"""Flask app serving the labctl SIEM dashboard.

Run from the repo root:

    python -m dashboard.app            # http://127.0.0.1:5000

Read-only by design: every route is a GET that observes lab state or
traffic. There is deliberately no endpoint that can start, stop, or
reconfigure a target — the dashboard can watch the lab but not drive it, so
it can never become an attack surface against the very targets it monitors.

Binds to 127.0.0.1 only: a tool that displays live attack payloads should
not itself open an unauthenticated listener to the network.
"""
from __future__ import annotations

import os
import sys

from flask import Flask, Response, jsonify, send_from_directory

# Allow `python dashboard/app.py` as well as `python -m dashboard.app`.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dashboard import lab_status
from labctl import telemetry

# Bound work per stats request so response time stays flat on a busy log.
MAX_EVENTS = int(os.environ.get("LABCTL_DASHBOARD_MAX_EVENTS", "5000"))

app = Flask(__name__, static_folder="static")


def _events(limit=None):
    return [telemetry.annotate(e)
            for e in telemetry.read_events(lab_status.access_log_path(), limit=limit)]


@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.route("/api/lab")
def lab():
    return jsonify(lab_status.get_lab_status())


@app.route("/api/stats")
def stats():
    payload = telemetry.aggregate(_events(limit=MAX_EVENTS))
    payload["access_log"] = lab_status.access_log_path()
    return jsonify(payload)



@app.route("/api/traffic/recent")
def recent():
    """Last 100 requests, used to backfill the feed when the page loads."""
    return jsonify(_events(limit=100))


@app.route("/api/traffic/stream")
def stream():
    """Server-sent events: push each new access-log request as JSON.

    SSE (not WebSockets) because the flow is one-directional server->browser,
    runs over plain HTTP, reconnects automatically via EventSource, and needs
    no extra dependency — keeping the whole demo reviewable end to end.
    """
    import json

    def generate():
        for event in telemetry.follow(lab_status.access_log_path()):
            yield f"data: {json.dumps(event)}\n\n"

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


if __name__ == "__main__":
    app.run(host="127.0.0.1",
            port=int(os.environ.get("LABCTL_DASHBOARD_PORT", "5000")),
            debug=False, threaded=True)
