"""Read-only SIEM-style dashboard for a labctl home lab.

Surfaces two things over HTTP:

* Lab status — which catalog targets exist and which are currently running
  (via the existing docker_backend, with a graceful offline fallback).
* Traffic — the HTTP access traffic hitting those targets, parsed and
  classified by labctl.telemetry, shown live and in aggregate.

It contains no control logic: it cannot start, stop, or reconfigure a
target. Monitoring must not double as a control plane.
"""

__version__ = "0.1.0"
