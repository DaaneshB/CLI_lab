"""Lab status for the dashboard: catalog targets + what's running.

Wraps the existing catalog loader and docker_backend so the dashboard never
issues docker commands itself. The single behavioural rule here is the same
one cmd_list already follows in cli.py: if Docker is unavailable, degrade to
"unknown" rather than erroring — a home lab is frequently used with Docker
stopped, and the dashboard must stay useful (and demoable) either way.
"""
from __future__ import annotations

from labctl.catalog import CatalogError, load_catalog
from labctl.docker_backend import DockerError, list_running


def get_lab_status() -> dict:
    """Return catalog targets annotated with running state.

    Never raises: catalog or docker problems are reported as fields in the
    payload so the dashboard can render a clear message instead of a 500.
    """
    try:
        targets = load_catalog()
    except CatalogError as exc:
        return {"error": str(exc), "docker_available": False, "targets": []}

    docker_available = True
    running: set[str] = set()
    try:
        running = set(list_running(targets))
    except DockerError:
        docker_available = False

    target_list = []
    for name, target in targets.items():
        target_list.append({
            "name": name,
            "image": target.image,
            "description": target.description,
            "ports": [{"container": c, "host": h} for c, h in target.ports.items()],
            "running": (name in running) if docker_available else None,
        })

    return {
        "error": None,
        "docker_available": docker_available,
        "running_count": len(running) if docker_available else None,
        "targets": target_list,
    }


def access_log_path() -> str:
    """Resolve the access log the dashboard tails.

    Both the simulator and the dashboard honour LABCTL_ACCESS_LOG so a single
    setting points them at the same file. The default sits beside the catalog
    (labctl/data/lab-access.log), matching where the native build already
    keeps its offline state file — one predictable place for lab runtime data.
    """
    import os

    override = os.environ.get("LABCTL_ACCESS_LOG")
    if override:
        return override
    from labctl.catalog import DEFAULT_CATALOG_PATH
    return str(DEFAULT_CATALOG_PATH.parent / "lab-access.log")
