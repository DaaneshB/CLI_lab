"""Tests for the dashboard lab-status adapter."""
import dashboard.lab_status as lab_status
from labctl.docker_backend import DockerError


def test_lab_status_reports_targets_when_docker_up(monkeypatch):
    monkeypatch.setattr(lab_status, "list_running", lambda targets: ["juice-shop"])
    s = lab_status.get_lab_status()
    assert s["error"] is None
    assert s["docker_available"] is True
    names = {t["name"]: t for t in s["targets"]}
    assert names["juice-shop"]["running"] is True
    assert names["dvwa"]["running"] is False


def test_lab_status_degrades_when_docker_unavailable(monkeypatch):
    def boom(targets):
        raise DockerError("docker not found")
    monkeypatch.setattr(lab_status, "list_running", boom)
    s = lab_status.get_lab_status()
    assert s["docker_available"] is False
    assert s["running_count"] is None
    # running state is unknown, not falsely reported as stopped
    assert all(t["running"] is None for t in s["targets"])


def test_lab_status_reports_catalog_error(monkeypatch):
    from labctl.catalog import CatalogError
    def boom(*a, **k):
        raise CatalogError("bad catalog")
    monkeypatch.setattr(lab_status, "load_catalog", boom)
    s = lab_status.get_lab_status()
    assert s["error"] == "bad catalog"
    assert s["targets"] == []


def test_access_log_path_honours_env(monkeypatch):
    monkeypatch.setenv("LABCTL_ACCESS_LOG", "/tmp/custom.log")
    assert lab_status.access_log_path() == "/tmp/custom.log"


def test_access_log_path_default_sits_beside_catalog(monkeypatch):
    monkeypatch.delenv("LABCTL_ACCESS_LOG", raising=False)
    from labctl.catalog import DEFAULT_CATALOG_PATH
    path = lab_status.access_log_path()
    assert path.endswith("lab-access.log")
    assert str(DEFAULT_CATALOG_PATH.parent) in path


def test_ports_are_exposed_as_host_container_pairs(monkeypatch):
    monkeypatch.setattr(lab_status, "list_running", lambda targets: [])
    s = lab_status.get_lab_status()
    juice = next(t for t in s["targets"] if t["name"] == "juice-shop")
    assert juice["ports"] and set(juice["ports"][0]) == {"container", "host"}
