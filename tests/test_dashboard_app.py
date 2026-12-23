"""Smoke tests for the dashboard HTTP routes (read-only contract)."""
import dashboard.app as app_module


def _client(tmp_path, monkeypatch):
    log = tmp_path / "access.log"
    log.write_text(
        '203.0.113.5 - - [03/Jul/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "UA"\n'
        '198.51.100.9 - - [03/Jul/2026:12:00:01 +0000] "GET /?q=<script>alert(1)</script> HTTP/1.1" 200 5 "-" "UA"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(app_module.lab_status, "access_log_path", lambda: str(log))
    app_module.app.config.update(TESTING=True)
    return app_module.app.test_client()


def test_stats_route_returns_aggregates(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    resp = client.get("/api/stats")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["total_requests"] == 2
    assert data["attack_requests"] == 1


def test_recent_route_annotates_events(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    data = client.get("/api/traffic/recent").get_json()
    assert len(data) == 2
    assert any(ev["attack"] for ev in data)


def test_no_write_routes_exist():
    # The dashboard must never expose a way to change lab state.
    methods = set()
    for rule in app_module.app.url_map.iter_rules():
        methods |= (rule.methods or set()) - {"HEAD", "OPTIONS"}
    assert methods <= {"GET"}, f"unexpected write methods: {methods - {'GET'}}"


def test_lab_route_returns_status_payload(tmp_path, monkeypatch):
    monkeypatch.setattr("dashboard.lab_status.list_running", lambda targets: [])
    client = _client(tmp_path, monkeypatch)
    data = client.get("/api/lab").get_json()
    assert "targets" in data and "docker_available" in data


def test_index_route_serves_dashboard_page(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"HOME LAB SIEM" in resp.data
