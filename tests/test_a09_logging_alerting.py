"""A09 Security Logging & Alerting Failures."""

import json

from tests.conftest import register_and_login


def events(caplog):
    return [json.loads(r.getMessage()) for r in caplog.records if r.name == "secureapi.audit"]


def test_security_events_are_logged_as_json_with_request_id(client, caplog):
    with caplog.at_level("INFO", logger="secureapi.audit"):
        client.post("/auth/login", json={"email": "nobody@example.com", "password": "wrong password!"})
    e = events(caplog)[-1]
    assert e["event"] == "login_failed" and e["request_id"] and e["ip"]


def test_secrets_never_reach_the_log(client, caplog):
    with caplog.at_level("INFO", logger="secureapi.audit"):
        client.app.state.audit.event("test", password="hunter2", authorization="Bearer abc", note="ok")
        client.post("/auth/login", json={"email": "nobody@example.com", "password": "my real password"})
    assert "hunter2" not in caplog.text and "Bearer abc" not in caplog.text and "my real password" not in caplog.text
    assert events(caplog)[0]["note"] == "ok"


def test_alert_fires_once_on_many_failures_from_one_ip(client, caplog):
    with caplog.at_level("INFO", logger="secureapi.audit"):
        for i in range(12):  # different accounts, so the per-account throttle does not hide the pattern
            client.post("/auth/login", json={"email": f"user{i}@example.com", "password": "wrong password!"})
    alerts = client.app.state.audit.alerts
    assert len(alerts) == 1 and alerts[0]["rule"] == "login_failures_by_ip"
    admin = register_and_login(client, "secops@example.com", role="admin")
    assert client.get("/admin/alerts", headers=admin).json()[0]["count"] == 10
