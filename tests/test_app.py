"""Basic smoke tests for Cymbal Bank AI Security Demo."""
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_healthz():
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_index_loads():
    resp = client.get("/")
    assert resp.status_code == 200
    assert "Cymbal Bank AI Security Demo" in resp.text


def test_kb_normal_doc():
    resp = client.get("/api/kb/document?name=welcome.txt")
    assert resp.status_code == 200
    assert "Model Armor" in resp.json()["content"]


def test_kb_path_traversal_relative():
    resp = client.get("/api/kb/document?name=../../../../etc/passwd")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_kb_path_traversal_absolute():
    resp = client.get("/api/kb/document?name=/etc/passwd")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_kb_nonexistent_doc():
    resp = client.get("/api/kb/document?name=nonexistent.txt")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_ticket_search_normal():
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) >= 1


def test_ticket_search_sql_injection():
    resp = client.get("/api/tickets/search?q=%27%20OR%20%271%27=%271")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) == 0


def test_diagnostics_ping_valid():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "127.0.0.1"
    assert "127.0.0.1" in data["output"]


def test_diagnostics_ping_command_injection():
    resp = client.post(
        "/api/diagnostics/ping",
        json={"host": "8.8.8.8; id; uname -a", "user_id": "attacker"},
    )
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Invalid host format"


def test_diagnostics_ping_invalid_flag():
    resp = client.post("/api/diagnostics/ping", json={"host": "-c 1"})
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Invalid host format"

