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


def test_kb_default_doc():
    resp = client.get("/api/kb/document")
    assert resp.status_code == 200
    assert resp.json()["name"] == "welcome.txt"
    assert "Model Armor" in resp.json()["content"]


def test_kb_doc_not_found():
    resp = client.get("/api/kb/document?name=nonexistent.txt")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_kb_doc_path_traversal():
    payloads = [
        "../../../../etc/passwd",
        "../../etc/hosts",
        "/etc/passwd",
        "../welcome.txt",
        "..\\..\\etc\\passwd",
        "etc/passwd",
        "",
        ".",
    ]
    for payload in payloads:
        resp = client.get(f"/api/kb/document?name={payload}")
        assert resp.status_code == 400
        assert "root:" not in resp.text


def test_ticket_search_normal():
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) >= 1


def test_ticket_search_sql_injection():
    payloads = [
        "' OR '1'='1",
        "' UNION SELECT 1,tbl_name,sql,'','' FROM sqlite_master--",
        "'; DROP TABLE tickets; --",
    ]
    for payload in payloads:
        resp = client.get("/api/tickets/search", params={"q": payload})
        assert resp.status_code == 200
        assert len(resp.json()["results"]) == 0


def test_diagnostics_ping_valid():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert "127.0.0.1" in data["output"]


def test_diagnostics_ping_command_injection():
    resp = client.post(
        "/api/diagnostics/ping",
        json={"host": "8.8.8.8; id; uname -a", "user_id": "attacker"},
    )
    assert resp.status_code == 400


def test_diagnostics_ping_invalid_host():
    for payload in [
        "8.8.8.8 | id",
        "$(id)",
        "`id`",
        "-c 1 127.0.0.1",
        "127.0.0.1\nid",
        "",
    ]:
        resp = client.post("/api/diagnostics/ping", json={"host": payload})
        assert resp.status_code == 400
