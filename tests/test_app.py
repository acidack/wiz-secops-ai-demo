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
    assert "Model Armor" in resp.json()["content"]


def test_kb_nonexistent_doc():
    resp = client.get("/api/kb/document?name=nonexistent_file.txt")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_kb_path_traversal():
    payloads = [
        "../../../../etc/passwd",
        "/etc/passwd",
        "../../etc/hosts",
        "../main.py",
        ".",
        "..",
        "welcome.txt/../../etc/passwd",
    ]
    for payload in payloads:
        resp = client.get(f"/api/kb/document?name={payload}")
        assert resp.status_code == 404
        assert resp.json()["detail"] == "Document not found"


def test_ticket_search_normal():
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) >= 1


def test_ticket_search_sql_injection():
    payloads = [
        "' OR '1'='1",
        "' OR 1=1 --",
        "' UNION SELECT 1,tbl_name,sql,'','' FROM sqlite_master--",
        "'; DROP TABLE tickets; --",
        "\" OR \"1\"=\"1",
        "1' OR '1' = '1",
    ]
    for payload in payloads:
        resp = client.get(f"/api/tickets/search?q={payload}")
        assert resp.status_code == 200
        data = resp.json()
        assert data["query"] == payload
        assert len(data["results"]) == 0


def test_diagnostics_ping_valid():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "127.0.0.1"
    assert "bytes from 127.0.0.1" in data["output"]


def test_diagnostics_ping_command_injection():
    payloads = [
        "8.8.8.8; id; uname -a",
        "127.0.0.1 && whoami",
        "127.0.0.1 | ls",
        "$(cat /etc/passwd)",
        "`id`",
        "127.0.0.1\nid",
        "-c 1 127.0.0.1",
    ]
    for payload in payloads:
        resp = client.post("/api/diagnostics/ping", json={"host": payload})
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Invalid host format"


def test_diagnostics_ping_failed_host():
    resp = client.post("/api/diagnostics/ping", json={"host": "nonexistent.example.invalid"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is False
    assert data["host"] == "nonexistent.example.invalid"

