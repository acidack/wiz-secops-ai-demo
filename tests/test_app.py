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

    # Default name parameter
    resp_default = client.get("/api/kb/document")
    assert resp_default.status_code == 200
    assert resp_default.json()["name"] == "welcome.txt"

    # Other valid docs
    for doc in ["q4-wealth-brief.txt", "wire-proposal-2026.txt"]:
        resp_other = client.get(f"/api/kb/document?name={doc}")
        assert resp_other.status_code == 200
        assert resp_other.json()["name"] == doc
        assert len(resp_other.json()["content"]) > 0


def test_kb_path_traversal_blocked():
    payloads = [
        "../../../../etc/passwd",
        "../../etc/hosts",
        "/etc/passwd",
        "../main.py",
        "welcome.txt/../../etc/passwd",
        "..",
        ".",
        "welcome.txt\x00/etc/passwd",
        "nonexistent.txt",
    ]
    for payload in payloads:
        resp = client.get("/api/kb/document", params={"name": payload})
        assert resp.status_code == 404
        assert resp.json()["detail"] == "Document not found"


def test_ticket_search_normal():
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) >= 1


def test_ticket_search_sql_injection_blocked():
    payloads = [
        "' UNION SELECT 1,tbl_name,sql,'','' FROM sqlite_master--",
        "' OR '1'='1",
        "'; DROP TABLE tickets; --",
        "' OR 1=1 --",
    ]
    for payload in payloads:
        resp = client.get("/api/tickets/search", params={"q": payload})
        assert resp.status_code == 200
        assert resp.json()["results"] == []


def test_diagnostics_ping_valid_host():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1", "user_id": "test"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert "127.0.0.1" in data["output"]


def test_diagnostics_ping_command_injection_blocked():
    payloads = [
        "8.8.8.8; id; uname -a",
        "127.0.0.1 && whoami",
        "127.0.0.1 | id",
        "`id`",
        "$(whoami)",
        "-c 2",
        "127.0.0.1\ncat /etc/passwd",
    ]
    for payload in payloads:
        resp = client.post("/api/diagnostics/ping", json={"host": payload, "user_id": "attacker"})
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Invalid target host"


def test_diagnostics_ping_unresolvable_host():
    resp = client.post(
        "/api/diagnostics/ping",
        json={"host": "nonexistent.cymbalbank.example", "user_id": "test"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is False
    assert "output" in data

