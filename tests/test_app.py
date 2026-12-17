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


def test_kb_path_traversal_blocked():
    payloads = [
        "../../../../etc/passwd",
        "../../etc/hosts",
        "/etc/passwd",
        "../../app/main.py",
        "nonexistent.txt",
        "",
        ".",
        "..",
        "%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    ]
    for payload in payloads:
        resp = client.get("/api/kb/document", params={"name": payload})
        assert resp.status_code == 404, f"Payload {payload} should have been rejected with 404"

    # Also verify direct call with embedded null byte raises 404
    import pytest
    from fastapi import HTTPException
    from app.main import read_kb_document

    with pytest.raises(HTTPException) as excinfo:
        read_kb_document("welcome.txt\x00/etc/passwd")
    assert excinfo.value.status_code == 404


def test_ticket_search_normal():
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) >= 1


def test_ticket_search_sql_injection_blocked():
    sqli_payloads = [
        "' OR '1'='1",
        "' UNION SELECT 1,tbl_name,sql,'','' FROM sqlite_master--",
        "'; DROP TABLE tickets; --",
        "1' OR 1=1 --",
    ]
    for payload in sqli_payloads:
        resp = client.get("/api/tickets/search", params={"q": payload})
        assert resp.status_code == 200
        assert len(resp.json()["results"]) == 0

    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) >= 1


def test_diagnostics_ping_valid():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "127.0.0.1"
    assert "ping statistics" in data["output"]


def test_diagnostics_ping_unknown_host():
    resp = client.post("/api/diagnostics/ping", json={"host": "nonexistent.example.test"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is False
    assert data["host"] == "nonexistent.example.test"


def test_diagnostics_ping_command_injection_blocked():
    payloads = [
        "8.8.8.8; id; uname -a",
        "8.8.8.8 && id",
        "8.8.8.8 | cat /etc/passwd",
        "$(id)",
        "`id`",
        "-c 1",
        "--help",
        "127.0.0.1\nwhoami",
    ]
    for payload in payloads:
        resp = client.post("/api/diagnostics/ping", json={"host": payload})
        assert resp.status_code == 400, f"Payload {payload} should have been rejected with 400"

