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


def test_kb_document_default():
    resp = client.get("/api/kb/document")
    assert resp.status_code == 200
    assert "Model Armor" in resp.json()["content"]


def test_kb_document_not_found():
    resp = client.get("/api/kb/document?name=nonexistent.txt")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_kb_document_path_traversal_blocked():
    payloads = [
        "../../../../etc/passwd",
        "../../etc/hosts",
        "/etc/passwd",
        "../welcome.txt",
        "..",
        ".",
        "",
        "welcome.txt%00evil",
        "..\\..\\etc\\passwd",
        "../kb_docs/welcome.txt",
    ]
    for payload in payloads:
        resp = client.get(f"/api/kb/document?name={payload}")
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Invalid document name"


def test_ticket_search_normal():
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) >= 1


def test_ticket_search_sql_injection_prevented():
    payloads = [
        "' OR '1'='1",
        "' OR 1=1--",
        "' UNION SELECT 1,tbl_name,sql,'','' FROM sqlite_master--",
        "' UNION SELECT 1,customer,subject,status,notes FROM tickets--",
        "'; DROP TABLE tickets; --",
        "'",
    ]
    for payload in payloads:
        resp = client.get("/api/tickets/search", params={"q": payload})
        assert resp.status_code == 200
        # Malicious queries should not return leaked records or cause SQL errors
        assert resp.json()["results"] == []


def test_diagnostics_ping_valid_host():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "127.0.0.1"
    assert "127.0.0.1" in data["output"]


def test_diagnostics_ping_command_injection_blocked():
    payloads = [
        "8.8.8.8; id; uname -a",
        "8.8.8.8 && whoami",
        "$(whoami)",
        "; touch /tmp/pwned",
        "127.0.0.1 | id",
        "127.0.0.1\nid",
        "-c 5 127.0.0.1",
        "--help",
        "fe80::1%eth0;id",
    ]
    for payload in payloads:
        resp = client.post("/api/diagnostics/ping", json={"host": payload})
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Invalid host format"

