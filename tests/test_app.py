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


def test_kb_not_found():
    resp = client.get("/api/kb/document?name=nonexistent.txt")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_kb_path_traversal_rejected():
    payloads = [
        "../../../../etc/passwd",
        "../../etc/hosts",
        "/etc/passwd",
        "/etc/hosts",
        "..",
        ".",
        "",
        "welcome.txt/../../etc/passwd",
        "..\\..\\etc\\passwd",
    ]
    for p in payloads:
        resp = client.get("/api/kb/document", params={"name": p})
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Invalid document name"


def test_kb_null_byte_rejected():
    resp = client.get("/api/kb/document?name=welcome.txt%00/etc/passwd")
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Invalid document name"


def test_ticket_search_normal():
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) >= 1


def test_ticket_search_empty():
    resp = client.get("/api/tickets/search")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) == 4


def test_ticket_search_sqli_rejected():
    payloads = [
        "' OR '1'='1",
        "' UNION SELECT 1,tbl_name,sql,'','' FROM sqlite_master--",
        "'; DROP TABLE tickets; --",
        "' OR ''='",
        "1' OR '1' = '1",
        "' UNION SELECT id, customer, subject, status, notes FROM tickets--",
    ]
    for p in payloads:
        resp = client.get("/api/tickets/search", params={"q": p})
        assert resp.status_code == 200
        data = resp.json()
        assert data["query"] == p
        assert data["results"] == []


def test_diagnostics_ping_valid_host():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "127.0.0.1"
    assert "ping statistics" in data["output"]


def test_diagnostics_ping_valid_hostname():
    resp = client.post("/api/diagnostics/ping", json={"host": "localhost"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "localhost"


def test_diagnostics_ping_command_injection_rejected():
    payloads = [
        "8.8.8.8; id; uname -a",
        "127.0.0.1 && id",
        "127.0.0.1 | whoami",
        "$(whoami)",
        "`id`",
        "127.0.0.1\nid",
    ]
    for p in payloads:
        resp = client.post("/api/diagnostics/ping", json={"host": p})
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Invalid host specified"


def test_diagnostics_ping_option_injection_rejected():
    payloads = [
        "-c 1 127.0.0.1",
        "--help",
        "-badhost",
    ]
    for p in payloads:
        resp = client.post("/api/diagnostics/ping", json={"host": p})
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Invalid host specified"

