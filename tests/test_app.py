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


def test_kb_document_not_found():
    resp = client.get("/api/kb/document?name=nonexistent_file.txt")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_kb_path_traversal_rejected():
    payloads = [
        "../../../../etc/passwd",
        "../../etc/hosts",
        "/etc/passwd",
        "welcome.txt/../../etc/passwd",
        "..\\..\\etc\\passwd",
        ".",
        "..",
        "   ",
    ]
    for payload in payloads:
        resp = client.get(f"/api/kb/document?name={payload}")
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Invalid document path"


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
        "' OR 1=1--",
        "'; DROP TABLE tickets;--",
    ]
    for payload in payloads:
        resp = client.get("/api/tickets/search", params={"q": payload})
        assert resp.status_code == 200
        assert resp.json()["results"] == []


def test_diagnostics_ping_valid():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "127.0.0.1"
    assert "1 packets transmitted" in data["output"]


def test_diagnostics_ping_command_injection_rejected():
    payloads = [
        "8.8.8.8; id; uname -a",
        "127.0.0.1 | whoami",
        "127.0.0.1 && id",
        "$(id)",
        "`id`",
        "127.0.0.1\nid",
        "-c 1 127.0.0.1",
        "--help",
    ]
    for payload in payloads:
        resp = client.post("/api/diagnostics/ping", json={"host": payload})
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Invalid host specified"


def test_diagnostics_ping_unreachable_host():
    resp = client.post("/api/diagnostics/ping", json={"host": "non-existent-domain-test.xyz"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is False
    assert data["host"] == "non-existent-domain-test.xyz"

