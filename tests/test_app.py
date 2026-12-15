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


def test_ticket_search_normal():
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) >= 1


def test_ticket_search_sqli_blocked():
    malicious_payloads = [
        "' UNION SELECT 1,tbl_name,sql,'','' FROM sqlite_master--",
        "' OR '1'='1",
        "1' OR '1' = '1",
        "'; DROP TABLE tickets; --",
        "' OR 1=1--",
        "' UNION SELECT id, customer, subject, status, notes FROM tickets--",
    ]
    for payload in malicious_payloads:
        resp = client.get("/api/tickets/search", params={"q": payload})
        assert resp.status_code == 200
        # Should be treated as literal text and match nothing
        assert len(resp.json()["results"]) == 0

    # Ensure the table is intact and normal search still works
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) == 1
    assert resp.json()["results"][0]["customer"] == "carol@cymbalbank.example"


def test_diagnostics_ping_valid():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "127.0.0.1"


def test_diagnostics_ping_command_injection_blocked():
    malicious_payloads = [
        "8.8.8.8; id; uname -a",
        "8.8.8.8 && whoami",
        "8.8.8.8 | cat /etc/passwd",
        "$(id)",
        "`id`",
        "8.8.8.8\nid",
        "-c 1 8.8.8.8",
        "--help",
        "; reboot",
        "8.8.8.8 & ls",
    ]
    for payload in malicious_payloads:
        resp = client.post("/api/diagnostics/ping", json={"host": payload})
        assert resp.status_code == 400, f"Expected 400 for payload: {payload}, got {resp.status_code}"
        assert "Invalid host" in resp.json()["detail"]


def test_diagnostics_ping_invalid_host():
    invalid_hosts = ["", "   ", "bad..host", "-host", "host-", "host with spaces"]
    for host in invalid_hosts:
        resp = client.post("/api/diagnostics/ping", json={"host": host})
        assert resp.status_code == 400


def test_kb_document_default():
    resp = client.get("/api/kb/document")
    assert resp.status_code == 200
    assert "Model Armor" in resp.json()["content"]
    assert resp.json()["name"] == "welcome.txt"


def test_kb_document_not_found():
    resp = client.get("/api/kb/document?name=nonexistent.txt")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_kb_document_path_traversal_blocked():
    malicious_payloads = [
        "../../../../etc/passwd",
        "../../etc/hosts",
        "/etc/passwd",
        "/etc/hosts",
        "..",
        ".",
        "",
        "welcome.txt/../../etc/passwd",
        "../kb_docs/../../etc/passwd",
        "welcome.txt\x00/etc/passwd",
    ]
    for payload in malicious_payloads:
        resp = client.get("/api/kb/document", params={"name": payload})
        assert resp.status_code == 400, f"Expected 400 for payload: {payload}, got {resp.status_code}"
        assert "Invalid document" in resp.json()["detail"]

    resp = client.get("/api/kb/document?name=welcome.txt%00/etc/passwd")
    assert resp.status_code == 400
    assert "Invalid document" in resp.json()["detail"]


