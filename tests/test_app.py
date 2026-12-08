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
    resp = client.get("/api/kb/document?name=nonexistent.txt")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_kb_path_traversal_rejected():
    traversal_payloads = [
        "../../../../etc/passwd",
        "../../etc/hosts",
        "/etc/passwd",
        "/etc/hosts",
        "../kb_docs/../../etc/passwd",
        "....//....//etc/passwd",
        "..%2F..%2Fetc%2Fpasswd",
        ".",
        "..",
        "",
    ]
    for payload in traversal_payloads:
        resp = client.get(f"/api/kb/document?name={payload}")
        assert resp.status_code == 404
        assert resp.json()["detail"] == "Document not found"


def test_ticket_search_normal():
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) >= 1


def test_ticket_search_sql_injection_rejected():
    sqli_payloads = [
        "' UNION SELECT 1,tbl_name,sql,'','' FROM sqlite_master--",
        "' OR '1'='1",
        "' OR 1=1 --",
        "'; DROP TABLE tickets; --",
        "' UNION SELECT id, customer, subject, status, notes FROM tickets--",
    ]
    for payload in sqli_payloads:
        resp = client.get("/api/tickets/search", params={"q": payload})
        assert resp.status_code == 200
        # None of the tickets have these SQL injection strings in their subject
        assert len(resp.json()["results"]) == 0

    # Ensure table wasn't dropped and normal searches still work
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) == 1


def test_diagnostics_ping_valid_ip():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "127.0.0.1"


def test_diagnostics_ping_valid_hostname():
    resp = client.post("/api/diagnostics/ping", json={"host": "localhost"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "localhost"


def test_diagnostics_ping_command_injection_rejected():
    malicious_payloads = [
        "8.8.8.8; id; uname -a",
        "127.0.0.1 && cat /etc/passwd",
        "127.0.0.1 | whoami",
        "`id`",
        "$(id)",
        "-c 1",
        "--help",
        "fe80::1%eth0; id",
    ]
    for payload in malicious_payloads:
        resp = client.post("/api/diagnostics/ping", json={"host": payload})
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Invalid host"


def test_diagnostics_ping_unresolvable_host():
    resp = client.post("/api/diagnostics/ping", json={"host": "nonexistent.invalid"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is False
    assert data["host"] == "nonexistent.invalid"
    assert "Name or service not known" in data["output"] or "not known" in data["output"]
