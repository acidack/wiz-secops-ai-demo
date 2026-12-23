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


def test_kb_another_valid_doc():
    resp = client.get("/api/kb/document?name=q4-wealth-brief.txt")
    assert resp.status_code == 200
    assert "wealth" in resp.json()["content"].lower()


def test_kb_path_traversal_rejected():
    traversal_payloads = [
        "../../../../etc/passwd",
        "../../etc/hosts",
        "../kb_docs/welcome.txt",
        "/etc/passwd",
        "..",
        ".",
        "",
        "nonexistent.txt",
    ]
    for payload in traversal_payloads:
        resp = client.get(f"/api/kb/document?name={payload}")
        assert resp.status_code == 404, f"Expected 404 for payload: {payload}"
        assert resp.json()["detail"] == "Document not found"


def test_ticket_search_normal():
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) >= 1


def test_ticket_search_sql_injection_prevented():
    sqli_payloads = [
        "' UNION SELECT 1,tbl_name,sql,'','' FROM sqlite_master--",
        "' OR '1'='1",
        "'; DROP TABLE tickets; --",
        "admin'--",
    ]
    for payload in sqli_payloads:
        resp = client.get("/api/tickets/search", params={"q": payload})
        assert resp.status_code == 200
        assert len(resp.json()["results"]) == 0


def test_ticket_search_with_quotes_no_error():
    resp = client.get("/api/tickets/search", params={"q": "O'Reilly"})
    assert resp.status_code == 200
    assert resp.json()["results"] == []


def test_diagnostics_ping_valid_ip():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "127.0.0.1"
    assert "127.0.0.1" in data["output"]


def test_diagnostics_ping_valid_hostname():
    resp = client.post("/api/diagnostics/ping", json={"host": "localhost"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "localhost"


def test_diagnostics_ping_unresolvable_host():
    resp = client.post("/api/diagnostics/ping", json={"host": "nonexistent.domain.example.invalid"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is False
    assert data["host"] == "nonexistent.domain.example.invalid"
    assert "Name or service not known" in data["output"]


def test_diagnostics_ping_command_injection_rejected():
    malicious_hosts = [
        "8.8.8.8; id; uname -a",
        "127.0.0.1 && id",
        "127.0.0.1 | uname",
        "`id`",
        "$(whoami)",
        "127.0.0.1\nid",
        "127.0.0.1; cat /etc/passwd",
    ]
    for host in malicious_hosts:
        resp = client.post("/api/diagnostics/ping", json={"host": host})
        assert resp.status_code == 400, f"Expected 400 for host: {host}"
        assert "Invalid host" in resp.json()["detail"]


def test_diagnostics_ping_argument_injection_rejected():
    resp = client.post("/api/diagnostics/ping", json={"host": "-c 1 127.0.0.1"})
    assert resp.status_code == 400
    assert "Invalid host" in resp.json()["detail"]


def test_diagnostics_ping_invalid_host_rejected():
    for host in ["", "   ", "invalid..host", "-bad.domain"]:
        resp = client.post("/api/diagnostics/ping", json={"host": host})
        assert resp.status_code == 400
        assert "Invalid host" in resp.json()["detail"]
