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


def test_ticket_search_sqli_payload_not_executed():
    sqli_payloads = [
        "' OR '1'='1",
        "' UNION SELECT 1,tbl_name,sql,'','' FROM sqlite_master--",
        "'; DROP TABLE tickets; --",
        "1' OR '1' = '1' --",
    ]
    for payload in sqli_payloads:
        resp = client.get("/api/tickets/search", params={"q": payload})
        assert resp.status_code == 200
        assert resp.json()["results"] == []


def test_diagnostics_ping_valid_host():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "127.0.0.1"
    assert "packets transmitted" in data["output"]


def test_diagnostics_ping_command_injection_rejected():
    resp = client.post("/api/diagnostics/ping", json={"host": "8.8.8.8; id; uname -a"})
    assert resp.status_code == 400
    assert "Invalid host" in resp.json()["detail"]


def test_diagnostics_ping_pipe_injection_rejected():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1 | ls"})
    assert resp.status_code == 400
    assert "Invalid host" in resp.json()["detail"]


def test_diagnostics_ping_subshell_injection_rejected():
    resp = client.post("/api/diagnostics/ping", json={"host": "$(whoami)"})
    assert resp.status_code == 400
    assert "Invalid host" in resp.json()["detail"]


def test_diagnostics_ping_flag_injection_rejected():
    resp = client.post("/api/diagnostics/ping", json={"host": "-c 5"})
    assert resp.status_code == 400
    assert "Invalid host" in resp.json()["detail"]
