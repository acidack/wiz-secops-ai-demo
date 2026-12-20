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


def test_kb_doc_not_found():
    resp = client.get("/api/kb/document?name=nonexistent.txt")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_kb_path_traversal_rejected():
    payloads = [
        "../../../../etc/passwd",
        "../../etc/hosts",
        "../../../etc/shadow",
        "/etc/passwd",
        "..",
        "welcome.txt/../welcome.txt",
        "..\\..\\etc\\hosts",
        "sub/file.txt",
        "",
    ]
    for payload in payloads:
        resp = client.get(f"/api/kb/document?name={payload}")
        assert resp.status_code == 400, f"Expected 400 for payload {payload!r}, got {resp.status_code}"
        assert resp.json()["detail"] == "Invalid document name"


def test_ticket_search_normal():
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) >= 1


def test_ticket_search_sql_injection_union_select():
    resp = client.get("/api/tickets/search?q=' UNION SELECT 1,tbl_name,sql,'','' FROM sqlite_master--")
    assert resp.status_code == 200
    assert resp.json()["results"] == []


def test_ticket_search_sql_injection_boolean_bypass():
    resp = client.get("/api/tickets/search?q=' OR '1'='1")
    assert resp.status_code == 200
    assert resp.json()["results"] == []


def test_diagnostics_ping_valid_ip():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "127.0.0.1"
    assert "bytes from 127.0.0.1" in data["output"]


def test_diagnostics_ping_valid_hostname():
    resp = client.post("/api/diagnostics/ping", json={"host": "localhost"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "localhost"


def test_diagnostics_ping_command_injection_rejected():
    resp = client.post("/api/diagnostics/ping", json={"host": "8.8.8.8; id; uname -a"})
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Invalid target host"


def test_diagnostics_ping_malicious_payloads_rejected():
    payloads = [
        "8.8.8.8 | id",
        "8.8.8.8 && whoami",
        "$(whoami)",
        "`id`",
        "-c 1 127.0.0.1",
        "--help",
        "8.8.8.8\nwhoami",
        "",
    ]
    for payload in payloads:
        resp = client.post("/api/diagnostics/ping", json={"host": payload})
        assert resp.status_code == 400, f"Expected 400 for payload {payload!r}, got {resp.status_code}"
        assert resp.json()["detail"] == "Invalid target host"


def test_diagnostics_ping_failed_host():
    resp = client.post("/api/diagnostics/ping", json={"host": "invalid.test"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is False
    assert data["host"] == "invalid.test"
    assert "output" in data

