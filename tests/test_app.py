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

    resp = client.get("/api/kb/document")
    assert resp.status_code == 200
    assert resp.json()["name"] == "welcome.txt"

    resp = client.get("/api/kb/document?name=q4-wealth-brief.txt")
    assert resp.status_code == 200
    assert len(resp.json()["content"]) > 0


def test_kb_nonexistent_doc():
    resp = client.get("/api/kb/document?name=nonexistent.txt")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_kb_path_traversal_rejected():
    payloads = [
        "../../../../etc/passwd",
        "/etc/passwd",
        "../../etc/hosts",
        "welcome.txt/../../etc/passwd",
        "..",
        "",
        "welcome.txt\x00/etc/passwd",
    ]
    for payload in payloads:
        resp = client.get("/api/kb/document", params={"name": payload})
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Invalid document name"


def test_ticket_search_normal():
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) == 1
    assert resp.json()["results"][0]["customer"] == "carol@cymbalbank.example"


def test_ticket_search_sql_injection_safe():
    payloads = [
        "' UNION SELECT 1,tbl_name,sql,'','' FROM sqlite_master--",
        "' OR '1'='1",
        "' OR 1=1 --",
        "'; DROP TABLE tickets; --",
        "1' OR '1'='1' --",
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
    assert "packets transmitted" in data["output"]

    resp = client.post("/api/diagnostics/ping", json={"host": "localhost"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "localhost"
    assert "packets transmitted" in data["output"]


def test_diagnostics_ping_command_injection_rejected():
    payloads = [
        "8.8.8.8; id; uname -a",
        "127.0.0.1 && whoami",
        "127.0.0.1 | cat /etc/passwd",
        "`id`",
        "$(whoami)",
        "-c 1 127.0.0.1",
        "--help",
        "127.0.0.1\nid",
    ]
    for payload in payloads:
        resp = client.post("/api/diagnostics/ping", json={"host": payload})
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Invalid host"

