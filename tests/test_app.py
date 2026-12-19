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


def test_ticket_search_sql_injection_neutralized():
    payloads = [
        "' UNION SELECT 1,tbl_name,sql,'','' FROM sqlite_master--",
        "' OR '1'='1",
        "' OR 1=1--",
        "'; DROP TABLE tickets;--",
        "' UNION SELECT id, customer, subject, status, notes FROM tickets--",
        "\" OR \"1\"=\"1",
    ]
    for p in payloads:
        resp = client.get(f"/api/tickets/search?q={p}")
        assert resp.status_code == 200
        data = resp.json()
        assert data["query"] == p
        assert data["results"] == []


def test_ticket_search_empty_and_valid_queries():
    resp = client.get("/api/tickets/search")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) == 4

    resp = client.get("/api/tickets/search?q=wire")
    assert resp.status_code == 200
    results = resp.json()["results"]
    assert len(results) == 1
    assert results[0]["customer"] == "alice@cymbalbank.example"


def test_diagnostics_ping_valid_ip():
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
        "127.0.0.1 && whoami",
        "127.0.0.1 | cat /etc/passwd",
        "$(id)",
        "`id`",
        "-c 1 127.0.0.1",
        "--help",
        "8.8.8.8\nid",
    ]
    for p in payloads:
        resp = client.post("/api/diagnostics/ping", json={"host": p})
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Invalid host specified"


def test_kb_path_traversal_rejected():
    payloads = [
        "../../../../etc/passwd",
        "../../etc/hosts",
        "/etc/passwd",
        "../main.py",
        "welcome.txt/../../main.py",
        "....//....//etc/passwd",
        ".",
        "",
    ]
    for p in payloads:
        resp = client.get(f"/api/kb/document?name={p}")
        assert resp.status_code == 404
        assert resp.json()["detail"] == "Document not found"


def test_kb_nonexistent_doc():
    resp = client.get("/api/kb/document?name=nonexistent_file.txt")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"

