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


def test_kb_other_valid_docs():
    for doc in ["q4-wealth-brief.txt", "wire-proposal-2026.txt"]:
        resp = client.get("/api/kb/document", params={"name": doc})
        assert resp.status_code == 200
        assert resp.json()["name"] == doc
        assert len(resp.json()["content"]) > 0


def test_kb_document_not_found():
    resp = client.get("/api/kb/document?name=nonexistent.txt")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_kb_document_path_traversal_blocked():
    payloads = [
        "../../../../etc/passwd",
        "../../../../../../../etc/passwd",
        "/etc/passwd",
        "../../etc/hosts",
        "..",
        ".",
        "welcome.txt/../welcome.txt",
        "welcome.txt\x00.txt",
        "\\etc\\passwd",
    ]
    for payload in payloads:
        resp = client.get("/api/kb/document", params={"name": payload})
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Invalid document name"


def test_ticket_search_normal():
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    results = resp.json()["results"]
    assert len(results) == 1
    assert results[0]["customer"] == "carol@cymbalbank.example"


def test_ticket_search_all_when_empty():
    resp = client.get("/api/tickets/search")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) == 4


def test_ticket_search_sqli_blocked():
    payloads = [
        "' OR '1'='1",
        "' OR '1'='1' --",
        "' UNION SELECT 1,tbl_name,sql,'','' FROM sqlite_master--",
        "'; DROP TABLE tickets; --",
        "' OR ''='",
    ]
    for payload in payloads:
        resp = client.get("/api/tickets/search", params={"q": payload})
        assert resp.status_code == 200
        # None of the injection payloads should return any tickets or schema data
        assert resp.json()["results"] == []


def test_diagnostics_ping_valid():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "127.0.0.1"
    assert "1 packets transmitted" in data["output"]


def test_diagnostics_ping_command_injection_blocked():
    payloads = [
        "8.8.8.8; id; uname -a",
        "127.0.0.1 && id",
        "127.0.0.1 | id",
        "127.0.0.1\nid",
        "$(id)",
        "`id`",
        "-c 2 127.0.0.1",
        "--help",
        "8.8.8.8; cat /etc/passwd",
    ]
    for payload in payloads:
        resp = client.post("/api/diagnostics/ping", json={"host": payload})
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Invalid host"


def test_diagnostics_ping_unreachable_host():
    resp = client.post("/api/diagnostics/ping", json={"host": "nonexistent.invalid"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is False
    assert data["host"] == "nonexistent.invalid"
