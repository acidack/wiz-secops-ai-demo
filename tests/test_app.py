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
    payloads = [
        "../../../../etc/passwd",
        "../../etc/hosts",
        "/etc/passwd",
        "../welcome.txt",
        "..",
        ".",
        "welcome.txt\0/etc/passwd",
        "welcome.txt%00/etc/passwd",
        "subdir/../../etc/passwd",
        "subdir/welcome.txt",
        "..\\..\\etc\\hosts",
    ]
    for payload in payloads:
        resp = client.get("/api/kb/document", params={"name": payload})
        assert resp.status_code == 400, f"Payload {payload!r} was not rejected with 400 (got {resp.status_code})"
        assert resp.json()["detail"] == "Invalid document name"
        assert "root:" not in resp.text
        assert "localhost" not in resp.text or resp.status_code != 200


def test_ticket_search_normal():
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) >= 1


def test_ticket_search_sql_injection_neutralized():
    payloads = [
        "' OR '1'='1",
        "' UNION SELECT 1,tbl_name,sql,'','' FROM sqlite_master--",
        "'; DROP TABLE tickets; --",
        "1' OR '1'='1' --",
        "' OR 1=1 --",
    ]
    for payload in payloads:
        resp = client.get("/api/tickets/search", params={"q": payload})
        assert resp.status_code == 200
        data = resp.json()
        assert data["query"] == payload
        assert len(data["results"]) == 0

    # Ensure table is still intact after DROP TABLE attempt
    verify_resp = client.get("/api/tickets/search?q=MFA")
    assert verify_resp.status_code == 200
    assert len(verify_resp.json()["results"]) >= 1


def test_diagnostics_ping_valid():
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
    assert "ping statistics" in data["output"]


def test_diagnostics_ping_command_injection_rejected():
    payloads = [
        "8.8.8.8; id; uname -a",
        "8.8.8.8 && id",
        "8.8.8.8 | whoami",
        "8.8.8.8`id`",
        "8.8.8.8$(id)",
        "; id",
        "| id",
        "-c 1 127.0.0.1",
        "--help",
        "127.0.0.1\ncat /etc/passwd",
    ]
    for payload in payloads:
        resp = client.post("/api/diagnostics/ping", json={"host": payload})
        assert resp.status_code == 400, f"Payload {payload!r} was not rejected with 400 (got {resp.status_code})"
        assert resp.json()["detail"] == "Invalid host"

