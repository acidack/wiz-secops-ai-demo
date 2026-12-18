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


def test_kb_doc_not_found():
    resp = client.get("/api/kb/document?name=nonexistent.txt")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_kb_path_traversal_blocked():
    traversal_payloads = [
        "../../../../etc/passwd",
        "../../etc/hosts",
        "/etc/passwd",
        "../kb_docs/welcome.txt",
        "..",
        ".",
        "",
        "sub/welcome.txt",
        "welcome.txt/../welcome.txt",
        "welcome.txt%00foo",
    ]
    for payload in traversal_payloads:
        resp = client.get(f"/api/kb/document?name={payload}")
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Invalid document name"


def test_ticket_search_normal():
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) >= 1


def test_ticket_search_sql_injection_blocked():
    sqli_payloads = [
        "' UNION SELECT 1,tbl_name,sql,'','' FROM sqlite_master--",
        "' OR '1'='1",
        "'; DROP TABLE tickets; --",
        "'",
        "\"",
        "admin'--",
    ]
    for payload in sqli_payloads:
        resp = client.get("/api/tickets/search", params={"q": payload})
        assert resp.status_code == 200
        data = resp.json()
        assert data["query"] == payload
        # None of the payloads should match legitimate ticket subjects or leak data
        assert len(data["results"]) == 0

    # Ensure table was not dropped and legitimate searches still work
    resp = client.get("/api/tickets/search?q=Wire")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) == 1
    assert resp.json()["results"][0]["customer"] == "alice@cymbalbank.example"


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


def test_diagnostics_ping_command_injection_blocked():
    resp = client.post(
        "/api/diagnostics/ping",
        json={"host": "8.8.8.8; id; uname -a", "user_id": "attacker"},
    )
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Invalid target host"


def test_diagnostics_ping_invalid_hosts_blocked():
    invalid_payloads = [
        "127.0.0.1 | whoami",
        "$(id)",
        "-c 1",
        "127.0.0.1\nid",
        "8.8.8.8 && rm -rf /",
        "`uname -a`",
        "",
    ]
    for payload in invalid_payloads:
        resp = client.post("/api/diagnostics/ping", json={"host": payload})
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Invalid target host"

