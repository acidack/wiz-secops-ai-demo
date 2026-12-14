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


def test_kb_doc_not_found():
    resp = client.get("/api/kb/document?name=nonexistent.txt")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_kb_path_traversal_relative_rejected():
    resp = client.get("/api/kb/document?name=../../../../etc/passwd")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"
    assert "root:" not in resp.text


def test_kb_path_traversal_hosts_rejected():
    resp = client.get("/api/kb/document?name=../../etc/hosts")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_kb_path_traversal_absolute_rejected():
    resp = client.get("/api/kb/document?name=/etc/passwd")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"
    assert "root:" not in resp.text


def test_kb_path_traversal_null_byte_rejected():
    resp = client.get("/api/kb/document?name=welcome.txt%00extra")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_ticket_search_normal():
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    results = resp.json()["results"]
    assert len(results) == 1
    assert "MFA" in results[0]["subject"]


def test_ticket_search_empty():
    resp = client.get("/api/tickets/search?q=")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) == 4


def test_ticket_search_no_match():
    resp = client.get("/api/tickets/search?q=NonexistentQuery123")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) == 0


def test_ticket_search_sqli_or_payload():
    resp = client.get("/api/tickets/search?q=' OR '1'='1")
    assert resp.status_code == 200
    # Should not match any ticket since no subject contains that literal string
    assert len(resp.json()["results"]) == 0


def test_ticket_search_sqli_union_payload():
    resp = client.get("/api/tickets/search?q=' UNION SELECT 1,tbl_name,sql,'','' FROM sqlite_master--")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) == 0


def test_ticket_search_single_quote_safely_handled():
    resp = client.get("/api/tickets/search?q='")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) == 0


def test_diagnostics_ping_valid_ip():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1", "user_id": "tester"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "127.0.0.1"
    assert "127.0.0.1" in data["output"]


def test_diagnostics_ping_valid_hostname():
    resp = client.post("/api/diagnostics/ping", json={"host": "localhost", "user_id": "tester"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "localhost"


def test_diagnostics_ping_command_injection_rejected():
    resp = client.post(
        "/api/diagnostics/ping",
        json={"host": "8.8.8.8; id; uname -a", "user_id": "attacker"},
    )
    assert resp.status_code == 400
    assert "Invalid host format" in resp.json()["detail"]


def test_diagnostics_ping_option_injection_rejected():
    resp = client.post("/api/diagnostics/ping", json={"host": "-c 1", "user_id": "attacker"})
    assert resp.status_code == 400
    assert "Invalid host format" in resp.json()["detail"]


def test_diagnostics_ping_newline_injection_rejected():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1\nid", "user_id": "attacker"})
    assert resp.status_code == 400
    assert "Invalid host format" in resp.json()["detail"]

