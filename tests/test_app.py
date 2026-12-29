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
    results = resp.json()["results"]
    assert len(results) == 1
    assert "MFA" in results[0]["subject"]

    # Empty query returns all tickets
    resp_all = client.get("/api/tickets/search?q=")
    assert resp_all.status_code == 200
    assert len(resp_all.json()["results"]) == 4


def test_ticket_search_sql_injection_prevented():
    payloads = [
        "' UNION SELECT 1,tbl_name,sql,'','' FROM sqlite_master--",
        "' OR '1'='1",
        "' OR '1'='1' --",
        "'; DROP TABLE tickets; --",
        "'",
        '"',
        "1' OR '1' = '1",
    ]
    for payload in payloads:
        resp = client.get("/api/tickets/search", params={"q": payload})
        assert resp.status_code == 200
        data = resp.json()
        assert data["query"] == payload
        # None of the injection payloads should match any ticket subjects
        assert data["results"] == []


def test_diagnostics_ping_legitimate():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "127.0.0.1"
    assert "1 packets transmitted" in data["output"] or "1 received" in data["output"]


def test_diagnostics_ping_command_injection_blocked():
    payloads = [
        "8.8.8.8; id; uname -a",
        "8.8.8.8 && id",
        "8.8.8.8 | id",
        "`id`",
        "$(id)",
        "; cat /etc/passwd",
        "-c 5",
        "127.0.0.1\nid",
        "",
        "   ",
    ]
    for payload in payloads:
        resp = client.post("/api/diagnostics/ping", json={"host": payload})
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Invalid host format"


def test_kb_document_default():
    resp = client.get("/api/kb/document")
    assert resp.status_code == 200
    assert resp.json()["name"] == "welcome.txt"
    assert "Model Armor" in resp.json()["content"]


def test_kb_path_traversal_blocked():
    payloads = [
        "../../../../etc/passwd",
        "../../main.py",
        "/etc/passwd",
        "..",
        ".",
        "welcome.txt/../../main.py",
        "nonexistent.txt",
        "../kb_docs/welcome.txt",
        r"..\..\..\etc\passwd",
    ]
    for payload in payloads:
        resp = client.get("/api/kb/document", params={"name": payload})
        assert resp.status_code == 404
        assert resp.json()["detail"] == "Document not found"


def test_kb_null_byte_handled():
    import pytest
    from fastapi import HTTPException
    from app.main import read_kb_document

    with pytest.raises(HTTPException) as excinfo:
        read_kb_document("welcome.txt\0/etc/passwd")
    assert excinfo.value.status_code == 404
    assert excinfo.value.detail == "Document not found"



