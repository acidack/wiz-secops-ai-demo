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


def test_kb_not_found():
    resp = client.get("/api/kb/document?name=does-not-exist.txt")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_kb_path_traversal_relative():
    resp = client.get("/api/kb/document?name=../../../../etc/passwd")
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Invalid document path"


def test_kb_path_traversal_absolute():
    resp = client.get("/api/kb/document?name=/etc/passwd")
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Invalid document path"


def test_kb_path_traversal_current_dir():
    resp = client.get("/api/kb/document?name=.")
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Invalid document path"


def test_kb_null_byte():
    resp = client.get("/api/kb/document?name=welcome.txt%00evil")
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Invalid document path"


def test_ticket_search_normal():
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) >= 1


def test_ticket_search_sqli_union():
    resp = client.get("/api/tickets/search?q='%20UNION%20SELECT%201,tbl_name,sql,'',''%20FROM%20sqlite_master--")
    assert resp.status_code == 200
    assert resp.json()["results"] == []


def test_ticket_search_sqli_or():
    resp = client.get("/api/tickets/search?q='%20OR%20'1'='1")
    assert resp.status_code == 200
    assert resp.json()["results"] == []


def test_ticket_search_empty():
    resp = client.get("/api/tickets/search?q=")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) == 4


def test_ticket_search_no_match():
    resp = client.get("/api/tickets/search?q=nonexistentqueryxyz")
    assert resp.status_code == 200
    assert resp.json()["results"] == []

