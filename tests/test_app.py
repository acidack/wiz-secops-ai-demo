"""Basic smoke tests for Cymbal Bank AI Security Demo."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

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


def test_kb_path_traversal():
    resp = client.get("/api/kb/document?name=../../../../etc/passwd")
    assert resp.status_code == 400
    assert "Invalid document path" in resp.json()["detail"]


def test_kb_path_traversal_hosts():
    resp = client.get("/api/kb/document?name=../../etc/hosts")
    assert resp.status_code == 400
    assert "Invalid document path" in resp.json()["detail"]


def test_kb_absolute_path():
    resp = client.get("/api/kb/document?name=/etc/passwd")
    assert resp.status_code == 400
    assert "Invalid document path" in resp.json()["detail"]


def test_kb_doc_not_found():
    resp = client.get("/api/kb/document?name=nonexistent.txt")
    assert resp.status_code == 404
    assert "Document not found" in resp.json()["detail"]


def test_ticket_search_normal():
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) >= 1


def test_ticket_search_sql_injection_union():
    resp = client.get("/api/tickets/search?q=' UNION SELECT 1,tbl_name,sql,'','' FROM sqlite_master--")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) == 0


def test_ticket_search_sql_injection_or():
    resp = client.get("/api/tickets/search?q=' OR '1'='1")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) == 0


def test_diagnostics_ping_valid_ip():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "127.0.0.1"
    assert "ping statistics" in data["output"]


def test_diagnostics_ping_command_injection():
    resp = client.post("/api/diagnostics/ping", json={"host": "8.8.8.8; id; uname -a"})
    assert resp.status_code == 400
    assert "Invalid host" in resp.json()["detail"]


def test_diagnostics_ping_invalid_host():
    resp = client.post("/api/diagnostics/ping", json={"host": "-c 5"})
    assert resp.status_code == 400
    assert "Invalid host" in resp.json()["detail"]
