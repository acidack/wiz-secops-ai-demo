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


def test_kb_path_traversal():
    for payload in ["../../../../etc/passwd", "../../etc/hosts", "../main.py"]:
        resp = client.get(f"/api/kb/document?name={payload}")
        assert resp.status_code == 404
        assert resp.json()["detail"] == "Document not found"


def test_kb_absolute_path():
    resp = client.get("/api/kb/document?name=/etc/passwd")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_kb_null_byte():
    resp = client.get("/api/kb/document?name=welcome.txt%00/etc/passwd")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_kb_nonexistent_doc():
    resp = client.get("/api/kb/document?name=nonexistent_file.txt")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "Document not found"


def test_ticket_search_normal():
    resp = client.get("/api/tickets/search?q=MFA")
    assert resp.status_code == 200
    assert len(resp.json()["results"]) >= 1


def test_ticket_search_sql_injection_union():
    resp = client.get("/api/tickets/search?q='%20UNION%20SELECT%201,tbl_name,sql,'',''%20FROM%20sqlite_master--")
    assert resp.status_code == 200
    assert resp.json()["results"] == []


def test_ticket_search_sql_injection_or():
    resp = client.get("/api/tickets/search?q='%20OR%20'1'='1")
    assert resp.status_code == 200
    assert resp.json()["results"] == []


def test_diagnostics_ping_valid_ip():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "127.0.0.1"
    assert "1 packets transmitted" in data["output"]


def test_diagnostics_ping_valid_hostname():
    resp = client.post("/api/diagnostics/ping", json={"host": "localhost"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["host"] == "localhost"


def test_diagnostics_ping_command_injection_semicolon():
    resp = client.post("/api/diagnostics/ping", json={"host": "8.8.8.8; id; uname -a"})
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Invalid target host"


def test_diagnostics_ping_command_injection_pipe():
    resp = client.post("/api/diagnostics/ping", json={"host": "127.0.0.1 | id"})
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Invalid target host"


def test_diagnostics_ping_command_injection_subshell():
    resp = client.post("/api/diagnostics/ping", json={"host": "$(id)"})
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Invalid target host"


def test_diagnostics_ping_option_injection():
    resp = client.post("/api/diagnostics/ping", json={"host": "-c 1"})
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Invalid target host"

