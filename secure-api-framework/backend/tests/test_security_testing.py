import json
import httpx
import pytest
from sqlalchemy.exc import OperationalError
from datetime import timedelta
from flask_jwt_extended import create_access_token
from app import create_app
from app.extensions import db
from app.models import SecurityTestRun, TestExecutionResult as ResultModel, VulnerabilityFinding
from app.services import seed
from security_tests.engine.client import LocalLabClient, validate_base_url
from security_tests.evidence import sanitize
from security_tests.data_exposure_tests import unexpected_fields
from security_tests.burp_integration import export_requests, parse_findings
from security_tests.scenarios import request_check
from security_tests.fixtures import USERS
from security_tests import bola_tests, auth_tests, data_exposure_tests, rate_limit_tests, authorization_tests
from app.extensions import limiter


@pytest.fixture
def lab_app(tmp_path):
    app = create_app({"TESTING": True, "SECRET_KEY": "x" * 40, "JWT_SECRET_KEY": "y" * 40, "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'phase2.db'}", "LAB_MODE": True, "LAB_ISOLATED": True, "CORS_ORIGINS": ["http://localhost:5173"]})
    with app.app_context():
        db.create_all()
        seed()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def analyst(lab_app):
    client = lab_app.test_client()
    token = client.post("/api/v1/auth/login", json={"username": "analyst", "password": "AnalystLab123!"}).json["data"]["access_token"]
    return client, {"Authorization": f"Bearer {token}"}


def test_target_restriction_and_bounded_paths(lab_app):
    assert validate_base_url("http://localhost:5001") == "http://127.0.0.1:5001"
    for url in ("https://example.com", "http://127.0.0.1:5000", "http://localhost:5001@evil.test", "http://127.0.0.1:5001/other"):
        with pytest.raises(ValueError):
            validate_base_url(url)
    client = LocalLabClient(app=lab_app)
    with pytest.raises(ValueError):
        client.request("GET", "/api/v1/accounts/999")
    with pytest.raises(ValueError):
        client.request("DELETE", "/api/v1/accounts/101")
    client.close()


@pytest.mark.parametrize("module_name", ["bola", "session", "exposure", "rate_limit", "function_auth"])
def test_independent_scenario_module(lab_app, module_name):
    with lab_app.app_context():
        client = LocalLabClient(app=lab_app)
        tokens = {name: client.login(name, USERS) for name in USERS}
        if module_name == "bola":
            checks = bola_tests.run(client, tokens)
            assert len(checks) == 6
        elif module_name == "session":
            expired = create_access_token(identity="1", expires_delta=timedelta(seconds=-1))
            checks = auth_tests.run(client, tokens, expired)
            assert {c.evidence_summary for c in checks} >= {"Expired JWT rejected", "Revoked token rejected after logout", "Invalid JWT signature rejected"}
        elif module_name == "exposure":
            checks = data_exposure_tests.run(client, tokens)
            assert "internal_note" in checks[1].evidence_summary
        elif module_name == "rate_limit":
            checks = rate_limit_tests.run(client, tokens, limiter.reset)
            assert checks[0].response["requests_sent"] == checks[1].response["requests_sent"] == 6
            assert checks[0].response["final_response"]["headers"]["retry-after"].isdigit()
        else:
            checks = authorization_tests.run(client, tokens)
            assert len(checks) == 8
        assert all(check.passed for check in checks)
        client.close()


def test_all_scenarios_persist_and_rerun(analyst, lab_app):
    client, headers = analyst
    chosen = ["bola", "session", "exposure", "rate_limit", "function_auth"]
    response = client.post("/api/v1/security/testing/runs", json={"scenarios": chosen}, headers=headers)
    assert response.status_code == 201, response.json
    run = response.json["data"]
    assert run["status"] == "completed" and run["total"] == 26 and run["passed"] == 26 and run["weaknesses"] == 7
    detail = client.get(f"/api/v1/security/testing/runs/{run['id']}", headers=headers).json["data"]
    assert len(detail["results"]) == 26
    assert all(row["test_id"] and row["duration_ms"] >= 0 for row in detail["results"])
    assert {row["classification"].split(":")[0] for row in detail["results"]} == {"API1", "API2", "API3", "API4", "API5"}
    assert {(r["expected_status"], r["actual_status"]) for r in detail["results"] if r["endpoint"] == "/api/v1/accounts/101"} == {(404, 404)}
    findings = client.get("/api/v1/security/testing/findings", headers=headers).json["data"]
    assert len(findings) == 7 and all(f["verification_status"] == "observed_local" for f in findings)
    assert all("AliceLab123!" not in json.dumps(f) and "eyJ" not in json.dumps(f) for f in findings)
    inspector = client.get(f"/api/v1/security/testing/results/{detail['results'][0]['id']}/inspector", headers=headers).json["data"]
    assert inspector["request_headers"]["Authorization"] == "[REDACTED]"
    assert "response_evidence" in inspector
    rerun = client.post("/api/v1/security/testing/runs", json={"scenarios": ["bola"]}, headers=headers)
    assert rerun.status_code == 201 and rerun.json["data"]["id"] != run["id"]
    assert len(client.get("/api/v1/security/testing/runs", headers=headers).json["data"]) == 2
    with lab_app.app_context():
        assert db.session.query(SecurityTestRun).count() == 2
        assert db.session.query(ResultModel).count() == 32
        assert db.session.query(VulnerabilityFinding).count() == 10


def test_access_validation_and_secure_process(app, analyst):
    client, headers = analyst
    assert client.post("/api/v1/security/testing/runs", json={"scenarios": ["bola"], "target_url": "https://example.com"}, headers=headers).status_code == 400
    assert client.post("/api/v1/security/testing/runs", json={"scenarios": ["unknown"]}, headers=headers).status_code == 400
    assert client.get("/api/v1/security/testing/runs").status_code == 401
    alice = client.post("/api/v1/auth/login", json={"username": "alice", "password": "AliceLab123!"}).json["data"]["access_token"]
    assert client.get("/api/v1/security/testing/runs", headers={"Authorization": f"Bearer {alice}"}).status_code == 403
    if not app.config["LAB_MODE"]:
        assert app.test_client().get("/api/v1/security/testing/runs").status_code == 404


def test_exposure_and_redaction():
    assert unexpected_fields({"data": {"id": 1, "username": "alice", "roles": []}}) == []
    assert unexpected_fields({"data": {"id": 1, "internal_notes": "synthetic", "private_contact": "x"}}) == ["internal_notes", "private_contact"]
    with pytest.raises(ValueError):
        unexpected_fields({"wrong": {}})
    safe = sanitize({"email": "alice@lab.invalid", "access_token": "token", "note": "Authorization: Bearer eyJabc.eyJdef.signature"})
    assert safe["email"] == "[REDACTED]" and safe["access_token"] == "[REDACTED]" and "signature" not in safe["note"]


def test_unavailable_service_and_malformed_response():
    class Unavailable:
        def request(self, *_args, **_kwargs):
            raise httpx.ConnectError("local lab unavailable")
    check = request_check(Unavailable(), "bola", "secure", "/api/v1/accounts/101", None, "bob", "alice", 404, "connection check")
    assert check.outcome == "error" and "ConnectError" in check.error
    with pytest.raises(ValueError):
        unexpected_fields({"data": []})


def test_burp_export_import_and_review(analyst):
    client, headers = analyst
    exported = client.get("/api/v1/security/testing/burp/export?format=http", headers=headers)
    assert exported.status_code == 200 and "127.0.0.1:5001" in exported.json["data"]["content"]
    assert "AliceLab123!" not in exported.json["data"]["content"]
    repeater = client.get("/api/v1/security/testing/burp/export?format=repeater", headers=headers)
    assert repeater.status_code == 200 and "GET /api/v1/accounts/101 HTTP/1.1" in repeater.json["data"]["content"]
    assert client.get("/api/v1/security/testing/burp/export?format=bad", headers=headers).status_code == 400
    xml = '<issues><issue><name>Observed profile fields</name><url>http://127.0.0.1:5001/api/v1/vulnerable/users/1</url><severity>Low</severity><confidence>Certain</confidence><status>200</status><issueDetail>Bearer eyJabc.eyJdef.signature</issueDetail></issue></issues>'
    result = client.post("/api/v1/security/testing/burp/import", json={"format": "xml", "content": xml, "notes": "Reviewed locally"}, headers=headers)
    assert result.status_code == 201 and len(result.json["data"]) == 1
    finding = result.json["data"][0]
    assert finding["source"] == "manual" and finding["verification_status"] == "imported_unverified"
    assert finding["evidence"]["request_method"] == "GET" and finding["evidence"]["response_status"] == "200"
    assert "signature" not in finding["notes"]
    updated = client.patch(f"/api/v1/security/testing/findings/{finding['id']}", json={"notes": "Checked in Repeater", "manually_verified": True}, headers=headers)
    assert updated.status_code == 200 and updated.json["data"]["verification_status"] == "manually_verified_local"
    unverified = client.patch(f"/api/v1/security/testing/findings/{finding['id']}", json={"notes": "AliceLab123!", "manually_verified": False}, headers=headers)
    assert unverified.status_code == 200 and unverified.json["data"]["verification_status"] == "imported_unverified"
    assert "AliceLab123!" not in unverified.json["data"]["notes"]
    run = client.post("/api/v1/security/testing/runs", json={"scenarios": ["bola"]}, headers=headers).json["data"]
    result_id = client.get(f"/api/v1/security/testing/runs/{run['id']}", headers=headers).json["data"]["results"][0]["id"]
    linked = client.post("/api/v1/security/testing/burp/import", json={"format": "json", "content": json.dumps({"issues": [{"name": "Linked local observation", "url": "http://127.0.0.1:5001/api/v1/accounts/101", "method": "GET", "status": 404}]}), "test_result_id": result_id}, headers=headers)
    assert linked.status_code == 201 and linked.json["data"][0]["test_result_id"] == result_id
    bad = client.post("/api/v1/security/testing/burp/import", json={"format": "json", "content": json.dumps({"issues": [{"name": "external", "url": "https://example.com"}]})}, headers=headers)
    assert bad.status_code == 400
    assert parse_findings("json", json.dumps({"issues": [{"name": "Local", "url": "http://localhost:5001/api/v1/accounts/101"}]}))[0]["endpoint"] == "/api/v1/accounts/101"
    assert export_requests("json")[0].endswith(".json")


def test_database_error_is_json(analyst, monkeypatch):
    client, headers = analyst
    original = db.session.commit
    calls = {"count": 0}
    def fail_once():
        calls["count"] += 1
        if calls["count"] == 1:
            raise OperationalError("INSERT", {}, Exception("simulated disk failure"))
        return original()
    monkeypatch.setattr(db.session, "commit", fail_once)
    response = client.post("/api/v1/security/testing/runs", json={"scenarios": ["bola"]}, headers=headers)
    assert response.status_code == 500 and response.json["error"]["code"] == "internal_error"
