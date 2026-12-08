from datetime import timedelta
from io import BytesIO
import json
import pytest
import jwt as pyjwt
from pypdf import PdfReader
from flask_jwt_extended import create_access_token
from app import create_app
from app.extensions import db
from app.models import AuthSession, GeneratedReport, EvidenceAttachment, VulnerabilityFinding
from app.services import seed
from conftest import bearer, login


@pytest.fixture
def lab_app(tmp_path):
    app = create_app({"TESTING": True, "SECRET_KEY": "a"*40, "JWT_SECRET_KEY": "b"*40, "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path/'phase3.db'}", "LAB_MODE": True, "LAB_ISOLATED": True, "CORS_ORIGINS": ["http://localhost:5173"]})
    with app.app_context():
        db.create_all()
        seed()
        yield app
        db.session.remove()
        db.drop_all()


def analyst_client(app):
    client = app.test_client()
    tokens = login(client, "analyst", "AnalystLab123!")
    return client, bearer(tokens["access_token"])


def test_shared_session_revocation_and_claim_validation(lab_app):
    client = lab_app.test_client()
    response = client.post("/api/v1/auth/login", json={"username": "alice", "password": "AliceLab123!"})
    assert response.status_code == 200 and "Set-Cookie" not in response.headers
    tokens = response.json["data"]
    access, refresh = tokens["access_token"], tokens["refresh_token"]
    assert client.post("/api/v1/auth/refresh", headers=bearer(refresh)).status_code == 200
    assert client.get("/api/v1/users/me", headers=bearer(access)).status_code == 200
    assert client.post("/api/v1/auth/logout", headers=bearer(access)).status_code == 200
    assert client.get("/api/v1/users/me", headers=bearer(access)).json["error"]["code"] == "token_revoked"
    assert client.post("/api/v1/auth/refresh", headers=bearer(refresh)).json["error"]["code"] == "token_revoked"
    with lab_app.app_context():
        assert db.session.query(AuthSession).filter(AuthSession.revoked_at.is_not(None)).count() == 1
        missing_session = create_access_token(identity="1")
        expired = create_access_token(identity="1", expires_delta=timedelta(seconds=-1))
        wrong_issuer = pyjwt.encode({"sub": "1", "type": "access", "jti": "x", "iat": 1, "nbf": 1, "exp": 9999999999, "iss": "foreign-issuer", "sid": "invalid"}, lab_app.config["JWT_SECRET_KEY"], algorithm="HS256")
    assert client.get("/api/v1/users/me", headers=bearer(missing_session)).status_code == 401
    assert client.get("/api/v1/users/me", headers=bearer(expired)).json["error"]["code"] == "token_expired"
    assert client.get("/api/v1/users/me", headers=bearer(wrong_issuer)).status_code == 401


def test_secure_regressions_and_loopback(lab_app):
    client = lab_app.test_client()
    alice = login(client)["access_token"]
    for path in ("accounts/102", "orders/202", "documents/302"):
        assert client.get("/api/v1/"+path, headers=bearer(alice)).status_code == 404
    assert client.get("/api/v1/admin/users", headers=bearer(alice)).status_code == 403
    assert client.get("/api/v1/users/me").status_code == 401
    assert "internal_note" not in client.get("/api/v1/users/2", headers=bearer(alice)).json["data"]
    assert client.get("/api/v1/vulnerable/accounts/102", headers=bearer(alice)).status_code == 200
    for path in ("/health", "/api/v1/security/status", "/api/v1/auth/login", "/api/v1/vulnerable/users/1"):
        assert client.get(path, environ_base={"REMOTE_ADDR": "192.0.2.10"}).status_code == 403
    for _ in range(5):
        assert client.get("/api/v1/lab/rate-limit-demo").status_code == 200
    blocked = client.get("/api/v1/lab/rate-limit-demo")
    assert blocked.status_code == 429 and blocked.headers.get("Retry-After")


def test_analytics_comparison_remediation_and_pdf(lab_app):
    client, headers = analyst_client(lab_app)
    before = client.get("/api/v1/security/analytics", headers=headers).json["data"]
    assert before["total_security_tests"] == 0 and before["potential_vulnerabilities"] == 0
    assert before["total_api_endpoints"] > 20
    started = client.post("/api/v1/security/testing/runs", json={"scenarios": ["bola", "session", "exposure", "rate_limit", "function_auth"]}, headers=headers)
    assert started.status_code == 201, started.json
    run_id = started.json["data"]["id"]
    comparison = client.get("/api/v1/security/testing/comparisons?run_id="+run_id, headers=headers).json["data"]
    assert len(comparison["items"]) == 7
    assert all(item["regression_result"] == "passed" and item["secure_endpoint"] for item in comparison["items"])
    finding_id = comparison["items"][0]["finding_id"]
    verified = client.post(f"/api/v1/security/testing/findings/{finding_id}/verify-remediation", headers=headers)
    assert verified.status_code == 200 and verified.json["data"]["remediation_status"] == "secure_control_verified"
    reviewed = client.patch(f"/api/v1/security/testing/findings/{finding_id}", json={"notes": "Manual local review", "manually_verified": True}, headers=headers)
    assert reviewed.status_code == 200
    metrics = client.get("/api/v1/security/analytics", headers=headers).json["data"]
    assert (metrics["total_security_tests"], metrics["passed_tests"], metrics["failed_tests"]) == (26, 26, 0)
    assert (metrics["potential_vulnerabilities"], metrics["confirmed_vulnerabilities"], metrics["resolved_vulnerabilities"]) == (6, 1, 1)
    assert metrics["comparison"]["vulnerable_observations"] == 7
    assert len(metrics["severity_distribution"]) == 3
    report = client.post("/api/v1/security/testing/reports", json={"run_id": run_id}, headers=headers)
    assert report.status_code == 201, report.json
    report_id = report.json["data"]["id"]
    listed = client.get("/api/v1/security/testing/reports?run_id="+run_id, headers=headers).json["data"]
    assert len(listed) == 1 and listed[0]["id"] == report_id
    pdf = client.get(f"/api/v1/security/testing/reports/{report_id}/download", headers=headers)
    assert pdf.status_code == 200 and pdf.data.startswith(b"%PDF-") and pdf.headers["Cache-Control"] == "no-store"
    reader = PdfReader(BytesIO(pdf.data))
    text = "\n".join(page.extract_text() for page in reader.pages)
    for section in ("Executive summary", "Assessment scope", "API inventory", "Testing methodology", "Authentication testing results", "Authorization testing results", "BOLA / IDOR findings", "Data exposure findings", "Rate-limit test findings", "Evidence summary", "Severity distribution", "Recommended fixes", "Remediation implementation", "Regression test outcomes", "Final assessment summary", "Testing limitations"):
        assert section in text
    assert len(reader.pages) >= 3 and "26" in text
    with lab_app.app_context():
        assert db.session.query(GeneratedReport).count() == 1
    regular = login(client)["access_token"]
    assert client.get(f"/api/v1/security/testing/reports/{report_id}/download", headers=bearer(regular)).status_code == 403


def test_import_hardening_and_evidence_attachment(lab_app):
    client, headers = analyst_client(lab_app)
    dtd = '<!DOCTYPE issues [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><issues><issue><name>&xxe;</name><url>http://127.0.0.1:5001/api/v1/users/1</url></issue></issues>'
    rejected = client.post("/api/v1/security/testing/burp/import", json={"format": "xml", "content": dtd}, headers=headers)
    assert rejected.status_code == 400
    content = json.dumps({"issues": [{"name": "Manual local observation", "url": "http://127.0.0.1:5001/api/v1/users/1"}]})
    finding = client.post("/api/v1/security/testing/burp/import", json={"format": "json", "content": content}, headers=headers).json["data"][0]
    path = f"/api/v1/security/testing/findings/{finding['id']}/attachments"
    assert client.post(path, data={"file": (BytesIO(b"<svg>bad</svg>"), "attack.svg", "image/svg+xml")}, headers=headers).status_code == 400
    assert client.post(path, data={"file": (BytesIO(b"not a png"), "fake.png", "image/png")}, headers=headers).status_code == 400
    text_file = client.post(path, data={"file": (BytesIO(b"Bearer eyJabc.eyJdef.signature"), "../../evidence.txt", "text/plain")}, headers=headers)
    assert text_file.status_code == 201 and ".." not in text_file.json["data"]["filename"]
    attachment_id = text_file.json["data"]["id"]
    downloaded = client.get(f"/api/v1/security/testing/attachments/{attachment_id}/download", headers=headers)
    assert downloaded.status_code == 200 and b"signature" not in downloaded.data and downloaded.headers["X-Content-Type-Options"] == "nosniff"
    with lab_app.app_context():
        assert db.session.query(EvidenceAttachment).count() == 1
        assert db.session.query(VulnerabilityFinding).count() == 1
