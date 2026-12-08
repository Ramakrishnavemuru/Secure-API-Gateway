from datetime import timedelta
from flask_jwt_extended import create_access_token
from app.extensions import db
from app.models import User, Role, Account, Order, Document, Transaction, SecurityScenario, ApiAccessLog, TestExecutionResult as ExecutionResultModel, VulnerabilityFinding, AuditEvent
from conftest import login, bearer


def test_startup_models_and_seed(client, app):
    assert client.get("/health").status_code == 200
    assert client.get("/api/openapi.json").json["openapi"] == "3.0.3"
    with app.app_context():
        for model in (User, Role, Account, Order, Document, Transaction, SecurityScenario):
            assert db.session.query(model).count() > 0
        for model in (ApiAccessLog, ExecutionResultModel, VulnerabilityFinding, AuditEvent):
            assert db.session.query(model).count() == 0
        assert db.session.get(Account, 102).owner.username == "bob"
        assert db.session.get(User, 1).password_hash != "AliceLab123!"


def test_registration_and_auth(client):
    assert client.post("/api/v1/auth/register", json={"username": "newuser", "email": "new@lab.invalid", "password": "longpassword123"}).status_code == 201
    assert client.post("/api/v1/auth/register", json={"username": "newuser", "email": "other@lab.invalid", "password": "longpassword123"}).status_code == 409
    assert client.post("/api/v1/auth/register", json={"username": "x"}).status_code == 400
    assert client.post("/api/v1/auth/login", json={"username": "alice", "password": "bad"}).status_code == 401
    tokens = login(client)
    assert client.get("/api/v1/users/me", headers=bearer(tokens["access_token"])).json["data"]["username"] == "alice"
    assert client.post("/api/v1/auth/refresh", headers=bearer(tokens["refresh_token"])).status_code == 200
    assert client.get("/api/v1/users/me").status_code == 401


def test_revoked_expired_and_logout(client, app):
    tokens = login(client)
    assert client.post("/api/v1/auth/logout", headers=bearer(tokens["access_token"])).status_code == 200
    revoked = client.get("/api/v1/users/me", headers=bearer(tokens["access_token"]))
    assert revoked.status_code == 401 and revoked.json["error"]["code"] == "token_revoked"
    with app.app_context():
        expired = create_access_token(identity="1", expires_delta=timedelta(seconds=-1))
    assert client.get("/api/v1/users/me", headers=bearer(expired)).json["error"]["code"] == "token_expired"
    assert client.post("/api/v1/auth/logout", headers=bearer(tokens["refresh_token"])).status_code == 401
    assert client.post("/api/v1/auth/refresh", headers=bearer(tokens["refresh_token"])).status_code == 401


def test_secure_permissions(client):
    alice = login(client)["access_token"]
    for path in ("accounts/102", "orders/202", "documents/302"):
        assert client.get("/api/v1/" + path, headers=bearer(alice)).status_code == 404
    assert client.get("/api/v1/accounts/101", headers=bearer(alice)).status_code == 200
    assert client.get("/api/v1/admin/users", headers=bearer(alice)).status_code == 403
    admin = login(client, "admin", "AdminLab123!")["access_token"]
    assert client.get("/api/v1/admin/users", headers=bearer(admin)).status_code == 200
    assert client.get("/api/v1/accounts/102", headers=bearer(admin)).status_code == 200
    profile = client.get("/api/v1/users/2", headers=bearer(alice)).json["data"]
    assert "email" not in profile and "internal_note" not in profile and "password_hash" not in profile


def test_lab_behavior(client, app):
    alice = login(client)["access_token"]
    if app.config["LAB_MODE"]:
        for path in ("accounts/102", "orders/202", "documents/302"):
            assert client.get("/api/v1/vulnerable/" + path, headers=bearer(alice)).status_code == 200
        profile = client.get("/api/v1/vulnerable/users/2").json["data"]
        assert "email" in profile and "internal_note" in profile and "password_hash" not in profile
        assert client.get("/api/v1/vulnerable/admin/users", headers=bearer(alice)).status_code == 200
        assert client.get("/api/v1/vulnerable/users/2", environ_base={"REMOTE_ADDR": "192.0.2.1"}).status_code == 403
        for _ in range(7):
            assert client.get("/api/v1/vulnerable/rate-limit-demo").status_code == 200
    else:
        assert client.get("/api/v1/vulnerable/accounts/102", headers=bearer(alice)).status_code == 404


def test_rate_limit_and_errors(client):
    for _ in range(5):
        assert client.get("/api/v1/lab/rate-limit-demo").status_code == 200
    assert client.get("/api/v1/lab/rate-limit-demo").status_code == 429
    assert client.get("/missing").json["error"]["code"] == "not_found"
    assert client.get("/api/v1/accounts/9999", headers=bearer(login(client)["access_token"])).status_code == 404


def test_status_and_scenarios(client, app):
    status = client.get("/api/v1/security/status").json["data"]
    assert status["lab_enabled"] == app.config["LAB_MODE"]
    token = login(client)["access_token"]
    assert len(client.get("/api/v1/security/scenarios", headers=bearer(token)).json["data"]) == 5
    assert client.get("/api/v1/security/test-users", headers=bearer(token)).status_code == 403
    analyst = login(client, "analyst", "AnalystLab123!")["access_token"]
    assert len(client.get("/api/v1/security/test-users", headers=bearer(analyst)).json["data"]) == 4
