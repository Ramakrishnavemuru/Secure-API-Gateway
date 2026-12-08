import pytest
from app import create_app
from app.extensions import db
from app.services import seed


@pytest.fixture(params=[False, True], ids=["secure", "lab"])
def app(tmp_path, request):
    lab = request.param
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-only-app-secret",
        "JWT_SECRET_KEY": "test-only-jwt-secret-at-least-32-bytes-long",
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / ('lab.db' if lab else 'secure.db')}",
        "LAB_MODE": lab,
        "LAB_ISOLATED": lab,
        "CORS_ORIGINS": ["http://localhost:5173"],
    })
    with app.app_context():
        db.create_all()
        seed()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


def login(client, username="alice", password="AliceLab123!"):
    response = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200
    return response.json["data"]


def bearer(token):
    return {"Authorization": f"Bearer {token}"}
