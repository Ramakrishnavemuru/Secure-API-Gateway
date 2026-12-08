from datetime import datetime, timezone
from uuid import uuid4
from flask import Blueprint, request, current_app
from flask_jwt_extended import create_access_token, create_refresh_token, get_jwt, get_jwt_identity, jwt_required
from sqlalchemy.exc import IntegrityError
from app.extensions import db, limiter
from app.models import User, Role, RevokedToken, AuditEvent, AuthSession
from app.schemas import user_public
from app.utils import ok, fail

bp = Blueprint("auth", __name__, url_prefix="/api/v1/auth")


@bp.post("/register")
@limiter.limit("10 per minute")
def register():
    body = request.get_json(silent=True) or {}
    name, email, password = body.get("username"), body.get("email"), body.get("password")
    if not isinstance(name, str) or not 3 <= len(name.strip()) <= 80 or not isinstance(email, str) or "@" not in email or len(email.strip()) > 255 or not isinstance(password, str) or len(password) < 10:
        return fail("Provide username (3-80), email and password (10+ characters)", 400, "validation_error")
    role = Role.query.filter_by(name="Regular User").first()
    if not role:
        role = Role(name="Regular User")
        db.session.add(role)
    user = User(username=name.strip(), email=email.lower().strip(), roles=[role])
    user.set_password(password)
    db.session.add(user)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return fail("Username or email already exists", 409, "conflict")
    return ok(user_public(user), 201)


@bp.post("/login")
@limiter.limit("60 per minute")
def login():
    body = request.get_json(silent=True) or {}
    user = User.query.filter_by(username=body.get("username") if isinstance(body.get("username"), str) else "").first()
    if not user or not isinstance(body.get("password"), str) or not user.check_password(body["password"]):
        return fail("Invalid credentials", 401, "invalid_credentials")
    identity = str(user.id)
    session_id = str(uuid4())
    db.session.add(AuthSession(id=session_id, user_id=user.id, expires_at=datetime.now(timezone.utc) + current_app.config["JWT_REFRESH_TOKEN_EXPIRES"]))
    db.session.add(AuditEvent(actor_id=user.id, action="login", details="Successful login"))
    db.session.commit()
    claims = {"sid": session_id}
    return ok({"access_token": create_access_token(identity=identity, additional_claims=claims), "refresh_token": create_refresh_token(identity=identity, additional_claims=claims), "user": user_public(user)})


@bp.post("/refresh")
@limiter.limit("30 per minute")
@jwt_required(refresh=True)
def refresh():
    return ok({"access_token": create_access_token(identity=get_jwt_identity(), additional_claims={"sid": get_jwt()["sid"]})})


@bp.post("/logout")
@jwt_required(verify_type=False)
def logout():
    claims = get_jwt()
    session = db.session.get(AuthSession, claims["sid"])
    session.revoked_at = datetime.now(timezone.utc)
    db.session.add(RevokedToken(jti=claims["jti"], expires_at=datetime.fromtimestamp(claims["exp"], timezone.utc)))
    db.session.add(AuditEvent(actor_id=int(get_jwt_identity()), action="logout", details="Token revoked"))
    db.session.commit()
    return ok({"message": "Token revoked"})
