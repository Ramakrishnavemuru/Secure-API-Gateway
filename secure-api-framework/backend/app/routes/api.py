from flask import Blueprint, current_app, request
from flask_jwt_extended import jwt_required
from app.extensions import db, limiter
from app.models import User, Account, Order, Document, ApiAccessLog, SecurityScenario
from app.schemas import user_public, user_exposed, resource_public
from app.security import current_user, role_required
from app.utils import ok, fail
from app.services.analytics import api_inventory, analytics

bp = Blueprint("api", __name__, url_prefix="/api/v1")
lab = Blueprint("lab", __name__, url_prefix="/api/v1/vulnerable")


def owned(model, id_, vulnerable=False):
    item = db.session.get(model, id_)
    if not item:
        return fail("Resource not found", 404, "not_found")
    if not vulnerable and item.owner_id != current_user().id and not current_user().has_role("Admin"):
        return fail("Resource not found", 404, "not_found")
    return ok(resource_public(item))


@bp.get("/users/me")
@jwt_required()
def me():
    return ok(user_public(current_user()))


@bp.get("/users/<int:id_>")
@jwt_required()
def user_profile(id_):
    user = db.session.get(User, id_)
    return ok(user_public(user)) if user else fail("User not found", 404, "not_found")


@bp.get("/accounts/<int:id_>")
@jwt_required()
def account(id_):
    return owned(Account, id_)


@bp.get("/orders/<int:id_>")
@jwt_required()
def order(id_):
    return owned(Order, id_)


@bp.get("/documents/<int:id_>")
@jwt_required()
def document(id_):
    return owned(Document, id_)


@bp.get("/admin/users")
@role_required("Admin")
def admin_users():
    return ok([user_public(u) for u in User.query.order_by(User.id).all()])


@bp.get("/lab/rate-limit-demo")
@limiter.limit("5 per minute")
def rate_demo():
    return ok({"message": "Harmless quota demo", "quota": "5 per minute"})


@bp.get("/security/scenarios")
@jwt_required()
def scenarios():
    return ok([{"id": s.id, "key": s.key, "title": s.title, "description": s.description} for s in SecurityScenario.query.order_by(SecurityScenario.id).all()])


@bp.get("/security/status")
def status():
    return ok({"mode": "vulnerable lab" if current_app.config["LAB_MODE"] else "secure", "lab_enabled": current_app.config["LAB_MODE"], "quota": "5 per minute", "api_version": "v1", "capabilities": {"pdf_reports": current_app.config["LAB_MODE"], "burp_import_export": current_app.config["LAB_MODE"], "burp_desktop_presence": "not checked", "database": "SQLite", "access_token_minutes": 15, "refresh_token_days": 7, "lab_request_budget": 6, "lab_bind": "127.0.0.1"}})


@bp.get("/security/inventory")
@jwt_required()
def inventory():
    return ok(api_inventory(current_app))


@bp.get("/security/analytics")
@jwt_required()
def dashboard_analytics():
    return ok(analytics(current_app))


@bp.get("/security/history")
@jwt_required()
def history():
    user = current_user()
    query = ApiAccessLog.query if user.has_role("Admin") or user.has_role("Security Analyst") else ApiAccessLog.query.filter_by(user_id=user.id)
    rows = query.order_by(ApiAccessLog.id.desc()).limit(100).all()
    return ok([{"id": row.id, "method": row.method, "path": row.path, "status_code": row.status_code, "occurred_at": row.occurred_at.isoformat()} for row in rows])


@bp.get("/security/test-users")
@jwt_required()
def test_users():
    if not (current_user().has_role("Security Analyst") or current_user().has_role("Admin")):
        return fail("Insufficient privileges", 403, "forbidden")
    return ok([user_public(u) for u in User.query.order_by(User.id).all()])


@lab.before_request
def localhost_only():
    if request.remote_addr not in ("127.0.0.1", "::1"):
        return fail("Lab is localhost only", 403, "localhost_only")


@lab.get("/users/<int:id_>")
def lab_user(id_):
    user = db.session.get(User, id_)
    return ok(user_exposed(user)) if user else fail("User not found", 404, "not_found")


@lab.get("/accounts/<int:id_>")
@jwt_required()
def lab_account(id_):
    return owned(Account, id_, vulnerable=True)


@lab.get("/orders/<int:id_>")
@jwt_required()
def lab_order(id_):
    return owned(Order, id_, vulnerable=True)


@lab.get("/documents/<int:id_>")
@jwt_required()
def lab_document(id_):
    return owned(Document, id_, vulnerable=True)


@lab.get("/admin/users")
@jwt_required()
def lab_admin_users():
    return ok([user_public(u) for u in User.query.order_by(User.id).all()])


@lab.get("/rate-limit-demo")
def lab_rate_demo():
    return ok({"message": "Intentionally unlimited harmless endpoint"})
