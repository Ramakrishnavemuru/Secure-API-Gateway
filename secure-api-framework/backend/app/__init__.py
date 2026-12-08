from pathlib import Path
import sys
import re
from dotenv import load_dotenv
from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_jwt_extended import get_jwt_identity, verify_jwt_in_request
from flask_limiter.errors import RateLimitExceeded
from werkzeug.exceptions import HTTPException
from app.config import Config
from app.extensions import db, jwt, migrate, limiter
from app.models import RevokedToken, ApiAccessLog, AuthSession
from datetime import datetime, timezone
from app.middleware.logging import configure_logging
from app.utils import ok, fail


def create_app(test_config=None):
    project_root = str(Path(__file__).resolve().parents[2])
    if project_root not in sys.path:
        sys.path.insert(0, project_root)
    load_dotenv(Path(__file__).resolve().parent.parent / ".env")
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config is None:
        app.config.update(Config.from_environment(lab=False))
    else:
        app.config.update(test_config)
    if app.config.get("LAB_MODE") and not app.config.get("LAB_ISOLATED", False):
        raise RuntimeError("Vulnerable routes require the isolated lab launcher")
    if app.config.get("LAB_MODE") and not app.config["SQLALCHEMY_DATABASE_URI"].startswith("sqlite:"):
        raise RuntimeError("Lab database must be SQLite")
    db.init_app(app)
    jwt.init_app(app)
    migrate.init_app(app, db)
    limiter.init_app(app)
    CORS(app, resources={r"/api/*": {"origins": app.config.get("CORS_ORIGINS", [])}})
    configure_logging(app)

    from app.routes.auth import bp as auth_bp
    from app.routes.api import bp as api_bp, lab as lab_bp
    from app.routes.security_testing import bp as testing_bp
    app.register_blueprint(auth_bp)
    app.register_blueprint(api_bp)
    if app.config.get("LAB_MODE"):
        app.register_blueprint(lab_bp)
        app.register_blueprint(testing_bp)

    @app.before_request
    def enforce_lab_loopback():
        if app.config.get("LAB_MODE") and request.remote_addr not in ("127.0.0.1", "::1"):
            return fail("The synthetic lab accepts loopback requests only", 403, "localhost_only")

    @jwt.token_in_blocklist_loader
    def token_revoked(_header, claims):
        if RevokedToken.query.filter_by(jti=claims["jti"]).first() is not None:
            return True
        session_id = claims.get("sid")
        session = db.session.get(AuthSession, session_id) if session_id else None
        if session is None or session.revoked_at is not None or session.user_id != int(claims["sub"]):
            return True
        return session.expires_at.replace(tzinfo=timezone.utc) <= datetime.now(timezone.utc)

    @jwt.invalid_token_loader
    def invalid_token(reason):
        return fail("Invalid token", 401, "invalid_token")

    @jwt.expired_token_loader
    def expired_token(_header, _claims):
        return fail("Token expired", 401, "token_expired")

    @jwt.revoked_token_loader
    def revoked_token(_header, _claims):
        return fail("Token revoked", 401, "token_revoked")

    @jwt.unauthorized_loader
    def missing_token(reason):
        return fail("Authentication required", 401, "authentication_required")

    @jwt.needs_fresh_token_loader
    def fresh_token(_header, _claims):
        return fail("Fresh token required", 401, "fresh_token_required")

    @app.errorhandler(HTTPException)
    def http_error(error):
        if isinstance(error, RateLimitExceeded):
            return fail("Request quota exceeded", 429, "rate_limit_exceeded")
        return fail(error.description, error.code, error.name.lower().replace(" ", "_"))

    @app.errorhandler(Exception)
    def internal_error(error):
        app.logger.exception("Unhandled API error")
        return fail("Internal server error", 500, "internal_error")

    @app.after_request
    def log_request(response):
        if request.path.startswith("/api/"):
            identity = None
            try:
                verify_jwt_in_request(optional=True)
                identity = get_jwt_identity()
            except Exception:
                # Invalid, expired and revoked requests are still recorded without an actor.
                pass
            try:
                if not app.config.get("TESTING"):
                    db.session.add(ApiAccessLog(user_id=int(identity) if identity else None, method=request.method, path=request.path[:255], status_code=response.status_code))
                    db.session.commit()
                app.logger.info("api_request", extra={"method": request.method, "path": request.path, "status_code": response.status_code, "user_id": int(identity) if identity else None})
            except Exception:
                db.session.rollback()
                app.logger.exception("Failed to log API access")
        return response

    @app.get("/health")
    def health():
        return ok({"status": "ok", "mode": "vulnerable lab" if app.config["LAB_MODE"] else "secure"})

    @app.get("/api/openapi.json")
    def openapi():
        paths = {}
        for rule in app.url_map.iter_rules():
            if not rule.rule.startswith("/api/v1/"):
                continue
            path = rule.rule.replace("<int:", "{").replace("<", "{").replace(">", "}")
            operations = {}
            for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
                operation = {"summary": rule.endpoint.replace(".", " "), "responses": {"200": {"description": "JSON response"}, "400": {"description": "JSON error"}, "401": {"description": "Authentication required"}, "403": {"description": "Forbidden"}, "404": {"description": "Not found"}}}
                parameters = re.findall(r"\{([^}]+)\}", path)
                if parameters:
                    operation["parameters"] = [{"name": name, "in": "path", "required": True, "schema": {"type": "string" if name in {"run_id", "report_id", "attachment_id"} else "integer"}} for name in parameters]
                if method == "POST" and path in ("/api/v1/auth/register", "/api/v1/auth/login"):
                    props = {"username": {"type": "string"}, "password": {"type": "string", "format": "password"}}
                    if path.endswith("register"):
                        props["email"] = {"type": "string", "format": "email"}
                    operation["requestBody"] = {"required": True, "content": {"application/json": {"schema": {"type": "object", "properties": props, "required": list(props)}}}}
                elif method in ("POST", "PATCH") and path not in ("/api/v1/auth/refresh", "/api/v1/auth/logout"):
                    operation["requestBody"] = {"required": True, "content": {"application/json": {"schema": {"type": "object"}}}}
                public = path in ("/api/v1/auth/register", "/api/v1/auth/login", "/api/v1/security/status", "/api/v1/lab/rate-limit-demo", "/api/v1/vulnerable/rate-limit-demo") or path.startswith("/api/v1/vulnerable/users/")
                if not public:
                    operation["security"] = [{"BearerAuth": []}]
                if path.startswith("/api/v1/vulnerable/"):
                    operation["description"] = "Intentionally insecure training endpoint. Local synthetic lab only."
                operations[method.lower()] = operation
            paths[path] = operations
        return jsonify({"openapi": "3.0.3", "info": {"title": "Secure API Framework", "version": "1.0.0"}, "servers": [{"url": "http://127.0.0.1:5001" if app.config["LAB_MODE"] else "http://127.0.0.1:5000"}], "components": {"securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}}}, "paths": paths})

    @app.get("/api/docs")
    def docs():
        return '<!doctype html><title>API documentation</title><script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script><link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css"><div id="swagger-ui"></div><script>SwaggerUIBundle({url:"/api/openapi.json",dom_id:"#swagger-ui"})</script>'

    @app.cli.command("seed")
    def seed_command():
        from app.services import seed
        seed()
        print("Synthetic fixtures seeded")

    return app


def create_lab_app():
    load_dotenv(Path(__file__).resolve().parent.parent / ".env")
    config = Config.from_environment(lab=True)
    config["LAB_ISOLATED"] = True
    return create_app(config)
