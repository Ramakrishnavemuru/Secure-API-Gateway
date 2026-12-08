from functools import wraps
from flask_jwt_extended import get_jwt_identity, verify_jwt_in_request
from app.models import User
from app.extensions import db
from app.utils import fail


def current_user():
    return db.session.get(User, int(get_jwt_identity()))


def role_required(role):
    def outer(fn):
        @wraps(fn)
        def inner(*args, **kwargs):
            verify_jwt_in_request()
            user = current_user()
            if not user or not user.has_role(role):
                return fail("Insufficient privileges", 403, "forbidden")
            return fn(*args, **kwargs)
        return inner
    return outer
