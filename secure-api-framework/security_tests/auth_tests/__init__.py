from security_tests.scenarios import request_check
from security_tests.fixtures import USERS


def invalidate_signature(token):
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Expected a signed JWT")
    first = "A" if parts[2][0] != "A" else "B"
    return f"{parts[0]}.{parts[1]}.{first}{parts[2][1:]}"


def run(client, tokens, expired_token):
    checks = [
        request_check(client, "session", "secure", "/api/v1/users/me", None, "unauthenticated", None, 401, "Missing JWT rejected"),
        request_check(client, "session", "secure", "/api/v1/users/me", expired_token, "alice", None, 401, "Expired JWT rejected"),
        request_check(client, "session", "secure", "/api/v1/users/me", invalidate_signature(tokens["alice"]), "alice", None, 401, "Invalid JWT signature rejected"),
        request_check(client, "session", "secure", "/api/v1/users/me", tokens["alice"], "alice", None, 200, "Valid JWT accepted"),
        request_check(client, "session", "secure", "/api/v1/users/1", None, "unauthenticated", "alice", 401, "Secure profile requires authentication"),
        request_check(client, "session", "vulnerable", "/api/v1/vulnerable/users/1", None, "unauthenticated", "alice", 200, "Lab profile omits authentication", weakness=True),
    ]
    logout_token = client.login("alice", USERS)
    checks.append(request_check(client, "session", "secure", "/api/v1/auth/logout", logout_token, "alice", None, 200, "Logout revokes the presented token", method="POST"))
    checks.append(request_check(client, "session", "secure", "/api/v1/users/me", logout_token, "alice", None, 401, "Revoked token rejected after logout"))
    return checks
