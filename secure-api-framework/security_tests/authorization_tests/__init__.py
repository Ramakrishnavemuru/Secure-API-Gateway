from security_tests.scenarios import request_check


def run(client, tokens):
    checks = []
    for variant, path in (("secure", "/api/v1/admin/users"), ("vulnerable", "/api/v1/vulnerable/admin/users")):
        checks.append(request_check(client, "function_auth", variant, path, tokens["alice"], "alice", None, 403 if variant == "secure" else 200, "Regular user access to admin route", weakness=variant == "vulnerable"))
        checks.append(request_check(client, "function_auth", variant, path, tokens["admin"], "admin", None, 200, "Admin access to admin route"))
        checks.append(request_check(client, "function_auth", variant, path, None, "unauthenticated", None, 401, "Anonymous access to admin route"))
    checks.append(request_check(client, "function_auth", "secure", "/api/v1/security/testing/runs", tokens["analyst"], "analyst", None, 200, "Analyst can inspect security results"))
    checks.append(request_check(client, "function_auth", "secure", "/api/v1/security/testing/runs", tokens["alice"], "alice", None, 403, "Regular user cannot inspect security results"))
    return checks
