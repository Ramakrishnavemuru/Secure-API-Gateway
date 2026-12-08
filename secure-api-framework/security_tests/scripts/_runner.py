import argparse
import json
from security_tests.engine.client import LocalLabClient, APPROVED_BASE
from security_tests.fixtures import USERS
from security_tests import bola_tests, data_exposure_tests, authorization_tests
from security_tests.scenarios import request_check


def execute_cli(kind, base_url):
    client = LocalLabClient(base_url=base_url)
    try:
        status = client.request("GET", "/api/v1/security/status")
        if status.status_code != 200 or not status.json().get("data", {}).get("lab_enabled"):
            raise RuntimeError("The isolated local lab is unavailable or disabled")
        if kind == "bola":
            tokens = {name: client.login(name, USERS) for name in ("alice", "bob")}
            checks = bola_tests.run(client, tokens)
        elif kind == "function_auth":
            tokens = {name: client.login(name, USERS) for name in USERS}
            checks = authorization_tests.run(client, tokens)
        elif kind == "exposure":
            checks = data_exposure_tests.run(client, {"alice": client.login("alice", USERS)})
        elif kind == "missing_auth":
            checks = [request_check(client, "session", "secure", "/api/v1/users/1", None, "unauthenticated", "alice", 401, "Secure profile requires JWT"), request_check(client, "session", "vulnerable", "/api/v1/vulnerable/users/1", None, "unauthenticated", "alice", 200, "Lab profile is accessible without JWT", weakness=True)]
        elif kind == "rate_limit":
            checks = []
            for variant, path in (("secure", "/api/v1/lab/rate-limit-demo"), ("vulnerable", "/api/v1/vulnerable/rate-limit-demo")):
                statuses = [client.request("GET", path).status_code for _ in range(6)]
                checks.append({"variant": variant, "endpoint": path, "requests_sent": 6, "statuses": statuses, "passed": 429 in statuses if variant == "secure" else statuses == [200]*6})
            return {"scenario": kind, "target": APPROVED_BASE, "checks": checks, "passed": all(c["passed"] for c in checks)}
        else:
            raise ValueError("Unknown scenario")
        results = [{"test_id": c.test_id, "variant": c.variant, "endpoint": c.endpoint, "method": c.method, "expected_status": c.expected_status, "actual_status": c.actual_status, "outcome": c.outcome, "evidence_summary": c.evidence_summary, "passed": c.passed} for c in checks]
        return {"scenario": kind, "target": APPROVED_BASE, "checks": results, "passed": all(c.passed for c in checks)}
    finally:
        client.close()


def main(kind):
    parser = argparse.ArgumentParser(description=f"Bounded local lab proof of concept: {kind}")
    parser.add_argument("--base-url", default=APPROVED_BASE, help="Only http://127.0.0.1:5001 or localhost:5001 is accepted")
    args = parser.parse_args()
    try:
        result = execute_cli(kind, args.base_url)
    except Exception as exc:
        result = {"scenario": kind, "target": APPROVED_BASE, "checks": [], "passed": False, "error": f"{type(exc).__name__}: {exc}"}
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1
