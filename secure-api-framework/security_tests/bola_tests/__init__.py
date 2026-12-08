from security_tests.fixtures import RESOURCES
from security_tests.scenarios import request_check


def run(client, tokens):
    checks = []
    for resource, (alice_id, _bob_id) in RESOURCES.items():
        secure = f"/api/v1/{resource}/{alice_id}"
        vulnerable = f"/api/v1/vulnerable/{resource}/{alice_id}"
        baseline = client.request("GET", secure, token=tokens["alice"])
        if baseline.status_code != 200:
            raise RuntimeError(f"Seeded owner baseline failed for {secure}: {baseline.status_code}")
        checks.append(request_check(client, "bola", "secure", secure, tokens["bob"], "bob", "alice", 404, "Bob must not read Alice's seeded resource"))
        checks.append(request_check(client, "bola", "vulnerable", vulnerable, tokens["bob"], "bob", "alice", 200, "Lab omits the ownership check for Alice's seeded resource", weakness=True))
    return checks
