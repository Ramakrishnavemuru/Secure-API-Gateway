from time import perf_counter
from security_tests.scenarios import Check
from security_tests.evidence import response_evidence

QUOTA = 5
BUDGET = 6


def run(client, _tokens, reset_quota):
    checks = []
    for variant, path, expected in (("secure", "/api/v1/lab/rate-limit-demo", 429), ("vulnerable", "/api/v1/vulnerable/rate-limit-demo", 200)):
        if variant == "secure":
            reset_quota()
        start = perf_counter()
        try:
            responses = [client.request("GET", path) for _ in range(BUDGET)]
            statuses = [r.status_code for r in responses]
            check = Check("rate_limit", variant, path, "GET", "unauthenticated", None, expected, statuses[-1], f"Sent {BUDGET} requests (budget {BUDGET}); statuses: {statuses}; Retry-After: {responses[-1].headers.get('Retry-After', 'absent')}", {"requests_sent": BUDGET, "statuses": statuses, "final_response": response_evidence(responses[-1])}, duration_ms=round((perf_counter()-start)*1000), weakness=variant == "vulnerable")
            expected_sequence = [200] * QUOTA + [expected]
            if statuses != expected_sequence:
                check.error = f"Expected bounded sequence {expected_sequence}, observed {statuses}"
            if variant == "secure" and statuses[-1] == 429:
                retry_after = responses[-1].headers.get("Retry-After")
                if retry_after is None or not retry_after.isdigit() or int(retry_after) < 0:
                    check.error = "Configured Retry-After header is missing or invalid"
            checks.append(check)
        except Exception as exc:
            checks.append(Check("rate_limit", variant, path, "GET", "unauthenticated", None, expected, None, "Rate-limit request failed", error=f"{type(exc).__name__}: {exc}", duration_ms=round((perf_counter()-start)*1000)))
    return checks
