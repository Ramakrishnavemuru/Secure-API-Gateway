from dataclasses import dataclass, field
from uuid import uuid4
from time import perf_counter
from security_tests.evidence import response_evidence

KEYS = ("bola", "session", "exposure", "rate_limit", "function_auth")
CLASSIFICATIONS = {
    "bola": ("API1: Broken Object Level Authorization", "high", "Cross-user access to owned synthetic resources", "Enforce ownership checks on every object lookup"),
    "session": ("API2: Broken Authentication", "medium", "Unauthenticated profile access", "Require JWT authentication on protected profiles"),
    "exposure": ("API3: Broken Object Property Level Authorization", "low", "Extra synthetic profile fields are disclosed", "Use an explicit approved response schema"),
    "rate_limit": ("API4: Unrestricted Resource Consumption", "low", "Harmless endpoint lacks the declared quota", "Apply the five-per-minute quota"),
    "function_auth": ("API5: Broken Function Level Authorization", "high", "Regular users can reach an admin function", "Require the Admin role on the route"),
}


@dataclass
class Check:
    scenario: str
    variant: str
    endpoint: str
    method: str
    test_user: str
    resource_owner: str | None
    expected_status: int
    actual_status: int | None
    evidence_summary: str
    response: dict = field(default_factory=dict)
    error: str | None = None
    duration_ms: int = 0
    weakness: bool = False
    test_id: str = field(default_factory=lambda: str(uuid4()))

    @property
    def passed(self):
        return self.error is None and self.actual_status == self.expected_status

    @property
    def outcome(self):
        if self.error:
            return "error"
        if not self.passed:
            return "unexpected"
        return "weakness_detected" if self.weakness else "protected"


def request_check(client, scenario, variant, path, token, user, owner, expected, summary, method="GET", weakness=False):
    start = perf_counter()
    try:
        response = client.request(method, path, token=token)
        return Check(scenario, variant, path, method, user, owner, expected, response.status_code, summary, response_evidence(response), duration_ms=round((perf_counter()-start)*1000), weakness=weakness)
    except Exception as exc:
        return Check(scenario, variant, path, method, user, owner, expected, None, summary, error=f"{type(exc).__name__}: {exc}", duration_ms=round((perf_counter()-start)*1000))
