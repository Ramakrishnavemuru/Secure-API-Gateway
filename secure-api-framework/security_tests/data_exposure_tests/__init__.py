from security_tests.scenarios import request_check

APPROVED_PROFILE_FIELDS = {"id", "username", "roles"}
SYNTHETIC_SENSITIVE = {"internal_note", "internal_notes", "email", "private_contact", "account_metadata", "admin_only_details"}


def unexpected_fields(body):
    if not isinstance(body, dict) or not isinstance(body.get("data"), dict):
        raise ValueError("Malformed profile response")
    return sorted(set(body["data"]) - APPROVED_PROFILE_FIELDS)


def run(client, _tokens):
    checks = []
    for variant, path, expected in (("secure", "/api/v1/users/1", 200), ("vulnerable", "/api/v1/vulnerable/users/1", 200)):
        token = _tokens["alice"] if variant == "secure" else None
        check = request_check(client, "exposure", variant, path, token, "alice" if token else "unauthenticated", "alice", expected, "Compare response fields with the approved public profile schema", weakness=variant == "vulnerable")
        if check.error is None and check.actual_status == 200:
            try:
                extra = unexpected_fields(check.response["body"])
                check.evidence_summary = f"Unexpected fields: {', '.join(extra) if extra else 'none'}; synthetic sensitive: {', '.join(sorted(set(extra)&SYNTHETIC_SENSITIVE)) or 'none'}"
                if (variant == "secure" and extra) or (variant == "vulnerable" and not extra):
                    check.error = "Response fields did not match the expected policy"
            except ValueError as exc:
                check.error = str(exc)
        checks.append(check)
    return checks
