import json
import re
from security_tests.fixtures import USERS

SENSITIVE_KEYS = {"authorization", "access_token", "refresh_token", "password", "password_hash", "email", "private_contact", "internal_note", "internal_notes", "account_metadata", "admin_only_details"}


def redact_text(value, limit=500):
    value = re.sub(r"(?i)Bearer\s+[A-Za-z0-9._-]+", "Bearer [REDACTED]", value)
    value = re.sub(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b", "[REDACTED JWT]", value)
    value = re.sub(r"(?i)(password\s*[:=]\s*)\S+", r"\1[REDACTED]", value)
    for fixture in USERS.values():
        value = value.replace(fixture["password"], "[REDACTED]")
    return value[:limit]


def sanitize(value):
    if isinstance(value, dict):
        return {str(k): "[REDACTED]" if str(k).lower() in SENSITIVE_KEYS else sanitize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize(v) for v in value[:20]]
    if isinstance(value, str):
        return redact_text(value)
    return value


def response_evidence(response):
    try:
        body = response.json()
    except (ValueError, AttributeError):
        body = {"non_json_response": True, "preview": sanitize(response.text[:200])}
    headers = {k: v for k, v in response.headers.items() if k.lower() in ("content-type", "retry-after", "x-ratelimit-limit", "x-ratelimit-remaining")}
    return {"status": response.status_code, "headers": headers, "body": sanitize(body)}


def json_text(value):
    return json.dumps(sanitize(value), separators=(",", ":"))
