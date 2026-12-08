import json
from xml.etree import ElementTree
from security_tests.engine.client import validate_base_url, PATH
from security_tests.evidence import redact_text

REQUESTS = [
    ("BOLA secure", "GET", "/api/v1/accounts/101"),
    ("BOLA lab", "GET", "/api/v1/vulnerable/accounts/101"),
    ("Admin secure", "GET", "/api/v1/admin/users"),
    ("Admin lab", "GET", "/api/v1/vulnerable/admin/users"),
    ("Profile secure", "GET", "/api/v1/users/1"),
    ("Profile lab", "GET", "/api/v1/vulnerable/users/1"),
    ("Rate secure", "GET", "/api/v1/lab/rate-limit-demo"),
    ("Rate lab", "GET", "/api/v1/vulnerable/rate-limit-demo"),
]


def export_requests(format_name):
    if format_name == "repeater":
        content = "\n\n".join(f"### {title}\n{method} {path} HTTP/1.1\nHost: 127.0.0.1:5001\n" + ("Authorization: Bearer {{ACCESS_TOKEN}}\n" if "Rate" not in title and "Profile lab" != title else "") + "Connection: close\n" for title, method, path in REQUESTS)
        return "local_lab_repeater.txt", content + "\n"
    if format_name == "http":
        content = "\n\n".join(f"### {title}\n{method} http://127.0.0.1:5001{path}\nAuthorization: Bearer {{{{ACCESS_TOKEN}}}}" if "Rate" not in title and "Profile lab" != title else f"### {title}\n{method} http://127.0.0.1:5001{path}" for title, method, path in REQUESTS)
        return "local_lab_repeater.http", content + "\n"
    if format_name == "json":
        return "local_lab_requests.json", json.dumps({"name": "Local synthetic lab", "requests": [{"name": title, "method": method, "url": f"http://127.0.0.1:5001{path}", "headers": {"Authorization": "Bearer {{ACCESS_TOKEN}}"} if "Rate" not in title and "Profile lab" != title else {}} for title, method, path in REQUESTS]}, indent=2)
    raise ValueError("Supported export formats: repeater, http, json")


def _local_url(url):
    if not isinstance(url, str) or not url.startswith(("http://127.0.0.1:5001/api/v1/", "http://localhost:5001/api/v1/")):
        raise ValueError("Imported issue URL must be a local lab API URL")
    base, path = url.split("/api/v1/", 1)
    validate_base_url(base)
    if not path or "?" in path or "#" in path:
        raise ValueError("Imported issue URL must be a local lab API path")
    local_path = "/api/v1/" + path
    if not PATH.fullmatch(local_path):
        raise ValueError("Imported issue path is outside the seeded local lab allowlist")
    return local_path


def parse_findings(format_name, content):
    if not isinstance(content, str) or len(content.encode()) > 262144:
        raise ValueError("Import must be text under 256 KiB")
    if format_name == "json":
        parsed = json.loads(content)
        items = parsed.get("issues") if isinstance(parsed, dict) else parsed
        if not isinstance(items, list):
            raise ValueError("JSON must contain an issues array")
        raw = [{"title": i.get("name") or i.get("title"), "url": i.get("url"), "severity": i.get("severity", "information"), "confidence": i.get("confidence", "tentative"), "status": i.get("status"), "method": i.get("method", "GET"), "notes": i.get("notes", "")} for i in items if isinstance(i, dict)]
    elif format_name == "xml":
        if "<!DOCTYPE" in content.upper() or "<!ENTITY" in content.upper():
            raise ValueError("DTD and entity declarations are not accepted")
        root = ElementTree.fromstring(content)
        raw = [{"title": i.findtext("name"), "url": i.findtext("url"), "severity": i.findtext("severity") or "information", "confidence": i.findtext("confidence") or "tentative", "status": i.findtext("status"), "method": i.findtext("method") or "GET", "notes": i.findtext("issueDetail") or ""} for i in root.findall(".//issue")]
    else:
        raise ValueError("Supported import formats: xml, json")
    if len(raw) > 50:
        raise ValueError("Import is limited to 50 local issues")
    findings = []
    for item in raw:
        path = _local_url(item["url"])
        title = redact_text(str(item["title"] or "Manual finding"), 160)
        severity = str(item["severity"]).lower()
        if severity not in ("high", "medium", "low", "information", "info"):
            severity = "information"
        method = str(item["method"]).upper()
        if method not in ("GET", "POST"):
            method = "GET"
        findings.append({"title": title, "endpoint": path, "method": method, "severity": severity, "confidence": redact_text(str(item["confidence"]), 20), "notes": redact_text(str(item["notes"]), 1000), "status_code": redact_text(str(item["status"]), 20) if item["status"] is not None else None})
    return findings
