from collections import Counter, defaultdict
import json
from app.extensions import db
from app.models import SecurityTestRun, TestExecutionResult, VulnerabilityFinding, GeneratedReport


def api_inventory(app):
    rows = []
    for rule in app.url_map.iter_rules():
        if not rule.rule.startswith("/api/v1/"):
            continue
        path = rule.rule
        for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
            public = path in ("/api/v1/auth/login", "/api/v1/auth/register", "/api/v1/security/status", "/api/v1/lab/rate-limit-demo", "/api/v1/vulnerable/rate-limit-demo") or path.startswith("/api/v1/vulnerable/users/")
            auth = "none" if public else "refresh JWT" if path == "/api/v1/auth/refresh" else "access JWT"
            roles = ["Admin"] if path == "/api/v1/admin/users" else ["Admin", "Security Analyst"] if path.startswith("/api/v1/security/testing/") or path == "/api/v1/security/test-users" else []
            if path.startswith("/api/v1/vulnerable/"):
                label = "Intentionally insecure local lab"
            elif "admin" in path:
                label = "Admin function"
            elif any(f"/{part}/" in path for part in ("accounts", "orders", "documents")):
                label = "Ownership required"
            else:
                label = "Secure API"
            req = {"username": "string", "password": "string"} if path == "/api/v1/auth/login" else {"username": "string", "email": "email", "password": "string"} if path == "/api/v1/auth/register" else {"scenarios": "predefined scenario key[]"} if path == "/api/v1/security/testing/runs" and method == "POST" else {}
            resp = {"id": "integer", "username": "string", "roles": "string[]"} if "/users/" in path and "vulnerable" not in path else {"data": "JSON object or array", "error": "error object or null"}
            example = path.replace("<int:id_>", "101").replace("<int:result_id>", "1").replace("<int:finding_id>", "1").replace("<run_id>", "{run-uuid}")
            rows.append({"path": path, "method": method, "authentication": auth, "roles": roles, "request_schema": req, "response_schema": resp, "example": f"{method} http://127.0.0.1:{5001 if app.config['LAB_MODE'] else 5000}{example}", "label": label})
    return sorted(rows, key=lambda row: (row["path"], row["method"]))


def analytics(app):
    results = db.session.query(TestExecutionResult).filter(TestExecutionResult.run_id.is_not(None)).all()
    findings = db.session.query(VulnerabilityFinding).all()
    runs = db.session.query(SecurityTestRun).order_by(SecurityTestRun.started_at.desc()).all()
    reports = db.session.query(GeneratedReport).count()
    severity = Counter(f.severity for f in findings)
    categories = Counter((f.vulnerability_type or "Unclassified").split(":")[0] for f in findings)
    trends = defaultdict(lambda: {"runs": 0, "passed": 0, "failed": 0})
    for run in runs:
        trends[run.started_at.date().isoformat()]["runs"] += 1
    for row in results:
        day = row.executed_at.date().isoformat()
        trends[day]["passed" if row.passed else "failed"] += 1
    authz = [r for r in results if (r.classification or "").startswith(("API1", "API5"))]
    secured = [r for r in results if r.variant == "secure"]
    vulnerable = [r for r in results if r.variant == "vulnerable"]
    confirmed = sum(f.manually_verified for f in findings)
    resolved = sum(f.remediation_status == "secure_control_verified" for f in findings)
    return {
        "mode": "vulnerable lab" if app.config["LAB_MODE"] else "secure",
        "total_api_endpoints": len(api_inventory(app)),
        "total_security_tests": len(results),
        "passed_tests": sum(r.passed for r in results),
        "failed_tests": sum(not r.passed for r in results),
        "potential_vulnerabilities": len(findings) - confirmed,
        "confirmed_vulnerabilities": confirmed,
        "resolved_vulnerabilities": resolved,
        "reports_generated": reports,
        "severity_distribution": [{"name": name, "count": severity[name]} for name in ("high", "medium", "low", "information", "info") if severity[name]],
        "findings_by_category": [{"name": name, "count": count} for name, count in sorted(categories.items())],
        "comparison": {"vulnerable_observations": sum(r.outcome == "weakness_detected" for r in vulnerable), "secure_regression_failures": sum(not r.passed for r in secured), "secure_controls_verified": sum(r.passed for r in secured)},
        "authorization": {"checks": len(authz), "passed": sum(r.passed for r in authz), "failed": sum(not r.passed for r in authz)},
        "finding_status": {"secure_control_verified": resolved, "open": len(findings) - resolved},
        "trends": [{"date": day, **values} for day, values in sorted(trends.items())[-30:]],
        "recent_activity": [{"id": run.id, "status": run.status, "scenarios": json.loads(run.selected_json), "started_at": run.started_at.isoformat(), "duration_ms": run.duration_ms} for run in runs[:8]],
    }
