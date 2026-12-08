import json
from datetime import datetime, timedelta, timezone
from time import perf_counter
from uuid import uuid4
from flask_jwt_extended import create_access_token
from app.extensions import db, limiter
from app.models import SecurityScenario, SecurityTestRun, TestExecutionResult, VulnerabilityFinding
from security_tests.fixtures import USERS
from security_tests.engine.client import LocalLabClient
from security_tests.evidence import json_text
from security_tests.scenarios import KEYS, CLASSIFICATIONS
from security_tests import bola_tests, auth_tests, data_exposure_tests, rate_limit_tests, authorization_tests

RUNNERS = {
    "bola": lambda client, tokens, expired: bola_tests.run(client, tokens),
    "session": lambda client, tokens, expired: auth_tests.run(client, tokens, expired),
    "exposure": lambda client, tokens, expired: data_exposure_tests.run(client, tokens),
    "rate_limit": lambda client, tokens, expired: rate_limit_tests.run(client, tokens, limiter.reset),
    "function_auth": lambda client, tokens, expired: authorization_tests.run(client, tokens),
}


def validate_selection(selected):
    if not isinstance(selected, list) or not selected or len(selected) > len(KEYS) or any(not isinstance(key, str) or key not in KEYS for key in selected) or len(set(selected)) != len(selected):
        raise ValueError("Select one or more unique predefined local scenarios")
    return selected


def execute(app, selected, tester_id):
    validate_selection(selected)
    if not app.config.get("LAB_MODE") or not app.config.get("LAB_ISOLATED"):
        raise ValueError("Security checks run only inside the isolated local lab")
    run_id = str(uuid4())
    started = perf_counter()
    run = SecurityTestRun(id=run_id, tester_id=tester_id, status="running", selected_json=json.dumps(selected))
    db.session.add(run)
    db.session.commit()
    client = LocalLabClient(app=app)
    try:
        tokens = {name: client.login(name, USERS) for name in USERS}
        expired = create_access_token(identity="1", expires_delta=timedelta(seconds=-1))
        for key in selected:
            scenario = SecurityScenario.query.filter_by(key=key).first()
            if scenario is None:
                raise RuntimeError(f"Seeded scenario missing: {key}")
            for check in RUNNERS[key](client, tokens, expired):
                result = TestExecutionResult(
                    test_id=check.test_id, run_id=run_id, scenario_id=scenario.id,
                    passed=check.passed, details=check.evidence_summary, variant=check.variant,
                    endpoint=check.endpoint, method=check.method, test_user=check.test_user,
                    resource_owner=check.resource_owner, expected_status=check.expected_status,
                    actual_status=check.actual_status, outcome=check.outcome,
                    classification=CLASSIFICATIONS.get(key, (None,))[0],
                    evidence_summary=check.evidence_summary, evidence_json=json_text(check.response),
                    request_headers_json=json.dumps({"Authorization": "[REDACTED]"} if check.test_user != "unauthenticated" else {}),
                    response_headers_json=json_text(check.response.get("headers", check.response.get("final_response", {}).get("headers", {}))),
                    duration_ms=check.duration_ms, error=check.error,
                )
                db.session.add(result)
                db.session.flush()
                if check.outcome == "weakness_detected":
                    category, severity, impact, remediation = CLASSIFICATIONS[key]
                    db.session.add(VulnerabilityFinding(
                        scenario_id=scenario.id, test_result_id=result.id,
                        title=f"Local lab: {category.split(': ', 1)[1]}", vulnerability_type=category,
                        severity=severity, confidence="high" if key in ("bola", "function_auth") else "medium",
                        summary=check.evidence_summary, endpoint=check.endpoint,
                        user_role=check.test_user, evidence_json=json_text(check.response),
                        potential_impact=impact, remediation=remediation,
                        verification_status="observed_local", manually_verified=False, source="automated",
                    ))
                db.session.commit()
        run = db.session.get(SecurityTestRun, run_id)
        run.status = "completed"
        run.completed_at = datetime.now(timezone.utc)
        run.duration_ms = round((perf_counter()-started)*1000)
        db.session.commit()
    except Exception as exc:
        db.session.rollback()
        run = db.session.get(SecurityTestRun, run_id)
        if run is not None:
            run.status = "failed"
            run.completed_at = datetime.now(timezone.utc)
            run.duration_ms = round((perf_counter()-started)*1000)
            run.error = f"{type(exc).__name__}: {exc}"[:1000]
            db.session.commit()
    finally:
        client.close()
    return db.session.get(SecurityTestRun, run_id)
