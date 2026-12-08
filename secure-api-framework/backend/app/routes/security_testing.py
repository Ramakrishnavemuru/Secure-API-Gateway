import json
import hashlib
from io import BytesIO
from xml.etree import ElementTree
from uuid import UUID, uuid4
from flask import Blueprint, current_app, request, send_file
from flask_jwt_extended import jwt_required
from app.extensions import db, limiter
from app.models import SecurityTestRun, TestExecutionResult, VulnerabilityFinding
from app.models import GeneratedReport, EvidenceAttachment
from app.security import current_user
from app.utils import ok, fail
from security_tests.engine.service import execute, validate_selection
from security_tests.burp_integration import export_requests, parse_findings
from security_tests.evidence import json_text, redact_text
from security_tests.reports import summarize
from security_tests.scenarios import CLASSIFICATIONS
from app.services.pdf_report import generate_assessment
from werkzeug.utils import secure_filename

bp = Blueprint("security_testing", __name__, url_prefix="/api/v1/security/testing")


@bp.before_request
@jwt_required()
def authorized_local_tester():
    if request.remote_addr not in ("127.0.0.1", "::1"):
        return fail("Local lab only", 403, "localhost_only")
    user = current_user()
    if not user or not (user.has_role("Security Analyst") or user.has_role("Admin")):
        return fail("Analyst or Admin role required", 403, "forbidden")


def run_view(run):
    return {"id": run.id, "tester_id": run.tester_id, "status": run.status, "scenarios": json.loads(run.selected_json), "started_at": run.started_at.isoformat(), "completed_at": run.completed_at.isoformat() if run.completed_at else None, "duration_ms": run.duration_ms, "error": run.error, "total": len(run.results), "passed": sum(r.passed for r in run.results), "weaknesses": sum(r.outcome == "weakness_detected" for r in run.results)}


def result_view(result):
    return {"id": result.id, "test_id": result.test_id, "scenario_id": result.scenario_id, "variant": result.variant, "endpoint": result.endpoint, "method": result.method, "test_user": result.test_user, "resource_owner": result.resource_owner, "expected_status": result.expected_status, "actual_status": result.actual_status, "passed": result.passed, "outcome": result.outcome, "classification": result.classification, "evidence_summary": result.evidence_summary, "duration_ms": result.duration_ms, "error": result.error, "executed_at": result.executed_at.isoformat()}


def finding_view(finding):
    return {"id": finding.id, "test_result_id": finding.test_result_id, "title": finding.title, "vulnerability_type": finding.vulnerability_type, "severity": finding.severity, "confidence": finding.confidence, "summary": finding.summary, "endpoint": finding.endpoint, "user_role": finding.user_role, "potential_impact": finding.potential_impact, "remediation": finding.remediation, "verification_status": finding.verification_status, "manually_verified": finding.manually_verified, "remediation_status": finding.remediation_status, "remediation_verified_at": finding.remediation_verified_at.isoformat() if finding.remediation_verified_at else None, "source": finding.source, "notes": finding.notes, "created_at": finding.created_at.isoformat(), "evidence": json.loads(finding.evidence_json or "{}"), "attachments": [{"id": a.id, "filename": a.filename, "content_type": a.content_type, "size_bytes": a.size_bytes, "created_at": a.created_at.isoformat()} for a in finding.attachments]}


def secure_counterpart(result):
    if result.classification and result.classification.startswith("API4"):
        return "/api/v1/lab/rate-limit-demo"
    return result.endpoint.replace("/api/v1/vulnerable/", "/api/v1/")


@bp.post("/runs")
@limiter.limit("5 per minute")
def start_run():
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or set(body) != {"scenarios"}:
        return fail("Send only a scenarios list; target URLs are not accepted", 400, "validation_error")
    try:
        selected = validate_selection(body["scenarios"])
    except ValueError as exc:
        return fail(str(exc), 400, "validation_error")
    run = execute(current_app._get_current_object(), selected, current_user().id)
    if run.status != "completed":
        return fail(run.error or "Security run failed", 500, "test_run_failed")
    return ok(run_view(run), 201)


@bp.get("/runs")
def list_runs():
    runs = SecurityTestRun.query.order_by(SecurityTestRun.started_at.desc()).limit(50).all()
    return ok([run_view(run) for run in runs])


@bp.get("/runs/<run_id>")
def run_detail(run_id):
    try:
        UUID(run_id)
    except ValueError:
        return fail("Invalid run ID", 400, "validation_error")
    run = db.session.get(SecurityTestRun, run_id)
    if not run:
        return fail("Run not found", 404, "not_found")
    return ok({**run_view(run), "results": [result_view(r) for r in sorted(run.results, key=lambda row: row.id)]})


@bp.get("/runs/<run_id>/report")
def run_report(run_id):
    try:
        UUID(run_id)
    except ValueError:
        return fail("Invalid run ID", 400, "validation_error")
    run = db.session.get(SecurityTestRun, run_id)
    if not run:
        return fail("Run not found", 404, "not_found")
    return ok(summarize(run_view(run), [result_view(r) for r in sorted(run.results, key=lambda row: row.id)]))


@bp.get("/comparisons")
def comparisons():
    run_id = request.args.get("run_id")
    run = db.session.get(SecurityTestRun, run_id) if run_id else SecurityTestRun.query.filter_by(status="completed").order_by(SecurityTestRun.started_at.desc()).first()
    if not run:
        return ok({"run_id": None, "items": []}) if not run_id else fail("Run not found", 404, "not_found")
    rows = run.results
    items = []
    for vulnerable in rows:
        if vulnerable.variant != "vulnerable" or vulnerable.outcome != "weakness_detected":
            continue
        secure_path = secure_counterpart(vulnerable)
        secure = next((row for row in rows if row.variant == "secure" and row.scenario_id == vulnerable.scenario_id and row.endpoint == secure_path and (row.test_user == vulnerable.test_user or vulnerable.classification and vulnerable.classification.startswith(("API3", "API4")))), None)
        finding = VulnerabilityFinding.query.filter_by(test_result_id=vulnerable.id).first()
        category = vulnerable.classification or "Unclassified"
        key = next((k for k, v in CLASSIFICATIONS.items() if v[0] == category), None)
        policy = {"bola": "Only the owner or an authorized Admin may read the resource", "session": "A valid authenticated session is required", "exposure": "Only approved public profile fields may be returned", "rate_limit": "At most five demo requests per minute", "function_auth": "Admin role is required for user listing"}.get(key, "Declared access policy")
        items.append({"scenario": key, "category": category, "lab_endpoint": vulnerable.endpoint, "secure_endpoint": secure_path, "expected_policy": policy, "vulnerable_behavior": f"HTTP {vulnerable.actual_status}", "secure_behavior": f"HTTP {secure.actual_status}" if secure else "Not tested", "test_outcome": vulnerable.outcome, "evidence_summary": vulnerable.evidence_summary, "remediation": finding.remediation if finding else "", "regression_result": "passed" if secure and secure.passed else "failed" if secure else "not_run", "finding_id": finding.id if finding else None, "remediation_status": finding.remediation_status if finding else "open", "test_user": vulnerable.test_user, "resource_owner": vulnerable.resource_owner})
    return ok({"run_id": run.id, "items": items})


@bp.get("/results/<int:result_id>/inspector")
def inspector(result_id):
    result = db.session.get(TestExecutionResult, result_id)
    if not result or not result.run_id:
        return fail("Result not found", 404, "not_found")
    return ok({**result_view(result), "request_headers": json.loads(result.request_headers_json or "{}"), "response_headers": json.loads(result.response_headers_json or "{}"), "response_evidence": json.loads(result.evidence_json or "{}")})


@bp.get("/findings")
def findings():
    query = VulnerabilityFinding.query
    severity = request.args.get("severity")
    if severity:
        if severity not in ("high", "medium", "low", "information", "info"):
            return fail("Invalid severity", 400, "validation_error")
        query = query.filter_by(severity=severity)
    search = request.args.get("search", "")[:80]
    if search:
        query = query.filter(VulnerabilityFinding.title.ilike(f"%{search}%"))
    return ok([finding_view(f) for f in query.order_by(VulnerabilityFinding.id.desc()).limit(100).all()])


@bp.patch("/findings/<int:finding_id>")
def update_finding(finding_id):
    finding = db.session.get(VulnerabilityFinding, finding_id)
    if not finding:
        return fail("Finding not found", 404, "not_found")
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or not body or set(body) - {"notes", "manually_verified"}:
        return fail("Only notes and manually_verified can be changed", 400, "validation_error")
    if "notes" in body:
        if not isinstance(body["notes"], str) or len(body["notes"]) > 2000:
            return fail("Notes must be 2000 characters or fewer", 400, "validation_error")
        finding.notes = redact_text(body["notes"], 2000)
    if "manually_verified" in body:
        if not isinstance(body["manually_verified"], bool):
            return fail("manually_verified must be boolean", 400, "validation_error")
        finding.manually_verified = body["manually_verified"]
        finding.verification_status = "manually_verified_local" if body["manually_verified"] else ("imported_unverified" if finding.source == "manual" else "observed_local")
    db.session.commit()
    return ok(finding_view(finding))


@bp.post("/findings/<int:finding_id>/verify-remediation")
def verify_remediation(finding_id):
    finding = db.session.get(VulnerabilityFinding, finding_id)
    if not finding or not finding.test_result_id:
        return fail("Automated finding not found", 404, "not_found")
    observed = db.session.get(TestExecutionResult, finding.test_result_id)
    counterpart = secure_counterpart(observed)
    secure = TestExecutionResult.query.filter_by(run_id=observed.run_id, scenario_id=observed.scenario_id, variant="secure", endpoint=counterpart).first()
    if not secure or not secure.passed:
        return fail("A passing secure regression check is required", 409, "regression_required")
    from datetime import datetime, timezone
    finding.remediation_status = "secure_control_verified"
    finding.remediation_verified_at = datetime.now(timezone.utc)
    db.session.commit()
    return ok(finding_view(finding))


@bp.post("/findings/<int:finding_id>/attachments")
def upload_attachment(finding_id):
    finding = db.session.get(VulnerabilityFinding, finding_id)
    if not finding:
        return fail("Finding not found", 404, "not_found")
    file = request.files.get("file")
    if file is None:
        return fail("A file is required", 400, "validation_error")
    allowed = {"image/png": ".png", "image/jpeg": ".jpg", "text/plain": ".txt"}
    if file.mimetype not in allowed:
        return fail("Only PNG, JPEG, and plain text evidence are supported", 400, "validation_error")
    content = file.stream.read(262145)
    if not content or len(content) > 262144:
        return fail("Evidence must be 1 to 256 KiB", 400, "validation_error")
    if file.mimetype == "image/png" and not content.startswith(b"\x89PNG\r\n\x1a\n"):
        return fail("Invalid PNG evidence", 400, "validation_error")
    if file.mimetype == "image/jpeg" and not content.startswith(b"\xff\xd8\xff"):
        return fail("Invalid JPEG evidence", 400, "validation_error")
    if file.mimetype == "text/plain":
        try:
            content = redact_text(content.decode("utf-8"), 262144).encode("utf-8")
        except UnicodeDecodeError:
            return fail("Text evidence must be UTF-8", 400, "validation_error")
    filename = secure_filename(file.filename or "evidence")[:100] or "evidence"
    if not filename.lower().endswith(allowed[file.mimetype]):
        filename += allowed[file.mimetype]
    attachment = EvidenceAttachment(id=str(uuid4()), finding_id=finding_id, uploader_id=current_user().id, filename=filename, content_type=file.mimetype, size_bytes=len(content), sha256=hashlib.sha256(content).hexdigest(), blob=content)
    db.session.add(attachment)
    db.session.commit()
    return ok({"id": attachment.id, "filename": attachment.filename, "size_bytes": attachment.size_bytes}, 201)


@bp.get("/attachments/<attachment_id>/download")
def download_attachment(attachment_id):
    try:
        UUID(attachment_id)
    except ValueError:
        return fail("Invalid attachment ID", 400, "validation_error")
    attachment = db.session.get(EvidenceAttachment, attachment_id)
    if not attachment:
        return fail("Attachment not found", 404, "not_found")
    response = send_file(BytesIO(attachment.blob), mimetype=attachment.content_type, as_attachment=True, download_name=attachment.filename, max_age=0)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def report_view(report):
    return {"id": report.id, "run_id": report.run_id, "tester_id": report.tester_id, "filename": report.filename, "size_bytes": report.size_bytes, "sha256": report.sha256, "created_at": report.created_at.isoformat()}


@bp.get("/reports")
def list_reports():
    query = GeneratedReport.query
    run_id = request.args.get("run_id")
    if run_id:
        try:
            UUID(run_id)
        except ValueError:
            return fail("Invalid run ID", 400, "validation_error")
        query = query.filter_by(run_id=run_id)
    return ok([report_view(r) for r in query.order_by(GeneratedReport.created_at.desc()).limit(100).all()])


@bp.post("/reports")
@limiter.limit("5 per minute")
def create_report():
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or set(body) != {"run_id"} or not isinstance(body["run_id"], str):
        return fail("A run_id is required", 400, "validation_error")
    try:
        UUID(body["run_id"])
    except ValueError:
        return fail("Invalid run ID", 400, "validation_error")
    run = db.session.get(SecurityTestRun, body["run_id"])
    if not run or run.status != "completed" or not run.results:
        return fail("Completed run not found", 404, "not_found")
    result_ids = [row.id for row in run.results]
    findings = VulnerabilityFinding.query.filter(VulnerabilityFinding.test_result_id.in_(result_ids)).order_by(VulnerabilityFinding.id).all()
    pdf = generate_assessment(current_app, run, findings)
    report_id = str(uuid4())
    report = GeneratedReport(id=report_id, run_id=run.id, tester_id=current_user().id, filename=f"security-assessment-{run.id[:8]}.pdf", pdf_blob=pdf, size_bytes=len(pdf), sha256=hashlib.sha256(pdf).hexdigest())
    db.session.add(report)
    db.session.commit()
    return ok(report_view(report), 201)


@bp.get("/reports/<report_id>/download")
def download_report(report_id):
    try:
        UUID(report_id)
    except ValueError:
        return fail("Invalid report ID", 400, "validation_error")
    report = db.session.get(GeneratedReport, report_id)
    if not report:
        return fail("Report not found", 404, "not_found")
    response = send_file(BytesIO(report.pdf_blob), mimetype="application/pdf", as_attachment=True, download_name=report.filename, max_age=0)
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.get("/burp/export")
def burp_export():
    try:
        name, content = export_requests(request.args.get("format", "http"))
    except ValueError as exc:
        return fail(str(exc), 400, "validation_error")
    return ok({"filename": name, "content": content})


@bp.post("/burp/import")
def burp_import():
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or set(body) - {"format", "content", "test_result_id", "notes"}:
        return fail("Invalid import payload", 400, "validation_error")
    linked = None
    if body.get("test_result_id") is not None:
        if type(body["test_result_id"]) is not int:
            return fail("Invalid test result ID", 400, "validation_error")
        linked = db.session.get(TestExecutionResult, body["test_result_id"])
        if not linked or not linked.run_id:
            return fail("Test result not found", 404, "not_found")
    try:
        items = parse_findings(body.get("format"), body.get("content"))
    except (ValueError, TypeError, ElementTree.ParseError) as exc:
        return fail(f"Import rejected: {exc}", 400, "validation_error")
    note = body.get("notes", "")
    if not isinstance(note, str) or len(note) > 2000:
        return fail("Notes must be 2000 characters or fewer", 400, "validation_error")
    created = []
    for item in items:
        finding = VulnerabilityFinding(test_result_id=linked.id if linked else None, scenario_id=linked.scenario_id if linked else None, title=item["title"], vulnerability_type="Manual Burp observation", severity=item["severity"], confidence=item["confidence"], summary=item["title"], endpoint=item["endpoint"], user_role="manual tester", evidence_json=json_text({"request_method": item["method"], "response_status": item["status_code"], "endpoint": item["endpoint"]}), potential_impact="Requires manual assessment", remediation="Review the affected authorization policy", verification_status="imported_unverified", manually_verified=False, source="manual", notes=redact_text((note + "\n" + item["notes"]).strip(), 2000))
        db.session.add(finding)
        created.append(finding)
    db.session.commit()
    return ok([finding_view(f) for f in created], 201)
