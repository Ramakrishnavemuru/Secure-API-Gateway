from datetime import datetime, timezone
from werkzeug.security import generate_password_hash, check_password_hash
from app.extensions import db


def utcnow():
    return datetime.now(timezone.utc)


user_roles = db.Table(
    "user_roles",
    db.Column("user_id", db.Integer, db.ForeignKey("users.id"), primary_key=True),
    db.Column("role_id", db.Integer, db.ForeignKey("roles.id"), primary_key=True),
)


class TimestampMixin:
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = db.Column(db.DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class Role(db.Model):
    __tablename__ = "roles"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(32), unique=True, nullable=False, index=True)


class User(TimestampMixin, db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    internal_note = db.Column(db.String(255), default="synthetic training record", nullable=False)
    roles = db.relationship("Role", secondary=user_roles, lazy="selectin")
    accounts = db.relationship("Account", back_populates="owner")
    orders = db.relationship("Order", back_populates="owner")
    documents = db.relationship("Document", back_populates="owner")

    def set_password(self, value):
        self.password_hash = generate_password_hash(value)

    def check_password(self, value):
        return check_password_hash(self.password_hash, value)

    def has_role(self, name):
        return any(role.name == name for role in self.roles)


class Account(TimestampMixin, db.Model):
    __tablename__ = "accounts"
    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    label = db.Column(db.String(100), nullable=False)
    balance_cents = db.Column(db.Integer, nullable=False, default=0)
    owner = db.relationship("User", back_populates="accounts")
    transactions = db.relationship("Transaction", back_populates="account")


class Order(TimestampMixin, db.Model):
    __tablename__ = "orders"
    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    item = db.Column(db.String(120), nullable=False)
    amount_cents = db.Column(db.Integer, nullable=False)
    owner = db.relationship("User", back_populates="orders")


class Document(TimestampMixin, db.Model):
    __tablename__ = "documents"
    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    title = db.Column(db.String(120), nullable=False)
    body = db.Column(db.Text, nullable=False)
    owner = db.relationship("User", back_populates="documents")


class Transaction(TimestampMixin, db.Model):
    __tablename__ = "transactions"
    id = db.Column(db.Integer, primary_key=True)
    account_id = db.Column(db.Integer, db.ForeignKey("accounts.id"), nullable=False, index=True)
    amount_cents = db.Column(db.Integer, nullable=False)
    description = db.Column(db.String(120), nullable=False)
    account = db.relationship("Account", back_populates="transactions")


class ApiAccessLog(db.Model):
    __tablename__ = "api_access_logs"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    method = db.Column(db.String(12), nullable=False)
    path = db.Column(db.String(255), nullable=False, index=True)
    status_code = db.Column(db.Integer, nullable=False)
    occurred_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class SecurityScenario(db.Model):
    __tablename__ = "security_scenarios"
    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(64), unique=True, nullable=False)
    title = db.Column(db.String(120), nullable=False)
    description = db.Column(db.Text, nullable=False)


class TestExecutionResult(db.Model):
    __tablename__ = "test_execution_results"
    id = db.Column(db.Integer, primary_key=True)
    scenario_id = db.Column(db.Integer, db.ForeignKey("security_scenarios.id"), nullable=False, index=True)
    passed = db.Column(db.Boolean, nullable=False)
    details = db.Column(db.Text, nullable=False)
    executed_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    test_id = db.Column(db.String(36), unique=True, nullable=True, index=True)
    run_id = db.Column(db.String(36), db.ForeignKey("security_test_runs.id"), nullable=True, index=True)
    variant = db.Column(db.String(20), nullable=True)
    endpoint = db.Column(db.String(255), nullable=True)
    method = db.Column(db.String(12), nullable=True)
    test_user = db.Column(db.String(80), nullable=True)
    resource_owner = db.Column(db.String(80), nullable=True)
    expected_status = db.Column(db.Integer, nullable=True)
    actual_status = db.Column(db.Integer, nullable=True)
    outcome = db.Column(db.String(32), nullable=True)
    classification = db.Column(db.String(120), nullable=True)
    evidence_summary = db.Column(db.Text, nullable=True)
    evidence_json = db.Column(db.Text, nullable=True)
    request_headers_json = db.Column(db.Text, nullable=True)
    response_headers_json = db.Column(db.Text, nullable=True)
    duration_ms = db.Column(db.Integer, nullable=True)
    error = db.Column(db.Text, nullable=True)


class SecurityTestRun(db.Model):
    __tablename__ = "security_test_runs"
    id = db.Column(db.String(36), primary_key=True)
    tester_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    status = db.Column(db.String(20), nullable=False, default="running")
    selected_json = db.Column(db.Text, nullable=False)
    started_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    completed_at = db.Column(db.DateTime(timezone=True), nullable=True)
    duration_ms = db.Column(db.Integer, nullable=True)
    error = db.Column(db.Text, nullable=True)
    results = db.relationship("TestExecutionResult", backref="run", lazy="select")


class VulnerabilityFinding(db.Model):
    __tablename__ = "vulnerability_findings"
    id = db.Column(db.Integer, primary_key=True)
    scenario_id = db.Column(db.Integer, db.ForeignKey("security_scenarios.id"), nullable=True, index=True)
    severity = db.Column(db.String(20), nullable=False)
    summary = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    title = db.Column(db.String(160), nullable=True)
    vulnerability_type = db.Column(db.String(120), nullable=True)
    confidence = db.Column(db.String(20), nullable=True)
    endpoint = db.Column(db.String(255), nullable=True)
    user_role = db.Column(db.String(60), nullable=True)
    evidence_json = db.Column(db.Text, nullable=True)
    potential_impact = db.Column(db.Text, nullable=True)
    remediation = db.Column(db.Text, nullable=True)
    verification_status = db.Column(db.String(30), nullable=False, default="suspected")
    manually_verified = db.Column(db.Boolean, nullable=False, default=False)
    source = db.Column(db.String(20), nullable=False, default="automated")
    notes = db.Column(db.Text, nullable=True)
    test_result_id = db.Column(db.Integer, db.ForeignKey("test_execution_results.id"), nullable=True, index=True)
    remediation_status = db.Column(db.String(32), nullable=False, default="open")
    remediation_verified_at = db.Column(db.DateTime(timezone=True), nullable=True)
    attachments = db.relationship("EvidenceAttachment", backref="finding", lazy="selectin")


class AuthSession(db.Model):
    __tablename__ = "auth_sessions"
    id = db.Column(db.String(36), primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    revoked_at = db.Column(db.DateTime(timezone=True), nullable=True)


class GeneratedReport(db.Model):
    __tablename__ = "generated_reports"
    id = db.Column(db.String(36), primary_key=True)
    run_id = db.Column(db.String(36), db.ForeignKey("security_test_runs.id"), nullable=False, index=True)
    tester_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    filename = db.Column(db.String(120), nullable=False)
    pdf_blob = db.Column(db.LargeBinary, nullable=False)
    size_bytes = db.Column(db.Integer, nullable=False)
    sha256 = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class EvidenceAttachment(db.Model):
    __tablename__ = "evidence_attachments"
    id = db.Column(db.String(36), primary_key=True)
    finding_id = db.Column(db.Integer, db.ForeignKey("vulnerability_findings.id"), nullable=False, index=True)
    uploader_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    filename = db.Column(db.String(120), nullable=False)
    content_type = db.Column(db.String(60), nullable=False)
    size_bytes = db.Column(db.Integer, nullable=False)
    sha256 = db.Column(db.String(64), nullable=False)
    blob = db.Column(db.LargeBinary, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)


class AuditEvent(db.Model):
    __tablename__ = "audit_events"
    id = db.Column(db.Integer, primary_key=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    action = db.Column(db.String(80), nullable=False)
    details = db.Column(db.Text, nullable=False)
    occurred_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)


class RevokedToken(db.Model):
    __tablename__ = "revoked_tokens"
    id = db.Column(db.Integer, primary_key=True)
    jti = db.Column(db.String(36), unique=True, nullable=False, index=True)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
