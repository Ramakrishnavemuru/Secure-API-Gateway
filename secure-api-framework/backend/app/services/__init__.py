from app.models import Role, User, Account, Order, Document, Transaction, SecurityScenario
from app.extensions import db

SCENARIOS = [
    ("bola", "BOLA / IDOR", "Ownership checks for user-owned resources"),
    ("exposure", "Excessive data exposure", "Public profile response field selection"),
    ("function_auth", "Function authorization", "Admin-only listing access"),
    ("rate_limit", "Rate limiting", "Five requests per minute on a harmless endpoint"),
    ("session", "Authentication and session", "Missing authentication, expiry, revocation and privilege checks"),
]


def seed():
    roles = {}
    for name in ("Admin", "Regular User", "Security Analyst"):
        roles[name] = Role.query.filter_by(name=name).first() or Role(name=name)
        db.session.add(roles[name])
    db.session.flush()
    for key, title, description in SCENARIOS:
        if not SecurityScenario.query.filter_by(key=key).first():
            db.session.add(SecurityScenario(key=key, title=title, description=description))
    # Credentials are confined to this explicit local fixture command.
    fixtures = [
        (1, "alice", "alice@lab.invalid", "AliceLab123!", "Regular User"),
        (2, "bob", "bob@lab.invalid", "BobLab123!", "Regular User"),
        (3, "admin", "admin@lab.invalid", "AdminLab123!", "Admin"),
        (4, "analyst", "analyst@lab.invalid", "AnalystLab123!", "Security Analyst"),
    ]
    for id_, name, email, password, role in fixtures:
        if not db.session.get(User, id_):
            user = User(id=id_, username=name, email=email, roles=[roles[role]])
            user.set_password(password)
            db.session.add(user)
    db.session.flush()
    for id_, owner, label in ((101, 1, "Alice savings"), (102, 2, "Bob savings")):
        if not db.session.get(Account, id_):
            db.session.add(Account(id=id_, owner_id=owner, label=label, balance_cents=12500))
    for id_, owner, item in ((201, 1, "Notebook"), (202, 2, "Pen set")):
        if not db.session.get(Order, id_):
            db.session.add(Order(id=id_, owner_id=owner, item=item, amount_cents=1500))
    for id_, owner, title in ((301, 1, "Alice notes"), (302, 2, "Bob notes")):
        if not db.session.get(Document, id_):
            db.session.add(Document(id=id_, owner_id=owner, title=title, body="Synthetic training content"))
    db.session.flush()
    if not db.session.get(Transaction, 401):
        db.session.add(Transaction(id=401, account_id=101, amount_cents=12500, description="Synthetic opening balance"))
    db.session.commit()
