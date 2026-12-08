# Architecture

```text
Browser (React/Vite, 127.0.0.1:5173)
  -> Vite /api proxy -> secure Flask (127.0.0.1:5000, secure.sqlite)
                     -> optional lab Flask (127.0.0.1:5001, lab.sqlite)
Lab API -> bounded scenario engine -> HTTPX WSGI transport -> fixed lab endpoints
        -> SQLite runs/results/findings/reports/attachments
```

The application factory registers authentication, secure API, and health/OpenAPI routes in both processes. It registers deliberately weak routes and the security-testing blueprint only when `LAB_MODE` is true. The lab launcher binds loopback. A global lab request guard and the testing blueprint also reject non-loopback peer addresses. The two modes use separate signing keys, JWT issuers, and databases. Vite selects one local API with `API_TARGET`; the UI displays the reported mode.

Models cover users/roles/resources, API access logs, scenarios, runs, test results, findings, revocable auth sessions, generated PDF blobs, and uploaded evidence blobs. Alembic migrations create and update the SQLite schema. Reports and analytics query persisted data; no dashboard metrics are hardcoded. The runner accepts only known scenario keys. Each scenario calls fixed in-process routes with synthetic users and records expected/actual outcomes, redacted evidence, and OWASP categories.

JWT access tokens last 15 minutes and refresh tokens last seven days. Both contain a session identifier. Signature, issuer, expiration, type, and session revocation are checked server side. Logout revokes the entire session. Resource ownership and role permissions are enforced by Flask route code. Public serializers select fields explicitly. Login and registration use password hashes. A fixed five-per-minute demo limit and endpoint limits use process-local Flask-Limiter storage for development.

The frontend uses a reusable panel/card system, accessible labels and focus styles, session-scoped token storage, React pages, Recharts, and a Vite local proxy. Only `/api/v1/` paths are accepted by the request builder. PDF generation runs within Flask with ReportLab. Burp import parses restricted local formats, rejects XML DTD/entities, limits size and content, and stores reviewed observations separately from automated findings.

**Trust boundary:** the lab is intentionally unsafe and must stay on a local developer machine. A reverse proxy or tunnel can defeat a peer-address check; never deploy or forward port 5001. Production would need shared rate-limit storage, TLS, centralized secrets, backup/retention policy, and a hardened server.
