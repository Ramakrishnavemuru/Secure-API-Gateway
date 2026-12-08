![Secure API Gateway — compare authentication and authorization controls](docs/assets/banner.svg)

# Secure API Gateway

Compare a secured Flask API with an isolated vulnerable counterpart, then inspect the differences in a React testing workspace.

**Flask · JWT · SQLAlchemy · SQLite · React · TypeScript**

> A local API security laboratory. The implementation demonstrates authentication, authorization and evidence workflows; it is not a deployed reverse-proxy gateway.

## Two processes, explicit boundaries

| Secure API · port 5000 | Vulnerable lab · port 5001 |
| --- | --- |
| JWT validation and shared-session revocation | Deliberately weak synthetic routes |
| Resource ownership and Admin role checks | Local Analyst/Admin scenario runner |
| Protected response fields and rate limits | Paired findings, request inspection and PDF reports |
| Separate database and signing keys | Separate database, issuer and signing keys |

```mermaid
sequenceDiagram
  participant UI as React workspace
  participant API as Selected Flask process
  participant Auth as JWT and session checks
  participant DB as Process SQLite database
  UI->>API: Authenticated API request
  API->>Auth: Validate token, session and role
  Auth->>DB: Check ownership or authorization
  DB-->>API: Allowed resource or denial
  API-->>UI: JSON response and audit evidence
```

![Actual Secure-API-Gateway application](docs/assets/application.jpg)

*Actual local lab after all five scenario families ran against seeded synthetic fixtures.*

The five scenario families cover BOLA/IDOR, authentication/session behavior, excessive exposure, function authorization and rate limiting. The lab runner accepts predefined scenarios rather than arbitrary external target URLs. Burp imports/exports, evidence attachments, remediation verification and PDF reports are implemented.

## Run the lab

Use **Python 3.11**, **Node 22.12+** and npm. The original application layout is retained inside [`secure-api-framework/`](secure-api-framework/).

```bash
cd secure-api-framework/backend
python3.11 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
cp .env.example .env
.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(48))'
```

Generate **four different** random values and replace `SECRET_KEY`, `JWT_SECRET_KEY`, `LAB_SECRET_KEY` and `LAB_JWT_SECRET_KEY` in `.env`. Each must be at least 32 characters. Keep secure and lab database URLs distinct.

From that backend directory, start the secure process:

```bash
.venv/bin/python -m flask --app app db upgrade
.venv/bin/python -m flask --app app seed
.venv/bin/python run.py
```

In another terminal, from the same backend directory:

```bash
.venv/bin/python -m flask --app app:create_lab_app db upgrade
.venv/bin/python -m flask --app app:create_lab_app seed
.venv/bin/python run_lab.py
```

From the repository root in a third terminal:

```bash
cd secure-api-framework/frontend
cp .env.example .env
```

Set `API_TARGET=http://127.0.0.1:5001` in that `.env`, then run `npm ci` and `npm run dev`. Open `http://127.0.0.1:5173`. Omit `API_TARGET` to select the secure process on port 5000.

<details>
<summary>Synthetic accounts and a first scenario</summary>

The explicit seed command creates local fixtures, including `analyst` / `AnalystLab123!`. These are public demo credentials, never deployment credentials. Log in to the lab, open **Vulnerability lab**, run a scenario and compare the weak response with its protected counterpart. Review findings, inspect evidence and generate a PDF in **Reports**.

</details>

## Inspect the implementation

- [Architecture](secure-api-framework/ARCHITECTURE.md) and [API documentation](secure-api-framework/API_DOCUMENTATION.md)
- [Security testing](secure-api-framework/SECURITY_TESTING.md), [Burp workflow](secure-api-framework/BURP_SUITE_GUIDE.md) and [remediation guide](secure-api-framework/REMEDIATION_GUIDE.md)
- [Verification results](docs/VERIFICATION.md)

The lab binds to loopback and checks peer addresses. Keep it local and isolated; forwarding it through a proxy can undermine that boundary. Development rate-limit counters use process memory. Existing databases and assessment exports are excluded. No root license file was supplied.
