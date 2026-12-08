# Local security testing workflow

1. Follow the root README to install dependencies, set four unique secrets, migrate and seed the secure and lab SQLite databases, and start the lab on `127.0.0.1:5001`.
2. Set `API_TARGET=http://127.0.0.1:5001` in `frontend/.env`, restart Vite, and sign in as the fixture `analyst` or `admin`.
3. Open **Security Tests**, select one or more of the five fixed scenarios, and start a run. The API accepts only scenario keys, never an arbitrary target URL. All calls use seeded users, fixed paths, and a six-request rate budget.
4. Inspect execution history and individual expected/actual statuses. **Authorization** compares Bob against Alice's seeded resources and regular/admin access. **Findings** shows only observations from the local synthetic lab. **Request Inspector** shows method, path, status, timestamp, redacted request headers, response headers, and sanitized response evidence.
5. Download the JSON report from the selected run. Run records and findings persist in the lab SQLite database after restart. Re-running creates a new UUID and new evidence.

## Interpretation

`passed` means the observed status matched the declared expectation for that specific test. A `weakness_detected` outcome is the deliberately vulnerable local behavior, while `protected` is the expected secure behavior. `unexpected` and `error` require investigation. Automated findings have `observed_local` status and do not imply a confirmed issue in any external service. Extra profile fields are a potential API3 observation with low severity; the evidence retains field names while redacting synthetic values.

The engine keeps JWT signatures and revocation checks intact. It does not brute-force credentials, guess IDs, enumerate paths, bypass rate limits, or make external requests. The transport rejects external hosts and non-allowlisted paths. The standalone scripts accept only localhost port 5001.

## Burp Suite Community Edition

Burp is optional. In **Burp Integration**, download the raw Repeater request blocks, `.http` collection, or JSON collection. The files contain only fixed localhost URLs and a `{{ACCESS_TOKEN}}` placeholder. Copy one raw block into Repeater, log in with a local fixture account, replace the placeholder with its access token, and send the request to `127.0.0.1:5001`. Keep **Intercept** off when not actively testing.

To proxy a browser, set its HTTP proxy to Burp's local listener (commonly `127.0.0.1:8080`), then visit the local frontend and lab URLs. Configure Burp's scope for `http://127.0.0.1:5001` and use Repeater for manual comparisons. Do not add an external target. Burp Community Edition does not need automated scanning or an API for this workflow.

Export Burp issues as XML if available, or provide a JSON object with an `issues` array. Each issue needs a local lab `url`; `name`/`title`, `severity`, `confidence`, `status`, and `notes` are optional. The import accepts at most 50 issues and 256 KiB, stores metadata and sanitized notes, and can link each issue to an automated result ID. Imported findings start unverified. Review a finding in the UI to add notes and mark it manually verified. Raw JWTs, credentials, and response bodies from Burp are not stored.

## API endpoints

All endpoints below require an analyst or admin JWT and are available only in the lab:

- `POST /api/v1/security/testing/runs` with `{"scenarios":["bola","session","exposure","rate_limit","function_auth"]}`
- `GET /api/v1/security/testing/runs`
- `GET /api/v1/security/testing/runs/{uuid}`
- `GET /api/v1/security/testing/runs/{uuid}/report`
- `GET /api/v1/security/testing/results/{id}/inspector`
- `GET /api/v1/security/testing/findings` with optional `severity` and `search`
- `PATCH /api/v1/security/testing/findings/{id}` with `notes` and/or `manually_verified`
- `GET /api/v1/security/testing/burp/export?format=repeater|http|json`
- `POST /api/v1/security/testing/burp/import` with `format`, `content`, and optional `test_result_id` and `notes`
