# Security testing

After lab migration, seed, and startup, log in as `analyst`, choose one or more of `bola`, `session`, `exposure`, `rate_limit`, and `function_auth`, and start a run. Only fixed local synthetic requests are executed; unknown scenario keys and target URLs are rejected. The run stores UUID, statuses, timing, redacted response evidence, classifications, results, and findings in the lab SQLite database. Review **Security test runner**, **Authorization testing**, **Request inspector**, **Findings**, and **Reports**.

Run the five independent proofs from the repository root with the lab running:

```bash
backend/.venv/bin/python -m security_tests.scripts.bola
backend/.venv/bin/python -m security_tests.scripts.function_auth
backend/.venv/bin/python -m security_tests.scripts.exposure
backend/.venv/bin/python -m security_tests.scripts.missing_auth
backend/.venv/bin/python -m security_tests.scripts.rate_limit
```

On Windows, replace `backend/.venv/bin/python` with `backend\.venv\Scripts\python.exe`. Their optional `--base-url` accepts only port 5001 on `127.0.0.1` or `localhost`. The rate PoC makes six harmless requests to each variant; use a fresh one-minute window if a prior run consumed quota.

Backend regression suite: `cd backend && .venv/bin/pytest -q` (Windows: `.\.venv\Scripts\python.exe -m pytest -q`). Frontend suite and type/build check: `cd frontend && npm test && npm run build`. Tests cover resource ownership, role enforcement, token/session revocation and claims, rate limiting, explicit public fields, lab isolation, XML/file import rejection, persisted comparisons, analytics, PDF creation/download, and page flows. See [TEST_RESULTS.md](TEST_RESULTS.md) for executed results and limits.
