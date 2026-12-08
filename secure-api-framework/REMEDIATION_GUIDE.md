# Remediation guide

The intentionally weak paths remain in the isolated lab to make the comparison reproducible. Their paired secure paths enforce these controls:

| Weakness | Secure implementation | Verification |
|---|---|---|
| BOLA / IDOR | Server checks resource `owner_id` against authenticated user or Admin; returns 404 to other users | Bob cannot read Alice's account, order, or document |
| Broken function permission | Admin route requires Admin role | Regular User receives 403 |
| Missing authentication | Secure profile and resource routes require access JWT | Anonymous request receives 401 |
| Excessive data exposure | `user_public` and `resource_public` select approved fields | Sensitive model properties absent from JSON |
| Improper JWT validation | HS256 signature, issuer, token type, expiry, session ID, and revoked JTI checked | Invalid, expired, and revoked tokens receive 401 |
| Incorrect token revocation | Logout revokes shared session for access and refresh tokens | Refresh cannot mint another access token after logout |
| Insecure session handling | Separate lab keys/issuer/database; 15-minute access and seven-day refresh lifetime | Cross-mode and revoked sessions rejected |
| Missing rate limits | 5/min harmless demo, plus register/login/refresh/test/report endpoint quotas | Sixth demo request gets 429 |

Registration can assign only Regular User. Passwords are hashed; the database model is never serialized directly. SQLite queries use ORM-bound parameters, while React escapes text content by default. Burp XML DTD/entities and nonlocal target paths are rejected. Attachments are size/type limited and served as downloads with `nosniff` and `no-store`. Local JWT bearer requests use an Authorization header; cookie-based CSRF is not part of this design.

To review a finding, run the paired scenario, inspect the secure result, and use **Verify secure-route regression**. The UI records `secure_control_verified` only when the stored secure result passed. This records a verified control for the local fixture; it does not imply a vulnerability on an external system was fixed. Manually imported observations require human review.

Development limits: in-memory rate counters are per process; SQLite is suited to a single local lab process; no shared cache, TLS termination, production secrets manager, file malware scanner, or external identity provider is included. Do not deploy the lab or forward port 5001.
