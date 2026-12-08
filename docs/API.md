# API route reference

Routes below are extracted from the unchanged route decorators. Read the linked handler for validation, access checks and response details. Runtime schemas are authoritative where available.

| Method | Path | Handler |
| --- | --- | --- |
| `POST` | `/api/v1/auth/register` | [`register`](../secure-api-framework/backend/app/routes/auth.py#L16) |
| `POST` | `/api/v1/auth/login` | [`login`](../secure-api-framework/backend/app/routes/auth.py#L38) |
| `POST` | `/api/v1/auth/refresh` | [`refresh`](../secure-api-framework/backend/app/routes/auth.py#L55) |
| `POST` | `/api/v1/auth/logout` | [`logout`](../secure-api-framework/backend/app/routes/auth.py#L61) |
| `GET` | `/api/v1/users/me` | [`me`](../secure-api-framework/backend/app/routes/api.py#L25) |
| `GET` | `/api/v1/users/<int:id_>` | [`user_profile`](../secure-api-framework/backend/app/routes/api.py#L31) |
| `GET` | `/api/v1/accounts/<int:id_>` | [`account`](../secure-api-framework/backend/app/routes/api.py#L38) |
| `GET` | `/api/v1/orders/<int:id_>` | [`order`](../secure-api-framework/backend/app/routes/api.py#L44) |
| `GET` | `/api/v1/documents/<int:id_>` | [`document`](../secure-api-framework/backend/app/routes/api.py#L50) |
| `GET` | `/api/v1/admin/users` | [`admin_users`](../secure-api-framework/backend/app/routes/api.py#L56) |
| `GET` | `/api/v1/lab/rate-limit-demo` | [`rate_demo`](../secure-api-framework/backend/app/routes/api.py#L62) |
| `GET` | `/api/v1/security/scenarios` | [`scenarios`](../secure-api-framework/backend/app/routes/api.py#L68) |
| `GET` | `/api/v1/security/status` | [`status`](../secure-api-framework/backend/app/routes/api.py#L73) |
| `GET` | `/api/v1/security/inventory` | [`inventory`](../secure-api-framework/backend/app/routes/api.py#L79) |
| `GET` | `/api/v1/security/analytics` | [`dashboard_analytics`](../secure-api-framework/backend/app/routes/api.py#L85) |
| `GET` | `/api/v1/security/history` | [`history`](../secure-api-framework/backend/app/routes/api.py#L91) |
| `GET` | `/api/v1/security/test-users` | [`test_users`](../secure-api-framework/backend/app/routes/api.py#L100) |
| `GET` | `/api/v1/vulnerable/users/<int:id_>` | [`lab_user`](../secure-api-framework/backend/app/routes/api.py#L113) |
| `GET` | `/api/v1/vulnerable/accounts/<int:id_>` | [`lab_account`](../secure-api-framework/backend/app/routes/api.py#L120) |
| `GET` | `/api/v1/vulnerable/orders/<int:id_>` | [`lab_order`](../secure-api-framework/backend/app/routes/api.py#L126) |
| `GET` | `/api/v1/vulnerable/documents/<int:id_>` | [`lab_document`](../secure-api-framework/backend/app/routes/api.py#L132) |
| `GET` | `/api/v1/vulnerable/admin/users` | [`lab_admin_users`](../secure-api-framework/backend/app/routes/api.py#L138) |
| `GET` | `/api/v1/vulnerable/rate-limit-demo` | [`lab_rate_demo`](../secure-api-framework/backend/app/routes/api.py#L143) |
| `POST` | `/api/v1/security/testing/runs` | [`start_run`](../secure-api-framework/backend/app/routes/security_testing.py#L54) |
| `GET` | `/api/v1/security/testing/runs` | [`list_runs`](../secure-api-framework/backend/app/routes/security_testing.py#L69) |
| `GET` | `/api/v1/security/testing/runs/<run_id>` | [`run_detail`](../secure-api-framework/backend/app/routes/security_testing.py#L75) |
| `GET` | `/api/v1/security/testing/runs/<run_id>/report` | [`run_report`](../secure-api-framework/backend/app/routes/security_testing.py#L87) |
| `GET` | `/api/v1/security/testing/comparisons` | [`comparisons`](../secure-api-framework/backend/app/routes/security_testing.py#L99) |
| `GET` | `/api/v1/security/testing/results/<int:result_id>/inspector` | [`inspector`](../secure-api-framework/backend/app/routes/security_testing.py#L120) |
| `GET` | `/api/v1/security/testing/findings` | [`findings`](../secure-api-framework/backend/app/routes/security_testing.py#L128) |
| `PATCH` | `/api/v1/security/testing/findings/<int:finding_id>` | [`update_finding`](../secure-api-framework/backend/app/routes/security_testing.py#L142) |
| `POST` | `/api/v1/security/testing/findings/<int:finding_id>/verify-remediation` | [`verify_remediation`](../secure-api-framework/backend/app/routes/security_testing.py#L163) |
| `POST` | `/api/v1/security/testing/findings/<int:finding_id>/attachments` | [`upload_attachment`](../secure-api-framework/backend/app/routes/security_testing.py#L180) |
| `GET` | `/api/v1/security/testing/attachments/<attachment_id>/download` | [`download_attachment`](../secure-api-framework/backend/app/routes/security_testing.py#L212) |
| `GET` | `/api/v1/security/testing/reports` | [`list_reports`](../secure-api-framework/backend/app/routes/security_testing.py#L231) |
| `POST` | `/api/v1/security/testing/reports` | [`create_report`](../secure-api-framework/backend/app/routes/security_testing.py#L245) |
| `GET` | `/api/v1/security/testing/reports/<report_id>/download` | [`download_report`](../secure-api-framework/backend/app/routes/security_testing.py#L267) |
| `GET` | `/api/v1/security/testing/burp/export` | [`burp_export`](../secure-api-framework/backend/app/routes/security_testing.py#L281) |
| `POST` | `/api/v1/security/testing/burp/import` | [`burp_import`](../secure-api-framework/backend/app/routes/security_testing.py#L290) |
