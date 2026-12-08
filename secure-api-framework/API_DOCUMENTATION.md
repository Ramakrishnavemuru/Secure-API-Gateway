# API documentation

The generated [route reference](../docs/API.md) links to the unchanged handlers. The selected process serves its OpenAPI schema at `/api/openapi.json` and Swagger UI at `/api/docs`.

The normal API uses `/api/v1/auth`, user-owned resources and Admin-only operations. The isolated lab additionally enables `/api/v1/vulnerable` and `/api/v1/security/testing`; scenario runner/reporting access requires a local Security Analyst or Admin session. The lab does not accept arbitrary target URLs.

Bearer access and refresh tokens share a persisted session record; logout revokes that session. The explicit seed command creates public synthetic fixture credentials only for local demonstrations.
