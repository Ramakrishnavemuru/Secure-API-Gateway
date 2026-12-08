# Verification record

Checked on 8 December 2026. This record describes the independent publishing copy; Desktop originals were inspected read-only.

## Existing tests and functional checks

31 backend tests passed in an isolated environment; 8 frontend tests passed. Frontend production build passed. All five local scenario families executed through the unchanged application, producing 26 checks matching their declared expectations. The actual dashboard was captured.

## Checks not established

The vulnerable fixture deliberately produces seven potential local findings. Matching expectations for weak routes does not mean those routes are secure. The scenario engine uses its existing local WSGI transport. No deployed production gateway or external target was tested.

## Secrets and privacy review

No Gitleaks finding was detected in the publishing candidate. Seeded lab passwords are intentionally public synthetic fixtures, reviewed separately from real credentials. Existing instance databases and assessment exports were excluded.

Gitleaks scans were supplemented by credential-named literal checks, notebook/source inspection, large-file review and a separate scan of BroFarmAi history. Pattern scanning cannot prove the absence of every secret or private record. No credential was tested against a provider.

## JavaScript dependency audit

`npm audit` reported no known advisories in the supplied lockfile during this check. This is a registry scan, not proof that the application has no vulnerabilities.

## Python dependency audit

No known runtime dependency advisories were matched in the isolated installed environment during this check. Registry coverage and actual application behavior remain distinct.

## Source preservation

Application source, dependency manifests, model artifacts and notebook bytes are preserved. Changes are limited to README/documentation, custom SVG assets, genuine screenshots, .gitignore and an example environment file. Generated caches/dependencies are excluded. Existing source issues are documented rather than silently repaired. No new license was added.
