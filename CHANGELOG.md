# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- SCIM 2.0 service (FastAPI) with `/Users`, `/Groups`, `/ServiceProviderConfig`, Bearer-token
  auth, `eq` filters, pagination and PATCH; unauthenticated `/healthz` and `/readyz`.
- SCIM handling built on `scim2-models`, with a `forge` group extension
  (`urn:ietf:params:scim:schemas:extension:forge:2.0:Group`) and tolerance for authentik's
  `remove`-with-`value` member operations.
- Forgejo access through the `pyforgejo` SDK.
- Group `forge` targets → Forgejo team memberships and repository collaborators, tracked in a
  `forge_grants` ledger; pre-existing and multi-group access preserved.
- Managed-user check via the Forgejo authentication source (`FORGEJO_AUTH_SOURCE_ID`): new users
  are bound to the authentik source, and only users on that source are adopted or modified.
- Offboarding (lockout, access removal, SSH key and token revocation) with per-step state in
  PostgreSQL, background retries, and re-activation.
- Protected usernames that are never locked, stripped or revoked.
- Structured JSON audit events with request correlation.
- Alpine multi-stage Dockerfile, Helm chart for k3s (Ingress and Traefik IngressRoute,
  `existingSecret`), GitHub Actions CI with GHCR publishing.
- authentik blueprints for the OIDC provider/application, SCIM provider and `forge` mapping.
- Test suite with an in-memory fake Forgejo (SQLite and PostgreSQL).
- `FORGEJO_LOGIN_NAME_ATTRIBUTE` (Helm `config.forgejoLoginNameAttribute`) to choose which SCIM
  attribute becomes the Forgejo `login_name`.
- Dependabot configuration: weekly update PRs for Python packages, the Docker base image and
  GitHub Actions.

### Fixed
- OIDC logins no longer stop at Forgejo's "link account" page for SCIM-created users. The Forgejo
  `login_name` is now the OIDC subject (SCIM `externalId`) instead of the username. Existing
  accounts are corrected on their next sync.
