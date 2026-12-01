# TODO — Authentik → Forgejo SCIM Bridge

Derived from [`docs/plans/authentik_to_forgejo_scim_bridge_plan.md`](docs/plans/authentik_to_forgejo_scim_bridge_plan.md).
Mark items `[x]` when done and add a matching `CHANGELOG.md` entry.

## 1. SCIM 2.0 service & group `forge` sync
- [x] FastAPI app factory with Bearer-token auth (constant-time compare) on all SCIM routes
- [x] `GET /ServiceProviderConfig`
- [x] `/Users`: `GET` (list + `filter=attr eq "v"` + pagination), `POST`, `GET/{id}`, `PUT/{id}`, `PATCH/{id}`, `DELETE/{id}`
- [x] `/Groups`: same verb set as `/Users`
- [x] Unauthenticated `/healthz` (liveness) and `/readyz` (DB check)
- [x] SCIM error envelope (`urn:ietf:params:scim:api:messages:2.0:Error`) + `application/scim+json`
- [x] Read `forge` from top-level attribute or extension schema `urn:ietf:params:scim:schemas:extension:forge:2.0:Group`
- [x] Accept `forge` as object, list of objects, or JSON-encoded string
- [x] Team target `{"team": "<org>/<team>"}`; repo target `{"repo": "<owner>/<repo>", "permission": "read|write|admin"}` (default `write`)
- [x] Reconcile team memberships (`PUT`/`DELETE /teams/{id}/members/{user}`)
- [x] Reconcile repo collaborators (`PUT`/`DELETE /repos/{o}/{r}/collaborators/{user}`)
- [x] Clearing `forge` / deleting group removes only bridge-granted access
- [x] Multiple groups granting the same target: keep access until the last grant goes; repo permission = highest remaining grant
- [x] Access that existed before the bridge (pre-existing team member / collaborator) is never removed; previous repo permission is restored

## 2. User identity, OIDC alignment & scoped management
- [x] Normalize SCIM `userName` (authentik `preferred_username`) to Forgejo username rules
- [x] Provision Forgejo user (random password, no forced change) or adopt an existing one (`ADOPT_EXISTING_USERS`)
- [x] Mutations limited to users in `user_mappings` and grants in `forge_grants`
- [x] Never delete Forgejo accounts (history preserved)
- [x] `PROTECTED_USERNAMES`: skip lockout, access removal and credential revocation
- [x] Username rename via `POST /admin/users/{u}/rename`
- [x] Managed-user check via Forgejo authentication source (`FORGEJO_AUTH_SOURCE_ID`):
      create users bound to the authentik source, adopt only users on it, re-check before offboarding/re-activation
- [x] Document required Forgejo `[oauth2_client]` settings in README
- [x] Set Forgejo `login_name` = OIDC `sub` (SCIM `externalId`) so logins need no account linking
- [ ] Validate OIDC account linking (`USERNAME`/`ACCOUNT_LINKING`) against a real Forgejo instance
- [ ] Consider making `FORGEJO_AUTH_SOURCE_ID` required once validated

## 3. Offboarding & re-activation
- [x] Triggers: `active: false`, `DELETE /Users/{id}`
- [x] Step 1: `PATCH /admin/users/{u}` `prohibit_login: true, active: false`
- [x] Step 2: remove SCIM-granted team memberships / collaborator access
- [x] Step 3: revoke SSH keys (`DELETE /admin/users/{u}/keys/{id}`)
- [x] Step 4: revoke access tokens (`?sudo=<u>`)
- [x] Persist per-step status in PostgreSQL; skip completed steps on retry
- [x] Background retry loop for incomplete offboarding and failed group reconciliation (bounded attempts)
- [x] Re-activation: unlock, clear offboarding state, re-apply current group `forge` access, keep revoked credentials revoked

## Libraries & authentik
- [x] Use `scim2-models` for SCIM models, PATCH, filters and errors (plus authentik compatibility shims)
- [x] Use `pyforgejo` for the Forgejo API (wrapped for 404 tolerance, pagination, `sudo`, stdout silencing)
- [x] authentik blueprint: OIDC provider + application, SCIM provider, `forge` group mapping
- [x] Example group blueprint with `forge` attributes
- [ ] Confirm authentik's SCIM client forwards the extension key from the group mapping (schema `extra=allow`) on the deployed version
- [ ] Apply blueprints against a real authentik instance (2024.10+)

## 4. Audit & change logging
- [x] JSON logs to stdout
- [x] Audit events for users, lockout/unlock, protected skips, groups, `forge` targets, team/collaborator changes, key/token revocations, step failures
- [x] Correlation context: request id (`X-Request-ID`), SCIM operation, resource ids, Forgejo user/org/repo/team, before/after

## 5. PostgreSQL state store & API verification
- [x] Async SQLAlchemy models: `user_mappings`, `group_mappings` (JSONB targets), `group_memberships` (+ reconcile state)
- [x] Extra table `forge_grants` (ledger of exactly what the bridge granted)
- [x] Schema auto-created at startup (`AUTO_CREATE_SCHEMA`)
- [ ] Replace `create_all` with Alembic migrations before the first schema change after 0.1.0
- [ ] Verify request/response schemas, token scopes and pagination against the target instance's `/api/swagger`
  - [ ] `EditUserOption` — bridge sends `source_id`/`login_name` when `FORGEJO_AUTH_SOURCE_ID` is set; confirm on target version
  - [ ] Token listing/deletion with `sudo` (may require basic auth on some versions)
  - [ ] Collaborator permission endpoint values (`owner` → `admin` mapping)

## 6. Repository setup, `CLAUDE.md` & testing
- [x] Layout: `src/`, `tests/`, `Dockerfile`, Helm chart, workflows, `CHANGELOG.md`, `README.md`, `LICENSE`, `CLAUDE.md`
- [x] GPL-3.0-or-later `LICENSE` + SPDX headers
- [x] `CHANGELOG.md` (Keep a Changelog / SemVer)
- [x] `README.md` (overview, architecture, authentik config, `forge` examples, env/Helm values, dev, testing, troubleshooting)
- [x] `CLAUDE.md` engineering & release rules
- [x] Unit tests: username normalization, `forge` parsing, SCIM patch/filter helpers
- [x] API tests (fake Forgejo): SCIM endpoints, reconciliation, offboarding/re-activation, protected & unmanaged isolation
- [x] Tests run against PostgreSQL (CI matrix + local container)
- [ ] Integration test job against a real Forgejo container

## 7. Containerization, Helm & CI
- [x] Multi-stage `python:3.12-alpine` Dockerfile, non-root, uvicorn, healthcheck
- [x] Helm chart `charts/authentik-forgejo-scim/` (Deployment w/ probes + resources, Service, ConfigMap, Secret / `existingSecret`, Ingress, Traefik IngressRoute)
- [x] CI: ruff + pytest (SQLite and PostgreSQL) + `helm lint` on PRs/pushes
- [x] Publish to `ghcr.io` after tests on `main` and `v*` tags (branch/PR/SHA/semver tags)
- [ ] Multi-replica support (Postgres advisory locks); until then `replicaCount: 1`
