# Authentik to Forgejo SCIM Bridge — Plan

## Overview

Build a Python (`FastAPI`, `httpx`, `SQLAlchemy`, `asyncpg`) SCIM 2.0 middleware service between **authentik** (SCIM 2.0 client and OIDC IdP) and **Forgejo** (target via `/api/v1` REST API). Persist bridge state and reconciliation progress in **PostgreSQL**, log every change performed by the bridge, containerize the application in an **Alpine Linux** Docker image, package deployment manifests as a **Helm chart** for **k3s**, automate testing and **GHCR** image publishing with **GitHub Actions**, and include a `CLAUDE.md` guide enforcing engineering and release standards.

## 1. SCIM 2.0 Service & Group `forge` Sync

* Expose SCIM 2.0 endpoints (`/ServiceProviderConfig`, `/Users`, `/Groups`) and a `/healthz` endpoint authenticated via Bearer token (except `/healthz` for probe checks).
* Read the `forge` attribute from authentik groups (delivered via a custom SCIM group property mapping/extension schema).
* Accept `forge` as either a single object or a list of objects:
  * Team target: `{"team": "<org>/<team-slug>"}`
  * Repository collaborator target: `{"repo": "<owner>/<repo-name>", "permission": "read" | "write" | "admin"}` (default `permission` to `"write"`).
* When a group defines `forge` targets:
  * Reconcile team memberships (`PUT`/`DELETE /api/v1/teams/{id}/members/{username}`) and repository collaborators (`PUT`/`DELETE /api/v1/repos/{owner}/{repo}/collaborators/{collaborator}`) only for SCIM-managed group members and targets recorded by the bridge.
* When a group has no `forge` targets, its `forge` attribute is cleared, or the group is deleted (`DELETE /Groups/{id}`):
  * Remove only the team memberships and direct repository collaborator access previously granted by that SCIM group while leaving unmanaged Forgejo users, teams, and collaborators intact.

## 2. User Identity, OIDC Alignment & Scoped Management

* Provision and match SCIM-managed Forgejo users using SCIM `userName` (sourced from authentik's OIDC `preferred_username` claim), normalized to match Forgejo username conventions so SCIM accounts and OIDC logins link to the same user.
* Scope all bridge mutations strictly to users tracked in `user_mappings` and memberships/collaborators tracked by the bridge so Forgejo users, orgs, teams, and collaborators created or managed outside SCIM remain untouched.
* Keep SCIM-managed Forgejo user accounts intact during deprovisioning so commit, issue, and comment history remain preserved.
* Maintain a protected username configuration (such as site admins or break-glass accounts) and bypass lockout, access removal, and credential revocation for protected users.

## 3. Offboarding & Re-activation Lifecycle

* On deprovisioning (`active: false`, group/user unassignment, or `DELETE /Users/{id}`) for non-protected, SCIM-managed users:
  1. Set `prohibit_login: true` and `active: false` via `PATCH /api/v1/admin/users/{username}`.
  2. Remove only SCIM-granted team/org memberships and direct repository collaborator access recorded for the user.
  3. Revoke user SSH keys and personal/application access tokens via Forgejo's API (`?sudo=<username>` / admin endpoints as supported by the target Forgejo version).
  4. Record step completion in PostgreSQL so retries remain idempotent.
* On re-activation (`active: true`):
  1. Set `prohibit_login: false` and `active: true` via `PATCH /api/v1/admin/users/{username}`.
  2. Allow subsequent authentik group syncs to assign current `forge` team and repository access, and leave previously revoked SSH keys and tokens removed so users add new credentials as needed.

## 4. Audit & Change Logging

* Emit structured logs (such as JSON to stdout/stderr for k3s container log collection) for every state or external change made by the bridge, including:
  * User creation, profile/status updates, login lockout/unlock changes, and protected-user skips.
  * Group mapping creation/updates/removals and `forge` target additions/removals.
  * Team membership additions/removals and repository collaborator grants/revocations (including target repo and permission level).
  * SSH key and access token revocations, plus any retry or failure details per step.
* Include correlation context (SCIM request/operation, SCIM resource ID, Forgejo username/org/repo/team, and before/after state where relevant) on every change event.

## 5. PostgreSQL State Store & API Verification

* Store state in PostgreSQL using async SQLAlchemy models:
  * `user_mappings`: SCIM user ID, external ID, normalized Forgejo username, Forgejo user ID, active status, and updated timestamp.
  * `group_mappings`: SCIM group ID, display name, normalized `forge` targets (`JSONB`), and updated timestamp.
  * `group_memberships`: SCIM group ID and SCIM user ID association records plus revocation/reconciliation step tracking.
* Verify exact request/response schemas, token scopes, and pagination parameters against the target Forgejo instance's `/api/swagger` specification before finalizing API calls.

## 6. Repository Setup, `CLAUDE.md` & Automated Testing

* Initialize the repository with a clear layout (application code, automated test suite, `Dockerfile`, Helm chart, GitHub Actions workflows, `CHANGELOG.md`, `README.md`, `LICENSE`, and `CLAUDE.md`).
* Add a **GPL** `LICENSE` file (e.g., GPL-3.0-or-later) and include license headers/notices as appropriate.
* Maintain a `CHANGELOG.md` following Keep a Changelog / Semantic Versioning conventions and a `README.md` following documentation best practices (overview, architecture, authentik configuration, `forge` attribute examples, environment/Helm values, local development, testing, and troubleshooting).
* Create a `CLAUDE.md` file instructing AI coding agents to:
  * Keep `CHANGELOG.md` updated with all notable changes.
  * Create and maintain `README.md` following best practices.
  * Ensure the repository uses a GPL license.
  * Have changes reviewed by another agent (dedicated reviewer pass/sub-agent) before considering work complete or pushing.
  * Build and run automated tests (unit and integration/API tests for SCIM endpoints, `forge` target parsing/reconciliation, offboarding/re-activation, and protected/unmanaged isolation) both locally prior to pushing and in GitHub Actions CI.

## 7. Alpine Containerization, Helm Chart & GitHub Actions (GHCR)

* Package the FastAPI application in a multi-stage **Alpine Linux** `Dockerfile` (`python:3.12-alpine` + required runtime/build packages for `asyncpg` and `httpx`), running as a non-root user with `uvicorn` and `/healthz`.
* Create a **Helm chart** (`charts/authentik-forgejo-scim/`) for **k3s** containing `Chart.yaml`, `values.yaml`, `Deployment` (with liveness/readiness probes and resource requests/limits), `Service`, `ConfigMap`, `Secret` (or external secret/existingSecret support), and `Ingress` / Traefik routing configuration.
* Configure **GitHub Actions** workflows to:
  * Run linting and the full automated test suite on pull requests and pushes.
  * Build and push the Alpine container image to **GitHub Container Registry (`ghcr.io`)** with tags (such as branch/PR/SHA and release/semver tags) upon passing tests on designated branches/tags.
