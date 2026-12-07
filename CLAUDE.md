# CLAUDE.md

Guidance for AI coding agents (Claude Code and others) working in this repository.

## Project

SCIM 2.0 bridge between **authentik** (SCIM client / OIDC IdP) and **Forgejo** (`/api/v1`).
Python 3.12, FastAPI, async SQLAlchemy + asyncpg (PostgreSQL), `scim2-models` (SCIM protocol)
and `pyforgejo` (Forgejo API). Packaged as an Alpine
image, deployed to k3s via the Helm chart in `charts/authentik-forgejo-scim/`.

- Work list: `TODO.md` — tick items off as you finish them

## Layout

```
src/scim_bridge/
  main.py          app factory, lifespan, retry loop, error handlers
  api.py           SCIM + health routes
  auth.py          Bearer-token dependency
  config.py        pydantic-settings (env vars)
  service.py       SCIM resource operations (users/groups)
  grants.py        forge grant ledger: grant / revoke / reconcile
  lifecycle.py     offboarding steps & re-activation
  forgejo.py       wrapper around the pyforgejo SDK
  forge_targets.py `forge` attribute parsing
  scim.py          scim2-models glue: forge extension, parsing, rendering, authentik shims
  username.py      Forgejo username normalization
  models.py, db.py SQLAlchemy models / engine
  audit.py         JSON logging + audit events
tests/             pytest; tests/fake_forgejo.py is an in-memory Forgejo
e2e/               end-to-end: real authentik + bridge image + Forgejo (compose.yml, run.sh, tests/)
blueprints/        authentik blueprints (OIDC + SCIM provider, forge mapping, example groups)
charts/            Helm chart
```

## Hard rules

1. **Scope isolation.** The bridge only mutates Forgejo users present in `user_mappings` whose
   Forgejo authentication source is the authentik source (`FORGEJO_AUTH_SOURCE_ID`), and access
   recorded in `forge_grants`. Never remove access the bridge did not grant. Never delete a Forgejo
   user account. Protected usernames (`PROTECTED_USERNAMES`) are never locked, stripped, or revoked.
2. **Audit everything.** Every change to Forgejo or bridge state goes through `audit.audit(...)` with
   correlation context (SCIM resource id, Forgejo user/org/repo/team, before/after when relevant).
3. **Idempotency.** Offboarding steps are recorded in PostgreSQL and must be safe to retry.
   404 on a delete is success.
4. **Use the libraries.** Talk to Forgejo through `pyforgejo` (via `forgejo.py`) and model SCIM
   with `scim2-models`; do not hand-roll HTTP calls or SCIM parsing. Verify behaviour against the
   target instance's `/api/swagger` before relying on a new endpoint.
5. **Keep blueprints in sync.** If the SCIM payload the bridge expects changes (e.g. the `forge`
   extension), update `blueprints/` and the README in the same change.

## Engineering & release standards

- **CHANGELOG:** Update `CHANGELOG.md` (Keep a Changelog format, SemVer) under `## [Unreleased]` for
  every notable change, in the same change set.
- **README:** Keep `README.md` current and following best practices (overview, architecture,
  authentik configuration, `forge` examples, env/Helm values, local dev, testing, troubleshooting).
  Update it whenever behaviour, configuration or deployment changes.
- **License:** The project is **GPL-3.0-or-later**. Keep `LICENSE` intact and add
  `# SPDX-License-Identifier: GPL-3.0-or-later` to every new source file. Do not add dependencies
  with GPL-incompatible licenses.
- **Review:** Before considering work complete or pushing, have the change reviewed by a separate
  reviewer agent (e.g. a dedicated sub-agent or `/code-review`). Address or explicitly answer every
  finding.
- **Tests:** Add/adjust tests with every behaviour change — unit tests plus API tests covering SCIM
  endpoints, `forge` parsing/reconciliation, offboarding/re-activation and protected/unmanaged
  isolation. Run the full suite and lint locally **before pushing**; CI runs them again.
  Changes to the SCIM contract, blueprints, OIDC/login behaviour or Forgejo calls also need
  `e2e/run.sh` to pass, with an e2e scenario added when the behaviour is user-visible.

## Commands

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'

ruff check . && ruff format --check .     # lint
pytest                                     # tests (SQLite)
TEST_DATABASE_URL=postgresql+asyncpg://scim:scim@localhost:5432/scim pytest   # against Postgres
helm lint charts/authentik-forgejo-scim
docker build -t scim-bridge:dev .
e2e/run.sh                                 # end-to-end (Docker): authentik → bridge → Forgejo
```

Run locally: `uvicorn scim_bridge.main:create_app --factory --reload` (needs env vars, see README).

## Release

1. Move `[Unreleased]` entries in `CHANGELOG.md` to a new version section.
2. Bump `version` in `pyproject.toml`, `src/scim_bridge/__init__.py`, and `version`/`appVersion`
   in `charts/authentik-forgejo-scim/Chart.yaml`.
3. Tag `vX.Y.Z`; CI publishes `ghcr.io/<owner>/authentik-forgejo-scim-bridge:X.Y.Z`.
