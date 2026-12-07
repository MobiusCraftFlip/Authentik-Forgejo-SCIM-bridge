# authentik → Forgejo SCIM bridge

A SCIM 2.0 service that lets **authentik** provision **Forgejo**: it creates and links user
accounts, maps authentik groups to Forgejo team memberships and repository collaborator access,
and locks accounts and revokes credentials when users are offboarded — without touching anything
in Forgejo that it did not create.

- SCIM 2.0 `/Users`, `/Groups`, `/ServiceProviderConfig` (Bearer token)
- Group → Forgejo access via a `forge` attribute (teams and repositories)
- Offboarding: login lockout, access removal, SSH key and token revocation — idempotent and retried
- Users are only managed when their Forgejo **authentication source** is the authentik source
- Every change is emitted as a structured JSON audit event
- PostgreSQL state store, Alpine image, Helm chart for k3s, authentik blueprints

License: [GPL-3.0-or-later](LICENSE).

## Contents

- [Architecture](#architecture)
- [How access is managed](#how-access-is-managed)
- [Setup](#setup)
  - [1. Forgejo](#1-forgejo)
  - [2. Deploy the bridge](#2-deploy-the-bridge)
  - [3. authentik](#3-authentik)
- [The `forge` attribute](#the-forge-attribute)
- [Configuration](#configuration)
- [Helm values](#helm-values)
- [Audit logs](#audit-logs)
- [Local development](#local-development)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)

## Architecture

```
 authentik ──SCIM 2.0──▶  bridge (FastAPI)  ──REST /api/v1──▶  Forgejo
 (IdP + SCIM client)        │  scim2-models     pyforgejo
                            ▼
                        PostgreSQL  (user_mappings, group_mappings,
                                     group_memberships, forge_grants)
 users ──OIDC login──────────────────────────────────────────▶ Forgejo
```

| Module | Role |
| --- | --- |
| `api.py` | SCIM routes, health probes |
| `scim.py` | SCIM models/patch/filter (via [`scim2-models`](https://pypi.org/project/scim2-models/)) + `forge` extension |
| `service.py` | User/Group resource operations |
| `grants.py` | Ledger of Forgejo access granted by the bridge; reconciliation |
| `lifecycle.py` | Offboarding steps & re-activation |
| `forgejo.py` | Forgejo API via [`pyforgejo`](https://pypi.org/project/pyforgejo/) |
| `audit.py` | JSON logs and audit events |

## How access is managed

**Identity.** SCIM `userName` (authentik username, the same value as the OIDC
`preferred_username` claim) is normalized to Forgejo username rules (`[A-Za-z0-9._-]`, no
leading/trailing/consecutive specials, ≤ 40 chars). New users are created bound to the authentik
authentication source with a random password, so the first OIDC login lands on the same account.

**Managed vs. unmanaged.** A Forgejo user is managed by the bridge only when:

1. it is recorded in `user_mappings` (created or adopted through SCIM), **and**
2. its Forgejo `source_id` equals `FORGEJO_AUTH_SOURCE_ID` (when configured).

An existing Forgejo user with the same name is *adopted* only if it is on the authentik source;
local accounts (e.g. `root`) or users of other sources get a SCIM `409` and are never modified.
The source is re-checked before offboarding/re-activation; if an admin moved the account to
another source, the bridge leaves it alone.

**Grants ledger.** Every team membership or collaborator grant is recorded in `forge_grants`.
The bridge only removes access with a ledger row and:

- never removes access that existed before it first touched it (pre-existing team members are
  kept, pre-existing collaborators get their original permission back);
- keeps access while *any* SCIM group still grants it; repository permission is the highest
  remaining grant;
- never removes access from **protected users** (`PROTECTED_USERNAMES`).

**Offboarding** (`active: false` or `DELETE /Users/{id}`), each step recorded in PostgreSQL:

1. `PATCH /admin/users/{u}` → `prohibit_login: true, active: false`
2. remove bridge-granted team memberships / collaborator access
3. delete SSH keys
4. delete access tokens (`?sudo=<user>`)

Completed steps are skipped on retry. Failed steps are retried by a background loop every
`RETRY_INTERVAL_SECONDS` (up to `MAX_STEP_ATTEMPTS`). Accounts are never deleted, so commits,
issues and comments keep their author.

**Re-activation** (`active: true`) unlocks the account and re-applies the current group access.
Revoked keys and tokens stay revoked.

## Setup

### 1. Forgejo

1. Create the authentik OIDC authentication source (after applying the blueprint, step 3):

   ```bash
   forgejo admin auth add-oauth --name authentik --provider openidConnect \
     --key forgejo --secret '<client secret>' \
     --auto-discover-url https://authentik.example.com/application/o/forgejo/.well-known/openid-configuration
   forgejo admin auth list    # note the ID → FORGEJO_AUTH_SOURCE_ID
   ```

2. **How logins find the SCIM-created account.** The bridge creates each user on the authentik
   source with `login_name` set to the user's OIDC `sub` claim. Forgejo then signs the user straight
   in, with no "link account" page. With the blueprint's subject mode (`hashed_user_id`), `sub` is
   authentik's user uid, which authentik also sends as the SCIM `externalId`. That's why
   `FORGEJO_LOGIN_NAME_ATTRIBUTE` defaults to `externalId`. If your provider uses the
   `user_username` subject mode, set it to `userName`. Accounts created by older bridge versions get
   their `login_name` corrected on authentik's next sync of that user.

   As a fallback for accounts that don't match (for example ones created before the bridge), let
   Forgejo link by username in `app.ini`:

   ```ini
   [oauth2_client]
   ENABLE_AUTO_REGISTRATION = true
   USERNAME = nickname         ; falls back to preferred_username
   ACCOUNT_LINKING = auto
   UPDATE_AVATAR = true
   ```

3. Create an admin access token for the bridge (scopes: `write:admin`, `write:organization`,
   `write:repository`, `write:user`). Token revocation uses `sudo`, which requires a site admin.

### 2. Deploy the bridge

```bash
helm install scim-bridge charts/authentik-forgejo-scim \
  --set image.repository=ghcr.io/<owner>/authentik-forgejo-scim-bridge \
  --set config.forgejoUrl=https://forgejo.example.com \
  --set config.forgejoAuthSourceId=1 \
  --set config.protectedUsernames=root \
  --set existingSecret=scim-bridge   # keys: SCIM_BEARER_TOKEN, FORGEJO_TOKEN, DATABASE_URL
```

Expose it with `ingress.enabled=true` (k3s Traefik ingress class) or
`traefik.ingressRoute.enabled=true`.

### 3. authentik

Copy [`blueprints/forgejo-scim-bridge.yaml`](blueprints/forgejo-scim-bridge.yaml) into
authentik's blueprint directory (or upload it under *Customization → Blueprints*) and set these
environment variables on the authentik worker:

| Variable | Value |
| --- | --- |
| `FORGEJO_URL` | `https://forgejo.example.com` |
| `FORGEJO_SCIM_BRIDGE_URL` | `https://scim-bridge.example.com/scim/v2` |
| `FORGEJO_SCIM_TOKEN` | the bridge's `SCIM_BEARER_TOKEN` |
| `FORGEJO_OIDC_CLIENT_ID` / `FORGEJO_OIDC_CLIENT_SECRET` | OIDC client credentials |
| `FORGEJO_AUTH_SOURCE_NAME` | Forgejo auth source name (default `authentik`) |
| `FORGEJO_SYNC_GROUP` | optional: only sync members of this group |

It creates the OIDC provider, a *Forgejo* application, the `forge` group property mapping and a
SCIM provider attached as a backchannel provider.
[`blueprints/forgejo-example-groups.yaml`](blueprints/forgejo-example-groups.yaml) shows groups
with `forge` attributes.

Notes if you build the authentik objects yourself instead of using the blueprint:

- **Grant types (authentik 2026.x+):** the OIDC provider must allow the `authorization_code`
  grant type (plus `refresh_token`). A provider with no grant types rejects every Forgejo login
  with `invalid_request`.
- **Send `forge` as a JSON string** in the group property mapping, as the blueprint does.
  Before writing a group, authentik checks for changes by merging the new payload into the last
  one it sent, and that merge keeps old list entries. A list would hide removed targets, so the
  bridge would never revoke them. A string is replaced as a whole. Because the bridge answers with
  `forge` as a list, authentik re-sends each group on its periodic sync. That costs one extra
  request per group and changes nothing in Forgejo.

## The `forge` attribute

Set on an authentik group's **Attributes** (YAML). An object or a list of objects:

```yaml
forge:
  - team: acme/developers            # <org>/<team name>
  - repo: acme/api                   # <owner>/<repo>
    permission: admin                # read | write | admin (default: write)
```

The blueprint mapping sends it as
`"urn:ietf:params:scim:schemas:extension:forge:2.0:Group": {"forge": [...]}`. A top-level
`forge` key or a JSON string is also accepted. Removing the attribute (or deleting the group)
removes the access that group granted. Invalid targets are rejected with SCIM `400 invalidValue`.

## Configuration

Environment variables (or `.env`):

| Variable | Default | Description |
| --- | --- | --- |
| `SCIM_BEARER_TOKEN` | — (required, ≥16 chars) | Token authentik sends |
| `FORGEJO_URL` | — (required) | Forgejo base URL |
| `FORGEJO_TOKEN` | — (required) | Forgejo admin token |
| `FORGEJO_AUTH_SOURCE_ID` | unset | ID of the authentik auth source; enables the managed-user check |
| `FORGEJO_LOGIN_NAME_ATTRIBUTE` | `externalId` | SCIM attribute used as Forgejo `login_name`; must equal the OIDC `sub` (`externalId` for authentik's hashed user ID, `userName` for the username subject mode) |
| `DATABASE_URL` | `postgresql+asyncpg://scim:scim@localhost:5432/scim` | SQLAlchemy async URL |
| `SCIM_BASE_PATH` | `/scim/v2` | Prefix for SCIM routes |
| `PROTECTED_USERNAMES` | empty | Comma list never locked or stripped |
| `ADOPT_EXISTING_USERS` | `true` | Adopt existing users on the authentik source |
| `DEFAULT_REPO_PERMISSION` | `write` | Permission when a repo target omits it |
| `REVOKE_SSH_KEYS` / `REVOKE_ACCESS_TOKENS` | `true` | Offboarding steps 3/4 |
| `RETRY_INTERVAL_SECONDS` | `300` | Retry loop interval (`0` disables) |
| `MAX_STEP_ATTEMPTS` | `10` | Retry cap per step / group |
| `FALLBACK_EMAIL_DOMAIN` | `users.noreply.invalid` | Used when SCIM has no email |
| `FORGEJO_VERIFY_TLS` | `true` | TLS verification |
| `FORGEJO_TIMEOUT` | `15` | Seconds per request |
| `FORGEJO_MAX_RETRIES` | `2` | pyforgejo retries on 5xx/408/409/429 |
| `FORGEJO_PAGE_LIMIT` | `50` | Page size for list calls |
| `AUTO_CREATE_SCHEMA` | `true` | Create tables at startup |
| `LOG_LEVEL` | `INFO` | Log level |

## Helm values

See [`values.yaml`](charts/authentik-forgejo-scim/values.yaml). Key settings:

| Value | Purpose |
| --- | --- |
| `config.*` | Non-secret settings (ConfigMap) |
| `secret.*` / `existingSecret` | `SCIM_BEARER_TOKEN`, `FORGEJO_TOKEN`, `DATABASE_URL` |
| `ingress.*` | Kubernetes Ingress (Traefik class by default) |
| `traefik.ingressRoute.*` | Traefik `IngressRoute` CRD instead of Ingress |
| `resources`, probes, security contexts | Defaults are non-root, read-only rootfs |

**Scaling:** writes are serialized in-process, so keep `replicaCount: 1` (the Deployment uses
the `Recreate` strategy).

## Audit logs

Every change is one JSON line on stdout, for example:

```json
{"ts": "...", "level": "INFO", "logger": "scim_bridge.audit", "message": "forgejo.collaborator_granted",
 "event": "forgejo.collaborator_granted", "outcome": "success", "request_id": "6f1c...",
 "scim_operation": "PATCH /scim/v2/Groups/…", "scim_group_id": "…", "scim_user_id": "…",
 "forgejo_username": "alice", "repo": "acme/api", "permission": "write",
 "before": {"permission": null}, "after": {"permission": "write"}}
```

Events include `user.created|adopted|updated|renamed|locked|unlocked|offboarded`,
`user.protected_skip`, `user.unmanaged_skip`, `user.adoption_refused`,
`group.created|updated|deleted|member_added|member_removed|forge_target_added|forge_target_removed`,
`forgejo.team_member_added|removed|retained`,
`forgejo.collaborator_granted|updated|restored|revoked|retained`,
`forgejo.ssh_key_revoked`, `forgejo.access_token_revoked`, and `*_failed` events with the error.
Send `X-Request-ID` to correlate with authentik logs.

## Local development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
docker run -d --name scim-pg -e POSTGRES_USER=scim -e POSTGRES_PASSWORD=scim -e POSTGRES_DB=scim -p 5432:5432 postgres:16-alpine
export SCIM_BEARER_TOKEN=dev-token-0123456789 FORGEJO_URL=http://localhost:3000 FORGEJO_TOKEN=... FORGEJO_AUTH_SOURCE_ID=1
uvicorn scim_bridge.main:create_app --factory --reload --port 8080
curl -H "Authorization: Bearer $SCIM_BEARER_TOKEN" localhost:8080/scim/v2/ServiceProviderConfig
```

## Testing

```bash
ruff check . && ruff format --check .
pytest                                    # SQLite + in-memory fake Forgejo
TEST_DATABASE_URL=postgresql+asyncpg://scim:scim@localhost:5432/scim pytest
helm lint charts/authentik-forgejo-scim --set secret.scimBearerToken=x,secret.forgejoToken=y,secret.databaseUrl=z
```

The API tests run the real `pyforgejo` client against `tests/fake_forgejo.py`, an in-memory
Forgejo served through an httpx mock transport.

### End-to-end tests

`e2e/` runs everything for real in Docker Compose. authentik applies the blueprints from
`blueprints/`, its SCIM provider pushes to the bridge (built from the `Dockerfile`), and the
bridge drives a real Forgejo:

```bash
e2e/run.sh                          # up, test, tear down (about 3–5 minutes)
KEEP=1 e2e/run.sh                   # leave the stack running afterwards
PYTEST_ARGS='-k login' e2e/run.sh   # run a subset
docker compose -p scim-e2e -f e2e/compose.yml --profile test run --rm runner   # re-run tests on a kept stack
docker compose -p scim-e2e -f e2e/compose.yml --profile test down -v           # remove a kept stack
```

Every change in the tests is made in authentik through its API, and every check is made in
Forgejo. The suite covers:

- blueprint objects
- provisioning onto the authentik auth source with `login_name` = OIDC `sub`
- a scripted OIDC login that must land on the provisioned account, not the link-account page
  (Forgejo runs with `ACCOUNT_LINKING=login`, so a mismatch is caught)
- group `forge` → team and repo access
- deactivation: lockout, access removal, SSH key revocation, every step recorded
- re-activation
- clearing `forge`
- refusal to adopt a local Forgejo account with the same name

Image versions can be overridden with `AUTHENTIK_IMAGE` and `FORGEJO_IMAGE`.

### CI

CI (`.github/workflows/ci.yml`) runs lint, the tests on SQLite and PostgreSQL, `helm lint`, and
the end-to-end suite. It then publishes the image to `ghcr.io/<owner>/authentik-forgejo-scim-bridge`
on `main` and `v*` tags.

## Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| authentik sync shows `409 … authentication source mismatch` | A Forgejo account with that name exists on another source (often a local account). Rename it, move it to the authentik source, or add it to `PROTECTED_USERNAMES` and keep it out of SCIM. |
| Forgejo login bounces back with `invalid_request` / authentik logs `Invalid grant_type for provider` | The OIDC provider has no allowed grant types (authentik 2026.x+). Re-apply the blueprint, or enable *Authorization code* and *Refresh token* on the provider. |
| Removing a `forge` target in authentik doesn't revoke access | The group mapping sends `forge` as a list, so authentik's change detection misses removals. Use the blueprint's mapping, which sends a JSON string. |
| OIDC login asks to link an account | The user's Forgejo `login_name` doesn't equal the OIDC `sub` claim. Check that `FORGEJO_AUTH_SOURCE_ID` is set and `FORGEJO_LOGIN_NAME_ATTRIBUTE` matches the provider's subject mode (look for the `user.login_name_updated` event). Existing users are fixed on authentik's next sync, or when you trigger a sync on the SCIM provider. |
| OIDC login creates a second account | `[oauth2_client] ACCOUNT_LINKING`/`USERNAME` not set as above, or the username was normalized differently (check the `user.created` event's `forgejo_username`). |
| `group.reconcile_step_failed … team … not found` | The org/team in `forge` doesn't exist in Forgejo. Create it; the retry loop applies the grant. |
| `user.offboarding_step_failed step=tokens` | The token API may need basic auth on some Forgejo versions; check the error, or set `REVOKE_ACCESS_TOKENS=false`. |
| `401` from the bridge | authentik's SCIM token ≠ `SCIM_BEARER_TOKEN`. |
| `/readyz` returns 503 | Database unreachable; check `DATABASE_URL`. |
