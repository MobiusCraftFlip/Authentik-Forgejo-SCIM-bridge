#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# End-to-end test: authentik → bridge → Forgejo, all real, in Docker Compose.
#
#   e2e/run.sh                 # bring the stack up, run the tests, tear everything down
#   KEEP=1 e2e/run.sh          # leave the stack running afterwards (inspect / re-run tests)
#   PYTEST_ARGS='-k login' e2e/run.sh
#
# Re-run only the tests against a kept stack:
#   docker compose -p scim-e2e -f e2e/compose.yml --profile test run --rm runner
set -euo pipefail

cd "$(dirname "$0")"
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-scim-e2e}"
export PYTEST_ARGS="${PYTEST_ARGS:-}"
TIMEOUT="${E2E_TIMEOUT:-300}"

dc() { docker compose -f compose.yml "$@"; }
fj() { dc exec -T -u git forgejo forgejo "$@"; }
log() { printf '\n==> %s\n' "$*"; }

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    log "failed (exit $status) — recent logs"
    dc logs --no-color --tail=150 bridge authentik-worker forgejo 2>/dev/null || true
  fi
  if [ "${KEEP:-0}" = 1 ]; then
    log "KEEP=1: stack left running (project $COMPOSE_PROJECT_NAME)"
  else
    dc --profile test down -v --remove-orphans >/dev/null 2>&1 || true
    rm -f .runtime.env
  fi
  exit "$status"
}
trap cleanup EXIT

wait_until() { # wait_until <description> <command...>
  local what=$1; shift
  local deadline=$((SECONDS + TIMEOUT))
  until "$@" >/dev/null 2>&1; do
    if [ "$SECONDS" -ge "$deadline" ]; then
      echo "timed out after ${TIMEOUT}s waiting for $what" >&2
      return 1
    fi
    sleep 3
  done
}

rm -f .runtime.env

log "starting postgres, authentik and forgejo"
dc up -d --wait --wait-timeout "$TIMEOUT" postgres forgejo
dc up -d authentik authentik-worker

log "bootstrapping forgejo admin + API token"
fj admin user create --admin --username e2eadmin --password 'E2e-admin-pass-1' \
  --email admin@e2e.test --must-change-password=false
FORGEJO_TOKEN=$(fj admin user generate-access-token --username e2eadmin \
  --token-name scim-bridge --scopes all --raw | tr -d '\r\n')

DISCOVERY=http://authentik:9000/application/o/forgejo/.well-known/openid-configuration
log "waiting for authentik to apply the blueprint (OIDC discovery)"
wait_until "authentik OIDC discovery" dc exec -T forgejo wget -qO- "$DISCOVERY"

log "registering authentik as a Forgejo authentication source"
fj admin auth add-oauth --name authentik --provider openidConnect \
  --key forgejo-e2e --secret e2e-oidc-client-secret \
  --auto-discover-url "$DISCOVERY" --scopes openid --scopes email --scopes profile
AUTH_SOURCE_ID=$(fj admin auth list | awk -F'\t' '$2 == "authentik" {print $1}' | tr -d ' ')
[ -n "$AUTH_SOURCE_ID" ] || { echo "could not find the authentik auth source id" >&2; exit 1; }
echo "auth source id: $AUTH_SOURCE_ID"

cat > .runtime.env <<EOF
FORGEJO_TOKEN=$FORGEJO_TOKEN
FORGEJO_AUTH_SOURCE_ID=$AUTH_SOURCE_ID
EOF

log "building and starting the bridge"
dc up -d --build --wait --wait-timeout "$TIMEOUT" bridge

log "running end-to-end tests"
dc --profile test run --rm runner
