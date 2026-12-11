#!/usr/bin/env bash
set -euo pipefail

# Representative Multi-UID Linux Operational Deployment Condition Harness.
# Creates distinct non-root OS accounts (`forge-trust` and `forge-exec`) and verifies
# BOTH Node and Python under genuine EXTERNAL_OPERATIONAL_KEYRING OS isolation,
# plus negative fail-closed perturbations for anchor, workspace, state dir, and freshness.

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PROOF_SCRIPT="$ROOT_DIR/second-brain/tools/harness/test/operational-deployment-proof.mjs"
BASE_DIR="/var/lib/forge-op-proof-$$"
PYPATH_ARG="${PYTHONPATH:-$ROOT_DIR}"
CUR_PATH="$PATH"
NODE_BIN="$(command -v node)"
PY_BIN="$(command -v python3)"

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    SUDO="sudo"
  else
    echo "OPERATIONAL_MULTI_UID_UNAVAILABLE_REQUIRES_ROOT_OR_SUDO"
    exit 2
  fi
fi

cleanup() {
  $SUDO rm -rf "$BASE_DIR" || true
}
trap cleanup EXIT

ensure_user() {
  local uname="$1"
  if ! id "$uname" >/dev/null 2>&1; then
    $SUDO useradd -r -M -s /bin/sh "$uname"
  fi
}

ensure_user forge-trust
ensure_user forge-exec

# Ensure repo & python paths are readable/traversable by forge-exec (strictly read-only to forge-exec)
$SUDO mkdir -p "$BASE_DIR/trust" "$BASE_DIR/exec/state" "$BASE_DIR/exec/repo"
$SUDO chown root:root "$BASE_DIR"
$SUDO chmod 0755 "$BASE_DIR"
$SUDO chown forge-trust:forge-trust "$BASE_DIR/trust"
$SUDO chmod 0755 "$BASE_DIR/trust"
$SUDO chown -R forge-exec:forge-exec "$BASE_DIR/exec"
$SUDO chmod 0700 "$BASE_DIR/exec" "$BASE_DIR/exec/state" "$BASE_DIR/exec/repo"

# Initialize clean Git repository exclusively owned (0700/0600) by forge-exec
$SUDO su -s /bin/sh forge-exec -c "
  umask 077
  cd '$BASE_DIR/exec/repo'
  git init -q
  git config user.name 'Forge Operational Check'
  git config user.email 'forge-op@local.invalid'
  git checkout -q -b feat/operational-check
  mkdir -p memory/records
  touch memory/records/.gitkeep
  printf '# Operational Check\n' > README.md
  git add .
  git commit -q -m 'init operational repo'
  chmod 0700 '$BASE_DIR/exec/repo' '$BASE_DIR/exec/repo/.git' '$BASE_DIR/exec/repo/.git/refs' '$BASE_DIR/exec/repo/.git/objects'
  if [ -d '$BASE_DIR/exec/repo/.git/hooks' ]; then chmod 0700 '$BASE_DIR/exec/repo/.git/hooks'; fi
  chmod 0600 '$BASE_DIR/exec/repo/.git/config'
"

# Prepare signed operational trust files & envelopes (transient in-memory setup; zero private keys written!)
$SUDO env PATH="$CUR_PATH" PYTHONPATH="$PYPATH_ARG" FORGE_PYTHON_BIN="$PY_BIN" "$NODE_BIN" "$PROOF_SCRIPT" prepare "$BASE_DIR"
$SUDO chown forge-trust:forge-trust "$BASE_DIR/trust/"*.json
$SUDO chmod 0644 "$BASE_DIR/trust/"*.json
$SUDO chown forge-exec:forge-exec "$BASE_DIR/exec/op-job.json"
$SUDO chmod 0600 "$BASE_DIR/exec/op-job.json"

run_as_exec() {
  local phase="$1"
  $SUDO su -s /bin/sh forge-exec -c "umask 077; PATH='$CUR_PATH' PYTHONPATH='$PYPATH_ARG' FORGE_PYTHON_BIN='$PY_BIN' '$NODE_BIN' '$PROOF_SCRIPT' '$phase' '$BASE_DIR'"
}

echo "=== Operational Condition 1: Genuine multi-UID positive proof (Node + Python) ==="
run_as_exec verify-positive

echo "=== Operational Condition 2: Group-writable trust anchor ancestor fails closed ==="
$SUDO chmod 0775 "$BASE_DIR/trust"
run_as_exec verify-negative-anchor
$SUDO chmod 0755 "$BASE_DIR/trust"

echo "=== Operational Condition 3: Non-exclusive repo mode (0750) fails closed ==="
$SUDO chmod 0750 "$BASE_DIR/exec/repo"
run_as_exec verify-negative-repo
$SUDO chmod 0700 "$BASE_DIR/exec/repo"

echo "=== Operational Condition 4: Non-exclusive state dir mode (0750) fails closed ==="
$SUDO chmod 0750 "$BASE_DIR/exec/state"
run_as_exec verify-negative-state
$SUDO chmod 0700 "$BASE_DIR/exec/state"

echo "=== Operational Condition 5: Missing external freshness reference fails closed ==="
run_as_exec verify-negative-no-freshness

echo "OPERATIONAL_MULTI_UID_CONDITION_VERIFIED=true"
