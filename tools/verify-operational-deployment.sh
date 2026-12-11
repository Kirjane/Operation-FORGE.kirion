#!/usr/bin/env bash
set -euo pipefail

# Representative Multi-UID Linux Operational Deployment Condition Harness.
# Creates distinct non-root OS accounts (`forge-trust` and `forge-exec`) and verifies
# BOTH Node and Python under genuine EXTERNAL_OPERATIONAL_KEYRING OS isolation,
# plus negative fail-closed perturbations for anchor, workspace, state dir, and freshness.

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BASE_DIR="/var/lib/forge-op-proof-$$"
CUR_PATH="$PATH"
CUR_LD_LIB="${LD_LIBRARY_PATH:-}"
NODE_BIN="$(command -v node)"
PY_BIN="$(command -v python3)"
PY_SITE="$("$PY_BIN" -c "import sys; print(':'.join(p for p in sys.path if p and p != ''))")"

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

# Stage a read-only copy of harness & factory source under $BASE_DIR/src (root:root 0755)
# so forge-exec never depends on traversing /home/* or any caller's private directory!
$SUDO mkdir -p "$BASE_DIR/src/second-brain/tools" "$BASE_DIR/src/integrations/antigravity" "$BASE_DIR/trust" "$BASE_DIR/exec/state" "$BASE_DIR/exec/repo"
$SUDO cp -a "$ROOT_DIR/second-brain/tools/harness" "$BASE_DIR/src/second-brain/tools/harness"
$SUDO cp -a "$ROOT_DIR/integrations/antigravity/factory" "$BASE_DIR/src/integrations/antigravity/factory"
$SUDO touch "$BASE_DIR/src/integrations/__init__.py" "$BASE_DIR/src/integrations/antigravity/__init__.py"
$SUDO chown -R root:root "$BASE_DIR/src"
$SUDO chmod -R a+rX "$BASE_DIR/src"

PROOF_SCRIPT="$BASE_DIR/src/second-brain/tools/harness/test/operational-deployment-proof.mjs"
PYPATH_ARG="$BASE_DIR/src:${PYTHONPATH:-}:$PY_SITE"

$SUDO chown root:root "$BASE_DIR"
$SUDO chmod 0755 "$BASE_DIR"
$SUDO chown forge-trust:forge-trust "$BASE_DIR/trust"
$SUDO chmod 0755 "$BASE_DIR/trust"
$SUDO chown -R forge-exec:forge-exec "$BASE_DIR/exec"
$SUDO chmod 0700 "$BASE_DIR/exec" "$BASE_DIR/exec/state" "$BASE_DIR/exec/repo"

# Initialize clean Git repository exclusively owned (0700/0600) by forge-exec
$SUDO su -s /bin/sh forge-exec -c "
  umask 077
  export HOME='$BASE_DIR/exec'
  export GIT_CONFIG_NOSYSTEM=1
  export GIT_CONFIG_GLOBAL=/dev/null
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
$SUDO env PATH="$CUR_PATH" LD_LIBRARY_PATH="$CUR_LD_LIB" PYTHONPATH="$PYPATH_ARG" FORGE_PYTHON_BIN="$PY_BIN" "$NODE_BIN" "$PROOF_SCRIPT" prepare "$BASE_DIR"
$SUDO chown forge-trust:forge-trust "$BASE_DIR/trust/"*.json
$SUDO chmod 0644 "$BASE_DIR/trust/"*.json
$SUDO chown forge-exec:forge-exec "$BASE_DIR/exec/op-job.json"
$SUDO chmod 0600 "$BASE_DIR/exec/op-job.json"

run_as_exec() {
  local phase="$1"
  $SUDO su -s /bin/sh forge-exec -c "umask 077; HOME='$BASE_DIR/exec' PATH='$CUR_PATH' LD_LIBRARY_PATH='$CUR_LD_LIB' PYTHONPATH='$PYPATH_ARG' FORGE_PYTHON_BIN='$PY_BIN' '$NODE_BIN' '$PROOF_SCRIPT' '$phase' '$BASE_DIR'"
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
