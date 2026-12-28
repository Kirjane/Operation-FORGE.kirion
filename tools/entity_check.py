#!/usr/bin/env python3
"""Fail-closed unified validator for Operation FORGE.kirion v1.0.0-supervised.

Supports `--ci` (strict zero-skip live stdio MCP smoke test after `npm ci --ignore-scripts`)
vs local default (honest `NOT_RUN` for MCP stdio test when `mcp/node_modules` is absent).
"""
from __future__ import annotations

import argparse
import json
import py_compile
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BRAIN = ROOT / "second-brain"
PLUGIN_DIR = ROOT / "integrations" / "antigravity" / "plugins" / "kirion-forge"
GUARD = PLUGIN_DIR / "hooks" / "forge_guard.py"
MCP_MODULES = BRAIN / "tools" / "harness" / "mcp" / "node_modules"


def run(label: str, cmd: list[str], cwd: Path, results: list[dict]) -> bool:
    print(f"\n=== {label} ===")
    proc = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    print(proc.stdout, end="")
    ok = proc.returncode == 0
    if not ok:
        print(f"ENTITY FAIL: {label} exited {proc.returncode}")
    results.append({"check": label, "status": "PASS" if ok else "FAIL", "exit_code": proc.returncode})
    return ok


def check_hook_cross_os(results: list[dict]) -> bool:
    print("\n=== Cross-OS PreToolUse hook syntax & hooks.json plugin-root invocation ===")
    try:
        py_compile.compile(str(GUARD), doraise=True)
        hooks_cfg = json.loads((PLUGIN_DIR / "hooks.json").read_text(encoding="utf-8"))
        cmd_str = hooks_cfg["kirion-forge-safety-gate"]["PreToolUse"][0]["hooks"][0]["command"]
        parts = cmd_str.split()
        if parts and parts[0] in ("python", "python3"):
            parts[0] = sys.executable
        proc = subprocess.run(
            parts,
            cwd=PLUGIN_DIR,
            input=json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "git push --force"}}}),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=10,
        )
        out = json.loads(proc.stdout.strip())
        ok = proc.returncode == 0 and out.get("decision") == "deny" and "./hooks/forge_guard.py" in cmd_str
        print(f"hooks.json command ({cmd_str!r}) from plugin root -> {out}")
    except Exception as exc:
        print(f"Hook smoke error: {exc}")
        ok = False
    results.append({"check": "Cross-OS hook smoke", "status": "PASS" if ok else "FAIL"})
    return ok


def main() -> int:
    parser = argparse.ArgumentParser(description="Operation FORGE.kirion integrated entity validator")
    parser.add_argument("--ci", action="store_true", help="Strict CI mode: require zero-skip live stdio MCP smoke test")
    parser.add_argument("--with-wiki", action="store_true", help="Also run second-brain/tools/brain_health.py --check")
    args = parser.parse_args()

    checks = [
        ("Forge structural, uniqueness, skills, hygiene, schemas, links, nest", [sys.executable, "tools/forge_check.py", "all"], ROOT),
        ("Antigravity lean plugin package", [sys.executable, "tools/forge_cli.py", "verify-plugin"], ROOT),
        ("Forge guard bypass & CLI unit tests", [sys.executable, "-m", "unittest", "tools.test_forge_guard", "tools.test_forge_cli", "-v"], ROOT),
        ("Operational Lifecycle TypeScript conformance tests", ["node", "--test", "libraries/operational-lifecycle/typescript/tests/operationalLifecycle.test.ts"], ROOT),
        ("Second Brain core harness (Git-only + graduated PIO + COG-01/FCI-M01)", ["node", "tools/harness/test/run.js"], BRAIN),
        ("Second Brain FCI-M02 provenance & host-policy tests", ["node", "tools/harness/test/fci-memory.js"], BRAIN),
        ("Second Brain ephemeral memory, threat-scanner & Git staleness decay", ["node", "--test", "tools/harness/test/ephemeral-memory.mjs"], BRAIN),
        ("Second Brain MCP server syntax", ["node", "--check", "tools/harness/mcp/server.mjs"], BRAIN),
    ]

    results: list[dict] = []
    ok = True
    for label, cmd, cwd in checks:
        ok = run(label, cmd, cwd, results) and ok

    ok = check_hook_cross_os(results) and ok

    # Live stdio 7-tool MCP smoke test
    if MCP_MODULES.is_dir():
        ok = run("Second Brain live 7-tool stdio MCP smoke test", ["node", "--test", "tools/harness/test/mcp-smoke.mjs"], BRAIN, results) and ok
    elif args.ci:
        print("\n=== Second Brain live 7-tool stdio MCP smoke test ===")
        print("ENTITY FAIL: --ci requires mcp/node_modules (run `npm ci --ignore-scripts` in second-brain/tools/harness/mcp).")
        results.append({"check": "Second Brain live 7-tool stdio MCP smoke test", "status": "FAIL", "reason": "MISSING_NODE_MODULES"})
        ok = False
    else:
        print("\n=== Second Brain live 7-tool stdio MCP smoke test ===")
        print("NOT_RUN: second-brain/tools/harness/mcp/node_modules absent locally (run `npm ci --ignore-scripts` or use --ci).")
        results.append({"check": "Second Brain live 7-tool stdio MCP smoke test", "status": "NOT_RUN"})

    if args.with_wiki:
        ok = run("Second Brain Obsidian vault graph health", [sys.executable, "tools/brain_health.py", "--check"], BRAIN, results) and ok

    print("\nFORGE_ENTITY_RESULTS " + json.dumps(results))
    print("\nENTITY VALIDATION: " + ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
