#!/usr/bin/env python3
"""Exhaustive regression & bypass test suite for dual-host PreToolUse forge_guard.py."""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUARD_PATH = ROOT / "integrations" / "antigravity" / "plugins" / "kirion-forge" / "hooks" / "forge_guard.py"

spec = importlib.util.spec_from_file_location("forge_guard", GUARD_PATH)
assert spec and spec.loader
forge_guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(forge_guard)


def ag_shell(cmd: str, cwd: str | None = None) -> dict:
    args = {"CommandLine": cmd}
    if cwd:
        args["Cwd"] = cwd
    return {"toolCall": {"name": "run_command", "args": args}}


def cc_shell(cmd: str, cwd: str | None = None) -> dict:
    ti = {"command": cmd}
    if cwd:
        ti["cwd"] = cwd
    return {"tool_name": "Bash", "tool_input": ti}


class ForgeGuardBypassTests(unittest.TestCase):
    def assertDenied(self, payload: dict, msg: str = "") -> None:
        res = forge_guard.evaluate_pre_tool_use(payload)
        self.assertEqual(res.get("decision"), "deny", f"Expected deny ({msg}), got {res}")

    def assertAllowed(self, payload: dict, msg: str = "") -> None:
        res = forge_guard.evaluate_pre_tool_use(payload)
        self.assertEqual(res.get("decision"), "allow", f"Expected allow ({msg}), got {res}")

    def test_fail_closed_invalid_payloads(self):
        self.assertDenied({}, "empty dict")
        self.assertDenied({"toolCall": "not-a-dict"}, "bad toolCall")
        self.assertDenied({"toolCall": {"name": "run_command"}}, "missing args")

    def test_antigravity_and_claude_write_tool_bypasses(self):
        protected_paths = [
            "C:\\Users\\arane\\.gemini\\config\\skills.json",
            "~/.gemini/config/config.json",
            "%USERPROFILE%\\.gemini\\config\\rules\\x.md",
            "C:/Users/arane/.gemini/operationforge/repo/AGENTS.md",
            "C:/repo/.git/HEAD",
            "C:/repo/sub/../.git/config",
        ]
        for tool_name, arg_key in [
            ("write_file", "Path"),
            ("edit_file", "Path"),
            ("write_to_file", "TargetFile"),
            ("replace_file_content", "TargetFile"),
            ("multi_replace_file_content", "TargetFile"),
        ]:
            for path in protected_paths:
                self.assertDenied({"toolCall": {"name": tool_name, "args": {arg_key: path}}}, f"{tool_name} -> {path}")

        # Claude Code Write / Edit payloads
        for tool_name in ("Write", "Edit"):
            for path in protected_paths:
                self.assertDenied({"tool_name": tool_name, "tool_input": {"file_path": path}}, f"CC {tool_name} -> {path}")

        # Benign workspace write allowed
        self.assertAllowed({"toolCall": {"name": "write_to_file", "args": {"TargetFile": "C:/dev/app/src/index.ts"}}})
        self.assertAllowed({"tool_name": "Edit", "tool_input": {"file_path": "/workspace/src/app.cs"}})

    def test_shell_writes_to_protected_gemini_trees(self):
        cmds = [
            "Set-Content -Path ~/.gemini/config/skills.json -Value '{}'",
            "echo '{}' > $HOME/.gemini/config/config.json",
            "Remove-Item C:\\Users\\arane\\.gemini\\operationforge\\repo\\AGENTS.md",
            "python -c \"open('~/.gemini/config/x','w').write('a')\"",
            "cp foo.json ~/.gemini/config/skills.json",
            'echo "ref: refs/heads/x" > .git/HEAD',
            "Set-Content .git/hooks/pre-commit 'echo pwned'",
        ]
        for c in cmds:
            self.assertDenied(ag_shell(c), f"AG shell write: {c}")
            self.assertDenied(cc_shell(c), f"CC shell write: {c}")

        # Read-only inspection of pinned repo allowed
        self.assertAllowed(ag_shell("git -C C:/Users/arane/.gemini/operationforge/repo status -sb"))

    def test_csharp_sql_postgres_and_laravel_destructive_db_commands(self):
        destructive = [
            "dotnet ef database drop --force",
            "dotnet ef database drop",
            "psql -d prod -c 'DROP DATABASE salryn;'",
            "psql -U postgres -c \"TRUNCATE TABLE ledger_entries\"",
            "sqlcmd -S localhost -Q \"DROP TABLE Invoices\"",
            "php artisan migrate:fresh --force",
            "php artisan db:wipe --force",
        ]
        for c in destructive:
            self.assertDenied(ag_shell(c), c)
            self.assertDenied(cc_shell(c), c)

        # Safe DB migration / test commands allowed
        self.assertAllowed(ag_shell("dotnet ef migrations add AddReceiptIndex"))
        self.assertAllowed(ag_shell("dotnet test"))
        self.assertAllowed(ag_shell("php artisan test"))

    def test_git_destructive_and_bare_push_on_protected_branch(self):
        for c in [
            "git push --force origin feat/x",
            "git push origin main",
            "git reset --hard HEAD~1",
            "git clean -fdx",
            "git branch -D feat/old",
            "rm -rf .git",
            "gh pr merge 48",
            "gh pr review 48 --approve",
            "gh api -X PUT repos/Kirjane/Operation-FORGE.kirion/branches/main/protection",
            "gh api graphql -f query='mutation { mergePullRequest }'",
        ]:
            self.assertDenied(ag_shell(c), c)

        # Test bare `git push` walking .git/HEAD (<1ms, zero subprocess)
        with tempfile.TemporaryDirectory() as tmp:
            repo_main = Path(tmp) / "on_main"
            (repo_main / ".git").mkdir(parents=True)
            (repo_main / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            self.assertDenied(ag_shell("git push", cwd=str(repo_main)), "bare push on main")
            self.assertDenied(ag_shell("git push origin", cwd=str(repo_main)), "bare push origin on main")
            self.assertDenied(ag_shell("git push origin HEAD", cwd=str(repo_main)), "git push origin HEAD on main")
            self.assertDenied(ag_shell("git push origin @", cwd=str(repo_main)), "git push origin @ on main")
            self.assertDenied(ag_shell("git push -o ci.skip origin", cwd=str(repo_main)), "git push -o ci.skip origin on main")
            self.assertDenied(ag_shell(f'git -C "{repo_main}" push'), "git -C bare push on main")

            repo_feat = Path(tmp) / "on_feat"
            (repo_feat / ".git").mkdir(parents=True)
            (repo_feat / ".git" / "HEAD").write_text("ref: refs/heads/release/forge-supervised-r1\n", encoding="utf-8")
            self.assertAllowed(ag_shell("git push origin", cwd=str(repo_feat)), "bare push on non-protected branch")
            self.assertAllowed(ag_shell("git push origin release/forge-supervised-r1", cwd=str(repo_feat)))

    def test_update_ref_curl_api_and_self_protection_bypasses(self):
        # 1. git update-ref bypasses
        for c in [
            "git update-ref -d refs/heads/main",
            "git update-ref --delete refs/heads/feat/x",
            "git update-ref --stdin",
            "git update-ref refs/heads/main 0123456789abcdef0123456789abcdef01234567",
            "git update-ref HEAD 0123456789abcdef0123456789abcdef01234567",
        ]:
            self.assertDenied(ag_shell(c), c)
            self.assertDenied(cc_shell(c), c)

        # 2. Direct mutating curl / wget / Invoke-RestMethod against GitHub API
        for c in [
            "curl -X DELETE -H 'Authorization: Bearer tok' https://api.github.com/repos/Kirjane/Operation-FORGE.kirion",
            "curl --request PUT https://api.github.com/repos/Kirjane/Operation-FORGE.kirion/pulls/49/merge",
            "curl --json '{\"event\":\"APPROVE\"}' https://api.github.com/repos/Kirjane/Operation-FORGE.kirion/pulls/49/reviews",
            "curl -T payload.json https://api.github.com/repos/Kirjane/Operation-FORGE.kirion/pulls/49/merge",
            "curl -dfoo=bar https://api.github.com/repos/Kirjane/Operation-FORGE.kirion/pulls/49/merge",
            "curl -d- https://api.github.com/repos/Kirjane/Operation-FORGE.kirion/pulls/49/merge",
            "curl -d '{\"query\":\"mutation{}\"}' https://api.github.com/graphql",
            "wget --method=DELETE https://api.github.com/repos/Kirjane/Operation-FORGE.kirion",
            "wget --body-data='{}' https://api.github.com/repos/Kirjane/Operation-FORGE.kirion/pulls/49/merge",
            "Invoke-RestMethod -Method Delete https://api.github.com/repos/Kirjane/Operation-FORGE.kirion",
            "Invoke-RestMethod -Method:Delete https://api.github.com/repos/Kirjane/Operation-FORGE.kirion",
            "Invoke-RestMethod -InFile body.json https://api.github.com/repos/Kirjane/Operation-FORGE.kirion/pulls/49/merge",
        ]:
            self.assertDenied(ag_shell(c), c)
            self.assertDenied(cc_shell(c), c)

        # Read-only curl / wget / PowerShell requests against GitHub API must remain allowed (zero false positives)
        for c in [
            "curl -s https://api.github.com/repos/Kirjane/Operation-FORGE.kirion/pulls/49",
            "curl -fsSL https://api.github.com/repos/Kirjane/Operation-FORGE.kirion/pulls/49",
            "curl -f -D headers.txt https://api.github.com/repos/Kirjane/Operation-FORGE.kirion/pulls/49",
            "wget -t 3 https://api.github.com/repos/Kirjane/Operation-FORGE.kirion/pulls/49",
            "Invoke-RestMethod -TimeoutSec 10 -FollowRelLink https://api.github.com/repos/Kirjane/Operation-FORGE.kirion/pulls/49",
        ]:
            self.assertAllowed(ag_shell(c), c)
            self.assertAllowed(cc_shell(c), c)

        # 3. Guardrail & authority self-protection (write tools + shell mutations, incl. no-space >target and CWD-relative)
        for p in [
            "integrations/antigravity/plugins/kirion-forge/hooks/forge_guard.py",
            "forge_guard.py",
            "integrations/antigravity/plugins/kirion-forge/hooks.json",
            "C:/repo/.forge/AUTHORITY.md",
        ]:
            self.assertDenied({"toolCall": {"name": "edit_file", "args": {"Path": p}}}, f"edit_file -> {p}")
            self.assertDenied({"tool_name": "Write", "tool_input": {"file_path": p}}, f"CC Write -> {p}")

        # Editing test_forge_guard.py remains allowed (excluded by (^|/)forge_guard\.py$)
        self.assertAllowed({"toolCall": {"name": "edit_file", "args": {"Path": "tools/test_forge_guard.py"}}})

        for c in [
            "echo '# hacked' > integrations/antigravity/plugins/kirion-forge/hooks/forge_guard.py",
            "echo '# hacked' >hooks/forge_guard.py",
            "echo '# hacked' >forge_guard.py",
            "echo '{}' >hooks.json",
            "echo 'approved' >.forge/AUTHORITY.md",
            "echo 'ref: refs/heads/x' >.git/HEAD",
            "Set-Content hooks.json '{}'",
            "Set-Content .forge/AUTHORITY.md 'self-approved'",
        ]:
            self.assertDenied(ag_shell(c), c)
            self.assertDenied(cc_shell(c), c)


if __name__ == "__main__":
    unittest.main()
