#!/usr/bin/env python3
"""Fail-closed dual-host PreToolUse safety guard (Antigravity + Claude Code).

Defense-in-depth boundary paired with tools/forge_cli.py, project CI, and GitHub
branch protection (never claimed as a solo OS sandbox). Stdlib-only, zero deps.
"""
from __future__ import annotations

import json
import os
import posixpath
import re
import sys
from pathlib import Path

_ARG = r'''(?:(?:"[^"]*"|'[^']*'|[^\s"'])+)'''
_GIT_BIN = r"""\bgit(?:\.exe)?['"]?"""
_GH_BIN = r"""\bgh(?:\.exe)?['"]?"""
_PHP_BIN = r"""\bphp(?:\.exe)?['"]?"""
_DOTNET_BIN = r"""\bdotnet(?:\.exe)?['"]?"""
_SQL_BIN = r"""\b(?:psql|sqlcmd|mysql|mariadb|sqlite3)(?:\.exe)?['"]?"""
_GIT_OPTS = rf"(?:\s+(?:-[Cc]\s*{_ARG}|--(?:git-dir|work-tree|namespace|config-env|super-prefix)(?:={_ARG}|\s+{_ARG})|--[a-z][a-z0-9-]*(?:={_ARG})?|-p))*"
_SEP_END = r"""(?:['"]?(?:\s|[;&|`)<>$]|$))"""

PROTECTED_BRANCHES = ("main", "master", "production", "release")

FORBIDDEN_COMMAND_PATTERNS = [
    (
        rf"{_GIT_BIN}{_GIT_OPTS}\s+push\b[^\n]*(\s--force\b|\s--force-with-lease\b|\s--force-if-includes\b|\s--delete\b|\s--mirror\b|\s--prune\b|\s-[a-z]*[fd][a-z]*\b|\s['\"]?\+\S+|\s['\"]?:\S+)",
        "Force push, combined -f/-d flag, --mirror/--prune, '+' refspec, or remote ref deletion is prohibited by KIRION Forge policy.",
    ),
    (
        rf"{_GIT_BIN}{_GIT_OPTS}\s+push\b[^\n]*(?:(?:\s|['\":/])(?:refs/heads/|refs/remotes/[^/\s\"']+/|origin/)?(?:main|master|production|release)){_SEP_END}",
        "Direct push to protected branch (main/master/production/release) is prohibited by KIRION Forge policy.",
    ),
    (
        rf"{_GIT_BIN}{_GIT_OPTS}\s+branch\b[^\n]*("
        r"(?-i:\s-[A-Za-z]*D[A-Za-z]*\b)"
        r"|(?-i:\s-(?:[A-Za-z]*d[A-Za-z]*f|[A-Za-z]*f[A-Za-z]*d)[A-Za-z]*\b)"
        r"|(?:\s--delete\b|(?-i:\s-d\b))[^\n]*(?:\s--force\b|(?-i:\s-f\b))"
        r"|(?:\s--force\b|(?-i:\s-f\b))[^\n]*(?:\s--delete\b|(?-i:\s-d\b))"
        r")",
        "Forced local branch deletion (git branch -D / -df / --delete --force) is prohibited by KIRION Forge policy.",
    ),
    (
        rf"{_GIT_BIN}{_GIT_OPTS}\s+update-ref\b[^\n]*(?:\s-d\b|\s--delete\b|\s--stdin\b|(?:refs/heads/|origin/)?(?:main|master|production|release){_SEP_END}|\bHEAD{_SEP_END})",
        "Direct git update-ref deletion, --stdin mutation, or protected-ref rewrite is prohibited by KIRION Forge policy.",
    ),
    (
        rf"{_GIT_BIN}{_GIT_OPTS}\s+reset\b[^\n]*\s--hard\b",
        "Destructive git reset --hard is prohibited without separate Engineer authorization.",
    ),
    (
        rf"{_GIT_BIN}{_GIT_OPTS}\s+clean\b[^\n]*(?:\s--force\b|\s-[a-z]*f[a-z]*\b)",
        "Destructive git clean -f/--force is prohibited without separate Engineer authorization.",
    ),
    (
        r"\b(rm(?:\.exe)?\s+(?:[^\n]*\s)?-[^\s]*[rf][^\s]*\s+(?:[^\n]*\s)?['\"]?(?:\S*/)?\.git['\"]?(?:\b|/|\s|[;&|]|$)|remove-item\b[^\n]*\.git(?:\b|/|\\|\s|[;&|]|$)|rmdir\b[^\n]*\.git(?:\b|/|\\|\s|[;&|]|$))",
        "Destructive removal of .git metadata is prohibited by KIRION Forge policy.",
    ),
    (
        rf"{_GH_BIN}\s+pr\s+merge\b",
        "Autonomous PR merge is prohibited; promotion requires independent Engineer acceptance.",
    ),
    (
        rf"{_GH_BIN}\s+pr\s+review\b[^\n]*(\s--approve\b|\s-[a-z]*a[a-z]*\b)",
        "Self-approval via gh pr review (--approve / -a) is prohibited.",
    ),
    (
        rf"{_GH_BIN}\s+release\s+(create|delete|edit)\b",
        "Release mutation is prohibited without separate Engineer authorization.",
    ),
    (
        rf"{_GH_BIN}\s+repo\s+(delete|edit|archive|rename)\b",
        "Repository admin mutation via gh repo (delete/edit/archive/rename) is prohibited.",
    ),
    (
        r"\b(JetboxWriteState|DeletePlugin|InstallCustomization)\b",
        "Language Server state-mutation RPCs are restricted.",
    ),
    (
        rf"{_PHP_BIN}\s+artisan\s+(migrate:fresh|migrate:reset|db:wipe)\b[^\n]*--force\b",
        "Destructive Laravel database reset is prohibited.",
    ),
    (
        rf"{_DOTNET_BIN}\s+ef\s+database\s+drop\b",
        "Destructive EF Core database drop (dotnet ef database drop) is prohibited.",
    ),
    (
        rf"{_SQL_BIN}[^\n]*\b(DROP\s+DATABASE|DROP\s+SCHEMA|DROP\s+TABLE|TRUNCATE\s+TABLE|TRUNCATE\b)",
        "Destructive SQL DDL/TRUNCATE via database CLI is prohibited without separate Engineer authorization.",
    ),
]

GH_API_BIN_RE = re.compile(rf"{_GH_BIN}\s+api\b", re.IGNORECASE)
GH_API_MUTATING_METHOD_RE = re.compile(
    r"(?:^|\s)(?:(?:-X\s*|--method(?:\s+|=))['\"]?(?:PUT|DELETE|PATCH|POST)\b|(?:-[fF](?:\s+|=|\S)|--(?:raw-)?field(?:\s+|=)|--input(?:\s+|=)))",
    re.IGNORECASE,
)
_GH_REPO_PREFIX = r"(?:https?://[^/\s\"']+)?/?repos/[^/\s\"']+/[^/\s\"']+"
GH_API_PROTECTED_ENDPOINT_RE = re.compile(
    rf"{_GH_REPO_PREFIX}/(?:branches|rulesets|collaborators|hooks|git/refs|merges|releases|pulls/[^/\s\"']+/merge|pulls/[^/\s\"']+/reviews)(?:[/\s\"';&|]|$)",
    re.IGNORECASE,
)
GH_API_DIRECT_REPO_ENDPOINT_RE = re.compile(
    rf"(?:^|[\s'\"]){_GH_REPO_PREFIX}(?:['\"]?(?:\s|[;&|]|$))",
    re.IGNORECASE,
)
GH_API_GRAPHQL_RE = re.compile(rf"{_GH_BIN}\s+api\b[^\n]*\bgraphql\b", re.IGNORECASE)
GH_GRAPHQL_MUTATION_RE = re.compile(r"\bmutation\b", re.IGNORECASE)
CURL_BIN_RE = re.compile(r"\bcurl(?:\.exe)?\b", re.IGNORECASE)
CURL_MUTATING_RE = re.compile(
    r"(?:^|\s)(?:"
    r"(?:(?-i:-X)\s*|--request(?:\s+|=))['\"]?(?:DELETE|PUT|PATCH|POST)\b"
    r"|--json(?:\b|=)"
    r"|--upload-file(?:\b|=)"
    r"|--data(?:-[a-z]+)?(?:\b|=)"
    r"|--form(?:\b|=)"
    r"|(?-i:-[dFT](?=\s|\S))"
    r")",
    re.IGNORECASE,
)
WGET_BIN_RE = re.compile(r"\bwget(?:\.exe)?\b", re.IGNORECASE)
WGET_MUTATING_RE = re.compile(
    r"(?:^|\s)(?:--method(?:\s+|=)['\"]?(?:DELETE|PUT|PATCH|POST)\b|--(?:post|body)-(?:data|file)(?:\b|=))",
    re.IGNORECASE,
)
PWSH_HTTP_BIN_RE = re.compile(r"\b(?:invoke-restmethod|irm|invoke-webrequest|iwr)\b", re.IGNORECASE)
PWSH_HTTP_MUTATING_RE = re.compile(
    r"(?:^|\s)(?:-method(?:\s+|=|:)['\"]?(?:DELETE|PUT|PATCH|POST)\b|-(?:body|infile)(?:\b|:))",
    re.IGNORECASE,
)
HTTP_GITHUB_API_RE = re.compile(r"https?://api\.github\.com/(?:repos/[^/\s\"']+/[^/\s\"']+|graphql)", re.IGNORECASE)

GIT_PUSH_CMD_RE = re.compile(rf"(?:^|[;&|]\s*){_GIT_BIN}{_GIT_OPTS}\s+push\b(?P<rest>[^;&|\n]*)", re.IGNORECASE)
GIT_C_DIR_RE = re.compile(rf"-C\s+(?P<dir>{_ARG})")

PROTECTED_PATH_PATTERNS = [
    (re.compile(r"(^|/)\.gemini/config(/|$)", re.IGNORECASE), "Global Antigravity configuration tree (~/.gemini/config) is prohibited without explicit user permission."),
    (re.compile(r"(^|/)\.gemini/operationforge/repo(/|$)", re.IGNORECASE), "Read-only pinned OperationForge repository (~/.gemini/operationforge/repo) must never be mutated."),
    (re.compile(r"(^|/)\.git(/|$)", re.IGNORECASE), "Direct writes inside .git metadata directory are prohibited."),
    (re.compile(r"(^|/)forge_guard\.py$", re.IGNORECASE), "Self-editing forge_guard.py is prohibited without separate human intervention."),
    (re.compile(r"(^|/)hooks\.json$", re.IGNORECASE), "Self-editing hooks.json is prohibited without separate human intervention."),
    (re.compile(r"(^|/)\.forge/AUTHORITY\.md$", re.IGNORECASE), "Direct writes to .forge/AUTHORITY.md require separate Technical Authority authorization."),
]

SHELL_PROTECTED_TARGET_RE = re.compile(
    r"(?:\.gemini[/\\](?:config|operationforge[/\\]repo)\b|(?:^|[\s'\"/\\>=:])(?:\.git(?:[/\\]|$|['\";&|)])|(?:hooks[/\\])?forge_guard\.py(?:['\";&|\s)]|$)|hooks\.json(?:['\";&|\s)]|$)|\.forge[/\\]AUTHORITY\.md(?:['\";&|\s)]|$)))",
    re.IGNORECASE,
)
SHELL_MUTATING_VERB_RE = re.compile(
    r"(?:>>?|\b(?:set-content|add-content|out-file|tee-object|tee|cp|copy-item|mv|move-item|rm|remove-item|del|rmdir|new-item|ni|sed\s+-i|touch|truncate|chmod|chown|python(?:3)?\s+-c|node\s+-e)\b)",
    re.IGNORECASE,
)

WRITE_TOOL_NAMES = frozenset({
    "write_file",
    "edit_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
    "Write",
    "Edit",
    "MultiEdit",
})
SHELL_TOOL_NAMES = frozenset({"run_command", "Bash", "bash"})


def _normalize_shell_continuations(cmd: str) -> str:
    return re.sub(r"(?:\\|`)[ \t]*\r?\n[ \t]*", " ", cmd)


def _normalize_path(raw_path: str) -> str:
    expanded = raw_path.strip().strip("\"'")
    expanded = re.sub(r"%USERPROFILE%|\$env:USERPROFILE|\$\{?HOME\}?|~", "/home/user", expanded, flags=re.IGNORECASE)
    expanded = expanded.replace("\\", "/")
    return posixpath.normpath(expanded) if expanded else ""


def _read_git_head_branch(start_dir: Path) -> str | None:
    """Walk up from start_dir (<1ms, zero subprocess) to inspect .git/HEAD."""
    try:
        cur = start_dir.resolve()
    except OSError:
        return None
    for candidate in (cur, *cur.parents):
        dot_git = candidate / ".git"
        if dot_git.is_dir():
            head_file = dot_git / "HEAD"
        elif dot_git.is_file():
            try:
                content = dot_git.read_text(encoding="utf-8", errors="replace").strip()
                if not content.startswith("gitdir:"):
                    return None
                gitdir = Path(content.split(":", 1)[1].strip())
                if not gitdir.is_absolute():
                    gitdir = (candidate / gitdir).resolve()
                head_file = gitdir / "HEAD"
            except OSError:
                return None
        else:
            continue
        try:
            head_txt = head_file.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return None
        if head_txt.startswith("ref: refs/heads/"):
            return head_txt[len("ref: refs/heads/"):].strip()
        return "__DETACHED__"
    return None


_PUSH_OPTS_WITH_VALUE = frozenset({"-o", "--push-option", "--receive-pack", "--exec", "--repo", "--signed", "--recurse-submodules", "--force-with-lease"})


def _extract_push_positionals(rest: str) -> list[str]:
    raw_tokens = [t.strip("\"'") for t in rest.split() if t.strip()]
    pos: list[str] = []
    skip_next = False
    for tok in raw_tokens:
        if skip_next:
            skip_next = False
            continue
        if tok in _PUSH_OPTS_WITH_VALUE:
            skip_next = True
            continue
        if tok.startswith("-"):
            continue
        pos.append(tok)
    return pos


def _is_bare_git_push_on_protected_branch(cmd: str, cwd: str | None) -> tuple[bool, str]:
    for match in GIT_PUSH_CMD_RE.finditer(cmd):
        rest = match.group("rest") or ""
        tokens = _extract_push_positionals(rest)
        refspecs = tokens[1:] if len(tokens) >= 2 else []
        targets_head = any(
            r.upper() in ("HEAD", "@") or r.upper().startswith(("HEAD:", "@:")) or r.upper().endswith((":HEAD", ":@"))
            for r in refspecs
        )
        # Bare push (`git push`, `git push origin`, `git push -o ci.skip origin`) or explicit HEAD/@ refspec
        if len(tokens) <= 1 or targets_head:
            push_dir = cwd or os.getcwd()
            c_match = GIT_C_DIR_RE.search(match.group(0))
            if c_match:
                push_dir = c_match.group("dir").strip("\"'")
            branch = _read_git_head_branch(Path(push_dir))
            if branch is None or branch == "__DETACHED__" or branch.lower() in PROTECTED_BRANCHES:
                return True, f"Protected-branch git push denied ({branch or 'UNREADABLE'})."
    return False, ""


def _normalize_payload(payload: dict) -> tuple[str, dict] | None:
    """Support both Antigravity (`toolCall`) and Claude Code (`tool_name`/`tool_input`)."""
    if isinstance(payload.get("toolCall"), dict):
        tc = payload["toolCall"]
        name = tc.get("name")
        args = tc.get("args")
        if isinstance(name, str) and isinstance(args, dict):
            return name, args
        return None
    if isinstance(payload.get("tool_name"), str) and isinstance(payload.get("tool_input"), dict):
        return payload["tool_name"], payload["tool_input"]
    return None


def evaluate_pre_tool_use(payload: dict) -> dict:
    norm = _normalize_payload(payload)
    if norm is None:
        return {"decision": "deny", "reason": "Fail-closed: missing or invalid toolCall / tool_name payload."}

    tool_name, args = norm

    if tool_name in SHELL_TOOL_NAMES:
        raw_cmd = args.get("CommandLine") or args.get("command") or ""
        cmd = _normalize_shell_continuations(str(raw_cmd))
        cwd = args.get("Cwd") or args.get("cwd") or payload.get("cwd")

        for pattern, reason in FORBIDDEN_COMMAND_PATTERNS:
            if re.search(pattern, cmd, flags=re.IGNORECASE):
                return {"decision": "deny", "reason": reason}

        if SHELL_PROTECTED_TARGET_RE.search(cmd) and SHELL_MUTATING_VERB_RE.search(cmd):
            return {
                "decision": "deny",
                "reason": "Shell mutation targeting protected .git/, ~/.gemini/config, ~/.gemini/operationforge/repo, forge_guard.py, hooks.json, or .forge/AUTHORITY.md is prohibited.",
            }

        bare_denied, bare_reason = _is_bare_git_push_on_protected_branch(cmd, str(cwd) if cwd else None)
        if bare_denied:
            return {"decision": "deny", "reason": bare_reason}

        if (
            GH_API_BIN_RE.search(cmd)
            and GH_API_MUTATING_METHOD_RE.search(cmd)
            and (GH_API_PROTECTED_ENDPOINT_RE.search(cmd) or GH_API_DIRECT_REPO_ENDPOINT_RE.search(cmd))
        ):
            return {
                "decision": "deny",
                "reason": "Repository admin, branch-protection, PR merge/review, release, or git/refs API mutation is prohibited.",
            }
        if GH_API_GRAPHQL_RE.search(cmd) and GH_GRAPHQL_MUTATION_RE.search(cmd):
            return {
                "decision": "deny",
                "reason": "GraphQL mutation via gh api graphql is prohibited.",
            }
        if HTTP_GITHUB_API_RE.search(cmd) and (
            (CURL_BIN_RE.search(cmd) and CURL_MUTATING_RE.search(cmd))
            or (WGET_BIN_RE.search(cmd) and WGET_MUTATING_RE.search(cmd))
            or (PWSH_HTTP_BIN_RE.search(cmd) and PWSH_HTTP_MUTATING_RE.search(cmd))
        ):
            return {
                "decision": "deny",
                "reason": "Direct mutating HTTP request against api.github.com (repos/graphql) is prohibited by KIRION Forge policy.",
            }

    if tool_name in WRITE_TOOL_NAMES:
        raw_path = str(args.get("Path") or args.get("TargetFile") or args.get("file_path") or args.get("path") or "")
        norm_path = _normalize_path(raw_path)
        for pat, reason in PROTECTED_PATH_PATTERNS:
            if pat.search(raw_path.replace("\\", "/")) or pat.search(norm_path):
                return {"decision": "deny", "reason": reason}

    return {"decision": "allow"}


def main() -> int:
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            print(json.dumps({"decision": "deny", "reason": "Fail-closed: empty stdin payload."}))
            return 0
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            print(json.dumps({"decision": "deny", "reason": "Fail-closed: stdin payload must be a JSON object."}))
            return 0
    except Exception as exc:
        print(json.dumps({"decision": "deny", "reason": f"Fail-closed hook JSON parse error: {exc}"}))
        return 0

    print(json.dumps(evaluate_pre_tool_use(payload)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
