#!/usr/bin/env python3
"""Read-only KIRION Forge structural, uniqueness, flat-skill, schema, link, and hygiene validator (stdlib-only)."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from tools import forge_cli

REQUIRED_ROOT = [
    "README.md",
    "AGENTS.md",
    "BOOTSTRAP.md",
    "BOOTSTRAP_CHATGPT.md",
    "BOOTSTRAP_CODEX.md",
    "FORGE_GLOSSARY.md",
    "FORGE_MANIFESTO.md",
    "MEMORY_SEED.md",
    "SYSTEM_BOUNDARY.md",
    "EVIDENCE_CROSSWALK.md",
    "ENTITY.md",
    "ENTITY_MANIFEST.json",
    "security/secret-patterns.json",
    "protocols/project-inception.md",
    ".agents/skills/catalog.json",
]
REQUIRED_FORGE = [
    ".forge/ARCHITECTURE.md",
    ".forge/AUTHORITY.md",
    ".forge/ENGINEERING_LOG.md",
    ".forge/NEST.md",
    ".forge/SSOT_CURRENT.md",
]
REQUIRED_DIRS = [
    "00_START_HERE",
    ".agents/skills",
    "standards/frontend",
    "standards/lifecycle",
    "libraries/operational-lifecycle",
    "profiles",
    "doctrine",
    "roles",
    "protocols",
    "templates",
    "evals",
    "examples/empirical",
    "memory",
    "git",
    "testing",
    "sandbox",
    "security",
    "parallel",
    "state-machine",
    "checklists",
    "schemas",
    "tools",
    ".github/workflows",
    "integrations/antigravity/plugins/kirion-forge",
    "second-brain",
]
NEST_MECHANICAL = {
    "NEST-0": ["AGENTS.md", "doctrine/authority-model.md"],
    "NEST-1": [".forge/SSOT_CURRENT.md", ".forge/ARCHITECTURE.md", ".forge/ENGINEERING_LOG.md", "templates/ADR.template.md", "memory/continuity.md"],
    "NEST-2": ["roles/code-writer.md", "roles/maintainer.md", "roles/integration-writer.md", "roles/reviewer.md", "roles/acceptance.md", "git/branch-policy.md", "testing/validation-protocol.md", "doctrine/evidence-model.md", "git/integration-policy.md", "git/recovery-recipes.md", "parallel/active-work.md"],
    "NEST-3": ["templates/INCIDENT_REPORT.template.md", "testing/runtime-acceptance.md", "git/rollback.md", "templates/RELEASE_REPORT.template.md", "security/destructive-actions.md", "checklists/recovery.md"],
}
NEST_HUMAN = {
    "NEST-0": ["authority model is semantically coherent"],
    "NEST-1": ["decision and continuity records reflect current project truth"],
    "NEST-2": ["role/validation/integration/recovery policies are actually used"],
    "NEST-3": ["incident/release/runtime/recovery processes are demonstrated where applicable"],
    "NEST-4": ["Forge self-change through bounded handoff is demonstrated", "candidate/acceptance/promotion is demonstrated end to end", "conformance evaluations have been executed"],
}
RETIRED_TOKENS_RE = re.compile(
    r"integrations/antigravity/tests|integrations/antigravity/factory|integrations/chatgpt|"
    r"Antigravity-Aegis|Antigravity-Argon|Antigravity-Scribe|Antigravity-QA|Antigravity-Integrator|"
    r"Benchmark\s+[A-E]|Kirch-Nairu/|PSB_NOTION_API_KEY"
)
HYGIENE_DIRS = [
    ".agents/skills",
    "standards",
    "protocols",
    "roles",
    "profiles",
    "integrations/antigravity/plugins/kirion-forge",
]
SKIP_PARTS = {".git", "node_modules", "__pycache__", ".harness"}


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def exists(path: str) -> bool:
    return (ROOT / path).exists()


def iter_files(base: Path, suffix: str | None = None):
    for p in sorted(base.rglob("*")):
        if any(part in SKIP_PARTS for part in p.parts):
            continue
        if p.is_file() and (suffix is None or p.suffix.lower() == suffix):
            yield p


def cmd_repo() -> int:
    failures: list[str] = []
    for path in REQUIRED_ROOT + REQUIRED_FORGE:
        if not exists(path):
            failures.append(f"missing file: {path}")
    for path in REQUIRED_DIRS:
        p = ROOT / path
        if not p.is_dir():
            failures.append(f"missing directory: {path}")
        elif not any(x.is_file() for x in p.rglob("*")):
            failures.append(f"empty directory: {path}")
    if failures:
        print("FORGE REPO: FAIL")
        for item in failures:
            print(f"FAIL: {item}")
        return 1
    print(f"FORGE REPO: PASS (files={len(REQUIRED_ROOT)+len(REQUIRED_FORGE)} dirs={len(REQUIRED_DIRS)})")
    return 0


def cmd_uniqueness() -> int:
    """Fail-closed Single-Source Contract Uniqueness check (no duplicate mirrors inside second-brain/)."""
    failures: list[str] = []
    if exists("SHARED_DOCS.sha256"):
        failures.append("legacy root SHARED_DOCS.sha256 must not exist in single-source monorepo")
    sb = ROOT / "second-brain"
    for name in ("AGENTS.md", "SYSTEM_BOUNDARY.md", "EVIDENCE_CROSSWALK.md", "SHARED_DOCS.sha256"):
        if (sb / name).exists():
            failures.append(f"forbidden duplicate contract inside second-brain/: second-brain/{name}")
    for name in ("AGENTS.md", "SYSTEM_BOUNDARY.md", "EVIDENCE_CROSSWALK.md"):
        if not (ROOT / name).is_file():
            failures.append(f"missing canonical root contract: {name}")
    # Only root AGENTS.md and thin plugin rules/AGENTS.md are allowed
    allowed_agents = {"AGENTS.md", "integrations/antigravity/plugins/kirion-forge/rules/AGENTS.md"}
    for p in iter_files(ROOT, ".md"):
        if p.name == "AGENTS.md" and rel(p) not in allowed_agents:
            failures.append(f"unexpected duplicate AGENTS.md: {rel(p)}")
    if failures:
        print("FORGE UNIQUENESS: FAIL")
        for f in failures:
            print(f"FAIL: {f}")
        return 1
    print("FORGE UNIQUENESS: PASS (single-source root contracts verified)")
    return 0


def cmd_skills() -> int:
    """Validate flat .agents/skills/<slug>/SKILL.md (32 slugs), catalog.json, and standards/frontend/activation.json."""
    failures: list[str] = []
    skills_dir = ROOT / ".agents" / "skills"
    cat_path = skills_dir / "catalog.json"
    if not cat_path.is_file():
        print("FORGE SKILLS: FAIL (missing .agents/skills/catalog.json)")
        return 1
    cat = json.loads(cat_path.read_text(encoding="utf-8"))
    cat_slugs = [s["slug"] for s in cat.get("skills", [])]

    disk_skills = sorted(skills_dir.glob("*/SKILL.md"))
    disk_slugs = [p.parent.name for p in disk_skills]
    for p in disk_skills:
        if p.is_symlink() or p.parent.is_symlink():
            failures.append(f"symlink forbidden in skills tree: {rel(p)}")
    # Ensure no 2-level nested SKILL.md files
    for p in skills_dir.rglob("SKILL.md"):
        if p.parent.parent != skills_dir:
            failures.append(f"non-flat nested skill forbidden: {rel(p)}")

    if len(disk_slugs) != 32:
        failures.append(f"expected 32 flat skills, found {len(disk_slugs)}")
    if sorted(cat_slugs) != sorted(disk_slugs):
        failures.append("catalog.json slugs do not match .agents/skills/*/SKILL.md on disk")

    # Verify standards/frontend/activation.json and standards/lifecycle/activation.json paths exist
    for act_rel in ("standards/frontend/activation.json", "standards/lifecycle/activation.json"):
        act_path = ROOT / act_rel
        if not act_path.is_file():
            failures.append(f"missing {act_rel}")
        else:
            act = json.loads(act_path.read_text(encoding="utf-8"))
            for key in ("mandatory_entrypoint", "entrypoint"):
                if isinstance(act.get(key), str) and not (ROOT / act[key]).is_file():
                    failures.append(f"{act_rel} missing file: {act[key]}")
            for dom, spec in (act.get("domains") or {}).items():
                paths = spec if isinstance(spec, list) else (spec.get("files") or spec.get("documents") or [])
                for rp in paths:
                    if not (ROOT / rp).is_file():
                        failures.append(f"{act_rel} domain {dom} missing file: {rp}")

    if failures:
        print("FORGE SKILLS: FAIL")
        for f in failures:
            print(f"FAIL: {f}")
        return 1
    print(f"FORGE SKILLS: PASS ({len(disk_slugs)} flat skills + catalog + frontend & lifecycle activations verified)")
    return 0


def cmd_hygiene() -> int:
    """Fail CI if active skills, standards, protocols, roles, profiles, or plugin reference retired paths/personas."""
    failures: list[str] = []
    checked = 0
    for d in HYGIENE_DIRS:
        base = ROOT / d
        if not base.exists():
            continue
        for p in iter_files(base):
            if p.suffix.lower() not in (".md", ".json", ".py"):
                continue
            checked += 1
            txt = p.read_text(encoding="utf-8", errors="replace")
            for idx, line in enumerate(txt.splitlines(), 1):
                m = RETIRED_TOKENS_RE.search(line)
                if m:
                    failures.append(f"{rel(p)}:{idx}: retired token {m.group(0)!r}")
    if failures:
        print("FORGE HYGIENE: FAIL")
        for f in failures:
            print(f"FAIL: {f}")
        return 1
    print(f"FORGE HYGIENE: PASS ({checked} active files free of retired tokens)")
    return 0


def cmd_schemas() -> int:
    directory = ROOT / "schemas"
    failures: list[str] = []
    checked = 0
    for p in sorted(directory.glob("*.schema.json")):
        checked += 1
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            failures.append(f"{rel(p)} invalid JSON: {exc}")
            continue
        if data.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
            failures.append(f"{rel(p)} missing JSON Schema 2020-12 declaration")
        if data.get("type") != "object" or "properties" not in data:
            failures.append(f"{rel(p)} root must be object with properties")

    # Real stdlib instance validation on ENTITY_MANIFEST.json and security/secret-patterns.json
    entity_schema = {
        "type": "object",
        "required": ["entity_id", "entity_version", "repository", "canonical_contracts", "components", "validation"],
        "properties": {
            "entity_id": {"type": "string", "minLength": 1},
            "entity_version": {"type": "integer", "minimum": 1},
            "repository": {"type": "string", "pattern": "^Kirjane/"},
            "canonical_contracts": {"type": "array", "minItems": 3, "items": {"type": "string"}},
            "components": {"type": "object"},
            "validation": {"type": "object"},
        },
    }
    failures.extend(forge_cli.validate_against_schema(json.loads((ROOT / "ENTITY_MANIFEST.json").read_text(encoding="utf-8")), entity_schema, "ENTITY_MANIFEST"))

    secret_schema = {
        "type": "object",
        "required": ["schema_version", "patterns"],
        "properties": {
            "schema_version": {"type": "integer", "minimum": 1},
            "patterns": {
                "type": "array",
                "minItems": 5,
                "items": {
                    "type": "object",
                    "required": ["id", "regex"],
                    "properties": {"id": {"type": "string", "minLength": 1}, "regex": {"type": "string", "minLength": 1}},
                },
            },
        },
    }
    failures.extend(forge_cli.validate_against_schema(json.loads((ROOT / "security/secret-patterns.json").read_text(encoding="utf-8")), secret_schema, "secret-patterns"))

    # Validate all Operational Lifecycle blueprints fail-closed against operational-lifecycle.schema.json
    bp_dir = ROOT / "standards" / "lifecycle" / "blueprints"
    lc_schema = ROOT / "schemas" / "operational-lifecycle.schema.json"
    if not lc_schema.is_file():
        failures.append("missing schemas/operational-lifecycle.schema.json")
    else:
        blueprints = sorted(bp_dir.glob("*.json")) if bp_dir.is_dir() else []
        if not blueprints:
            failures.append("no operational lifecycle blueprints found under standards/lifecycle/blueprints/")
        else:
            schema_obj = forge_cli._strict_json_loads(lc_schema.read_text(encoding="utf-8"))
            for bp in blueprints:
                try:
                    bp_obj = forge_cli._strict_json_loads(bp.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, ValueError) as exc:
                    failures.append(f"{rel(bp)} invalid/duplicate JSON: {exc}")
                    continue
                lc_res = forge_cli.validate_operational_lifecycle(bp_obj, schema=schema_obj)
                if lc_res["status"] != "PASS":
                    failures.extend(f"{rel(bp)}: {err}" for err in lc_res["errors"])

    if checked == 0:
        failures.append("no *.schema.json files found")
    if failures:
        print("FORGE SCHEMAS: FAIL")
        for f in failures:
            print(f"FAIL: {f}")
        return 1
    print(f"FORGE SCHEMAS: PASS ({checked} schemas + stdlib instance validation of ENTITY_MANIFEST & secret-patterns)")
    return 0


INLINE_LINK = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")


def cmd_links() -> int:
    failures: list[str] = []
    checked = 0
    for p in iter_files(ROOT, ".md"):
        # Empirical archive docs are preserved reference artifacts; validate all normative repo docs
        if rel(p).startswith("examples/empirical/"):
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        for raw in INLINE_LINK.findall(text):
            target = raw.split("#", 1)[0].strip()
            if not target or target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            if target.startswith("<") and target.endswith(">"):
                target = target[1:-1]
            dest = (p.parent / target).resolve()
            checked += 1
            try:
                dest.relative_to(ROOT.resolve())
            except ValueError:
                failures.append(f"{rel(p)} -> outside repo: {raw}")
                continue
            if not dest.exists():
                failures.append(f"{rel(p)} -> missing: {raw}")
    if failures:
        print("FORGE LINKS: FAIL")
        for f in failures:
            print(f"FAIL: {f}")
        return 1
    print(f"FORGE LINKS: PASS ({checked} internal path references checked)")
    return 0


def cmd_nest() -> int:
    p = ROOT / ".forge/NEST.md"
    m = re.search(r"\bNEST-[0-4]\b", p.read_text(encoding="utf-8", errors="replace")) if p.exists() else None
    claim = m.group(0) if m else None
    print(f"CLAIMED_MATURITY: {claim or 'UNKNOWN'}")
    if not claim:
        print("NEST: FAIL")
        return 1
    order = ["NEST-0", "NEST-1", "NEST-2", "NEST-3", "NEST-4"]
    target_idx = order.index(claim)
    failed = False
    for level in order[: min(target_idx, 3) + 1]:
        for path in NEST_MECHANICAL.get(level, []):
            ok = exists(path)
            print(f"{'PASS' if ok else 'FAIL'} MECHANICAL {level}: {path}")
            failed |= not ok
    for level in order[: target_idx + 1]:
        for predicate in NEST_HUMAN.get(level, []):
            print(f"HUMAN REQUIRED {level}: {predicate}")
    print("NEST: " + ("FAIL" if failed else "PASS (mechanical predicates satisfied)"))
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("check", choices=["repo", "uniqueness", "schemas", "skills", "hygiene", "links", "nest", "all"])
    args = parser.parse_args()
    handlers = {
        "repo": cmd_repo,
        "uniqueness": cmd_uniqueness,
        "schemas": cmd_schemas,
        "skills": cmd_skills,
        "hygiene": cmd_hygiene,
        "links": cmd_links,
        "nest": cmd_nest,
    }
    if args.check == "all":
        rc = 0
        for name, fn in handlers.items():
            rc |= fn()
        return 0 if rc == 0 else 1
    return handlers[args.check]()


if __name__ == "__main__":
    raise SystemExit(main())
