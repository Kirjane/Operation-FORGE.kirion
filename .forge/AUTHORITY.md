# KIRION Forge Authority Record

## Canonical Repository Identity

- **Repository:** `Kirjane/Operation-FORGE.kirion`
- **Technical Authority:** Kirch Ivan Balite (Engineer Kirch)
- **Authority Branch:** `main`
- **Exact Current SHA:** Always obtain directly from Git/GitHub (`git rev-parse HEAD` or `python tools/forge_cli.py authority`). This file deliberately avoids a self-referential commit SHA.

## Governance Boundaries

1. Observable runtime and exact 40-char Git commit SHAs outrank prose notes and remembered state.
2. `main` is protected; routine substantial changes happen on bounded candidate branches and land only after fresh-context read-only `Nox` review and explicit Technical Authority acceptance.
3. Force pushes, direct pushes to protected branches, autonomous PR merges, self-approvals, and silent history rewrites are prohibited.
4. Per-project isolation applies strictly: commercial repositories keep their own `.forge/` authority and memory inside their own repository boundaries; `CIQ-R1` experimental artifacts remain strictly isolated from commercial operations.
5. Legacy convergence history (`86238cd6eb86aafa9477535014fab3e46a5573c7`) is preserved read-only on tag `archive/convergence-2026-12`.
