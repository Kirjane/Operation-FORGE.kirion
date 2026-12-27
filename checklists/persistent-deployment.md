# Persistent Deployment & Upgrade Lifecycle Checklist

Prevents passing unit/disposable-DB tests while failing on real persistent installations, in-place upgrades over existing client data, OS permissions, or service restarts (empirical lesson: One Talibon `#40`).

## Mechanical Requirements (Enforced by `tools/forge_cli.py verify-evidence`)

Whenever a PR modifies database migrations, installers, service/systemd/IIS configs, backup/restore scripts, licensing, or OS filesystem paths:

- [ ] **Disposable vs. Persistent Evidence Separated:** Disposable-DB test passes (`E4`) are never reported as persistent installation/upgrade acceptance (`E5`/`E6`).
- [ ] **Seeded In-Place Upgrade Proof:** Executed and recorded a real upgrade command against a **prior-version database seeded with representative retained data**, verifying zero data loss, zero duplicate ledger rows, and intact constraints.
- [ ] **Non-Elevated Runtime & ACL Verification:** Verified OS directory ownership and allow/deny ACLs (e.g., Windows `Program Files` read-only binaries vs. `ProgramData` writable data, Linux non-root service user) under non-elevated execution.
- [ ] **Clean Restart & Rollback Rehearsal:** Verified application/service cold restart after upgrade and documented a concrete, tested rollback path without destructive database resets (`migrate:fresh`, `DROP DATABASE`, `dotnet ef database drop` are strictly prohibited on client data).
- [ ] **Artifact Recorded:** Exact command, target environment, exit code, and observed outcome captured in the PR Evidence Receipt (or explicitly marked `NOT_RUN` if persistent host access is unavailable, blocking release sign-off).
