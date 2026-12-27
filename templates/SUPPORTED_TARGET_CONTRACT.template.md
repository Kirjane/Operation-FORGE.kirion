# Supported Target Contract Template

Use this contract for any system involving installers, persistent databases, OS services, ACLs, or in-place upgrades (derived from operational deployment lessons in `#40`).

## 1. Target Identity & Scope
- **Product / Service:** `<name>`
- **Target OS / Runtime / DB Engine:** `<e.g., Windows 11 / .NET 10 / PostgreSQL 16 or SQLite WAL>`
- **Authority Source Commit (40-char SHA):** `<sha>`

## 2. Fifteen Supported Target-Model Dimensions
1. **Fresh Install Path:** Exact directories (`Program Files` vs `ProgramData` / `/opt` vs `/var/lib`), initial schema bootstrap, and default non-elevated service identity.
2. **In-Place Upgrade Path:** Exact prior schema/package versions supported without destructive resets (`DROP` / `migrate:fresh` prohibited).
3. **Idempotent Rerun Path:** Re-running installer/migrator against an already-upgraded host leaves data, credentials, and service state intact.
4. **Filesystem Ownership & ACLs:** Least-privilege read/write/deny rules for runtime user vs admin installer; explicit verification that runtime account cannot modify binaries or secrets outside its data root.
5. **Database Role & Privilege Boundaries:** Separation of migration/provisioning role from day-to-day runtime role; explicit revocation of retired/legacy privileges during upgrade.
6. **Provisioning Secret Hygiene:** Zero plaintext passwords, tokens, or connection-string secrets emitted to stdout, installer logs, DB server logs, or telemetry instrumentation.
7. **Binary & Artifact Provenance:** Embedded exact Git SHA / build digest, reproducible packaging manifest, and signing identity continuity (no mutable local source markers).
8. **Configuration Preservation:** Upgrade merges new keys without overwriting client-tuned settings or machine licenses.
9. **Backup-Before-Mutate & Verified Restore:** Pre-upgrade snapshot location, integrity verification, and tested rollback procedure.
10. **Cold Restart & Crash Recovery:** Process restarts cleanly under OS service manager with WAL/journal recovery intact.
11. **Offline / Degraded Network Behavior:** Exact behavior when upstream services/remotes are unreachable.
12. **Port, Firewall & Bind Scope:** Explicit loopback vs LAN bindings and required local ports.
13. **Uninstall / Decommission Safety:** Explicit retention vs purge rules for client data and audit logs.
14. **Observability & Health Readback:** Post-install health endpoint/command proving actual running version matches deployed artifact SHA.
15. **Explicit Unsupported Conditions:** OS versions, DB versions, dirty states, or privilege configurations that must fail closed before mutation.

## 3. Six-Stage Deployment Claim Separation (Never Collapse)
| Stage | What It Proves | Required Evidence |
| :--- | :--- | :--- |
| **1. Source / Build** | Artifact compiled cleanly from exact SHA | Build log + artifact SHA-256 |
| **2. Synthetic Rehearsal** | Clean/disposable DB & container tests pass | Automated test output (`E4`) |
| **3. Persistent Upgrade Rehearsal** | Seeded prior-version DB/host upgraded in place with drift/retired-role/secret-log negative controls | Seeded upgrade transcript + log scan (`E5`) |
| **4. Deployment Authorization** | Explicit Technical Authority go-ahead for target host | Signed/recorded approval |
| **5. Target Execution Readback** | Installed target host reports exact expected version/SHA, ACLs, and health | Observed target readback (`E6`) |
| **6. Operational Acceptance** | Real operator/client verifies live workflows | Recorded operator acceptance (`E7`) |
