---
type: capability
layer: data
status: active
authority: memory-only
tags: [capability/data]
---
# Data Architecture

The recurring system concern is not merely database choice. It is **authority, mutation boundaries, transaction integrity, snapshots and recovery**.

## Concepts
- [[atlas/concepts/DATABASE_AUTHORITY]]
- [[atlas/concepts/IMMUTABLE_SNAPSHOTS]]
- [[atlas/concepts/OFFLINE_FIRST]]
- [[atlas/concepts/BACKUP_RESTORE]]
- [[atlas/concepts/AUDITABILITY]]

## Repo-backed Salryn anchors
- `../examples/empirical/` (SALRYN_INVENTORY_MOVEMENT_DOCTRINE, non-authoritative)
- `../examples/empirical/` (SALRYN_RECEIPT_SNAPSHOT_DOCTRINE, non-authoritative)
- `../examples/empirical/` (SALRYN_OFFLINE_FIRST_DOCTRINE, non-authoritative)

## Projects
- `../examples/empirical/` (SALRYN, non-authoritative)
- `../examples/empirical/` (TALIBON, non-authoritative)
- [[atlas/projects/HR_PAYROLL]]
