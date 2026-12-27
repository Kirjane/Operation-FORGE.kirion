---
name: kirion-database
description: Use this skill for relational schema design, constraints, indexes, forward/upgrade migrations, data preservation verification, and ledger reconciliation.
---

# Kirion Database Engineering Specialization (`kirion-database`)

## 1. Versioned Official References
- SQLite Foreign Keys, Check Constraints, and WAL: `https://www.sqlite.org/foreignkeys.html`
- PostgreSQL Constraints & Transactional DDL: `https://www.postgresql.org/docs/current/ddl-constraints.html`

## 2. Concrete Workflow
1. Enforce data integrity in the schema itself: `NOT NULL`, `FOREIGN KEY`, `UNIQUE` constraints on natural/idempotency keys, and `CHECK` constraints on monetary/quantity bounds and derived totals (`amount_minor >= 0`, `total_minor = subtotal_minor + tax_minor`, `received_qty <= ordered_qty`).
2. Enforce append-only immutability at the database engine level (`BEFORE UPDATE` and `BEFORE DELETE` triggers raising `ABORT` / exception on posted receipt, ledger, payment-line, and reversal tables) rather than relying solely on application code.
3. Index every foreign key, tenant discriminator (`(tenant_id, id)`), and frequent filter/sort predicate.
4. Run schema upgrades inside an exclusive/immediate transaction (`BEGIN IMMEDIATE` in SQLite) with an inside-transaction schema-version re-check so concurrent startups cannot race migrations. Verify migrations both from an empty database (fresh install) and from a pre-seeded prior schema version (retained upgrade), asserting exact row and balance preservation.
5. Recompute aggregate balances directly from immutable ledger/receipt line items inside an explicit read transaction (`BEGIN DEFERRED` in SQLite WAL / `REPEATABLE READ`) so concurrent writers cannot produce torn multi-table reconciliation snapshots.

## 3. Canonical Example
```sql
CREATE TABLE IF NOT EXISTS ledger_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL,
    tx_id TEXT NOT NULL UNIQUE,
    entry_type TEXT NOT NULL CHECK (entry_type IN ('CREDIT', 'DEBIT', 'REVERSAL')),
    signed_amount_minor INTEGER NOT NULL,
    created_at_utc TEXT NOT NULL,
    FOREIGN KEY (account_id) REFERENCES accounts(account_id)
);
CREATE INDEX IF NOT EXISTS idx_ledger_account ON ledger_entries(account_id, id);
```

## 4. Validation Commands
```bash
node --test  # or: dotnet test --filter Category=Migration  # or: php artisan test  (+ persistent seeded-DB upgrade check)
```

## 5. Misuse & Negative Cases
- **Negative Case 1 (Destructive Upgrade Migration):** Dropping and recreating a table during a schema upgrade (`DROP TABLE accounts`), destroying retained customer data (`MIGRATION-DATA-LOSS`).
- **Negative Case 2 (Unreconciled Header Total):** Updating a cached balance column without writing the corresponding immutable ledger row.
- **Negative Case 3 (Torn Reconciliation Read):** Executing separate `SELECT` queries across headers, payment lines, and reversals without a single read transaction (`BEGIN DEFERRED`), allowing a concurrent commit to skew totals.
- **Negative Case 4 (App-Only Immutability):** Assuming application code will never `UPDATE`/`DELETE` posted ledger rows instead of enforcing DB-level immutability triggers.

## 6. Tests & Qualification Evidence
- Verified via real target-project runtime/integration suites and `tools/forge_cli.py verify-evidence`.
