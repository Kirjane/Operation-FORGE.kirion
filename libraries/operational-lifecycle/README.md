# FORGE Operational Lifecycle Shared Engineering Library

Reusable, zero-external-dependency fleet adapters implementing the [FORGE Operational Lifecycle Standard](../../standards/lifecycle/README.md) and [POS Shift Blueprint](../../standards/lifecycle/blueprints/pos-shift-lifecycle.json).

## Available Stack Modules

- **C# / .NET 10:** [csharp/README.md](csharp/README.md) — Backend-owned state machine, canonical `UPPER_SNAKE_CASE` wire JSON (`LifecycleJsonOptions.Default`), operational guards (`409`/`403`), compare-and-set version checks (`LC-11`), server-enforced blind cash redaction, pluggable `IPosShiftPolicy`, and xUnit unit conformance suite *(host apps still supply durable DB idempotency replay `LC-03`)*.
- **TypeScript / React:** [typescript/README.md](typescript/README.md) — Server-snapshot types, action/operation guard selectors, progressive workflow step routing, and blind-barrier client assertions.

## Design Rules

1. **Backend owns all state and transitions:** Client libraries only reflect the server-supplied `LifecycleSnapshot` and guide the operator to the next valid step.
2. **Policy injection over state-machine forking:** Customize variance tolerance, supervisor PIN vs. audit-and-flag modes, equipment meters, and role mappings via typed policies without altering core lifecycle transitions.
3. **Exact integer arithmetic:** All monetary values use integer centavos (`long` in C#, safe integer `number` in TypeScript).
