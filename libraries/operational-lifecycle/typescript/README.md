# @forge/operational-lifecycle (TypeScript / React)

Zero-dependency TypeScript binding for consuming server-owned FORGE Operational Lifecycle snapshots in React and web frontends without shadow client booleans.

## Core Principles
- **Server snapshot is the single UI truth:** Derive counter lock banners, permitted buttons, and active progressive closeout steps directly from `LifecycleSnapshot`.
- **Crash/refresh resumption:** On page reload, hydrate from the server snapshot and call `resolveProgressiveStep(snapshot)` to land directly on the persisted workflow step (`BLIND_COUNT`, `RECONCILIATION`, or `AUTHORIZATION`).
- **Defense-in-depth blind barrier check:** `assertBlindBarrierRespected(snapshot)` detects if a buggy backend accidentally leaks `expectedCashCentavos` or `cashVarianceCentavos` during `CLOSING_BLIND_COUNT`.

## Running Verification Tests
```bash
node --test libraries/operational-lifecycle/typescript/tests/operationalLifecycle.test.ts
```
