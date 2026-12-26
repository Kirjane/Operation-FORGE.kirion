# Anti-Stale-Test & Goal-Substitution Review Checklist

Prevents workers from preserving obsolete UI/logic or weakening assertions just to keep legacy CI green while skipping the actual requirement (empirical lesson: One Talibon `#21`).

## Mechanical & Review Checks

- [ ] **Zero Silent Skips or Assertion Weakening:** `tools/forge_cli.py check-diff` reports zero newly introduced `Skip=`, `[Fact(Skip=`, `markTestSkipped`, `.skip(`, `xit(`, or deleted assertions without an explicit Maintainer-approved justification in the PR receipt.
- [ ] **Proportional Test Diff:** Any `MEDIUM`, `HIGH`, or `CRITICAL` diff touching production code includes new or updated discriminating tests that fail before the change and pass after (`forge_cli.py check-diff` flags prod edits with zero test diff).
- [ ] **Goal-Alignment Challenge (`Nox`):** Reviewer compares the actual diff against the **original user/contract requirement**, not merely against whether legacy tests still pass.
- [ ] **Legacy Test Classification:** If an existing test conflicts with the new approved requirement, classify it explicitly under [testing/stale-tests.md](../testing/stale-tests.md) and update the test oracle openly rather than preserving old architecture to appease it.
- [ ] **Bounded Test Writer (`HIGH` / `CRITICAL`):** When independent regression proof is required, dispatch a separate fresh-context Code Writer session leased strictly to `tests/**` / `*.Tests/**` (enforced via `forge_cli.py check-diff --allow tests/**`), keeping `Nox` strictly read-only.
