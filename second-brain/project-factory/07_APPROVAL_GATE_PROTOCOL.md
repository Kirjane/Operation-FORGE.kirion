# Approval Gate Protocol

No project implementation starts without explicit Technical Authority authorization.

## Strict Separation of Authorities

Never collapse these three distinct trust boundaries into a single `APPROVED` flag:

1. **Planning / Constitution Approval (`APPROVED` / `REVISE` / `PARK`):**
   - `APPROVED`: authorizes phase planning, requirements closure, and isolated non-production feasibility spikes only. **Does not authorize production code mutation.**
   - `REVISE`: update constitution / open-decision table and re-submit.
   - `PARK`: stop and record in parked scope.
2. **Inception Readiness Projection (`13_GO_NO_GO_TEMPLATE.md`):**
   - Pointer-only certification (`eligible_for_forge_handoff: true | false`, `authority_granted: false`) that applicable obligations for the active slice are satisfied at exact digests.
   - Never mints execution authority.
3. **Technical Authority Implementation Grant (Forge Authority / `ContractJournal`):**
   - Separate signed Forge mission grant authorizing bounded source mutation on an exact repository, branch, SHA, and slice.
   - Independent non-author review (where required by applicability) remains distinct from both authorship and integration authority.

## Planning Approval Must Cover

- MVP includes & explicit non-goals / parked scope
- Cost-free rule (or explicit paid-dependency waiver)
- Parent source / reuse strategy (where applicable)
- First vertical slice & reconciled acceptance oracle
- Stop conditions & active blockers

If approval is ambiguous, proceed only with read-only planning, never code.
