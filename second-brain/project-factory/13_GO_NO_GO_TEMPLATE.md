# Inception Readiness Projection (Pointer-Only)

> Replaces narrative Go/No-Go checklists and duplicate pre-handoff prose. Use **only** for `HIGH` / `CRITICAL` slices (omit for `LOW`; use a 5-line issue comment for `MEDIUM`). Do **not** duplicate requirements, rationale, or parked scope here — point to canonical artifacts only.

```yaml
slice_id: "<slice>"
source_repo_sha: "<exact-sha>"
risk_mode: "HIGH | CRITICAL"
consequence_floors_fired: []
applicable_surfaces: []          # activate obligations strictly by surface/consequence
pointers:
  issue_or_constitution: "<url-or-path>@<digest>"
  adr: "<path-or-N/A>"           # only when architectural alternatives exist
  open_blockers: "<url-or-NONE>" # must have 0 blocking=true on slice_id
  acceptance_oracle: "<path-or-test-ref>"
  independent_challenge: "<nonauthor-review-ref-or-N/A>"
eligible_for_forge_handoff: false # true only when applicable pointers verified
authority_granted: false          # ALWAYS false here; separate Forge grant required
```
