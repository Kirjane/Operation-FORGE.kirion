# Blocker Protocol

A blocker is any condition that prevents safe continuation under the current role and authority.

## Process

```text
BLOCKER
  ↓
CLASSIFY
  ↓
WITHIN CURRENT AUTHORITY?
  ├── YES → RESOLVE + VALIDATE
  └── NO
       ↓
    STABILIZE
       ↓
    PRESERVE EVIDENCE
       ↓
    REPORT
       ↓
    RETURN AUTHORITY
```

## Common blocker classes

- unexpected branch movement;
- file ownership conflict;
- missing dependency or inaccessible service;
- architecture ambiguity;
- destructive migration requirement;
- security-sensitive change outside scope;
- test failure requiring cross-domain modification;
- unavailable required validation environment;
- unverified critical dependency, target-host, signing, or persistent-upgrade premise.

A blocker does not grant permission to silently expand scope or hide a blocking condition inside parked scope when active requirements depend on it.

## Canonical Blocker Record Fields

Record material inception or execution blockers with:

- `id`, `project_id`, `slice_ids`, `detected_at`, `detected_by`
- `statement`, `evidence_refs`, `evidence_status`, `root_cause_hypothesis`
- `affected_requirement_ids`, `dependency_ids`, `earliest_discoverable_stage`
- `severity` (`CRITICAL | HIGH | MEDIUM | LOW`), `blocking` (`true | false`)
- `status` (`OPEN | INVESTIGATING | CONTAINED | RESOLVED_VERIFIED | SCOPED_OUT | ACCEPTED_RISK | SUPERSEDED`)
- `resolution_options`, `owner_authority`, `verification_required`, `resolution_evidence`, `accepted_risk_ref`, `supersedes`

`RESOLVED_VERIFIED` requires observed evidence of the underlying correction. `ACCEPTED_RISK` must remain visible and expiry-bound and may never waive hard safety or authority invariants.

## Bounded Feasibility Spike Contract

When a critical premise cannot be verified by reading source or asking stakeholders, propose a narrow non-production spike before committing architecture:

- `spike_id`: unique identifier
- `hypothesis_tested`: exact premise being tested
- `falsification_condition`: exact observation that disproves the premise
- `isolated_environment`: disposable non-production sandbox (never live state)
- `disposal_rule`: spike code is discarded or cleanly rewritten after authorization; never promoted directly to production