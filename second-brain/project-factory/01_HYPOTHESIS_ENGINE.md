# Hypothesis Engine & Socratic Discovery

Given a raw idea or change request, infer the narrowest testable V1 hypothesis and drive **evidence-first, dependency-aware Socratic discovery** without introducing a permanent graph engine.

## Evidence-First Rule

Before asking any stakeholder question, inspect available repository files, parent-system specs, Git state, and host capabilities. Record observable facts as `OBSERVED_SOURCE` and do not ask the user to repeat them.

## Ordered Open-Decision Table (Minimum Sufficient Representation)

Maintain open material decisions directly in the active GitHub issue (`MEDIUM`) or Project Constitution (`HIGH`/`CRITICAL`):

```text
| decision_id | question | depends_on | affects_slice | provenance | status |
```

**Provenance tags:**
- `STAKEHOLDER_CONFIRMED` — explicitly stated or confirmed by authorized decision-maker.
- `OBSERVED_SOURCE` — verified directly from repository or runtime state.
- `SPIKE_MEASURED` — verified via an isolated non-production bounded spike.
- `AGENT_PROPOSED` — recommended default awaiting confirmation (never satisfies a blocking obligation).
- `UNKNOWN_BLOCKING` — unresolved material fact holding the dependent slice.

## Challenge & Stopping Rules

- **Anti-Order-Taker Challenge:** Do not convert incomplete or contradictory statements directly into implementation plans. Surface contradictions, missing acceptance oracles, and feature stacking via `08_BLUNT_REVIEW_MODE.md`.
- **Hard Stopping Rule:** Stop questioning immediately once all decisions with `affects_slice == current_slice` are resolved, scoped out, or non-blocking so the affected work slice can be safely and meaningfully decided. Never interrogate about parked V2 features.

## Hypothesis Quality

A good hypothesis is narrow, testable, and cheap.

Bad:

```text
Build full business automation with dashboard, mobile, cloud, AI, SMS, and reports.
```

Good:

```text
Build a local-first tool for one daily workflow, with reports parked until transactions are stable.
```

Never treat a hypothesis or `AGENT_PROPOSED` default as stakeholder approval.
