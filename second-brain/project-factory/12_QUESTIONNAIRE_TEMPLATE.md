# Adaptive Socratic Questionnaire Template

Ask **only** frontier questions that change the active slice's architecture, contract, or acceptance oracle. Never ask facts already observable in source (`OBSERVED_SOURCE`), and stop as soon as the active slice is safely decidable.

## Portfolio Profile Selection (Do Not Hardcode Salryn Defaults)

Select the applicable profile first:
- `STANDALONE_PRODUCT` — independent application/service (no Salryn assumptions)
- `EXISTING_REPO_MODULE` — bounded feature or module inside an existing codebase
- `SALRYN_FAMILY` — Salryn skin, module, or ERP variant (reuses Salryn identity/login/store only when confirmed)

## Applicability-Triggered Frontier Prompts

Ask only domains that are **applicable** or **`UNKNOWN`** for the active slice:

1. **Problem & Boundaries (Always, `MEDIUM`+):** What root operational problem fails today? Who is the first user, what is the one V1 daily workflow, and what is explicitly parked/excluded?
2. **Acceptance Oracle (Always):** What executable test, runtime observation, or user journey proves the active slice is done? Are any legacy CI assertions obsolete for this change?
3. **Business / Financial Rules (`financial` or business ambiguity):** Who approves refunds, overrides, or adjustments? What exact rounding, tax, or ledger invariants apply?
4. **Authority & Security (`auth`, `security`, `privacy`):** What actor/object/tenant boundaries must be enforced, and what negative authorization test proves denial (e.g., distinct from RBAC `403`)?
5. **Target Host, Offline & Upgrade (`deployment`, `offline`, `migration`):** Fresh install or in-place upgrade over live data? Target OS/hardware, privileges, code signing, and offline conflict rules?
6. **Recovery & Operations (`recovery`, `production`):** Acceptable downtime/data-loss window (RPO/RTO), backup/restore proof, and operational owner?
7. **Cost & Dependencies (`commercial`, `external_dependency`):** Any recurring API/license cost violating Cost-Free Doctrine? Which external API/tier claim requires a bounded spike before design lock?
