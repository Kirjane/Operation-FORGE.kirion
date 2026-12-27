# KIRION Forge — ChatGPT Bootstrap

Thin host adapter for ChatGPT conversations connected to GitHub. All canonical rules live in [AGENTS.md](AGENTS.md), [BOOTSTRAP.md](BOOTSTRAP.md), and [protocols/project-inception.md](protocols/project-inception.md).

## Start Procedure

1. Verify the **actual connected GitHub login** in this conversation; never assume another conversation's account or VM.
2. Pin exact 40-char commits:
   - Forge source: `Kirjane/Operation-FORGE.kirion @ <40-char-sha>`
   - Target repository: `<owner/repo> @ <branch> (<40-char-sha>)`
3. Emit the session handshake from [BOOTSTRAP.md](BOOTSTRAP.md), truthfully setting `live_guard_hook: unavailable` and any missing shell/runtime capability to `unavailable`.
4. Route the task through [protocols/project-inception.md](protocols/project-inception.md) (`Origin × Work Mode × Risk`). Brownfield repos already nested under Forge do **not** require re-nesting.
5. Fetch `kirion-core`, `kirion-dispatch`, `kirion-session-host`, plus risk-proportional specialists per [BOOTSTRAP.md](BOOTSTRAP.md) (`LOW`: 1–2, `MEDIUM`: 2–4, `HIGH`/`CRITICAL`: all `required_skills` from matched `profiles/*.json`) from flat `.agents/skills/<slug>/SKILL.md` at the pinned Forge SHA (and `standards/frontend/` domains when UI is touched). Never load `examples/empirical/` as active policy.

## Execution & Evidence Parity

- Use the **exact same PR Evidence Receipt JSON schema** defined in [BOOTSTRAP.md](BOOTSTRAP.md) (validated locally or in CI by `python tools/forge_cli.py verify-evidence`).
- When local shell, browser, or persistent-DB execution is unavailable in ChatGPT, record those checks truthfully as `NOT_RUN` — never upgrade `SOURCE` inspection to `E4`/`E5`.
- When shell/Node is available in a local companion checkout, you may also run the zero-dep CLI commands:
  - `python tools/forge_cli.py authority` / `check-diff` / `pack-digest` / `verify-evidence`
  - `node second-brain/tools/harness/cli.js intake|bootstrap|scan|compact|recall`
- Never claim an independent `Nox` review inside the same authoring conversation even if accounts change; independent review requires a fresh read-only context at a frozen 40-char SHA.
