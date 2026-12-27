# Third-Party Notices and Donor Attribution

This document preserves upstream license notices and provenance records for selectively adapted engineering patterns incorporated into KIRION Forge.

---

## NousResearch/hermes-agent (Selective Pattern Adaptation — No Wholesale Fork)

- **Upstream Repository:** `https://github.com/NousResearch/hermes-agent`
- **Audited Commit SHA:** `c78e1bdad78275ac02bd627efbcb351032603753`
- **License:** MIT License
- **Upstream LICENSE Blob SHA-1:** `6dd14de3f2831fa3022aaa0ac8012d103cf18fd4`
- **Adapted Patterns (Active in Supervised v1.0.1):**
  - Ephemeral zero-LLM episodic `.forge/` BM25 search, standing-tier weighting, and bounded excerpt caps (adapted from concepts in `tools/session_search_tool.py`, blob `74dd24c967b36fd4838c321fd74ec11d9ffd547`, implemented cleanly in `second-brain/tools/harness/lib/episodic-index.js`).
  - Pre-NFKC invisible-Unicode detection, negator-aware instruction-override rules, and bounded-width chunked threat scanning (adapted from concepts in `approval/threat_patterns.py`, blob `adb3b57a606165f205f2dc24a2a8bd8fec9395a6`, implemented in `second-brain/tools/harness/lib/threat-scanner.js`).
  - Two-pass learned-token egress secret redaction (adapted from `agent/memory_manager.py`, blob `f0a68b4ef52748ecbbdff9995052eb233f8042a1`, implemented in `second-brain/tools/harness/lib/threat-scanner.js`).
  - Epistemic stance preservation (`UNVERIFIED:` segregation) and deterministic zero-LLM head/tail excerpt stubbing (adapted from `agent/context_compressor_prompt_rules.py` blob `a298eca680d02881079e24c8e99b7fc90d4162f9` and `agent/context_compressor_prune.py` blob `559b0e226a8b721a62ef0f8235510252cd807ca8`, implemented in `second-brain/tools/harness/lib/context-compactor.js`).
- **Explicitly Excluded:** Hermes Agent runtime loop, persistent daemon/cron scheduler, autonomous self-modifying `MEMORY.md`/`USER.md` writes, third-party cloud memory providers, `pyproject.toml` runtime dependencies, and all Nous Research OAuth/cloud client credentials.

```text
MIT License

Copyright (c) 2025 Nous Research

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

Third-Party Credentials Notice (preserved per upstream LICENSE):
KIRION Forge does not include, reference, or reuse Nous Research's Google Cloud
OAuth Client ID or any upstream registered client credentials.
```
