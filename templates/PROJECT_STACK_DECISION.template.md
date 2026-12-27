# Project Stack Decision & Demo-to-Production Boundary Template

Standard project bootstrap record for new Kirjane repositories (aligned with `profiles/csharp_aspnet.json`, `profiles/php_laravel.json`, and `profiles/frontend_web.json`).

## 1. Project Identity
- **Repository:** `<owner/repo>`
- **Base SHA:** `<40-char-sha>`
- **Classification:** `PRODUCTION_SYSTEM` | `ISOLATED_STATIC_MOCKUP` | `EXISTING_SYSTEM_EXTENSION`

## 2. Production Backend Selection
- **Organization Default:** `C# / ASP.NET Core / EF Core` (`profiles/csharp_aspnet.json`).
- **Selected Stack:** `<C# / ASP.NET Core | PHP / Laravel | Node.js | Other>`
- **Exception ADR (Required if deviating from default on a new production backend):** `<path/to/ADR or N/A>`
- **Existing System Continuity:** If extending an existing repository (e.g., Laravel/PHP), preserve its established stack and SSOT rather than forcing a rewrite.

## 3. Isolated Static Mockup / Demo Boundary (If Applicable)
If building an isolated visual prototype (e.g., React + Vite → Vercel static showcase):
- [ ] Explicitly labeled **SAMPLE / DEMO** with fictional placeholder data only.
- [ ] Zero real client data, zero production API credentials, zero real authentication claims.
- [ ] Simulated role switches are clearly disclosed as UI demonstrations, never backend authorization.

## 4. Mandatory Demo-to-Production Conversion Gate
A static mockup or prototype may **never** be promoted directly to production. Before production conversion:
- [ ] Real backend contract, relational schema, and server-side RBAC/tenant authorization defined and accepted.
- [ ] All sample/mock data generators removed or isolated strictly behind test fixtures.
- [ ] Real runtime integration tests, persistent migration proof, and desktop + mobile UI journey verification passed under `tools/forge_cli.py verify-evidence`.
- [ ] Independent fresh-context `Nox` review (`APPROVE_CANDIDATE`) and explicit Technical Authority acceptance recorded.
