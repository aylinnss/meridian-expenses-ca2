# Meridian Expenses — automated security testing pipeline (CA2)

CCT College Dublin · PGDip in Science in Cybersecurity · Secure Programming and Scripting · CA2
Student: Aylin Yalcin (SBA24451)

This repository holds the Meridian Expenses staff expense portal (Node.js / Express) as
remediated in CA1, plus an automated security testing pipeline that runs on every pull
request, every push to `main` and weekly on a schedule.

> Teaching artefact. Bind to `127.0.0.1` only. All data is fabricated.

## The pipeline at a glance

| Gate | Tool | Fails the build | Warns only |
|---|---|---|---|
| Secrets | Gitleaks 8.24.3 (default rules + `meridian-hardcoded-jwt-secret`), git history | any finding | — |
| SAST | ESLint 9 + eslint-plugin-security | rules set to `error` in `eslint.config.js` | rules set to `warn` |
| SAST | Semgrep CE (`p/javascript` + `.semgrep/meridian-rules.yml`) | `ERROR` severity | `WARNING`/`INFO` (SARIF artifact) |
| SCA | `audit-ci` over `npm audit`, `npm audit signatures` | high/critical in runtime deps, failed signature check | moderate/low, dev deps |
| Custom | Jest + supertest + fast-check (`tests/security`) | any failure | — |

`security-gate` is the single required status check in branch protection for `main`.

## Running it locally

    npm ci
    npm run seed
    npm start                      # needs JWT_SECRET set; http://127.0.0.1:3000
    npx eslint .                   # ESLint security gate
    npx audit-ci --config .audit-ci.jsonc
    npm run test:security          # access-policy matrix + business rules

Seed accounts (fixture values for a local teaching app, not real credentials):
`jdoe/password1` (staff), `rsmith/letmein` (staff), `achen/Summer2026` (finance), `admin/admin` (admin).

## Layout

    server.js                            the application (exported for in-process tests)
    seed.js                              fresh, deterministic test data (APP_DB selects the file)
    tests/security/access-policy.json    the access-control policy, one row = one test
    tests/security/*.test.js             custom security tests
    .semgrep/meridian-rules.yml          custom Semgrep rules
    eslint.config.js                     ESLint thresholds (error = fail, warn = report)
    .gitleaks.toml                       Gitleaks config (default rules + one custom rule)
    .audit-ci.jsonc                      SCA threshold and accepted-risk allow-list
    .github/workflows/security.yml       the CI pipeline
    docs/security-exceptions.md          every suppression: reason, owner, review date
    docs/triage.md                       first-run triage of every finding