# Security exceptions register

Every suppression or accepted risk is recorded here with a reason, an owner and a
review date. An unexplained suppression is a blind spot the team created.

| ID | Tool / rule | Location | Reason | Owner | Review |
|---|---|---|---|---|---|
| EXC-01 | ESLint `security/detect-unsafe-regex` | `server.js` (`AMOUNT_FORMAT`) | Pattern `^\d{1,7}(\.\d{1,2})?$` has bounded quantifiers and no nested repetition, so it cannot backtrack catastrophically. Verified by timing 10^6-character inputs (< 1 ms). False positive. | A. Yalcin | 2027-03-01 |
| EXC-02 | Semgrep `express-check-csurf-middleware-usage` (INFO) | `server.js` | No CSRF token. Mitigated by `SameSite=Lax` session cookie on all state-changing POST routes. True positive, accepted at low risk; a token is on the backlog. Not suppressed in code, it stays visible in the report. | A. Yalcin | 2027-03-01 |
| EXC-03 | Design debt (no tool) | `server.js` `md5()` | Passwords are stored as unsalted MD5 (CWE-916). No scanner in this pipeline flags it. Migrate to bcrypt/argon2 at next login. | A. Yalcin | 2027-01-31 |
| EXC-04 | `npm audit signatures` (CI step) | `.github/workflows/security.yml`, SCA job | First CI run failed with `EMISSINGSIGNATUREKEY`: `napi-postinstall@0.3.8` (a dev-only dependency of Jest) has attestations but the runner's npm could not find the matching public key. A key-lookup problem in the tool, not a tampered package; `audit-ci` passed in the same job. The step now reports (`continue-on-error: true`) instead of blocking. Re-test with a newer npm and make it blocking again. | A. Yalcin | 2027-01-31 |

`.audit-ci.jsonc` allow-list: empty (no accepted dependency risk at the time of writing).
`.gitleaksignore`: none.