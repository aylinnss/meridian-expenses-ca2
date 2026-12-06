# First-run triage

Definitions used when counting:
* **TP** true positive: a real weakness at that location.
* **TP-mitigated**: the pattern is real but a control already neutralises it (counted as TP, flagged for review).
* **TP-unreachable**: correct finding in code the application never executes on that path (SCA).
* **FP** false positive: the finding is wrong for this code.

Local runs: Ubuntu container, Node 22, ESLint 9.39.5 + eslint-plugin-security 4.2.1,
Semgrep 1.188.0 with semgrep-rules commit a5ad171 (javascript/), Gitleaks 8.24.3, npm 10.9.

## 1. Recall against CA1 ground truth (original, unfixed code — 9 known findings)

| CA1 finding | CWE | ESLint | Semgrep CE | Gitleaks (default) | Gitleaks + custom rule | Meridian Semgrep rules | Custom tests |
|---|---|---|---|---|---|---|---|
| 2.1 SQL injection (login, home) | 89 | – | ERROR (login only; home missed) | – | – | – | – |
| 2.2 IDOR on /claim/:id | 639 | – | – | – | – | route-without-authz (no check of any kind) | AC-04, AC-05 fail |
| 2.3 Missing authz /admin/users | 862 | – | – | – | – | route-without-authz | AC-08, AC-09 fail |
| 2.4 Path traversal /receipt | 22 | – | WARNING ×3 | – | – | – | – |
| 2.5 OS command injection /export | 78 | error | ERROR | – | – | no-child-process | – |
| 2.6 Mass assignment /profile | 915 | warn (object-injection, incidental) | ERROR (reported as SQLi) | – | – | – | FA-01 fails |
| 2.7 Hard-coded JWT key + /debug/config | 798/200 | – | WARNING (key) | **missed** | found | route-without-authz (/debug/config) | – |
| 2.8 Stored/reflected XSS (EJS) | 79 | – | WARNING ×2 | – | – | ejs-unescaped-output (added in CA2) | – |
| 2.9 Open redirect /go | 601 | – | – | – | – | – | – |
| **Found (any severity)** | | 1 / 9 | 5 / 9 (the /profile hit is SQLi, not mass assignment: not counted) | 0 / 9 | 1 / 9 | 4 / 9 | 3 / 9 |

A category counts as detected only if a tool reports that weakness at the vulnerable location.
Union of all gates: 8 / 9. Categories with at least one **blocking** result before tuning: 6 / 9
(2.4 and 2.8 were warning-only, 2.9 nothing; 2.1 only at the login query). After adding
`meridian-ejs-unescaped-output`: 7 / 9.

## 2. Residual weaknesses in the CA1-remediated code found by the custom tests

| Test | Weakness | Registry rulesets (ESLint, Semgrep p/javascript) | Custom Semgrep route rule |
|---|---|---|---|
| AC-11, AC-12 | Receipts readable without login or by other staff (`/receipt` had `basename()` but no authorisation) | Not flagged | Flagged `/receipt` as having no middleware argument |
| AC-14, AC-15 | The export route could be reached without authorisation (the handler then failed in the test environment, so no data leak was shown) | Not flagged | Flagged `/export` as having no middleware argument |
| AC-17 | Anonymous visitors could create claims (stored with `user_id = NULL`) | Not flagged | Flagged `/claim/new` as having no middleware argument |
| BR-01, BR-02 | Zero, negative and unlimited amounts were accepted (`-1`, `99999`, `1e3`) | Not flagged | Not flagged |

All four were fixed in the CA2 hardening commit. Only the tests showed the effect on the
application's behaviour, and only the tests caught the amount rule.

## 3. Precision on the CA2 code (first full run, all severities)

| Tool | Findings | TP | FP | Precision | Notes |
|---|---|---|---|---|---|
| ESLint security | 4 (2 error, 2 warn) | 0 | 4 | 0 % | 2× detect-unsafe-regex on a bounded regex (EXC-01); non-literal fs in seed.js; object-injection in test helper |
| Semgrep CE (full JS ruleset) | 7 (0 ERROR) | 1 | 6 | 14 % | TP-mitigated: no CSRF token (EXC-02). FP: 3 rules on the same sendFile line, var-in-href on an integer id, 2 in test code |
| Gitleaks | 0 | 0 | 0 | n/a | |
| npm audit runtime (CA1 lockfile) | 2 | 2 | 0 | 100 % | body-parser high (GHSA-27r3-jxmh-p828) TP; qs moderate (GHSA-6pq8-jhm2-2vcw) TP-unreachable: app never calls qs.stringify with arrayFormat comma |
| npm audit dev deps | 18 moderate | – | – | – | one glob/minimatch chain under Jest; dev only, report-only |
| Meridian route rule (on original code) | 8 | 6 | 2 | 75 % | / checks inline (FP); /profile crashes for anonymous users rather than leaking (FP for authz) |
| Meridian route rule (on CA1-fixed code) | 7 | 3 | 4 | 43 % | 4 routes checked auth inline; after refactor to middleware: 0 findings, 0 FP |

## 4. Precision on the original vulnerable code

Semgrep CE: 12 findings, 11 TP (92 %) — the only FP was var-in-href on an integer id. Precision
depends on how much is wrong with the code: the same ruleset is 92 % precise on the vulnerable
version and 14 % on the remediated one.