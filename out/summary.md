# BEAR pilot summary

Run on 2026-12-17 with deps.dev + OSV. LOW = overall < 5.0, well-scored root = overall >= 7.0.

## Coverage (all dependency rows, depth >= 1)

- dependency rows: 637
- ok: 493 (77%)
- no scorecard: 143 (22%)
- no repo link: 1 (0%)
- Scorecard result age: median 115 days, max 115 days

## Q1. Which checks fail most? (unique repos, score < 5 = fail, -1 = inconclusive)

**NPM** (264 repos)

| check | fail % | inconclusive % |
|---|---|---|
| Signed-Releases | 100% | 100% |
| CII-Best-Practices | 100% | 0% |
| Fuzzing | 98% | 0% |
| Branch-Protection | 94% | 19% |
| SAST | 83% | 0% |
| Pinned-Dependencies | 82% | 22% |
| Code-Review | 81% | 0% |
| Maintained | 77% | 0% |
| Token-Permissions | 71% | 22% |
| Security-Policy | 39% | 0% |
| License | 2% | 0% |
| Binary-Artifacts | 1% | 0% |
| Packaging | 0% | 95% |
| Dangerous-Workflow | 0% | 22% |

**PYPI** (34 repos)

| check | fail % | inconclusive % |
|---|---|---|
| CII-Best-Practices | 94% | 0% |
| Branch-Protection | 88% | 53% |
| Token-Permissions | 63% | 12% |
| Pinned-Dependencies | 61% | 9% |
| SAST | 59% | 0% |
| Code-Review | 50% | 0% |
| Signed-Releases | 47% | 50% |
| Fuzzing | 44% | 0% |
| Maintained | 32% | 0% |
| Security-Policy | 29% | 0% |
| Packaging | 0% | 62% |
| Dangerous-Workflow | 0% | 12% |
| License | 0% | 0% |
| Binary-Artifacts | 0% | 0% |

## Q2. Do well-scored roots inherit risk?

| root | root score | deps | scored | low-scoring | unknown | with OSV vulns | weakest dep | max depth |
|---|---|---|---|---|---|---|---|---|
| NPM/axios * | 7.7 | 28 | 19 | 15 | 9 | 0 | agent-base (1.6) | 5 |
| NPM/eslint | 6.3 | 75 | 50 | 40 | 25 | 0 | deep-is (1.9) | 5 |
| NPM/express * | 8.5 | 67 | 53 | 23 | 14 | 0 | ee-first (2) | 6 |
| NPM/jest | ? | 323 | 240 | 164 | 83 | 4 | html-escaper (2) | 10 |
| NPM/mongoose | 6.6 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| NPM/nodemon | 4.1 | 28 | 27 | 20 | 1 | 1 | normalize-path (2) | 5 |
| NPM/socket.io | 6.5 | 20 | 20 | 3 | 0 | 0 | debug (2.6) | 3 |
| NPM/webpack | 5.6 | 61 | 54 | 39 | 7 | 0 | @webassemblyjs/ast (1.7) | 5 |
| PYPI/boto3 * | 7.4 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| PYPI/celery | 6.9 | 14 | 12 | 5 | 2 | 0 | click-plugins (2.2) | 3 |
| PYPI/django | 6.7 | 2 | 2 | 1 | 0 | 0 | asgiref (4.3) | 1 |
| PYPI/fastapi | ? | 0 | 0 | 0 | 0 | 0 | - | 0 |
| PYPI/flask * | 7.1 | 6 | 5 | 0 | 1 | 0 | itsdangerous (5.4) | 1 |
| PYPI/pandas * | 7.1 | 3 | 3 | 1 | 0 | 0 | python-dateutil (4.4) | 2 |
| PYPI/requests * | 8.2 | 4 | 3 | 0 | 1 | 0 | certifi (6.3) | 1 |
| PYPI/scikit-learn * | 9.4 | 6 | 5 | 2 | 1 | 0 | threadpoolctl (4.2) | 2 |

`*` = well-scored root. Each dependency is counted once per root.

Low-scoring share by depth (all roots):

| depth | deps | scored | low-scoring % of scored | unknown % |
|---|---|---|---|---|
| 1 | 125 | 102 | 43% | 18% |
| 2 | 136 | 107 | 66% | 21% |
| 3 | 127 | 94 | 70% | 26% |
| 4 | 153 | 109 | 67% | 29% |
| 5 | 52 | 41 | 61% | 21% |
| 6 | 19 | 16 | 75% | 16% |
| 7 | 6 | 5 | 80% | 17% |
| 8 | 7 | 7 | 86% | 0% |
| 9 | 9 | 9 | 100% | 0% |
| 10 | 3 | 3 | 100% | 0% |

Missing-data range: if every unknown is fine, 49% of dependency rows are low-scoring; if every unknown is weak, 72%.

## Q3. Shared weak points (weak = overall < 5 or a known OSV vuln at the installed version)

| package | roots reaching it | overall | OSV vulns | Maintained |
|---|---|---|---|---|
| NPM/debug | 6 | 2.6 | 0 | 0 |
| NPM/has-flag | 3 | 3.6 | 0 | 0 |
| NPM/supports-color | 3 | 4.2 | 0 | 3 |
| NPM/is-extglob | 3 | 3 | 0 | 0 |
| NPM/is-glob | 3 | 3.6 | 0 | 0 |
| NPM/function-bind | 2 | 4.5 | 0 | 0 |
| NPM/generator-function | 2 | 2.8 | 0 | 0 |
| NPM/get-intrinsic | 2 | 3.8 | 0 | 0 |
| NPM/gopd | 2 | 3.8 | 0 | 0 |
| NPM/has-symbols | 2 | 3.8 | 0 | 0 |
| NPM/hasown | 2 | 4 | 0 | 5 |
| NPM/@jridgewell/resolve-uri | 2 | 2.8 | 0 | 0 |
| NPM/acorn | 2 | 4.9 | 0 | 10 |
| NPM/ajv | 2 | 4.8 | 0 | 0 |
| NPM/caniuse-lite | 2 | 4.6 | 0 | 10 |

Popularity check: median stars for repos scoring >= 7.0: 9952; for repos scoring < 5.0: 198.
