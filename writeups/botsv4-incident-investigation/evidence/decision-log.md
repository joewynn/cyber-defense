# Decision log

| # | When | Decision | Options considered | Evidence / query | Made before seeing results? |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | 2026-12-10 | Hypothesis H0 (broad), then profile before hunting | hunt directly vs profile first | — | yes |
| 2 | 2026-12-10 | Use the BOTSv4 index (REDACTED_INDEX); earlier BOTS versions were not available in the lab instance | the BOTS indexes on the instance | index list, Q1 | yes |
| 3 | 2026-12-10 | Classic WinEventLog:Security only; XML Security excluded (no fields) | classic, XML, both | Q2b, Q3b | yes |
| 4 | 2026-12-10 | Treat 169.254.0.0/16 as internal | RFC 1918 only, + link-local | Q8, Q9 mguard | yes |
| 5 | 2026-12-10 | Case = OT incident (window 2); train on window 1, test on window 2 | IT window, OT window | Q1b, Q1c, Q9 | yes |
| 6 | 2026-12-10 | Alert budget for ML 1: **left blank in this log before the tuning run** (a process gap, recorded rather than back-filled) | — | — | no |
| 7 | 2026-12-10 | Threshold for ML 1: 0.005, the setting that kept the normal day to 8 flagged windows (12 at 0.01, 0 at 0.001). The incident window was scored at both 0.01 and 0.005 with the same result, so the choice did not change the outcome | 0.01, 0.005, 0.001 | C-5, C-6 | threshold from W1 only; W2 checked at both |
| 8 | 2026-12-10 | Verdict: R4 and R3 rejected, R1/R2 disfavoured, H1 supported under dated deviation D-1 (both readings reported) | — | hypothesis-matrix.md | rules yes; deviation after round 4 |
| D-OPS-1 | 2026-12-11 | Deploy B1 (Modbus write, allowlist) as a paging alert, risk 80 | page / risk-only / not deploy | E1: 1 true, 0 false; fires at impact | after results (deployment decision) |
| D-OPS-2 | 2026-12-11 | Deploy M1 as risk-only (never pages alone) | page / risk-only / not deploy | E1: found .2.201 ≈40 min early; in-sample 8 windows/day on W1 would be too noisy to page | after results |
| D-OPS-3 | 2026-12-11 | M1 risk 60 on OT segments (192.168.1.0/24, 192.168.2.0/24), 30 elsewhere; roll-up pages at ≥100 or ≥2 detections | flat score / asset-weighted | OT assets are higher impact; M1 alone stays below the page threshold | after results |
| D-OPS-4 | 2026-12-11 | Do not deploy B2 or M2; keep their results and reasoning in the write-up | deploy / drop silently / document | C-13, C-18: zero value in W2; M2 sees only Splunk scripted inputs | after results |
