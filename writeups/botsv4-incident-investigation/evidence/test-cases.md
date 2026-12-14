# Test cases

Two kinds of testing were used: in-Splunk unit tests for the rule logic used during triage, and a replay of the incident window for the OT detections.

## 1. In-Splunk unit tests (28 tests, all passing)

The full suite is published as [unit-tests.spl](unit-tests.spl).

Each test builds sample events with `makeresults`, runs the same logic as the production search, and compares the result with the expected value. A single combined search returns rows **only** when a test fails, or when fewer than 28 results come back (so a test that silently returns nothing also counts as a failure). It is scheduled daily as an alert on "results > 0", giving CI-style protection inside Splunk.

### T1: process rules (16 cases, must fire and must not fire)

| # | Sample command line (test fixture) | Parent | Expected rule |
| ---: | :--- | :--- | :--- |
| 1 | `powershell.exe -nop -w hidden -enc <base64>` | explorer.exe | encoded_powershell |
| 2 | `powershell.exe -EncodedCommand <base64>` | cmd.exe | encoded_powershell |
| 3 | `powershell.exe -ExecutionPolicy Bypass -File C:/scripts/backup.ps1` | services.exe | **none** |
| 4 | `powershell.exe -c (New-Object Net.WebClient).DownloadString(...)` | cmd.exe | powershell_download |
| 5 | `certutil.exe -urlcache -split -f http://.../a.exe a.exe` | cmd.exe | lolbin_proxy_or_download |
| 6 | `certutil.exe -verify cert.cer` | mmc.exe | **none** |
| 7 | `net user svcbackup <password> /add` | cmd.exe | account_manipulation |
| 8 | `net user jdoe` | cmd.exe | **none** |
| 9 | `net localgroup administrators svcbackup /add` | cmd.exe | account_manipulation |
| 10 | `vssadmin.exe delete shadows /all /quiet` | cmd.exe | defense_evasion |
| 11 | `wevtutil cl Security` | cmd.exe | defense_evasion |
| 12 | `schtasks /create /tn upd /tr c:/t/a.exe /sc onlogon` | cmd.exe | scheduled_task_create |
| 13 | `schtasks /query` | cmd.exe | **none** |
| 14 | `cmd.exe /c whoami` | winword.exe | office_spawns_shell |
| 15 | `cmd.exe /c dir` | explorer.exe | **none** |
| 16 | `mshta.exe http://.../a.hta` | explorer.exe | lolbin_proxy_or_download |

Five of the sixteen are **must-not-fire** cases: benign look-alikes of the malicious patterns (a signed backup script, certificate verification, a user lookup, a task query, a directory listing).

### T2: command-line normalisation (1 test)
Four raw command lines that differ only in letter case, process IDs and GUIDs must collapse to exactly **2** normalised keys. This protects the command-line model from treating every new PID or GUID as "unusual".

*Known side effect, recorded:* digits inside names also become 0 (`system32` → `system0`). Harmless for grouping, but analysts are shown the raw command line.

### T3: host and address normalisation (5 tests)
Fully qualified names, lower-case names and short names must reduce to the same host key; addresses must be classed correctly as private or public, including the edge case 172.32.0.1 (just outside 172.16.0.0/12, so public).

### T4: file and registry path rules (5 tests)
Run-key paths must match and similar-looking registry paths must not; executable drops into Temp, AppData or ProgramData must match and an ordinary document must not.

### T6: backslash handling (1 test)
Confirms how this Splunk instance treats backslashes in search literals, so the path rules behave as written. Samples are built with an encoded backslash so the test doesn't depend on the search bar's own escaping.

## 2. OT detections: validated by replay

The OT detections look at "the last few minutes" when scheduled, so on historical data they were run by hand over the incident window. Because every search bins by 10 minutes, one replay produces the same rows the scheduler would have produced window by window (except for throttling).

| Check | Expected | Result |
| :--- | :--- | :--- |
| Write rule fires on the unapproved pair | 1 alert, .2.201 → .197 | 1 alert, 89 writes, risk 80 |
| Write rule ignores approved pairs | No alert for pairs on the allowlist | Allowlist holds only a placeholder pair; not exercised (gap, see below) |
| Density model adds risk without paging | 1 risk event, below the page threshold | 1 event, risk 60 |
| Roll-up pages on two signals | 1 page on .2.201 | 140 points, 2 detections |
| Drilldown finds the controlling session | .2.198 session listed | 151.6-min session listed |
| Model-health check | All models and the statistics lookup present | Daily search, alerts on any FAIL |

## 3. Gaps, stated

- The OT write rule has **no unit test** yet. Next step: makeresults fixtures for an approved pair (must not fire), an unapproved pair (must fire) and a read-only session (must not fire).
- The rule's false-alarm rate on normal days is untested: the normal day has no Modbus traffic.
- The density model's false-alarm rate was measured in-sample only.
