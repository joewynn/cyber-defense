# Hypothesis matrix (Analysis of Competing Hypotheses)

The prediction columns and verdict rules were filled in BEFORE the queries ran; "Observed" and the C / I / N marks were added after each round.
C = consistent, I = inconsistent, N = not applicable / no information. Judge by the I's: the hypothesis
with the fewest serious inconsistencies survives. Evidence that is C for every hypothesis has no diagnostic value.

## Fact base (observed only; IDs refer to investigation-path.md)
- F1 (OT3) One Modbus session (uid CdGpLS1occ8MfT3Heb) from 192.168.2.201:49957 to 192.168.1.197:502.
- F2 (OT3) 100 register-change events in that session, all old 0 → new 100, logged at 2026-04-09 02:14:45 UTC.
- F3 (OT1) 192.168.2.201 is the only Modbus client seen; it also polled 192.168.1.30 (mostly READ_COILS) from 01:11:45.
- F4 (D1, D2) Modbus data exists only 01:11–02:17 on 9 April: no earlier history of this client.

## Hypotheses
- H1  Unauthorised command: an actor reached 192.168.2.201 from another segment and used it to write to .197.
- R1  Legitimate engineering change from an engineering workstation / HMI.
- R2  Planned test or commissioning activity (within the scenario), no attacker.
- R3  Automation or configuration fault (e.g. a mis-set HMI/historian job) writing on its own.
- R4  Logging artefact (Zeek misparse / tracking script), no real write.

## Sub-claims of H1 (each one testable)
- H1a Causation: writes from .2.201 caused the change (not a logging artefact).
- H1b Novelty: writing to .197 is not routine behaviour for .2.201.
- H1c Access: someone reached .2.201 from another segment within 60 minutes before the first write.
- H1d Tooling: the write came from a script/tool, not the plant's engineering software.
- H1e Authorisation: not observable in logs. Concluded only by inference from H1b–H1d plus the absence of any sign of a planned change. State this limit in the write-up.

## Matrix
| # | Evidence (query) | Prediction H1 | R1 | R2 | R3 | R4 | Observed | H1 | R1 | R2 | R3 | R4 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| E1 | WRITE_* messages in the session just before 02:14:45 (V2, O1) | yes | yes | yes | yes | **no** | | | | | | |
| E2 | Shape of writes: one burst, all registers one value (V1, O2) | burst, uniform | few registers, process-sensible values | burst possible | periodic, repeating | — | | | | | | |
| E3 | Read phase before writes: systematic sweep of addresses (O1, O2) | sweep then write | routine polling | test script may sweep | routine polling | — | | | | | | |
| E4 | New inbound remote session to .2.201 ≤ 60 min before first write (O6, O7) | **yes**, from unusual source | local user or usual engineer host | possible, from test host | **no** | — | | | | | | |
| E5 | Process on .2.201 that opened port 502 (O5 Sysmon 3, 07 I4) | script / python / unknown tool | engineering software | test tool | engineering software / service | — | | | | | | |
| E6 | Timing: 02:14 at night, outside any documented window (O1) | consistent | needs a change window | needs a test window | any time | — | | | | | | |
| E7 | Security-tool alerts aligned with E4/E5 (O8–O10) | likely | unlikely | possible | unlikely | — | | | | | | |
| E8 | After-effects: reads continue / firewall pattern changes (O2, O12) | checking results | normal | test teardown | repeats | — | | | | | | |

## Observations after round 3 (2026-12-10)
| # | Observed | H1 | R1 | R2 | R3 | R4 |
|---|---|---|---|---|---|---|
| E1 | 40 WRITE_MULTIPLE_COILS (02:10:44–02:12:52) and 49 WRITE_MULTIPLE_REGISTERS (02:14:32–02:17:11) in the session (R3-1) | C | C | C | C | **I** → R4 rejected |
| E2 | One 8-minute session; registers 1–100 all set to the same value 100 (R3-1, R3-2) | C | I (values make no process sense) | C | I (single burst, not periodic) | — |
| E3 | On .197: read → write coils → read registers → write → read again (verify). On .30: continuous coil reads 66 min, starting 01:11:45 (R3-1, R3-4) | C | C | C | C | — |
| E4 | Inbound RDP to .2.201 came from .2.198 / .2.223 / .2.222, all inside 192.168.2.0/24, last at 23:46, i.e. 2 h 25 min before the first write (R3-6) → **criterion as pre-registered is NOT met** | N (pending next hop) | N | N | I (interactive access exists) | — |
| E5 | not yet run (O5 / Sysmon on .2.201) | N | N | N | N | — |
| E6 | Writes at 02:09–02:17; no change window known | C | N | N | C | — |
| E7 | Dragos alerted on scans, ARP spoofing (sev 3), executable download, RDP pivot via .2.201; silent on the Modbus writes (R3-13, R3-14) | C | I (spoofing + exe download don't fit routine work) | I (same) | I | — |
| E8 | mGuard TCP drops unchanged after 02:14 (ICMP not yet checked, DQ1) | N | N | N | N | — |

Status: R4 rejected. R3 strongly disfavoured (E2, E4, E7). H1 vs R1/R2: H1 favoured by E2, E7, but **H1 cannot be accepted yet**: E4 (as pre-registered) and E5 are open.
Deviation note: the "≤ 60 min" and "outside 192.168.2.0/24" thresholds were guesses. Do NOT change them silently. Either find a hop that meets them (round 4, P2), or record a dated deviation with the reason and report both results.

## Observations after round 4 (2026-12-10)
| # | Observed | H1 | R1 | R2 | R3 | R4 |
|---|---|---|---|---|---|---|
| E4 | Interactive RDP from 192.168.2.198 into PCWORX, open from 23:46 until 41 s after the last write (R4-2). No upstream hop visible (R4-10). Source is inside 192.168.2.0/24 and the session started 2 h 25 min before the first write → **letter of the rule: not met; intent (interactive control from another host at the time of the writes): met** | C (intent) | N | N | **I** | — |
| E5 | Sending process not observable (Sysmon network logging ends 01:55:53, R4-17). Host is an engineering workstation (PC Worx) | N | C (host role fits R1) | N | N | — |
| E7 | Dragos logged the new .2.201 ↔ .197 Modbus pairing at severity 0 only (R4-13) | C | C | C | C | — |
| E8 | No change in firewall drops after the writes (R4-16) | N | N | N | N | — |
| E9 (new) | Recon before impact: FTP probing of .1.30, browsing PLC variable list /vars/all.htm on .1.15, failed RDP attempts, anonymous SMB logon to SCADA2, download of a remote-HMI client named after an IP (R3-8, R4-5–R4-9) | C | I | weak C | I | — |

### Verdict (Step 10)
- **By the pre-registered rules:** H1 cannot be formally accepted, because E4 as written (source outside 192.168.2.0/24, starting ≤ 60 min before) is not met → *undecided*.
- **Deviation D-1 (dated 2026-12-10, after seeing round 4):** E4 was written to mean "interactive access from another host controlled the write". The observed access is a continuous RDP session from 192.168.2.198 that was live during every write. The two numbers (segment, 60 min) encoded an assumption that the actor would arrive from IT, which the data didn't support. Under the amended criterion "an interactive session from a host other than the Modbus client, active at the time of the first write", E4 = met → **H1 supported**.
- Report both. Limits that stay: authorisation is not observable in logs; the dataset is simulated; the origin of 192.168.2.198 is outside sensor coverage.

## Pre-registered verdict rules (written before Step 4)
- Accept H1 if E1 = yes AND E4 = yes (inbound session from another segment ≤ 60 min before first write) AND at least one of E2 / E3 / E5 points to scripted activity, AND nothing observed supports R1–R3.
- Accept R1 if the write comes from engineering software run by a user who normally uses that host, with no unusual inbound access.
- Accept R3 if writes repeat on a schedule and no interactive access precedes them.
- Reject R4 as soon as E1 = yes.
- Otherwise: "undecided", and list which evidence is missing.
