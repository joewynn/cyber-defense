# Model card — OT network density model (M1) and Modbus-write rule (B1)

## M1 — `REDACTED_MODEL_DSTIPS`, `REDACTED_MODEL_DSTPORTS`, `REDACTED_MODEL_BYTES`

| Field | Value |
|---|---|
| Purpose | Add risk to internal hosts whose 10-minute network behaviour is far outside a normal day: fan-out (distinct destination IPs or ports) or volume received from servers |
| Owner | Joseph Wynn |
| Algorithm | MLTK / AI Toolkit `DensityFunction` (default distribution selection), one model per feature, no by-clause |
| Features | `dst_ips` = dc(dest_ip); `dst_ports` = dc(dest_port); `log_bytes_out` = ln(1 + sum(bytes_out)). Stream's `bytes_out` is **server → client**, so this measures bytes *received* (written up as `bytes_from_server`) |
| Unit scored | one internal source (10/8, 172.16/12, 192.168/16, 169.254/16) per 10-minute window, `sourcetype=stream:tcp` |
| Training data | BOTSv4 window 1, 2026-03-20 08:00 – 03-21 08:00 UTC: 743 source-windows, 31 sources. Contains simulated attack activity (`advsim:atr`), so "normal" is not clean |
| Training outliers at 0.005 | dst_ips 3, dst_ports 4, log_bytes 5 (M1) |
| Threshold | 0.005, chosen on window 1 (12 flagged windows/day at 0.01, 8 at 0.005, 0 at 0.001), upper tail only (value above the window-1 mean). Same result at 0.01 on window 2, so the choice didn't change the outcome |
| Evaluation | Window 2 (incident, 4 h): 1 entity flagged (192.168.2.201 / PCWORX), true; 0 false; first signal in the 01:10 window (60.7 min before the first write on data time, ≈ 40 min operationally) |
| Normal-day cost | 4 sources / 8 windows on window 1 (in-sample, so optimistic). Deployed as **risk only** (60 points on OT segments, 30 elsewhere), never pages alone |
| Intended use | Risk input to the OT-RBA roll-up; analyst triage via drilldown D1 |
| Not for | Detecting low-volume or GUI-only attacks; exfiltration (the feature counts inbound volume); host-level attribution without Zeek/Windows correlation |
| Known failure modes | Long flows are stamped at their end (Stream), which delays the signal; large legitimate transfers (backups, updates) raise risk; one training day can't capture weekly cycles |
| Retraining | Monthly on the last 30 days, excluding confirmed-malicious sources (R1, disabled on BOTSv4). Daily model-health check (H1) |
| Fairness / privacy | Processes network metadata already in the SIEM; no new collection |

## B1 — unauthorised Modbus write (rule, not ML)

| Field | Value |
|---|---|
| Logic | Any Zeek `bro:modbus` `func=WRITE_*` where the (client, PLC) pair is not in `REDACTED_LOOKUP_ALLOWLIST` |
| Evaluation | Window 2: 1 alert (192.168.2.201 → 192.168.1.197, 89 writes, 02:10:44–02:17:11), true; 0 false |
| Normal-day cost | Untested: no Modbus data in window 1 |
| Blind spot | An attacker using an **approved** engineering workstation. Maintain the allowlist through change control and pair it with setpoint-plausibility checks (next step) |
| Deployment | Paging alert every 5 min, risk 80, throttled per (client, PLC) for 60 min |

## Not deployed

- **B2 (mean + 3σ):** the byte feature is bimodal, so the threshold (≈ 180 GB per 10 min) is unreachable; zero value on window 2.
- **M2 (TF-IDF + KMeans on command lines):** zero value on window 2; window-2 command lines were only Splunk forwarder scripts. Results are summarised in [results.md](results.md).

## Version history

- v1.0 (2026-12-11): trained on window 1, evaluated on window 2, deployed as risk-only.
