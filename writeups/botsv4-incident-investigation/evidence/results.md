# Results

The measured outputs behind the numbers in the research post. Values are copied from query exports; the exports themselves are withheld.

## 1. Detection results on the incident window

Scored against the ground truth written before any model ran. First write (impact) = 2026-04-09 02:10:44 UTC.

| Method | Entities flagged | True | False | Precision | First true alert | Lead before impact (data time) |
| :--- | ---: | ---: | ---: | ---: | :--- | ---: |
| B1 Modbus-write rule | 1 | 1 | 0 | 1.00 | 02:10:44 | 0.0 min |
| B2 mean + 3σ baseline | 0 | 0 | 0 | — | — | — |
| M1 density model (network) | 1 | 1 | 0 | 1.00 | 01:10:00 window | 60.7 min |
| M2 command-line clustering | 0 | 0 | 0 | — | — | — |

- Both detections found 192.168.2.201 (PCWORX). Neither found 192.168.2.198, the controlling host.
- The exported recall for actors reads 0.33 because the ground truth lists 192.168.2.201 and PCWORX as separate rows. Counting them as one host, 1 of 2 actors was found.
- Operational lead for M1 is about 40 minutes: Stream stamps the flow when it ends, and the search runs every 10 minutes on a 10-minute lag.

## 2. Ground truth (summary)

| Role | Entities |
| :--- | :--- |
| Attacker | 192.168.2.198 |
| Compromised | 192.168.2.201 / PCWORX |
| Target | 8 hosts in 11 rows (some listed by both address and name), including PLCs 192.168.1.30 and 192.168.1.197 |
| Unknown (excluded from both true and false counts) | 192.168.2.222, 192.168.2.223 |

## 3. Why the 3σ baseline was blind

Thresholds learned on the normal day (mean + 3 × standard deviation) against the highest values seen in the incident window:

| Feature (per host, per 10 min) | Normal-day mean | Threshold | Incident-window maximum |
| :--- | ---: | ---: | ---: |
| Distinct destination IPs | 16.7 | 113.2 | 5 |
| Distinct destination ports | 2.4 | 7.97 | 7 |
| ln(1 + bytes from server) | 10.0 | 25.9 (≈ 1.8 × 10¹¹ bytes) | 20.4 (≈ 7 × 10⁸ bytes) |

The byte feature has two peaks: many idle windows near zero and a cluster of busy ones. The standard deviation spans both, which pushes the threshold beyond anything real.

## 4. Threshold choice for the density model (normal day only)

| Threshold | Flagged source-windows in 24 h (of 743, from 31 hosts) |
| ---: | ---: |
| 0.01 | 12 |
| **0.005 (chosen)** | **8** |
| 0.001 | 0 |

Applied to the incident window, 0.01 and 0.005 gave the same single alert.

## 5. Command-line model threshold

TF-IDF (character 3–4-grams) + KMeans (k = 1) on 520 distinct normal-day command lines. Distance to the cluster centre: p95 1.089, **p99 1.142 (frozen as the threshold)**, maximum 1.178. The highest incident-window distance was 1.107, below the threshold.

## 6. Data check: which way Stream's byte counter points

The same two flows from 192.168.2.201 to 192.168.1.101, as Zeek and Stream record them:

| Flow | Zeek start | Duration | Zeek bytes server → client | Stream timestamp | Stream `bytes_out` |
| :--- | :--- | ---: | ---: | :--- | ---: |
| Remote-HMI client download (port 80) | 00:58:12.0 | 24.7 s | 319,695 | 00:58:36.7 | 334,767 |
| Remote-HMI session (port 11102) | 00:59:00.5 | 689.3 s | 671,763,411 | 01:10:29.8 | 697,905,147 |

`bytes_out` matches Zeek's server-to-client bytes within 5 %, and Zeek start + duration equals the Stream timestamp: Stream counts bytes *received* and stamps flows at their *end*.

## 7. The impact

Modbus conversations from 192.168.2.201:

| PLC | Function | Count | First | Last |
| :--- | :--- | ---: | :--- | :--- |
| 192.168.1.30 | READ_COILS | 1,315 | 01:11:45 | 02:17:25 |
| 192.168.1.197 | READ_COILS | 4 | 02:09:08 | 02:12:14 |
| 192.168.1.197 | WRITE_MULTIPLE_COILS | 40 | 02:10:44 | 02:12:52 |
| 192.168.1.197 | READ_HOLDING_REGISTERS | 2 | 02:14:07 | 02:14:45 |
| 192.168.1.197 | WRITE_MULTIPLE_REGISTERS | 49 | 02:14:32 | 02:17:11 |

Register changes on 192.168.1.197: 100 events, **100 distinct registers (1–100)**, all 0 → 100.

## 8. Operational replay

**Risk roll-up output:**

| Host | Total risk | Detections | First risk | Last risk | Minutes between |
| :--- | ---: | ---: | :--- | :--- | ---: |
| 192.168.2.201 | 140 | 2 (OT-M1, OT-B1) | 01:10:00 | 02:10:44 | 60.7 |

**Analyst drilldown, "who is controlling this host?"** (remote sessions ≥ 1 min into 192.168.2.201):

| Start | End | Minutes | From | Port | Bytes to client |
| :--- | :--- | ---: | :--- | ---: | ---: |
| 23:22:48 | 23:24:18 | 1.5 | 192.168.2.223 | 3389 | 1,458 |
| 23:22:51 | 23:24:35 | 1.7 | 192.168.2.223 | 3389 | 449,977 |
| 23:46:13 | 02:17:52 | 151.6 | 192.168.2.198 | 3389 | 773,967 |
| 23:46:14 | 02:17:52 | 151.6 | 192.168.2.198 | 3389 | 82,350,317 |

## 9. False-alarm cost on the normal day

| Method | Flags in 24 h | Note |
| :--- | :--- | :--- |
| M1 density model | 4 hosts / 8 windows | In-sample (training day), so optimistic. Deployed as risk only |
| M2 command lines | 5 hosts | About 1 % by construction. Includes `wevtutil cl security` on one host: a possible separate incident, out of scope |
| B1 write rule | untested | No Modbus traffic on the normal day |
