# Investigation path

How the investigation moved from one question to the next. Each round lists the question, the observations that answered it (IDs match the hypothesis matrix and timeline), and the decision it led to. Everything under "Observed" comes from a query result; inferences are labelled.

All times UTC on 8–9 April 2026 (dataset time).

---

## Round 1: Can the data be trusted, and which part of it holds an incident?

**Why first:** profiling before hunting avoids building conclusions on fields that are empty, mislabelled or misread.

**Observed:**

- D1: two data windows: a 24-hour "normal" day (20–21 March, 2,066,620 events) and a 4-hour incident window (8–9 April, 591,459 events).
- D2: OT sensors (Zeek, Modbus, Dragos, mGuard, Suricata) exist only in the incident window; cloud and EDR sources only on the normal day.
- D5: the XML-rendered Security log (14,454 events) has no extracted fields.
- D6: the sourcetype named `xmlwineventlog` actually holds PowerShell logs, not Security events.
- D13: the ML toolkit works in this app context (a planted outlier is flagged).

**Decisions:** use the classic Security log only; check `source` before trusting a sourcetype name; treat link-local 169.254.0.0/16 as internal; make the OT incident the case, with the normal day for training and the incident window for testing (decision log 3–5).

---

## Round 2: What happened on the OT network?

**Observed:**

- OT1–OT2: one Modbus client, 192.168.2.201, talking to two PLCs. Function codes: 1,319 coil reads, 49 register writes, 40 coil writes.
- OT3: 100 register-change events on PLC 192.168.1.197, all in one session, all 0 → 100.
- OT4: the OT monitor raised 1,423 alerts in the window, almost all at severity 0.

**Correction:** OT3 first said "100 registers". That over-read a summary that caps distinct counts at 15. It was rewritten as "100 change events" until a direct count proved it (R4-15).

**Decision:** treat 192.168.2.201 as the probable foothold and the writes to .197 as the impact, **as a hypothesis**, and write the hypothesis matrix and its verdict rules before going further.

---

## Round 3: Was the write real, and who reached the writing host?

**Observed:**

- R3-1: the session to .197 runs read coils → write coils ×40 → read registers → write registers ×49 → read again. A verify-after-write pattern.
- R3-3: the change log is written when a *read* returns new values; the writes themselves began at 02:10:44.
- R3-4: nothing spoke Modbus before 01:11:45, although Zeek ran from 23:15.
- R3-6: remote desktop *into* .2.201 came from three hosts, all inside 192.168.2.0/24; the last began 2 h 25 min before the first write.
- R3-13, R3-14: the OT monitor flagged ARP spoofing, an executable download and an RDP pivot, but **nothing about the writes**.
- R3-15: Zeek reported up to 56 % capture loss.

**Decisions:**

- R4 (logging artefact) rejected: the write commands exist.
- The pre-written access test (source outside the segment, ≤ 60 min before) is **not met as written**. The test was not changed silently; the next round looks for a hop that meets it, and otherwise records a dated deviation.
- Missing Zeek records count as weak evidence from now on.

---

## Round 4: Who was controlling 192.168.2.201, and how did they prepare?

**Observed:**

- R4-1: 192.168.2.201 is **PCWORX**, an engineering workstation.
- R4-2: a remote desktop session from **192.168.2.198** ran 23:46:13 → 02:17:52 (151.6 min), closing 41 s after the last write.
- R4-7, R4-8: PCWORX downloaded a remote-HMI client from the HMI web server at 00:58:12 and ran it; a ~670 MB session followed.
- R4-9: PCWORX browsed a PLC's web interface, including its variable list.
- R4-10: no inbound connection to 192.168.2.198 is visible anywhere.
- R4-13: **correction of R3-14.** The monitor *did* log the new .2.201 ↔ .197 connection, at severity 0. An earlier query had excluded the "Configuration" alert category and hidden it.
- R4-17: endpoint network logging stops at 01:55:53, so the process that sent the writes can't be seen.

**Decisions:**

- Deviation D-1 recorded (see hypothesis matrix): the access test's intent ("another host controlled the write") is met; its two numeric thresholds encoded an assumption the data didn't support. Both readings are reported.
- 192.168.2.198's origin is logged as a **coverage gap**, not a conclusion.

---

## Round 5: Could anything have warned earlier? (detection engineering)

**Ground truth first:** the list of malicious entities and their first-malicious times was written from rounds 3–4 **before** any model was scored.

**Observed:**

- C-2, C-13: a mean + 3σ baseline on the normal day puts the byte threshold near 1.8 × 10¹¹ bytes per 10 minutes, unreachable because the feature has two peaks. Nothing fired.
- C-5: on the normal day, the density model flags 12 windows at threshold 0.01, 8 at 0.005, 0 at 0.001.
- C-6: on the incident window, the density model flags one host, 192.168.2.201, in the 01:10 window: the remote-HMI session.
- C-9, C-18: command-line clustering flags nothing; the incident-window command lines are the SIEM agent's own scripts.
- C-11: the Modbus-write rule fires at the first write, 02:10:44.
- C-14, C-15: Stream's `bytes_out` counts bytes **from the server**, and Stream stamps flows **when they end**. The first finding changes what the feature means; the second turns 60.7 minutes of lead on the data into about 40 minutes operationally.

**Decisions:** deploy the rule as a page, the density model as risk only, and a per-host roll-up; document the two approaches that failed instead of dropping them (decision log D-OPS-1 to 4).

---

## Round 6: Does it work as a SOC would run it?

**Observed (replay of the incident window through the scheduled searches):**

- OPS-1: the write rule fires once: 89 writes, .2.201 → .197, risk 80.
- OPS-2: the density model adds one risk event on .2.201 (01:10 window, risk 60), below the page threshold on its own.
- OPS-3: the roll-up pages on .2.201: 140 points, 2 detections, 60.7 minutes apart.
- OPS-4: the analyst drilldown "who is controlling this host?" lists the 151.6-minute session from .2.198 in one query.

**Conclusion:** one page, two corroborating signals, no false alerts in the incident window. The origin host was found by the analyst query, not by any detection.

---

## Data-quality notes kept throughout

| ID | Issue | Handling |
| :--- | :--- | :--- |
| DQ1 | Grouping by port silently dropped every ICMP firewall row (null port) | Fixed with an explicit fill before grouping |
| DQ2 | Message bodies keep original 2019 timestamps; event time was shifted to 2026 | Trust event time only |
| DQ3 | Zeek connection times are session starts | Durations taken from the session records |
| DQ4 | Endpoint process logging covers only 5–7 programs per host | Absence of host evidence treated as weak |
| DQ5 | OT monitor and Zeek times differ by minutes for the same activity | Zeek and Windows time used for the timeline |
| DQ6 | Zeek and Stream disagree on volume for the same flow | Features never mix sensors |
