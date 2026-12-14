# Cold Room, Warm Night: Catching a PLC Setpoint Attack Before the First Write

*Joseph Wynn · December 2026 · Threat research and detection engineering · about 12 minutes to read*

> **About this analysis.** This research uses Splunk's BOTSv4 dataset, a simulated brewery and plant network. The network, hosts, Modbus traffic and timeline are real dataset content. The cold-storage framing in the background section is fiction and is labelled as such. Indicators below are dataset values, not live infrastructure. Most queries, the index name and the model objects are withheld; the reasoning, the decisions and the measured results are all here, and the supporting artifacts are in the [evidence notebook](evidence/README.md).

---

## Key takeaways

- An engineering workstation sent **89 Modbus write commands** overnight and changed **100 PLC registers from 0 to 100** in one session. The writes were driven through a **151-minute remote desktop session** from another internal host that stayed open until 41 seconds after the last write.
- A **density-based anomaly model**, trained on a separate normal day, flagged the controlling session about **40 minutes before the first write**. A conventional mean + 3σ baseline on the same features saw nothing, because the traffic it measures has two peaks, not one.
- A simple rule for unapproved Modbus writes caught the attack **at impact**. Combined in a risk roll-up, the early model signal and the rule produced **one page, two corroborating signals and no false alerts** when the incident window was replayed. Known issues with running the same design on a live schedule, and the planned fixes, are listed near the end.
- The dataset's OT network monitor recorded the new connection to the PLC only as informational, and the network IDS alerted on other hosts. **Nothing as deployed would have woken anyone.**

---

## Executive summary

Between October and November 2026, attackers changed the settings of internet-reachable refrigeration controllers at hundreds of supermarkets in France and then across Europe, spoiling stock without causing any visible outage. The technique behind those incidents is old and simple: send a controller a parameter change it has no reason to refuse.

This analysis follows the same technique class through a full simulated intrusion. Working only in Splunk, I traced an overnight burst of PLC writes back through the host that sent them to the session that was controlling it, and tested that explanation against four alternatives using verdict rules written before the evidence was examined. I then measured four detection approaches against a ground truth recorded before any model was scored.

The result is a detection design in which machine learning **adds risk early and never pages on its own**, and a rule **confirms at impact**. On this incident, that combination would have warned the SOC well before the setpoints changed and paged once the writes began. Its blind spots are stated below, including the one that matters most: an attacker operating from an *approved* engineering workstation.

---

## Background: why setpoint tampering matters now

*Fictional framing.* In this write-up, the PLC's holding registers are treated as cold-room setpoints and alarm limits for a regional cold-storage hall. BOTSv4 does not say what the PLC controls; the framing exists to give the data a business consequence.

*Real context.* On the night of 11–12 October 2026, refrigeration controllers at French supermarket chains were remotely switched into defrost or heated, and stock was discarded. France's CERT-FR named Danfoss, Copeland and Dixell controller families. A second wave in early November reached stores in several other European countries, and on 5 November US agencies issued joint guidance on hardening refrigeration and cold-chain systems.

BOTSv4 predates these incidents and has no connection to them. What they share is the technique: **unauthorised parameter changes on a reachable controller** (ATT&CK for ICS T0836 *Modify Parameter* and T0855 *Unauthorized Command Message*). The question this research asks is practical: *where in the attack could a defender have seen it coming?*

---

## Details

### 1. Was the change real?

The first question was whether the register change was an actual write or a logging artefact. A change log alone doesn't prove a write: Zeek records a register change when a *read* returns new values.

The Modbus conversation log settled it. In one session, the workstation at 192.168.2.201:

1. read the PLC's coils (Modbus function code 01, Read Coils),
2. wrote them 40 times (FC 15, Write Multiple Coils; 02:10:44–02:12:52),
3. read the holding registers (FC 03, Read Holding Registers),
4. wrote them 49 times (FC 16, Write Multiple Registers; 02:14:32–02:17:11),
5. read them back (FC 03).

The read-back at 02:14:45 showed registers 1–100 all changed from 0 to 100. A separate count confirmed 100 *distinct* registers. Each FC 16 command can set a block of consecutive registers, so 49 commands can change 100 registers; the change log records the net result, not which command set which register. An early summary had over-read this figure from a capped field count; it was corrected and logged as such.

The read-write-verify pattern is what a person or tool does when checking that a change took effect. It doesn't look like an automation fault.

### 2. Who was driving the writing host?

192.168.2.201 was the only Modbus client in the window, and Windows telemetry identified it as **PCWORX**, an engineering workstation. The plant's host names match vendor engineering software: PCWORX matches Phoenix Contact's PC Worx PLC programming environment, consistent with the Phoenix Contact mGuard firewall whose logs are in the same dataset, while other hosts are named UNITYPRO and VIJEO (Schneider Electric's Modicon programming software, now EcoStruxure Control Expert, and its Vijeo Designer HMI software) and SIEMENS_TIA_PORTAL_EWS (Siemens TIA Portal). That points to a multi-vendor plant with dedicated engineering workstations; it is an inference from host names, not something the logs establish. Engineering workstations write to PLCs legitimately, so the identity of the sender explained nothing on its own. The better question was **whether someone else was controlling it**.

Remote sessions *into* PCWORX answered that. A remote desktop session from **192.168.2.198** opened at 23:46:13 and stayed open for 151.6 minutes, closing at 02:17:52: **41 seconds after the last write** and 27 seconds after the last read.

The next pivot, where 192.168.2.198 itself came from, ended in a gap. No inbound connection to it appears anywhere in the sensor data. I report that as a coverage gap, not as a finding.

```mermaid
flowchart TD
    A["100 PLC registers changed 0 → 100"] --> B{"Real write or logging artefact?"}
    B -->|"89 WRITE commands in one session"| C["Real write: artefact ruled out"]
    C --> D{"Who sent it?"}
    D -->|"Only Modbus client in the window"| E["PCWORX, an engineering workstation"]
    E --> F{"Was someone else driving PCWORX?"}
    F -->|"Remote sessions into the host"| G["151.6-min RDP session from .2.198,<br/>live through every write"]
    G --> H{"Where did .2.198 come from?"}
    H -->|"No inbound traffic visible"| X1["Dead end: outside sensor coverage"]
    E --> I{"What happened before the writes?"}
    I --> J["Recon: FTP probing, PLC variable list,<br/>remote-HMI client download"]
    C --> K{"Could anything have warned earlier?"}
    K -->|"mean + 3σ baseline"| X2["Dead end: blind on bimodal traffic"]
    K -->|"Command-line clustering"| X3["Dead end: attack ran through GUIs"]
    K -->|"Density model on network behaviour"| L["Flag on PCWORX about 40 min before impact"]
    L --> M["Risk roll-up with the write rule:<br/>one page, two signals"]
    classDef dead fill:#f6e3e3,stroke:#b33,color:#222
    class X1,X2,X3 dead
```

### 3. How the attacker prepared

The two and a half hours before the writes show deliberate preparation from PCWORX:

| Time (UTC) | Activity | Technique |
| :--- | :--- | :--- |
| 23:46 | Remote desktop session from 192.168.2.198 opens | T1021.001 / ICS T0886 |
| 00:00–01:08 | Repeated FTP logins to another PLC (192.168.1.30), listing only, no transfer | ICS T0888 Remote System Information Discovery |
| 00:52 | Remote desktop logon as Administrator to a second workstation | T1078 Valid Accounts |
| 00:57 | Anonymous logon and share access on a SCADA server | T1135 Network Share Discovery |
| 00:58 | Downloads a remote-HMI client from the HMI web server and runs it (a ~670 MB session follows) | T1105 / ICS T0867 |
| 01:11 | Browses a PLC's web interface, including its variable list | ICS T0861 Point & Tag Identification |
| 01:11–02:17 | Polls PLC 192.168.1.30 continuously | ICS T0801 Monitor Process State |
| 02:10–02:17 | Writes to PLC 192.168.1.197 | ICS T0855, T0836 |

Each step on its own has an innocent reading: engineers browse HMIs, use FTP and open remote sessions. **The sequence**, overnight, through one remotely controlled host, ending in uniform writes to every register, has no comparable innocent reading.

### 4. Testing the explanation against its rivals

Before collecting evidence, I wrote down one main hypothesis and four rivals, and the rules that would decide between them:

- **H1:** the write was an unauthorised command from a host that someone else controlled at the time.
- **R1:** a legitimate engineering change.
- **R2:** a planned test or commissioning activity.
- **R3:** an automation or configuration fault.
- **R4:** a logging artefact.

| Explanation | Deciding evidence | Verdict |
| :--- | :--- | :--- |
| R4 logging artefact | 89 real write commands in the session | **Rejected** |
| R3 automation fault | One burst, not periodic; an interactive session was live during the writes | **Rejected** |
| R1 legitimate change | Setting every register to the same value makes no process sense; recon and an anonymous share logon precede it | **Disfavoured** |
| R2 planned test | No test window is visible; the same recon evidence argues against it | **Disfavoured** (can't be excluded from logs) |
| H1 unauthorised command | All of the above, plus the remote session | **Supported**, with one recorded deviation |

**The deviation.** My pre-written rule required the controlling session to come from *outside* 192.168.2.0/24 and to start *within 60 minutes* of the first write. The real session came from inside that range and started 2 hours 25 minutes earlier. By the letter of the rule, H1 was undecided.

The rule's intent was "another host controlled the write". That intent was met: the session was live through every write. The two thresholds had encoded my assumption that the attacker would arrive from the IT network, and the data didn't support that assumption. I recorded the amendment with its date and reason, and I report both readings. Changing the rule silently would have made the verdict look cleaner and the method weaker.

What no log can show is **authorisation**. That conclusion remains an inference from the pattern, the timing and the absence of any sign of planned work.

### 5. Traps in the data

Several quirks in the data would have produced wrong conclusions if taken at face value:

- **A byte counter that points the other way.** Splunk Stream's `bytes_out` counts bytes sent *from the server*, which I confirmed by matching the same flows in Zeek to within 5%. A feature built on it measures what a host *receives*, so a spike means a large download into a host, not exfiltration. I renamed the feature to say so.
- **Flows stamped when they end.** Stream records a flow at its close. The 11-minute remote-HMI session therefore appears 11 minutes late, which matters when you claim a lead time.
- **Sensors that disagree.** Zeek and Stream reported different volumes for the same flow, so no feature mixes sensors.
- **Heavy capture loss.** Zeek reported losing up to 56% of packets at times. Missing Zeek records are therefore weak evidence of absence.
- **A time-shifted dataset.** Message bodies keep their original 2019 timestamps while event time was moved to 2026. Only event time was used.
- **My own filter error.** An early query excluded the monitor's "Configuration" alert category, which hid the alert it *did* raise. I found and corrected this before drawing conclusions about what the monitor saw.

### 6. Detection research: what failed, what worked, and why

The ground truth (which hosts were malicious, and from when) was written down **before** any model was scored. Models were trained on a separate normal day (24 hours, about 2.1 million events) and applied unchanged to the incident window (4 hours, about 590,000 events). The training day itself contains simulated attack activity, so it isn't perfectly clean. That makes detection harder, which is the conservative direction.

| Approach | Result on the incident | Why |
| :--- | :--- | :--- |
| **Rule:** Modbus write from an unapproved client–PLC pair | Caught the first write at 02:10:44 | Precise and needs no history, but only fires once the PLC is already being changed |
| **Baseline:** mean + 3σ on per-host network behaviour | **Nothing** | The traffic volume has two peaks (many idle windows, some busy ones). The 3σ threshold landed near 180 GB per 10 minutes, far above anything real |
| **ML:** density model on per-host network behaviour | Flagged PCWORX on the remote-HMI session, about **40 minutes before** the first write | It learns the actual shape of normal traffic, including skew and multiple peaks, so the far tail means something |
| **ML:** clustering of process command lines | **Nothing** | The attack ran through remote desktops and GUIs; the endpoint logs recorded only the SIEM agent's own scripts |

Two of the four approaches failed, and I kept them in the write-up because both failures are informative. The 3σ failure shows why distribution-aware models earn their place on network data. The command-line failure shows that **ML can only find what the telemetry records**.

**The design that came out of it:**

- The density model **adds risk** to a host (more for OT segments) and never pages alone. On its own training day it flagged 4 hosts in 8 windows, too many to page on.
- The write rule **adds more risk and pages**.
- A **risk roll-up** pages when one host crosses a risk threshold or collects two different detections within 24 hours.

On the incident, the roll-up gave **one page on PCWORX with 140 risk points from two detections, 60.7 minutes apart** (80 from the write rule plus 60 from the density model, against a 100-point threshold), and no false alerts. These results come from replaying the incident window through each search once. On its live 5-minute schedule the write rule would have scored twice, because the writes span two search windows; see *Known issues and planned refinements*. On the data, the model's flag sits 60.7 minutes before the first write. Allowing for flow-end stamping and the search schedule, about **40 minutes** of that is usable warning.

The design ships with daily model-health checks and a monthly retrain that excludes confirmed-malicious hosts. The triage rules used during the investigation are covered by 28 in-Splunk unit tests, including must-not-fire cases. The OT detections were validated by replaying the incident window; a unit test for the write rule is the next step.

### 7. Where these detections are blind

- **An approved engineering host defeats the rule.** If PCWORX had been on the approved-writer list, the rule would have stayed silent. Change control over that list matters as much as the rule.
- **A quiet attacker stays under the model.** It sees volume and fan-out. An operator who avoids large transfers and broad scanning won't stand out.
- **The origin was invisible to every method.** 192.168.2.198 produced only remote desktop traffic and no host telemetry. An analyst query found it; no detection did.
- **Long sessions surface late.** Because flows are stamped at the end, a session still open at impact time would be flagged too late to help.
- **One baseline for every host.** The density model was fitted across all hosts together, because one training day gives too few windows per host. In a real plant, busy servers and scanners stretch what counts as normal, which can hide a quiet engineering workstation or flag the scanner every window.

---

## Assessment

| Conclusion | Confidence | Basis |
| :--- | :--- | :--- |
| The register change was the result of real Modbus write commands from PCWORX (192.168.2.201) | **High** | Write commands, read-back verification and the register-change log agree within one session |
| PCWORX was being controlled through a remote desktop session from 192.168.2.198 during the writes | **High** | Session timing brackets every write and closes 41 s after the last one |
| The activity was an intrusion, not engineering or test work | **Medium** | Recon sequence, overnight timing and uniform values all argue against legitimate work; authorisation itself isn't observable |
| 192.168.2.198 was the attacker's foothold rather than another controlled hop | **Low** | No upstream connection is visible; this is a coverage gap |
| An ML-plus-rule design would have warned about 40 minutes before impact | **Medium** | Measured on one incident with one training day; it demonstrates the approach, not a detection rate |

---

## Recommendations

**For OT and plant owners**:

- Keep an **approved-writer list** for each PLC under change control. An unapproved write should page, and adding a pair should require a change record.
- **Check written values against engineering limits.** A setpoint outside its physical range should alarm on its own, whoever sent it. This is the control the 2026 refrigeration incidents most clearly call for.
- **Monitor the conduits into the control network.** Remote desktop sessions into engineering workstations, especially long overnight ones, deserve the same scrutiny as external logins.
- **Re-check the severity of "new communication" alerts.** A first-ever connection from an engineering host to a PLC, followed by writes, shouldn't stay informational.

**For detection engineers and hunters**:

- **Profile the distribution before choosing a threshold.** If a feature has more than one peak, a σ-based rule is blind by construction.
- **Use ML for early, soft signals and rules for hard confirmation.** Join them per host in a risk roll-up instead of paging on either alone.
- **Verify what a field measures** (its direction, its timestamp) against a second sensor before building a feature on it.
- **When an engineering host writes to a PLC, ask who is controlling that host,** not just who it is.

---

## Detection opportunities

Described as behaviour; the implementing logic is withheld.

| Opportunity | Signal | Role | Confidence it generalises |
| :--- | :--- | :--- | :--- |
| Unapproved PLC write | Modbus write from a client–PLC pair not on the approved list | Page | High, if the list is maintained |
| Engineering host receives an unusual volume | Per-host inbound volume or fan-out in the far tail of its learned normal | Risk only | Medium: needs a few weeks of history per site |
| Remote control of an engineering workstation | Long interactive session into an engineering host during OT activity | Hunting pivot or risk | Medium |
| Pre-impact discovery against PLCs | FTP listing, PLC variable-list browsing or new Modbus polling from a host that doesn't usually do it | Risk | Medium |
| Setpoint plausibility | Written value outside its engineering range | Page | High, given engineering limits (not available in this dataset) |

---

## Indicators (dataset values)

These are BOTSv4 values, shared so the analysis can be followed. They are not live threat infrastructure.

| Type | Value | Context |
| :--- | :--- | :--- |
| IP | 192.168.2.198 | Source of the controlling remote desktop session |
| IP / host | 192.168.2.201 / PCWORX | Engineering workstation that sent the writes |
| IP | 192.168.1.197 | PLC whose registers were changed |
| File | `RemoteHMI_IP=[192.168.1.101_11102].exe` | Remote-HMI client downloaded at 00:58:12 |
| MD5 | `d7b2477589e93d1e65a573d5f2a220ea` | Same file |
| SHA-1 | `f92301733d16c84c9e7c8cd0d0307c243c53d018` | Same file |

---

## Known issues and planned refinements

A review of the operational design found issues that the single replay did not exercise. They are listed here as planned work. **None of these changes has been tested yet**, because the lab environment is no longer available; the searches in the evidence notebook are as they were run.

| Issue | Effect | Planned refinement |
| :--- | :--- | :--- |
| Throttling suppresses the write rule's page, not its risk entry | On a live schedule, writes spanning two 5-minute windows add 80 points twice, so the roll-up could page on the rule alone | Take the highest score per detection and host before summing, so the roll-up counts distinct detections rather than repeats |
| The write rule and the density model can append to the same lookup in the same minute | Concurrent writes to a flat-file lookup can drop rows | Offset the density model's schedule by two minutes; in production, write risk to Enterprise Security's risk index instead of a lookup |
| Working fields reach the risk store | The store can collect columns it doesn't need | Keep only time, entity, score, detection and description before writing |
| One density baseline for all hosts | Noisy hosts can mask quiet engineering workstations | Fit per zone or asset class once several weeks of history exist |
| The monthly refit excludes malicious hosts by hard-coded address | Not reusable beyond this incident | Read the exclusions from a lookup of confirmed-malicious hosts |
| The write rule has no unit test | A change to its logic could go unnoticed | Add fixtures for an approved pair (must not fire), an unapproved pair (must fire) and a read-only session (must not fire) |
| Search run times were not measured | Production cost of the scheduled searches is unknown | Measure run time and search-head load for each search before scheduling |
| Investigation steps are run by hand | Slower triage | A SOAR playbook that attaches the look-up steps (scope, register changes, remote sessions, 24-hour risk) to each page, with containment kept as a decision made with the plant |

## Methodology and limitations

- **One incident, short windows.** The precision and recall figures describe this case, not a rate.
- **Simulated, time-shifted data,** which doesn't appear to be publicly downloadable. The method is reproducible; the data may not be.
- **One training day,** which itself contains simulated attack activity, so false-alarm rates are in-sample estimates.
- **No Modbus history on the normal day,** so the rule's false-alarm rate is untested.
- **Evidence gaps:** the process that sent the writes isn't visible (endpoint network logging ends before the writes), and the origin of 192.168.2.198 lies outside sensor coverage.
- **Analytic method:** Analysis of Competing Hypotheses with pre-registered verdict rules, a dated deviation record, and a findings log that separates observations from inferences.

The full SPL library, saved searches and query exports are withheld from this public edition. The [evidence notebook](evidence/README.md) contains the hypothesis matrix, investigation path, decision log, timeline, excerpted detection logic, the unit-test suite, test cases, results, model card and screenshots, with withheld names marked `REDACTED_…`.

---

## References

- BleepingComputer, [Cyberattack shuts down refrigerators at French supermarkets](https://www.bleepingcomputer.com/news/security/cyberattack-shuts-down-refrigerators-at-french-supermarkets/) (12 Oct 2026)
- BleepingComputer, [Hackers disrupt refrigeration systems at European supermarkets](https://www.bleepingcomputer.com/news/security/hackers-disrupt-refrigeration-systems-at-european-supermarkets/) (2 Nov 2026)
- BleepingComputer, [FBI, CISA warn of cyberattacks targeting refrigeration systems](https://bleepingcomputer.com/news/security/fbi-cisa-warn-of-cyberattacks-targeting-refrigeration-systems)
- SecurityWeek, [Supermarket Refrigeration Attack Widens to Copeland, Dixell Controllers](https://www.securityweek.com/supermarket-refrigeration-attack-widens-to-copeland-dixell-controllers/) (October 2026)
- Phoenix Contact, [PC WORX programming software](https://www.phoenixcontact.com/us/products/2985385)
- Schneider Electric, [EcoStruxure Control Expert (formerly Unity Pro) and Vijeo Designer](https://www.se.com/au/en/work/software/)
- MITRE, [ATT&CK for ICS](https://attack.mitre.org/matrices/ics/)
- ISA/IEC 62443, zones and conduits model for industrial network segmentation
