# FormBook Phishing Campaign: an ATT&CK Attack Flow

A threat-intelligence artifact that models a real FormBook infostealer campaign as a connected **MITRE ATT&CK attack flow** rather than a flat list of techniques. It covers the path from the phishing email to theft of credentials and remote control of the host.

| | |
| :--- | :--- |
| **Sources** | FortiGuard Labs, *Infostealer Malware FormBook Spread via Phishing Campaign*, Part I (22 Apr 2025) and Part II (27 May 2025) |
| **Scope** | Campaign, Windows endpoints |
| **Framework** | MITRE ATT&CK Enterprise; Attack Flow v3 (`.afb`), exportable to STIX 2.1 |
| **Size** | 47 actions across 11 tactics, 5 AND conditions, 100 relationships, 25 observable assets (files, processes, registry keys, URLs, CVE), 64 C2 URLs |

---

## Why a flow and not a list?

A typical report summary looks like this:

> T1566.001, T1203, T1218.011, T1547.001, T1105, T1140, T1055.012, T1497.001, T1555.003, T1071.001 …

Every ID is correct, but the list does not tell you:

- **Order.** Which step happens first, and which ones happen later?
- **Dependency.** What has to succeed before the next step is possible? This shows where one control breaks the chain.
- **Context.** "Process Hollowing" appears twice in this campaign. The two uses have different targets, purposes and detection opportunities.
- **Evidence.** Which file, registry key, process or URL shows each step, and how sure we are about the mapping.

A flow keeps all four. Each technique becomes an **action node** that carries its tactic, technique ID, a description from the source report and a confidence rating. Actions connect to the **assets** they touch (files, processes, registry keys, URLs, the CVE) and to each other in order. **AND operators** mark steps that need more than one earlier step to have succeeded.

### Example: one ID, two meanings

| Step | Technique | What actually happens | What a hunter looks for |
| :--- | :--- | :--- | :--- |
| R1-15 | T1055.012 Process Hollowing | The loader DLL starts `ImagingDevices.exe` suspended (flags 0x808040C) and maps the decrypted FormBook into it | A Photo Viewer binary spawned by `rundll32.exe` with no window |
| R2-10 | T1055.012 Process Hollowing | Code injected into `notepad.exe` loops through 12 SysWOW64 tools (`PATHPING.EXE`, `whoami.exe`, …) until one starts. FormBook is then mapped into it as the "dashboard" | A SysWOW64 tool whose parent is an `explorer.exe` child such as `notepad.exe`, making outbound HTTP |

A list counts this as one technique. The flow shows two separate detection opportunities with different parents and process trees.

### Example: where to break the chain

```flow
R1-05 DLL dropped as %temp%\AdobeID.pdf ─┐
                                         ├─ AND ─► R1-08 rundll32 AdobeID.pdf,IEX ─► R1-11 download ─► R1-13 decrypt ─► R1-15 hollow
R1-06 CVE-2017-11882 ─► R1-07 cmd.exe ───┘
```

R1-08 needs **both** branches. Patching or removing Equation Editor (`EQNEDT32.EXE`) stops it, and so does blocking execution from `%temp%`. Everything after R1-08, including persistence, payload download and all of Part II, depends on that single node. A flat technique list cannot show this.

---

## What's in this folder

| File | What it is | Who it is for |
| :--- | :--- | :--- |
| `FormBook_Malware_Spread_via_Phishing_revised.afb` | The attack flow. Open it in the [Attack Flow Builder](https://center-for-threat-informed-defense.github.io/attack-flow/builder/) | Everyone; visual overview |
| `FormBook_ATTACK_TTPs.xlsx` | The same chain as a table: tactic, technique, description, assets/IOCs, dependencies, mapping basis and analyst notes. Also includes an IOC sheet | Hunters and engineers who want to filter, sort or import |
| `Part1_AttackFlow_Audit.md` | Review notes from an earlier version of the flow (mapping errors, missing steps) | Shows the QA process |

---

## How to read the flow

- **Step IDs** (`R1-xx`, `R2-xx`) match the spreadsheet rows. `R1` comes from Part I (delivery to first injection) and `R2` from Part II (evasion, collection, C2). Part II continues from R1-15.
- **Arrows** mean "enables" or "leads to". An arrow from an action to an asset means the action creates, uses or touches that asset.
- **AND operators** mean every incoming branch must succeed.
- **Confidence** is shown on every action:
  - *Very Probable* (34 actions): the behaviour is described directly in the source report.
  - *Probable* (13 actions): the behaviour or its ATT&CK mapping is the analyst's inference, for example Heaven's Gate → T1106 (ATT&CK has no dedicated technique for it), or the 64-domain C2 list → T1008 Fallback Channels. The reasoning is in the spreadsheet's *Analyst note* column.
- **Notes** record mapping debates and long IOC lists, for example why `<w:altChunk>` was mapped to T1204.002 rather than T1221.

Neither source report gives ATT&CK IDs, so every mapping in this artifact is an analyst decision. The confidence ratings say how firm each one is.

---

## The campaign at a glance

1. **Delivery and exploitation:** a sales-order email carries `order0087.docx`. An `altChunk` loads `Algeria.rtf`, which drops a DLL disguised as `AdobeID.pdf` and exploits **CVE-2017-11882** in Equation Editor.
2. **Execution and persistence:** `cmd.exe` → `rundll32.exe` runs the DLL. It copies itself to `%appdata%\Templates` and adds the Run value `RtkAudUService` under `HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`.
3. **Payload staging:** it downloads an encrypted "PNG", decrypts it in memory (key seed `H1OX2WsqMLPKvGkQ`) and hollows it into `ImagingDevices.exe`. The payload is fileless.
4. **Evasion:** a duplicate `ntdll.dll`, hashed API resolution, 100+ functions that stay encrypted until called, VM/sandbox/username checks, anti-debug, and repeated Heaven's Gate switches from 32-bit to 64-bit code.
5. **Process hopping:** thread hijacking of a random `explorer.exe` child, hollowing of a SysWOW64 tool as the main payload, and a second hijacked process as the "socket process" for C2.
6. **Collection:** credentials and cookies from ~40 browsers, Outlook/Thunderbird/Foxmail, IE autofill from the registry, and the clipboard.
7. **C2 and actions:** HTTP GET/POST to one of 64 domains, double-encrypted and Base64-encoded. Nine commands cover download and execute, update, self-removal, cookie wiping, on-demand collection, reboot and shutdown.

---

## Using it

### **Threat hunters**

- Turn the arrows between steps into hunt hypotheses. A rule on parent-child sequences (e.g. `EQNEDT32.EXE → cmd.exe → rundll32.exe <file>.pdf,<export>`) is much harder for an attacker to dodge than a hash.
- Prioritise the steps every later step depends on (R1-08, R1-15, R2-10). One detection there covers everything after it.
- Use the *Probable* nodes as places where a hunt can confirm or refute the analyst's mapping.

### **Security and detection engineers**

- Map each action to your telemetry (Sysmon EID 1/8/10/13, EDR process trees, proxy logs) to find coverage gaps along the path, not just per technique.
- Export the flow to STIX 2.1 from the builder and load it into a TIP or MISP. Actions, assets and relationships come across as linked objects.
- Use the flow to plan purple-team emulation in the order shown.

### **Reviewers**

This artifact shows:

- Reading primary threat research closely and turning it into structured ATT&CK data, with every mapping traceable to the source text.
- Keeping what the report says separate from what the analyst inferred, and saying so through confidence ratings and notes.
- Modelling dependencies and choke points rather than listing techniques.
- Iterative QA: an earlier version was audited for wrong tactic IDs (a Mobile tactic, TA0030, and an ICS tactic, TA0103, used on Enterprise techniques), broken edges and missing steps, then corrected. See `Part1_AttackFlow_Audit.md`.

---

## Limitations

- **Single vendor, single sample set.** The flow describes one variant as analysed by FortiGuard Labs. Infrastructure (C2 domains, the download URL) will change quickly; behaviour changes more slowly.
- **Capabilities vs. observations.** Keylogging (R1-16) and screen capture (R1-17) are named in the report but not analysed, so they are marked *Probable*.
- **No timestamps.** The reports give no timing, so `execution_start`/`execution_end` are left empty.
- **Defanged IOCs.** URLs are defanged (`hxxp`, `[.]`). Re-fang them before loading into blocking tools.

---

## Suggested next steps

1. **Add detection pointers per node.** Attach a Sigma rule or a short query to the key nodes (R1-06/07/08, R1-09, R1-15, R2-10, R2-21) so the flow links directly to detections.
2. **Add D3FEND or mitigation overlays.** Mark which nodes M1051 (Update Software), M1042 Disable or Remove Feature or Program (Equation Editor), ASR rules or application control would break.
3. **Publish the STIX bundle** alongside the `.afb` so the flow can be ingested without the builder.
4. **Add a PNG/SVG export** of the flow at the top of this README for readers who won't open the builder.
5. **Compare variants.** Overlaying another FormBook/XLoader report on the same flow would show which steps are stable (good detection targets) and which change.

---

## References

- FortiGuard Labs, [*Infostealer Malware FormBook Spread via Phishing Campaign – Part I*:](https://www.fortinet.com/blog/threat-research/infostealer-malware-formbook-spread-via-phishing-campaign-part-i)
- FortiGuard Labs, *Infostealer Malware FormBook Spread via Phishing Campaign – Part II* (27 May 2025)
- [MITRE ATT&CK Enterprise:](https://attack.mitre.org/)
- [MITRE CTID Attack Flow:](https://center-for-threat-informed-defense.github.io/attack-flow/)
- [CVE-2017-11882:](https://nvd.nist.gov/vuln/detail/CVE-2017-11882)

Author: Joseph Wynn
