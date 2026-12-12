# Encoded PowerShell on a privileged workstation: from hypothesis to automated containment

**Platform:** Splunk Enterprise Security 8.7 (Mission Control) · Splunk SOAR · SPL
**Setting:** ES 8.7 hands-on lab (prepared instance and data; the fictional company is *Splunk T-Shirt Company*). The workshop supplied the environment; workshop materials are not reproduced here. The hypothesis, the critique and redesign of the detection, the investigation path, the response-plan design and the playbook design are my own.

> **Evidence labels.** Every step is marked:
> - **Live:** I did it in the lab and the screenshot is mine.
> - **Designed:** my own work, not yet run against real data.
> - **Notes:** recorded in my private lab notes (not published), no screenshot.
>
> Observations and inferences are kept apart. Inferences say so, and say what would confirm them.

---

## 1. The case in one paragraph

A finding fired on **FYODOR-L**: *Malicious PowerShell Process – Encoded Command*. The user is a privileged technical account. I treated it as a hypothesis, not a verdict, and tested it against benign explanations:
- I decoded part of the command myself after the decode playbook failed to attach its output.
- I followed the process tree to a binary running from `C:\windows\temp\` and scanning an internal range.
- I widened the view to the user's identity, sign-ins, email and risk history.
- I closed the case through a response plan whose last phase blocked the payload hash through a SOAR playbook (investigation ES-00006, run by hand).
- I then worked a second finding for the same activity the automated way (ES-00007). SOAR enriched the finding within 36 seconds without anyone touching it. My own playbook checked the hash with VirusTotal (37 of 69 engines flagged it) and stopped to ask an analyst before blocking.

Along the way I found that the detection I'd started from only matched **one known hash**. I redesigned it to score **behaviour** instead. I built a SOAR playbook that automates everything up to the block, and keeps the block itself behind a human decision.

---

## 2. Hypothesis and the rivals

> **H1:** Encoded PowerShell on FYODOR-L was used to launch an unauthorised payload, and the user's account is compromised.

| Rival | What it predicts | What I found | Verdict |
|---|---|---|---|
| **R1** Admin automation (SCCM, Intune, RMM agents use `-EncodedCommand` legitimately) | Signed management agent as parent; no hidden-window, no-profile or reflection tricks; no unknown binaries | Hidden window, `-NoP -NonI`; decoded prefix uses the reflection pattern of a known attack launcher; child binary runs from `C:\windows\temp\` and scans 50 addresses | **Rejected** |
| **R2** Security testing (red team, tooling) | A ticket or test window; known test hashes | Nothing in the case data. I couldn't check a test calendar in the lab | **Not supported** (can't be fully excluded) |
| **R3** Data artefact | Repeated identical events | Same PIDs (6360 → 10260) on every hourly run → the sample data is **replayed** | **True for the data, not for the case.** I read it as one execution, replayed |

**Verdict:** H1 supported, closed as **True Positive – Suspicious Activity** (per my notes).

---

## 3. Detection

### 3.1 The rule I started from (Live), and what's wrong with it

I cloned the ES Content Update rule into **`JOE - ESCU - Malicious PowerShell Process - Encoded Command - Rule`**:
- versioned it (**1.1 → 1.2**, with a diff);
- mapped **two entities, `dest` (system) and `user` (user), each with intermediate-finding score 80**;
- made it create a finding;
- tuned it in Tuning mode;
- enabled it (one scheduled invocation, successful).

![Detection search in tuning mode: 10 events, all FYODOR-L / fyodor, parent command line with -NoP -NonI -W Hidden -enc](./figs/detection-rule-based.png)
![Detection editor: search, two entity mappings (dest/system and user/user, score 80 each), finding message, versions 1.1 to 1.2](./figs/detection-rule-based-tracking.png)
![Detection list: version 1.2 active, status On, one invocation, success, index botsv3, sourcetype XmlWinEventLog](./figs/detection-rule-invocation.png)

**What reading the search taught me (critique):**

| # | Problem in the lab search | Effect | My fix (3.2) |
|---|---|---|---|
| 1 | It hard-codes the MD5 `586ef56f…65d7` | An **indicator match**: a new payload with any other hash is invisible | Score behaviour; the hash becomes an output, not a filter |
| 2 | `IntegrityLevel=High` | Misses medium-integrity launches, the usual result of phishing | Removed |
| 3 | `"*-enc*"` wildcard | Misses `-e`, `-ec` and `/enc`, and a leading wildcard is expensive | Regex for every abbreviation of `-EncodedCommand`, with a base64 argument of ≥ 20 chars |
| 4 | `process="powershell.exe"` and `cmdline=ParentCommandLine` set by hand | The matched event is actually the **child** (here `hdoor.exe`), so the `process` field misleads the analyst | Two explicit roles: *encoded PowerShell* and *child of encoded PowerShell* |
| 5 | Risk 80 on both entities from a single event | With a ">80 in 1 hour" threshold, one event nearly pages by itself, which defeats risk-based alerting | 20 for weak signals, 60/80 only for multi-indicator ones |
| 6 | Last-24-hours run: avg event count 0, noise reduction 0 % | The sample data was older than the window, so the scheduled run proves it *runs*, not that it *detects* | Unit tests (3.3) prove the logic independently of data age |

### 3.2 My redesign (Designed)

The full search is in [`spl/encoded_powershell.spl`](spl/encoded_powershell.spl) (D1). It looks at Sysmon EventCode 1 for PowerShell, or for any process whose parent is PowerShell, and adds up behavioural points:

| Indicator | Points | Why |
|---|---|---|
| `-EncodedCommand` in any abbreviation, base64 ≥ 20 chars | 40 | The core behaviour (T1027.010 Command Obfuscation) |
| Hidden window (`-w hidden`, `-w 1`) | 15 | T1564.003 Hidden Window |
| `-NoProfile`, `-NonInteractive` | 10 each | Common in launchers; weak alone |
| `-ExecutionPolicy Bypass` | 15 | Policy evasion |
| `-Version 2` | 30 | Downgrade that defeats Script Block Logging (4104) |
| Parent is Office, a script host, WMI or a browser | 20 | Typical phishing chain |
| Child runs from Temp, AppData, ProgramData or Public | 20 | Payload staging (this case: `C:\windows\temp\hdoor.exe`) |

- **Output:** a score of **≥ 60 → finding** (risk 60, or 80 at ≥ 80). A score of **40–59 → intermediate finding** (risk 20), kept for correlation rather than queued for an analyst.
- **Tuning:** an allowlist lookup (`encoded_ps_allowlist.csv`) for approved automation, keyed on parent image and user, with an owner and a reason on every row. Nothing is excluded by hash alone.
- **This case would score 95:** encoded 40 + hidden 15 + no-profile 10 + non-interactive 10 + child in Temp 20. That makes it a finding with risk 80.
- **ES configuration I'd use:**
  - threat objects: `file_hash`, `encoded_blob`;
  - drilldowns: process tree (D3) and Script Block hunt (D2);
  - annotations: T1059.001, T1027.010, T1564.003;
  - throttle per `dest` + `encoded_blob` for 24 h; schedule every 10 min.

### 3.3 Tests (Designed, logic checked)

`spl/encoded_powershell.spl` T1 contains 8 must-fire and must-not-fire cases. They include this case's command line, the payload child, an abbreviated `-ec`, a `-Version 2` downgrade, a non-encoded `-ExecutionPolicy Bypass -File` admin script, and a `-encoding utf8` decoy.
- **All 8 pass** when the same logic runs outside Splunk.
- **T1 runs them inside Splunk.** Expected: `failures=0`.

### 3.4 The risk layer (Live)

The **finding-based detection** I built in the lab adds up risk per entity and fires above 80 in one hour. It did fire on this case: *Joe's ES8 Labs – Cumulative Entity Risk Threshold Exceeded over 1 Hour*, critical, on FYODOR-L (identity view, §4.3). That's the design working as intended: single signals stay below the line, and the accumulation becomes one investigation.

---

## 4. Investigation (Live)

**Path:** asset → process → payload → identity → sign-ins → email → risk. Each step answered one question and chose the next.

### 4.1 Asset: what ran on FYODOR-L?

![Asset artifacts, Endpoint tab: hdoor.exe from C:\windows\temp with -hbs 192.168.9.1-192.168.9.50, user fyodor, parent PowerShell -NoP -NonI -W Hidden -enc, every hour 15:35 to 00:35](./figs/Investigate_Asset_Artifacts_Endpoint.png)

- **Observed:** `C:\windows\temp\hdoor.exe -hbs 192.168.9.1-192.168.9.50 /b /m /n` ran every hour, 2026-12-03 15:35:54 → 12-04 00:35:55, as `fyodor@splunktshirtcompany.com`. The parent was `powershell.exe -NoP -NonI -W Hidden -enc SQBmACgA…`.
- **Inferred:** the argument is an IP range, so this is probably discovery across 50 addresses (T1046/T1018). Confirm with network or EDR connection data.
- **Next question:** what did the encoded command say?

### 4.2 Payload: decoding the command (Live, partly by hand)

The response-plan task *Decode encoded strings* ran the **ES8 Process Analysis** playbook. **Two of its four actions failed** (`get_task_id_1`, `add_task_note_1`), so the decoded text was never attached to the task. I recorded that and decoded the visible prefix myself (UTF-16LE base64, per the decode step D2):

```
SQBmACgAJABQAFMAVgBFAHIAUwBJAG8AbgBUAGEAYgBsAEUALgBQAFMAVgBlAFIAUwBJAG8AbgAuAE0AQQBKAE8AUgAgAC0AZwBFACAAMwApAHsAJABHAFAARgA9AFsAcgBFAGYAXQAuAEEAUwBTAGUAbQBCAGwA…
→ If($PSVErSIonTablE.PSVeRSIon.MAJOR -gE 3){$GPF=[rEf].ASSemBl…
```

![Response tab: Decode encoded strings completed; ES8 Process Analysis with 2 of 4 actions failed](./figs/Response-Decode-Encoded-Strings.png)

- **Observed:** a PowerShell-version check, then reflection through `[Ref].Assembly`, with randomised capitalisation of the keywords.
- **Inferred:** this opening matches publicly known PowerShell attack launchers that use reflection to switch off Script Block Logging and AMSI before loading the stager. Only about 60 characters were visible, so confirm with the full blob or with event 4104 (D2).
- **Lesson:** a green "task completed" doesn't mean the automation worked. Check each action.

### 4.3 Identity: who is fyodor?

![Identity details: fyodor malteskesko, priority critical, business unit americas, category technical and privileged; notable events including my risk-threshold finding and Geographically Improbable Access](./figs/investigate-identity-artifacts-details.png)

- **Observed:**
  - priority **critical**, category **technical, privileged**, business unit americas;
  - eight linked identities (AD, Azure AD, email);
  - open notables include my risk-threshold finding and several *Geographically Improbable Access Detected* findings, all critical and unreviewed.
- **Why it matters:** a privileged account turns "one infected laptop" into "possible domain-wide reach".

### 4.4 Sign-ins: is the account being used from elsewhere?

![Identity authentication: about 1,000 successful sign-ins per interval, mostly Azure AD; sources in North Sydney (69,012), Richmond Hill, Modesto, Charlotte, London, Palmers Green](./figs/investigate-identity-artifacts-authentication.png)

- **Observed:** in the same ~10-hour window, successful sign-ins (mostly Azure AD) came from 58.96.43.3 **North Sydney, AU (69,012)**, Richmond Hill CA (560), Modesto US (350), Charlotte US (190), London UK (42) and Palmers Green UK (14).
- **Inferred:** a single person can't be in all of those places at once. Either the credentials are in use elsewhere, or these are VPN or proxy exits; the identity context alone can't tell which. **This changes the response:** containing the endpoint isn't enough, and the account needs its sessions revoked and its password reset.

### 4.5 Email: how might it have started?

![Identity email: repeated "Draft Financial Plan for Brewery FY2019" with attachment "Malware Alert Text.txt" from bgist to fyodor and others; lookalike sender it@slpunktshirtcompany.com among least-seen senders; fyodor sending "RE: Splunk service needs a restart on your workstations" at 15:35:55](./figs/investigate-identity-artifacts-emails.png)

- **Observed:**
  - fyodor received *Draft Financial Plan for Brewery FY2019* with attachment `Malware Alert Text.txt` (272 bytes), three times, about 35 minutes apart.
  - The least-often-seen senders include **`it@slpunktshirtcompany.com`**, a lookalike of the company domain.
  - At **15:35:55**, one second after the first `hdoor.exe` run, fyodor's account sent *RE: Splunk service needs a restart on your workstations* to `allhands@` and others.
- **Inferred (leads, not findings):**
  - The lookalike domain fits *Monitor Email For Brand Abuse* on the risk timeline (§4.6).
  - The "restart" email right after execution looks like a compromised account phishing colleagues.
  - Both need the message bodies and headers. In replayed data, the one-second coincidence may be an artefact.

### 4.6 Risk: the whole picture

![Identity risk: 7-day score 9,510; ATT&CK Phishing, Command and Scripting Interpreter, Remote Services, Data Transfer Size Limits; rules triggered and related threat objects](./figs/investigate-identity-artifacts-risk.png)

- **Observed:**
  - **7-day risk 9,510**, rising from 1,810.
  - ATT&CK tactics: Initial Access (Phishing), Execution (Command and Scripting Interpreter), Lateral Movement (Remote Services), Exfiltration (Data Transfer Size Limits).
  - Contributing rules: Geographically Improbable Access (85), ESCU Encoded Command demo (22), Brand-abuse email (11), Unusual outbound volume (6), Traffic to monitored site (1), and **my rule (3)**.
  - Threat objects: the encoded command line, six external IPs, MD5 `586EF56F4D8963DD546163AC31C865D7`, `hdoor.exe`.
- **Reading:** together the signals form a chain: phishing → execution → remote services → exfiltration-sized transfers. ES puts it together through **risk**, which is what §3.4 is for.

### 4.7 Process tree (response-plan search, Live)

![Response task "Review process tree": Process Table search returns powershell.exe (6360) → hdoor.exe (10260) four times; analyst note recorded](./figs/Response-Review_Process-Tree.png)

- **Observed:** 4 events (2026-12-03 02:00 → 12-04 02:31), each `powershell.exe (6360) → hdoor.exe (10260)`, at 15:35:54, 16:35:55, 20:35:55 and 00:35:55.
- **Note fix:** my task note said `C:\windows\gemp\…`; the path is `C:\windows\temp\`. My "known malware" note was written before any intel was attached to the case. The evidence came later, from the automated run: VirusTotal flagged the hash on 37 of 69 engines (§6.2).

---

## 5. Response plan (Live)

I designed the plan as a copy of the organisational template, cut down to what this alert type needs:

| Phase | Task | Automation | Why |
|---|---|---|---|
| Initial Triage | Decode encoded strings | Playbook *ES8 Process Analysis* | Nothing can be judged until the command is readable |
| Initial Triage | Review process tree | Embedded search *Process Table* (D3) | Shows what the command actually launched |
| Block IOCs | Block threat hash value | Playbook *ES8 Carbon Black Block Hash* | Stops the payload running again on any endpoint |

Every task requires a note before it can be completed, so the evidence ends up inside the investigation.

![Plan phase 1, task 1: Decode encoded strings with playbook ES8 Process Analysis](./figs/ir-phase-1-task-1-playbook.png)
![Plan phase 1, task 2: Review process tree with embedded Process Table search](./figs/ir-phase-1-task-2-process-tree-spl-query.png)
![Plan phase 2: Block IOCs, task Block threat hash value with playbook ES8 Carbon Black Block Hash](./figs/ir-phase-2-task-1-block-hash-playbook.png)

**Execution (investigation ES-00006, urgency High, sensitivity Red):**

| Time (lab, 12-04) | Step | Result |
|---|---|---|
| 02:28–02:29 | Decode encoded strings | Playbook ran; 2 of 4 actions failed; decoded by hand (§4.2) |
| 02:33 | Review process tree | 4 parent → child events recorded |
| 02:34 | Block threat hash value | *ES8 Carbon Black Block Hash*: all 4 actions succeeded, `586EF56F4D8963DD546163AC31C865D7` blocked |
| 02:39 | Evidence note | Plan 100 % complete |
| later | Disposition | True Positive – Suspicious Activity, closed (Notes) |

![Response: Block threat hash value completed; ES8 Carbon Black Block Hash, 4 of 4 actions succeeded; plan 100% complete; ES-00006 High / Red](./figs/Response-Block_IOCs.png)

- **What was blocked, and why it's the right object (inferred):** in a Sysmon process-creation event, `Hashes` belongs to the **created** process. The rule matched the child events, so `586EF56F…` is most likely **`hdoor.exe`'s** hash, not PowerShell's. That's the right thing to block; blocking `powershell.exe` would break Windows. Confirm by looking up the hash on the endpoint.
- **Lab time from first task to block: about 6 minutes; to a fully documented plan: about 11.** This is a lab figure and doesn't carry over to production.

---

## 6. Automating the case with SOAR

ES-00006 (§5) was worked by hand: an analyst started each task and its playbook. For ES-00007 I let automation do the routine work and kept people for the decisions. Same activity, same host, a second finding.

### 6.1 The playbook: `Joe_file_hash_block` (built by me, version 2)

![SOAR playbook: Start → file reputation → prompt → decision (Condition 1 → block hash, Condition 2 → end) → End (unconfigured)](./figs/SOAR-auto-response.png)

- **What it does:** looks up the file's reputation, asks an analyst whether to block it, and runs **block hash** only on the *approve* branch. Every other path ends without action.
- **Design decisions:**
  - **No path reaches the block without a human.** A wrong hash block on an enterprise fleet is an outage.
  - **The block uses the same hash the reputation step checked.** It doesn't re-read it from the finding.
  - **The reputation lookup sends the hash to VirusTotal, outside the company.** That's acceptable for a hash. It would not be for the file itself or for customer data, because uploads to public services can be seen by others.
  - **The End node is still unconfigured.** The playbook writes nothing back to the investigation yet.

### 6.2 What happened on ES-00007 (Live)

**Step 1: automatic enrichment, before any analyst looked.** The finding was created at 12:50:11 (ES times; ES shows UTC). By 12:50:47, four playbooks had run on it as `es_automation`, all *Success*:

| Time | Playbook | Actions |
|---|---|---|
| 12:50:21 | Encoded Powershell Analysis | `get_investigation_tasks_1`, `run_query_1` |
| 12:50:28 | Splunk_Attack_Analyzer_Dynamic_Analysis | `url_detonation`, `get_url_summary_output` |
| 12:50:36 | Splunk_Identifier_Activity_Analysis | `run_url_query` |
| 12:50:47 | Splunk_Identifier_Activity_Analysis | `run_ip_query` |

The adaptive responses *Finding* and *Risk Analysis* also ran (Success), and *TruSTAR – Enrich Threat Activity* ran three times. In the queue the finding showed entity **fyodor, risk 94**, urgency Medium, owner unassigned, status New.

![Analyst queue: the encoded-PowerShell finding on FYODOR-L (fyodor, risk 94), with an automation history of four playbooks run by es_automation between 12:50:21 and 12:50:47, all Success](./figs/Run_Investigation_Using_SOAR.png)

**Step 2: an analyst starts the investigation and runs my playbook.** From the finding I clicked *Start investigation* (→ **ES-00007**). Then, under Automation → *Run playbook*, I selected `Joe_file_hash_block` (v2; earlier test runs: 3).

![ES-00007 Automation tab: the earlier automatic playbook runs on the left; the Run playbook dialog with Joe_file_hash_block (local, version 2) selected](./figs/Response_Automation_Run_SOAR_Playbook.png)

**Step 3: reputation, then the playbook waits for a person.** At 02:50 the playbook ran `file_reputation_1` against VirusTotal, which succeeded (run ID 181):

> `hash = "586EF56F4D8963DD546163AC31C865D7"`, **Total scans 69, Positives 37**

It then reached `prompt_3`, which in the screenshot is still **open**: the playbook is waiting for an analyst to answer.

![ES-00007: Joe_file_hash_block run by splunker at 02:50; file_reputation_1 Success via VirusTotal (69 scans, 37 positives); prompt_3 pending](./figs/Response_Automation_SOAR_Playbook.png)

**What this run shows, and what it doesn't:**
- **Observed:** the playbook runs end to end up to the human gate. Reputation came back, the prompt was raised, and nothing was blocked automatically. That's the intended behaviour.
- **Observed:** this run supplies the threat-intel evidence the manual case lacked: 37 of 69 engines flag the payload hash.
- **Not shown:** the analyst's answer to `prompt_3` and the `block hash` action on this run. The block evidence in this write-up is still the manual one from ES-00006 (§5).
- **Observation for follow-up:** in the IP enrichment output, the query returned traffic from another host and user (`abungst-l`, `btun@`, 10.0.1.2) to the external address 42.230.211.75. I haven't investigated it. It may be unrelated, or it may be a second affected host, so it goes on the follow-up list (§8).
- **Different clocks:** ES shows UTC, while the SOAR playbook list shows local time (UTC−5). For example, the ES-00006 block appears as 02:34 in ES and as *Dec 3, 09:34 PM* in SOAR. A timeline needs one time zone.

### 6.3 Manual vs automated

| | ES-00006 (by hand) | ES-00007 (automated) |
|---|---|---|
| Enrichment | Analyst started each task's playbook | 4 playbooks ran on their own within 36 s of the finding |
| Decode | ES8 Process Analysis: 2 of 4 actions failed | Encoded Powershell Analysis: Success (output not captured) |
| Threat intel | None attached | VirusTotal 37/69, attached to the case |
| Block decision | Analyst ran the block playbook | Playbook asked an analyst (prompt pending) |
| Block | Carbon Black, 4/4 actions succeeded | Not yet, waiting on a person |

### 6.4 Fully automating it (Designed)

Today an analyst still starts `Joe_file_hash_block` by hand. The next step is for the finding to start it directly, while the block stays behind the prompt:

1. **Trigger:** findings from the behaviour detection in §3.2 with score ≥ 60 start the playbook automatically, the same way the four enrichment playbooks started in §6.2. Lower scores stay as intermediate findings feeding risk.
2. **Gate on evidence, not just on a person.** Raise the prompt only when VirusTotal positives ≥ 5, *or* the binary is unsigned and present on fewer than 5 hosts. Otherwise write a "no block: clean reputation" note and stop.
3. **Prompt with context and a timeout:** show the decoded command, the reputation, and how many hosts have the file. If nobody answers within 30 minutes, don't block: escalate to the on-call lead instead.
4. **Check, then verify:** fail loudly if any action fails (the ES-00006 decode lesson). After a block, check its status and search for further executions of the hash.
5. **Write back to the case:** results go into the task notes, and the response-plan task is completed. An identity branch revokes sessions and resets the password when the identity evidence supports it (§4.4).

```mermaid
flowchart TD
    S([Finding: encoded PowerShell, score ≥ 60]) --> A[Auto-start playbook]
    A --> D[Decode blob, UTF-16LE]
    D --> C{All actions succeeded?}
    C -- no --> N1[Failure note to investigation;<br/>assign to analyst]
    C -- yes --> R[File reputation + signer + prevalence]
    R --> G{Positives ≥ 5, or unsigned<br/>and on fewer than 5 hosts?}
    G -- no --> N3[Note: clean reputation, no block]
    G -- yes --> P[/Prompt analyst: decoded text, reputation,<br/>prevalence. Timeout 30 min/]
    P -- block --> B[Block hash on endpoints]
    P -- block + contain --> B2[Block hash + isolate host<br/>+ revoke user sessions]
    P -- no --> N2[Note: not blocked, reason]
    P -- timeout --> X[Escalate to on-call lead; no block]
    B --> V[Verify block status and<br/>search for new executions]
    B2 --> V
    V --> W[Write results to task notes;<br/>complete plan task]
    N1 --> E([End])
    N2 --> E
    N3 --> E
    X --> E
    W --> E
```

The thresholds (5 positives, 5 hosts, 30 minutes) are starting values I chose. They should be tuned against how often analysts approve or reject the prompt.

---

## 7. ATT&CK summary

| Technique | Evidence | Status |
|---|---|---|
| T1566 Phishing | Brand-abuse rule, lookalike sender, attachment to fyodor | Inferred lead |
| T1059.001 PowerShell | Encoded PowerShell parent | Observed |
| T1027.010 Command Obfuscation | `-enc` + randomised case | Observed |
| T1564.003 Hidden Window | `-W Hidden` | Observed |
| T1562.001 Impair Defenses | Reflection prefix typical of logging/AMSI bypass | Inferred (partial decode) |
| T1046 / T1018 Discovery | `hdoor.exe -hbs 192.168.9.1-50` | Inferred |
| T1078 Valid Accounts | Sign-ins from 4 countries in one window | Inferred |
| T1021 Remote Services, T1030 Data Transfer Size Limits | Risk timeline (other rules) | Observed in ES, not investigated |

---

## 8. Limitations and what I'd do in production

**Limitations:**
- **Prepared, replayed lab data.** The PIDs repeat, timestamps repeat hourly, and the decode text is partly truncated.
- **The detection redesign hasn't been run on data.** Its logic passes 8/8 test cases. Next: run D1 on public BOTS Sysmon data and record what it flags and why.
- **The automated run stopped at the human gate.** `Joe_file_hash_block` ran up to its prompt on ES-00007. The analyst's answer and any block from that run weren't captured, so the block evidence is still the manual one (ES-00006).
- **Enrichment outputs were mostly not captured.** The playbooks report *Success*, but only one output (the IP query) is visible, and it points at another host (`abungst-l`) that I didn't investigate.

**In production I would add:**
1. **Payload analysis:** the full decoded command and the 4104 script blocks; the `hdoor.exe` binary in a sandbox; its signer and how many hosts have it.
2. **Network confirmation:** whether the scan reached 192.168.9.1–50 (firewall/EDR), and whether the external IPs on the risk timeline received data.
3. **Identity containment:** session revocation and password reset for fyodor; a review of the other recipients of the brand-abuse emails; a search for the same encoded blob and hash on every endpoint.
4. **Verification that the hash block works** on endpoints, not just in the playbook's status.
5. **Follow up the second host:** traffic from `abungst-l` (`btun@`) to 42.230.211.75 seen in the automated IP enrichment.

---

## 9. What this case shows

- **Treat a detection as a hypothesis.** It got tested against admin automation, testing and data artefacts before it was called malicious.
- **Read the rule, not just the alert.** The lab rule was an indicator match dressed up as a behaviour detection. The redesign scores behaviour, separates intermediate findings from findings, and is unit-tested.
- **Don't trust a green tick.** The decode playbook "completed" with half its actions failed. The block reported success, and that still needs verifying.
- **Automate the routine, keep the decision human.** On ES-00007 enrichment and reputation happened without anyone touching them, and the playbook stopped to ask before blocking. The manual case took about 6 minutes of analyst clicks to reach the same decision point.
- **Context changes the response.** The process tree said "contain the host". The identity view (privileged account, sign-ins from four countries, unreviewed critical notables) said "contain the account too".

---

## Repository contents

```
splunk-es-detection-to-response/
├── README.md                    # this write-up
├── spl/encoded_powershell.spl   # D0 allowlist, D1 detection, D2 4104 hunt, D3 process tree, T1 unit tests
└── figs/                        # 18 screenshots from my lab session
```
