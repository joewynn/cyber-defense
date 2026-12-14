# cyber-defense

Threat research, threat hunting, detection engineering and investigations by **Joseph Wynn**.

Each case starts from a question, tests competing explanations against the evidence, and ends in something a security team can use: a detection, a hunt, a response plan or a finding with a stated confidence. The write-ups show the reasoning as well as the result, including the dead ends and the corrections.

**Portfolio:** [joewynn.github.io](https://joewynn.github.io) · **LinkedIn:** [joseph-mwangoka](https://www.linkedin.com/in/joseph-mwangoka)

---

## Featured work

| Case | Focus | What it shows |
| :--- | :--- | :--- |
| [**Cold Room, Warm Night**](writeups/botsv4-incident-investigation/research-post.md): catching a PLC setpoint attack before the first write | Threat hunting · Detection engineering · OT | An overnight Modbus write traced to a remotely controlled engineering workstation and tested against four rival explanations. An MLTK density model flagged the controlling session about 40 minutes before impact, where a 3σ baseline was blind; a rule confirmed at impact; a risk roll-up joined them into one page. [Evidence notebook](writeups/botsv4-incident-investigation/evidence/README.md) |
| [**Encoded PowerShell on a privileged workstation**](writeups/splunk-es-detection-to-response/README.md): from hypothesis to automated containment | Detection engineering · Response · SOAR | Found that the starting detection matched only one known hash and redesigned it to score behaviour. Followed the case from a decoded launcher to a scanning binary and a privileged account signing in from four countries, then automated enrichment in SOAR while keeping the block behind analyst approval |
| [**FormBook phishing campaign as an ATT&CK attack flow**](writeups/formbook-attack-flow/README.md) | Threat research · CTI | A real infostealer campaign modelled as 47 connected actions across 11 tactics, with dependencies, choke points and a confidence rating on every mapping, so defenders can see where one control breaks the chain |
| [**Ann's Rendezvous**](writeups/ann-rendezvous/README.md): network forensic investigation | Network forensics · DFIR | A 2,487-packet capture used to attribute a device, recover an account and its unencrypted logins, rebuild three emails and extract a hidden map from an attachment, reported to forensic standards |
| [**HackMe, Inc.**](writeups/hack-me-wlan-attack/README.md): wireless LAN investigation | Network forensics · DFIR | An 802.11 capture that explains a sysadmin's lockout: a WEP key-recovery attack, a deauthentication flood, and a spoofed station talking to the access point's management interface |

---

## How I work

- **Hypotheses before queries.** The main explanation and its rivals, and the rules that decide between them, are written down before the evidence is examined. If the data forces a change to a rule, the change is dated and both readings are reported.
- **Observed versus inferred.** Every claim is marked as one or the other. Conclusions carry a confidence level and say what evidence would change them.
- **Detections are measured, not asserted.** Ground truth is recorded before any model is scored. Baselines that fail stay in the write-up, because why they failed is part of the result.
- **ML adds risk; rules confirm.** Anomaly models contribute early, soft signals. Precise rules page. A per-entity risk roll-up joins them.
- **Every detection states its blind spots,** including how an attacker would evade it.
- **Check the data before trusting it.** Field direction, timestamps, sensor disagreement and capture loss are verified before features are built on them.

---

## By focus area

| Focus | Where to look |
| :--- | :--- |
| **Threat research** | FormBook attack flow; the refrigeration-attack context in Cold Room, Warm Night |
| **Threat hunting** | Cold Room, Warm Night (Analysis of Competing Hypotheses, pivot chain); Encoded PowerShell (testing a finding against benign explanations) |
| **Detection engineering** | Cold Room, Warm Night: [detection logic](writeups/botsv4-incident-investigation/evidence/detection-logic.spl), [test cases](writeups/botsv4-incident-investigation/evidence/test-cases.md), [model card](writeups/botsv4-incident-investigation/evidence/model-card.md); Encoded PowerShell: detection critique and redesign, [SPL with unit tests](writeups/splunk-es-detection-to-response/spl/encoded_powershell.spl) |
| **Response and automation** | Encoded PowerShell: response plan and SOAR playbook with a human approval step |
| **Network forensics and DFIR** | Ann's Rendezvous; HackMe, Inc. |

---

## Repository layout

```
writeups/
├── botsv4-incident-investigation/       Cold Room, Warm Night (OT incident → detections)
│   ├── research-post.md                 the write-up
│   ├── evidence/                        hypothesis matrix, investigation path, decisions,
│   │                                    detection logic, tests, results, model card
│   └── figs/                            screenshots from the Splunk session
├── splunk-es-detection-to-response/     Encoded PowerShell → ES investigation → SOAR
├── formbook-attack-flow/                FormBook ATT&CK attack flow (.afb)
├── ann-rendezvous/                      PCAP investigation and forensic report
└── hack-me-wlan-attack/                 802.11 investigation and forensic report
```

---

## In progress

- **Detections as code:** Sigma, Suricata and SQL versions of detections from these cases, with must-fire and must-not-fire test cases run in CI.
- **Threat brief:** the October–November 2026 attacks on supermarket refrigeration controllers, with hunting queries and detection opportunities.
- **Web defacement investigation** on Splunk BOTSv1.

---

## Data, confidentiality and sources

- **Datasets.** The cases use training and lab datasets (Splunk BOTS, packet-capture exercises). People, organisations and indicators in them are fictional or simulated, and are labelled as dataset values, not live threats.
- **Public editions.** Some cases publish their reasoning, results and excerpted logic, and keep the full report, complete query library and raw exports private. Withheld names in code appear as `REDACTED_INDEX`, `REDACTED_MODEL_*` and `REDACTED_LOOKUP_*`.
- **Credentials** recovered during investigations are withheld or blurred.
- **Third-party research** (for example vendor threat reports) is linked and cited, not reproduced.

---

## Licence

Write-ups, reports and figures: [CC BY 4.0](LICENSE-CONTENT.md). Queries, configuration and scripts: [MIT](LICENSE). Third-party datasets, scenarios, research and software interfaces remain with their owners; see [LICENSE-CONTENT.md](LICENSE-CONTENT.md).
