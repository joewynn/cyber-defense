# Evidence notebook: Cold Room, Warm Night

Supporting evidence for the [research post](../research-post.md). The post explains what happened and what it means; this folder shows **how the conclusions were reached**: the hypotheses written before the evidence, the decisions and their reasons, the path through the data, the detection logic and how it was tested, and the measured results.

## What each file shows

| File | What it proves |
| :--- | :--- |
| [hypothesis-matrix.md](hypothesis-matrix.md) | The main hypothesis and four rivals, with predictions and verdict rules **written before the queries ran**, the observations added after each round, and the one dated deviation (D-1) with both readings reported |
| [investigation-path.md](investigation-path.md) | The investigation round by round: question → observations → decision, including two corrections of my own earlier readings |
| [decision-log.md](decision-log.md) | Every significant choice (scope, data, threshold, deployment) with the options considered and whether it was made before seeing results, including one gap, recorded as a gap |
| [timeline.md](timeline.md) | The intrusion minute by minute, mapped to ATT&CK and ATT&CK for ICS |
| [detection-logic.spl](detection-logic.spl) | Excerpted SPL: feature engineering, the 3σ baseline, the density models, the three deployed searches and the analyst drilldown |
| [unit-tests.spl](unit-tests.spl) | The 28 in-Splunk unit tests themselves: synthetic fixtures, must-fire and must-not-fire cases, and a completeness check |
| [test-cases.md](test-cases.md) | 28 in-Splunk unit tests (including must-not-fire cases), the replay validation of the OT detections, and the testing gaps |
| [results.md](results.md) | The measured numbers behind every claim in the post |
| [model-card.md](model-card.md) | Purpose, training data, threshold, evaluation, failure modes and retraining of the deployed model and rule |

## Screenshots from the Splunk session

Index names and some interface details are redacted in the images.

| Image | Shows |
| :--- | :--- |
| [Modbus conversations](../figs/11_O1_modbus_conversations.png) | The read → write → verify sequence against PLC 192.168.1.197 |
| [Register changes](../figs/11_O3_register_changes.png) | Registers 1–100 changed 0 → 100 in one session |
| [Suricata alerts](../figs/11_O9_suricata_alerts.png) | The IDS alerted on other hosts, nothing about the writes |
| [Network features](../figs/12_F1_network_features.png) | The training-day feature table (743 rows, 31 hosts) |
| [Density model training](../figs/12_M1_density_training.png) | The three models fitted on the normal day |
| [Command-line model](../figs/12_M4_cmdline_kmeans.png) | TF-IDF + KMeans distances and the frozen p99 threshold |
| [Write rule result](../figs/12_B1_modbus_write_rule.png) | The rule's single alert on the incident window |
| [Write rule alert settings](../figs/15_OT-B1_alert_settings.png) | Saved as a paging alert: every 5 min, throttled per client and PLC |
| [Density model report settings](../figs/15_OT-M1_report_settings.png) | Saved as a risk-only scheduled report |
| [Risk roll-up](../figs/15_OT-RBA_rollup.png) | 140 points from two detections, 60.7 minutes apart, on one host |
| [Risk events](../figs/15_S2_risk_events.png) | The two risk events behind the roll-up |

## What is withheld, and how it is marked

This is a public edition. The following are kept private:

- the full investigation report;
- the complete SPL library (profiling, triage, evaluation, maintenance and refit searches) and the saved-search configuration;
- the raw query exports;
- the index name and the names of models and lookups in the Splunk instance.

Where withheld names appear in code, they are replaced with placeholders: `REDACTED_INDEX`, `REDACTED_MODEL_*` and `REDACTED_LOOKUP_*`. The searches keep their structure, so they can be read and adapted by substituting your own names.

Evidence IDs in these files (Q, O, P, R3-, R4-, C-, OPS-) refer to individual query results. The observations they produced are stated in the files; the exports themselves are not published.

## Data source

Splunk BOTSv4, a simulated brewery and plant network. Indicators in these files are dataset values, not live infrastructure. Analysis carried out in December 2026 using Splunk search and the Machine Learning Toolkit only.
