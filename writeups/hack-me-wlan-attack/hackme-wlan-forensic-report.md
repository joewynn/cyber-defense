# Network Forensic Examination Report
## "HackMe, Inc.": wireless LAN examination of `wlan.pcap`

| Control | Detail |
|---|---|
| Case reference | Portfolio training case (no reference assigned) |
| Report version | 1.0 (public edition) |
| Report date | 30 November 2026 |
| Examiner | Joseph Wynn; see §4 |
| Requesting party | Joe, system administrator, HackMe, Inc. (training scenario) |
| Authority | The evidence owner gave written permission to inspect the capture "in any way needed" (scenario brief). |
| Nature of matter | Training scenario. All persons, organisations, devices and events are fictional and belong to the "HackMe, Inc." case study (§6.7) in Sherri Davidoff and Jonathan Ham, *Network Forensics: Tracking Hackers through Cyberspace* (Pearson, 2012). |

**Conventions used in this report**

- **EX-nn** identifies an exhibit (§5). **F-nn** is a factual finding (§8). **O-nn** is an opinion (§9).
- Each fact is stated once, in §8. Every other section refers to it by ID.
- Times are UTC on 17 September 2010 (confirmed; see L-04).
- "Protected data frames" means 802.11 data frames (type 2, subtype 0) with the Protected flag set, whose BSSID is `00:23:69:61:00:d0`.
- MAC addresses are written in lower case.

---

## 1. Summary of Conclusions

1. One access point (AP) was active in the capture: BSSID `00:23:69:61:00:d0`, SSID "Ment0rNet", channel 2. Every data frame on it was encrypted (F-01 to F-03).
2. Three wireless stations associated with that AP: Joe's station `00:11:22:33:44:55`, and two stations unknown to Joe, `1c:4b:d6:69:cd:07` and `de:ad:be:ef:13:37` (F-05).
3. Between 15:58:51 and 16:00:51, station `1c:4b:d6:69:cd:07` repeatedly authenticated and associated, and sent 42,816 encrypted frames to the broadcast address, about 620 per second. During the same period the AP sent it 12,076 disassociation frames and broadcast 2,454 deauthentication frames (F-09 to F-14).
4. In my opinion, this pattern is consistent with a WEP key-recovery attack, and the broadcast deauthentication frames account for Joe's dropped connections (O-04 to O-06).
5. At 16:01:34, 43 seconds after that activity ended, the AP accepted the station with the hand-set address `de:ad:be:ef:13:37`. Over the next two minutes it exchanged 1,394 encrypted frames, in both directions, with `00:23:69:61:00:ce`, which is likely the AP's own management interface (F-15, F-16).

   In my opinion, this indicates the attacker obtained the network key and used it to reach the AP's administrative interface. That would explain why Joe can no longer log in. Confidence is Moderate to High, and decrypting the traffic would confirm or refute it (O-07, O-08).
6. Nothing in the capture identifies the person behind either station. Attributing them to "Inter0ptic" is not supported by this evidence (O-10).

---

## 2. Instructions and Scope

**Background provided.**
- Joe administers HackMe, Inc.'s wireless access point and states that he is its only user.
- He has been experiencing dropped connections and can no longer log in to administer the AP.
- He supplied EX-01 and stated that his own station's MAC address is `00:11:22:33:44:55`.
- Investigators separately received a tip that the fugitive "Inter0ptic" may be nearby.

**Questions put to the examiner:**

| Q | Question |
|---|---|
| Q1 | What are the BSSID and SSID of the AP of interest? |
| Q2 | Is the AP using encryption? |
| Q3 | What stations are interacting with the AP or with other stations on the WLAN? |
| Q4 | Are there patterns of activity that seem anomalous? |
| Q5 | Are they consistent with malfunction or with malicious activity? |
| Q6 | Can any potentially bad actors be identified? |
| Q7 | Can it be determined whether a bad actor successfully executed an attack? |

**In scope:** all 802.11 frames in EX-01.

**Out of scope:**
- Decrypting the payloads (recommended as the next step in §12).
- Examining the AP, Joe's station, or any other device.
- Identifying the people behind the stations.

---

## 3. Standards Applied

The examination followed the principles of:

- **ISO/IEC 27037** (identification, collection and preservation of digital evidence);
- **ISO/IEC 27042** (analysis and interpretation of digital evidence);
- **NIST SP 800-86** (integrating forensic techniques into incident response);
- **SWGDE best-practice guidance.**

In practice, this means:

1. Work was done on a verified copy, and the original was not altered.
2. Each step is recorded so another examiner can repeat it (Appendix B).
3. Material facts were confirmed by at least two independent methods where possible (§7.3).
4. Facts are reported separately from opinions, and each opinion states its basis, the alternatives considered, and a confidence level.

Two characteristics of 802.11 evidence shape the analysis:

- **Source addresses in management frames cannot be trusted.** 802.11 management frames, including deauthentication and disassociation frames, carry no sender authentication. Any nearby radio can forge the AP's address. Statements about who "sent" such frames therefore describe the address in the frame, not necessarily the device that transmitted it.
- **Encrypted data frames can still be analysed without the key.** Their headers (addresses, flags, timing, length) are readable even though the contents are not.

---

## 4. Examiner

Joseph Wynn. Background and other work: [joewynn.github.io](https://joewynn.github.io).

This is a training examination, conducted and reported to professional standards for portfolio purposes.

---

## 5. Evidence Register and Integrity

### 5.1 Exhibit

| ID | Item | Description | SHA-256 | Source |
|---|---|---|---|---|
| EX-01 | `wlan.pcap` | 802.11 wireless capture made by Joe | `969f82205739e4d912f7a4bddf3d22f591bfa8fa09c9690c88117d7477263b8b` | Joe, HackMe, Inc. |

### 5.2 Properties of EX-01 (from `capinfos`)

| Property | Value |
|---|---|
| Format | pcap (Wireshark/tcpdump) |
| Encapsulation | IEEE 802.11 Wireless LAN, with no radiotap header, so the capture contains no signal-strength or channel metadata |
| Timestamp precision | Microseconds |
| Snapshot length | 65,535 bytes, so frames were captured in full |
| Packets | 133,068 |
| Strict time order | **False.** Some frames are stored out of timestamp order (see L-08). |
| SHA-1 | `eb6fccd4f39c1962eaa4cdb146c2bb2ff950b590` |
| File size / data size | 8,685 kB / 6,556 kB |
| Average packet size / rate | 49.27 bytes / 321 packets per second |
| First packet | 2010-09-17 15:56:41.085810 |
| Last packet | 2010-09-17 16:03:34.662764 |
| Duration | 413.576954 s (6 min 53.6 s) |

### 5.3 Integrity verification

| Check | Result |
|---|---|
| SHA-256 on receipt: `sha256sum` compared with `capinfos` | Values match: `969f8220…7263b8b` |
| SHA-256 after analysis | Not performed. EX-01 was only read, never modified, but no post-analysis hash was taken to prove it |
| Hash supplied by Joe | None (see §11, L-01) |

---

## 6. Tools and Environment

| Tool | Version | Purpose |
|---|---|---|
| Analysis platform | Not recorded | — |
| tcpdump (BPF) | Not recorded | Byte-level frame filtering |
| Wireshark / tshark | Not recorded | 802.11 dissection, field extraction, I/O graph |
| capinfos | Not recorded | Capture metadata |
| awk, sort, uniq, wc | Not recorded | Counting and aggregation |

Tool versions were not recorded at the time of analysis. The commands used are listed in Appendix B.

---

## 7. Methodology

### 7.1 Procedure

1. **Preservation.** Hash EX-01 and record its properties (§5).
2. **AP identification.** Use Beacon frames, then Beacon and Probe Response frames together, to find every AP in the capture, including any that do not broadcast Beacons (F-01, F-02).
3. **Encryption.** Compare the count of all data frames with the count of data frames that have the Protected flag set (F-03, F-04).
4. **Station inventory.** Identify which stations the AP accepted, using successful Association Responses (F-05).
5. **Traffic profile.** Count protected data frames by source, by destination, and by source–destination pair (F-06).
6. **Per-actor and timing analysis.** For each anomalous station, break its frames down by type and subtype, find the first and last of each, and plot traffic over time (F-09 to F-16).
7. **Management-frame analysis.** Break down the AP's management frames by recipient and subtype, with timing (F-12 to F-14).
8. **Correlation.** Combine all of the above into a single timeline (Appendix C).

### 7.2 Corroboration matrix

| Fact | Method 1 | Method 2 |
|---|---|---|
| Single AP and its BSSID | Beacon filter in tcpdump (F-01) | tshark Beacon and Probe Response filter with ESS/IBSS check (F-02) |
| All data frames protected | tcpdump: all data frames vs protected data frames (F-03) | tshark protected-frame count, BSSID-scoped (F-03) |
| Station 1c:4b burst window | Data frames by time (F-11) | Wireshark I/O graph (F-11) |
| AP rejection of station 1c:4b | Disassociation frames (F-13) | Overlap with the injection window (F-11) |

---

## 8. Examination Findings (factual)

### 8.1 Access point identification

**F-01 — Beacon frames.**
- Filter: `tcpdump -nne -r wlan.pcap 'wlan[0] = 0x80'`.
- The Beacons advertise BSSID `00:23:69:61:00:d0`, SSID "Ment0rNet", channel 2, with the Privacy capability set.
- *Figure 1.*

**F-02 — All AP-announcing frames.**
- Filter: Beacon (subtype 0x08) or Probe Response (subtype 0x05), with ESS = 1 and IBSS = 0.
- Result: 174 frames, all from a single BSSID, `00:23:69:61:00:d0`.
- *Figures 2, 3.*

### 8.2 Encryption

**F-03 — Protected flag.**
- 59,274 data frames are present, and 59,274 data frames have the Protected flag set.
- The same count of 59,274 protected data frames was returned by tshark with the filter scoped to BSSID `00:23:69:61:00:d0`.
- *Figures 4, 5, 6.*

**F-04 — Cipher not yet determined.**
- The Protected flag shows a frame is encrypted but does not show which cipher (WEP, TKIP or CCMP).
- The cipher was not determined in this analysis. The next step is to check whether the Beacons contain an RSN information element, and inspect the WEP IV field and the Extended IV bit (`wlan.wep.iv`, `wlan.wep.key`).

### 8.3 Stations

**F-05 — Successful Association Responses.** These are Association Responses (type 0, subtype 1) with status code 0, meaning the AP accepted the station.

| Station (recipient) | Count |
|---|---|
| `1c:4b:d6:69:cd:07` | 68 |
| `00:11:22:33:44:55` (Joe) | 4 |
| `de:ad:be:ef:13:37` | 1 |

*Figures 7, 8.*

**F-06 — Protected data frames by source and destination pair** (total 59,274).

| Source → destination | Frames | Share |
|---|---|---|
| `1c:4b:d6:69:cd:07` → `ff:ff:ff:ff:ff:ff` (broadcast) | 42,816 | 72.2% |
| Between `00:11:22:33:44:55` and `00:23:69:61:00:ce` | Not transcribed | ~25% (Figure 11) |
| Between `de:ad:be:ef:13:37` and `00:23:69:61:00:ce` | Not transcribed | ~2% (Figure 11) |

Every frame that `1c:4b:d6:69:cd:07` sent as a source went to the broadcast address. *Figures 9–12.*

**F-07 — Address `00:23:69:61:00:ce`.**
- It shares its first five bytes with the BSSID (`00:23:69:61:00:d0`) and differs only in the last byte.
- It appears as a source and destination of data frames, but never as an AP (it is absent from F-02).
- Its first three bytes (`00:23:69`) are the same manufacturer prefix as the BSSID. The registered vendor was not looked up.

**F-08 — Address bits.**
- The first byte of `de:ad:be:ef:13:37` is `0xde` (binary `11011110`). The locally-administered bit is set, which means the address was assigned by software or by hand rather than by a manufacturer.
- The first byte of `1c:4b:d6:69:cd:07` is `0x1c`, which is a manufacturer-assigned address. Its vendor was not looked up.

### 8.4 Activity of station `1c:4b:d6:69:cd:07`

**F-09 — Frame types sent with this source address.**

| Type / subtype | Description | Count |
|---|---|---|
| 2 / 0 | Data (all to broadcast) | 42,816 |
| 0 / 11 | Authentication | 77 |
| 0 / 0 | Association Request | 69 |

*Figure 13.*

**F-10 — Authentication and Association timing.**

| Frames | Count | First | Last |
|---|---|---|---|
| Authentication (W2) | 77 | 15:58:51.773386 | 16:00:47.606473 |
| Association Request (W1) | 69 | 15:58:51.776452 | 16:00:47.612104 |

Each Association Request follows its Authentication by a few milliseconds. *Figures 27, 28.*

**F-11 — Data-frame burst.**
- The 42,816 broadcast data frames (W3) were sent between 15:59:42.220425 and 16:00:50.972590, a span of 68.75 s, or about 620 frames per second.
- Wireshark's I/O graph shows a traffic spike over the same interval.
- *Figures 16, 17, 29.*

### 8.5 Management frames carrying the AP's address

**F-12 — Distribution.**
- Management frames sent with the AP's address as source far outnumber those from any other station.
- Of those addressed to individual stations, about 100 times as many went to `1c:4b:d6:69:cd:07` as to Joe's station.
- Broadcast management frames from the AP outnumber those it sent to Joe by more than 20 to 1.
- The most frequent subtypes are 10 (Disassociation) and 12 (Deauthentication).
- Exact counts were not transcribed; see *Figures 18–20.*

**F-13 — Disassociation frames to `1c:4b:d6:69:cd:07`.**
- 12,076 frames (subtype 0x0a, W4), sent between 15:59:42.221489 and 16:00:47.611120, about 185 per second.
- The first disassociation frame follows the first burst data frame (F-11) by 1.06 ms. The last follows the last Association Request (F-10) by about 1 ms.
- All 12,076 carry reason code `0x0007`: "Class 3 frame received from nonassociated station" (Figure 35).
- *Figures 21, 30.*

**F-14 — Deauthentication frames to broadcast.**
- 2,454 frames (subtype 0x0c, W5), sent between 15:59:03.241923 and 16:00:57.672520, about 21 per second.
- All 2,454 carry reason code `0x0007`, the same as in F-13 (Figure 35).
- Sequence numbers were not examined.
- *Figures 22, 31.*

### 8.6 Activity of station `de:ad:be:ef:13:37`

**F-15 — Association.** The AP accepted one association from `de:ad:be:ef:13:37` (F-05), at 16:01:34.320815 (W8). This is 43.3 s after the last frame of the data burst (F-11). *Figure 34.*

**F-16 — Data exchange with `00:23:69:61:00:ce`.**
| Direction | Count | First | Last |
|---|---|---|---|
| `00:23:69:61:00:ce` → `de:ad:be:ef:13:37` (W7) | 654 | 16:01:38.611114 | 16:03:11.305449 |
| `de:ad:be:ef:13:37` → `00:23:69:61:00:ce` (W6) | 740 | 16:02:14.181505 | 16:03:32.836868 |

- Unicast data from `00:23:69:61:00:ce` to `de:ad:be:ef:13:37` begins 4.3 s after the association (F-15), and 35.6 s before the first unicast frame from `de:ad:be:ef:13:37` to `00:23:69:61:00:ce`.
- Of the frames `00:23:69:61:00:ce` sent, the largest share went to Joe's station, and the next largest to `de:ad:be:ef:13:37`.
- The working notes gave the end of W6 as 16:03:34. The sorted value is 16:03:32.836868 (see L-08).
- *Figures 23–26, 32, 33.*

---

## 9. Analysis and Interpretation (opinion)

### 9.1 Confidence scale

| Level | Meaning |
|---|---|
| **High** | Supported by several independent findings, and no reasonable alternative is consistent with the evidence. |
| **Moderate** | Supported by the findings, but a reasonable alternative cannot be excluded on the evidence alone. |
| **Low** | Consistent with the findings, but weakly supported. |

### 9.2 Opinions

**O-01 — The AP of interest is BSSID `00:23:69:61:00:d0`, SSID "Ment0rNet", and no other AP operated on this capture. Confidence: High.**
- *Basis:* F-01 and F-02. An AP configured not to broadcast Beacons would still answer probe requests and would therefore appear in F-02. None did.
- *Limitation:* the capture covers only channel 2 (L-03), so an AP operating only on another channel would not appear.

**O-02 — The WLAN is encrypted; the cipher is probably WEP. Confidence: High that it is encrypted; Moderate for WEP.**
- *Basis:* F-03. The attack pattern in O-04 only makes sense against WEP.
- *Pending:* F-04.

**O-03 — `00:23:69:61:00:ce` is probably the AP's own wired or management interface, not a separate wireless station. Confidence: Moderate.**
- *Basis:* F-07: same vendor prefix, an address adjacent to the BSSID, and it never acts as an AP. It is also the device Joe's station talks to most (F-06), which fits Joe administering the AP.
- *Alternative considered:* a separate device on the wired side of the AP.

**O-04 — The activity of `1c:4b:d6:69:cd:07` is consistent with a WEP key-recovery attack. Confidence: Moderate to High.** The attack has two parts:
1. Repeated fake authentication and association, to get the AP to accept the attacker's address (F-05: 68 successful associations; F-09, F-10).
2. Replaying captured encrypted ARP requests to the broadcast address, which makes the AP generate many new encrypted frames. Collecting enough of these allows the WEP key to be calculated (F-06, F-11: 42,816 broadcast frames in 68 s).

*Alternative considered:* a malfunctioning driver or a broadcast storm. I consider this less likely because:
- the station is not Joe's and should not be on the network at all;
- the burst is tightly bounded in time;
- the repeated authentication and association pattern is characteristic of attack tooling rather than faults.

*Tests that would strengthen this opinion:*
- Check whether the burst frames are a uniform length consistent with encrypted ARP.
- Separate frames the station injected (ToDS) from frames the AP relayed (FromDS, by transmitter address). Relayed copies would show the AP accepted the replayed frames.

**O-05 — The 12,076 disassociation frames are the AP rejecting data frames from a station it did not consider associated. Confidence: High.**
- *Basis:* all 12,076 frames carry reason code 7, "Class 3 frame received from nonassociated station" (F-13). A class 3 frame is a data frame, which a station may send only once associated. The first disassociation follows the first burst frame by 1.06 ms, and the last follows the last association attempt by about 1 ms (F-10, F-11, F-13). The AP reacted to each frame as it arrived.
- *Significance:* the attacker was injecting data frames faster than its repeated associations could keep it associated. This is a known side effect of ARP-replay attack tools, and it is consistent with O-04.

**O-06 — The 2,454 broadcast deauthentication frames would disconnect every associated station, including Joe's. This accounts for his dropped connections. Confidence: High for the effect; Low for who sent them.**
- These frames carry the AP's address, but they may have come from the AP itself or have been forged by the attacker. Attackers commonly forge deauthentication frames to force clients to reconnect and generate ARP traffic.
- The reason code is 7, "Class 3 frame received from nonassociated station" (F-14). That code describes a problem with one station, yet the frames went to the broadcast address and so disconnected every station. Reason 7 is also the default code used by common deauthentication attack tools. Both points are consistent with forgery, but neither proves it.
- *To distinguish:* compare the frames' sequence numbers with those of the AP's genuine Beacons. A second, independent counter, or a jump away from the AP's sequence, would indicate forgery. Signal strength cannot be used, because EX-01 has no radiotap header (§5.2).

**O-07 — `de:ad:be:ef:13:37` is probably controlled by the attacker. Confidence: Moderate.**
- *Basis:*
  - the address was set by hand (F-08);
  - it is not Joe's station, and Joe says he is the only user;
  - it is accepted 43 seconds after the key-recovery activity ends (F-11, F-15).
- *Whether it is the same device or person as `1c:4b:d6:69:cd:07`:* Low. Nothing in the evidence links them except their timing.

**O-08 — The attack probably succeeded. Confidence: Moderate to High.**
- *Basis:* F-15 and F-16 show 1,394 encrypted frames exchanged in both directions, over about two minutes, between `de:ad:be:ef:13:37` and the AP's management interface. An AP rejects WEP frames that fail its integrity check, so a sustained two-way exchange indicates the station held the correct key.
- *Supporting detail:* `00:23:69:61:00:ce` sent unicast frames to `de:ad:be:ef:13:37` within 4.3 s of its association, before any unicast frame went the other way (F-16). This is consistent with the station first sending broadcast traffic, such as an ARP or DHCP request, and the AP side answering it. *Not yet done: list all destinations of data from `de:ad:be:ef:13:37` between 16:01:34 and 16:02:14.*
- *Alternative considered:* replayed frames without the key. I consider this unlikely because the AP sent responses to it, not only received frames from it.
- *Definitive test:* recover the key from EX-01 and decrypt the exchange (§12).

**O-09 — The timing is consistent with the attacker logging in to the AP's management interface between 16:01:38 and 16:03:33 and changing its settings, which would lock Joe out. Confidence: Low.**
- *Basis:* the timing and endpoints in F-16, together with Joe's report that he can no longer log in.
- The contents of the frames have not been examined, so this cannot yet be confirmed.

**O-10 — Neither station can be attributed to a person on this evidence. Confidence: not applicable.**
- MAC addresses can be changed, and `de:ad:be:ef:13:37` evidently was (F-08).
- Any link to "Inter0ptic" depends on evidence outside this capture.

---

## 10. Answers to the Investigative Questions

| Q | Answer | Basis |
|---|---|---|
| Q1 | BSSID `00:23:69:61:00:d0`, SSID "Ment0rNet", channel 2. | F-01, F-02; O-01 |
| Q2 | Yes. All 59,274 data frames are encrypted. The cipher is probably WEP; this is still to be verified. | F-03, F-04; O-02 |
| Q3 | Joe's station `00:11:22:33:44:55`, plus two unknown stations, `1c:4b:d6:69:cd:07` and `de:ad:be:ef:13:37`. They exchanged traffic with `00:23:69:61:00:ce`, which is probably the AP's management interface. | F-05 to F-07; O-03 |
| Q4 | Yes, three anomalies: (1) repeated authentication and association plus a 68-second broadcast data burst from `1c:4b:d6:69:cd:07`; (2) disassociation and broadcast deauthentication floods carrying the AP's address; (3) a station with a hand-set address talking to the management interface afterwards. | F-09 to F-16 |
| Q5 | The activity is consistent with malicious activity, namely WEP key recovery followed by use of the network. Malfunction is considered less likely. | O-04 to O-08 |
| Q6 | `1c:4b:d6:69:cd:07` and `de:ad:be:ef:13:37`. The people behind them are not identified. | O-04, O-07, O-10 |
| Q7 | Probably yes (Moderate). The two-way encrypted exchange from `de:ad:be:ef:13:37` indicates it held the key. Decrypting the traffic would confirm this and show what was done. | O-08, O-09 |

---

## 11. Limitations

| ID | Limitation | Effect |
|---|---|---|
| L-01 | Joe supplied no hash or chain-of-custody record with EX-01. The examiner hashed it on receipt (§5.3). | Integrity can be shown only from receipt onward. Before that, it depends on Joe's handling. |
| L-02 | The payloads were not decrypted. | O-08 and O-09 rest on frame headers and behaviour, not on content. |
| L-03 | A single capture position, on one channel, for 6.9 minutes, with no radiotap header. | Activity on other channels, outside radio range or outside the time window is unknown. Signal strength cannot be used to tell transmitters apart (O-06). |
| L-04 | *Resolved.* Times printed in UTC (`date -u`) match the times in the working notes, so the original output was already UTC. | None. |
| L-05 | Management frames can be forged (§3). | F-12 to F-14 describe the address in each frame, not necessarily the transmitting device. |
| L-06 | The data-frame filters cover subtype 0 only, so QoS data frames (subtype 8) are excluded. | Counts may slightly under-represent traffic. Not yet re-run with `wlan.fc.type == 2`. |
| L-07 | Several counts, two vendor lookups and the cipher type were not recorded; each affected finding says so. | The affected findings are qualified accordingly. |
| L-08 | EX-01 is not in strict time order (§5.2). The working notes took window boundaries from file order (`head`/`tail`). | *Resolved.* All windows were re-derived from sorted timestamps (Appendix B.1). All agree with the working notes except the end of W6, corrected from 16:03:34 to 16:03:32.836868 (F-16). |

---

## 12. Conclusion and Recommendations

**What the evidence supports.** An unknown station carried out activity consistent with a WEP key-recovery attack against "Ment0rNet". During that activity, deauthentication frames disconnected stations on the network, which explains Joe's dropped connections. Shortly afterwards, a second station using a hand-set address exchanged encrypted traffic with the AP's management interface.

**What it does not establish.**
- What the second station did.
- Whether the AP's configuration was changed.
- Who operated either station.

**Recommendations.**
1. **Recover the key and decrypt.** The owner has authorised this. Run `aircrack-ng wlan.pcap` to recover the key, then decrypt with `airdecap-ng` or Wireshark's decryption keys. Examine the traffic from `de:ad:be:ef:13:37` for administrative logins, configuration changes, and any outbound messages.
2. **Settle the open checks:**
   - sequence-number analysis of the deauthentication frames against the AP's Beacons (O-06);
   - ToDS/FromDS split and frame-length uniformity for the data burst (O-04);
   - cipher type (F-04).
3. **Remediation for HackMe, Inc.:**
   - Reset the AP to factory settings.
   - Retire WEP in favour of WPA2 with AES.
   - Change the administrative credentials.
   - Restrict administrative access to the wired side.

---

## 13. Declaration

I confirm that:

- the facts in this report are true to the best of my knowledge;
- the opinions are my own, honestly held, and within my area of competence;
- I have set out the basis for each opinion and the alternatives I considered;
- I have not omitted anything I am aware of that would affect my conclusions.

Signed: Joseph Wynn  Date: 30 November 2026

---

# Appendices

## Appendix A — Chain of Custody

| Date/time | Exhibit | Action | By | Hash verified |
|---|---|---|---|---|
| Not recorded | EX-01 | Received from Joe, with authorisation to examine | Joseph Wynn | SHA-256 recorded; matches `capinfos` (§5.3) |
| Not recorded | EX-01 | Working copy created | Joseph Wynn | Not recorded |
| Not recorded | EX-01 | Re-hash after analysis | Joseph Wynn | Not performed |

## Appendix B — Command Log

Several commands were corrected from the working notes; the corrections are listed after the table. Each step can be repeated from EX-01 alone.

| # | Purpose | Command | Result |
|---|---|---|---|
| 1 | Hash and properties | `sha256sum wlan.pcap`; `capinfos wlan.pcap` | §5 |
| 2 | Beacons | `tcpdump -nne -r wlan.pcap 'wlan[0] = 0x80'` | F-01 |
| 3 | AP-announcing frames | `tshark -nn -r wlan.pcap -Y '(wlan.fc.type_subtype == 0x08 \|\| wlan.fc.type_subtype == 0x05) && wlan.fixed.capabilities.ess == 1 && wlan.fixed.capabilities.ibss == 0' -T fields -e wlan.bssid \| sort \| uniq -c` | F-02 |
| 4 | All data frames | `tcpdump -nne -r wlan.pcap 'wlan[0] = 0x08' \| wc -l` | F-03 |
| 5 | Protected data frames | `tcpdump -nne -r wlan.pcap 'wlan[0] = 0x08 and (wlan[1] & 0x40) = 0x40' \| wc -l` | F-03 |
| 6 | Protected, BSSID-scoped | `tshark -r wlan.pcap -Y 'wlan.fc.type_subtype == 0x20 && wlan.fc.protected == 1 && wlan.bssid == 00:23:69:61:00:d0' \| wc -l` | F-03 |
| 7 | Successful associations | `tcpdump -nne -r wlan.pcap 'wlan[0] = 0x10 and wlan[26:2] = 0x0000' \| awk '{print $3}' \| sort \| uniq -c \| sort -nr` | F-05 |
| 8 | By source / destination / pair | `tshark -r wlan.pcap -Y '<filter from step 6>' -T fields -e wlan.sa -e wlan.da \| sort \| uniq -c \| sort -nr` | F-06 |
| 9 | Per-station type breakdown | `tshark -r wlan.pcap -Y 'wlan.bssid == 00:23:69:61:00:d0 && wlan.sa == 1c:4b:d6:69:cd:07' -T fields -e wlan.fc.type -e wlan.fc.subtype \| sort \| uniq -c \| sort -nr` | F-09 |
| 10 | Count, earliest and latest frame of each event, sorted by timestamp because the file is not in time order | Appendix B.1, W1–W8 | F-10, F-11, F-13 to F-16 |
| 10a | Reason codes | Appendix B.1, R1–R2 | F-13, F-14 |
| 11 | AP management frames by subtype and recipient | `tshark -r wlan.pcap -Y 'wlan.fc.type == 0 && wlan.bssid == 00:23:69:61:00:d0 && wlan.sa == 00:23:69:61:00:d0' -T fields -e wlan.fc.subtype -e wlan.da \| sort \| uniq -c \| sort -nr` | F-12 |
| 12 | Disassociation count | `tshark -r wlan.pcap -Y 'wlan.fc.type_subtype == 0x0a && wlan.sa == 00:23:69:61:00:d0 && wlan.da == 1c:4b:d6:69:cd:07' \| wc -l` | F-13 |
| 13 | Broadcast deauthentication count | `tshark -r wlan.pcap -Y 'wlan.fc.type_subtype == 0x0c && wlan.sa == 00:23:69:61:00:d0 && wlan.da == ff:ff:ff:ff:ff:ff' \| wc -l` | F-14 |
| 14 | Traffic over time | Wireshark → Statistics → I/O Graph | F-11 |

**Corrections to the working notes:**

| Original | Problem | Corrected |
|---|---|---|
| `wlan[1] && 0x40 == 0x40` | Transcription error in the write-up only. The command as executed used bitwise `&`, so the F-03 count stands. | `(wlan[1] & 0x40) = 0x40` |
| `\| -T fields -e …` | `-T` and `-e` were placed after a pipe instead of on the tshark command | Moved onto the tshark command |
| awk `s[i]` | Undefined variable, which printed empty addresses | `sa[i]` |
| `-T fields -e wlan.da \| awk '{print $4}'` | The time was extracted from a field that contained an address | `-T fields -e frame.time` |
| `-R` in single-pass mode | Newer tshark requires `-2` with `-R` | `-Y` |
| `frame.time \| head -1` / `tail -1` | Returns the first and last frames in file order; EX-01 is not in strict time order | Sort on `frame.time_epoch` (step 10) |

### B.1 Event windows and reason codes

Each window is run as two commands. The first counts the matching frames. The second sorts their timestamps and prints the earliest and latest in UTC. Because EX-01 is not in strict time order (L-08), the timestamps are sorted rather than taken in file order.

**W1 — Association Requests from `1c:4b:d6:69:cd:07`** (F-10; Figure 27)

```bash
tshark -r wlan.pcap -Y '(wlan.bssid == 00:23:69:61:00:d0) && (wlan.sa == 1c:4b:d6:69:cd:07) && (wlan.fc.type_subtype == 0x00)' | wc -l

tshark -r wlan.pcap -Y '(wlan.bssid == 00:23:69:61:00:d0) && (wlan.sa == 1c:4b:d6:69:cd:07) && (wlan.fc.type_subtype == 0x00)' -T fields -e frame.time_epoch | sort -n | sed -n '1p;$p' | xargs -I{} date -u -d @{} '+%F %T.%6N'
```

**W2 — Authentication frames from `1c:4b:d6:69:cd:07`** (F-10; Figure 28)

```bash
tshark -r wlan.pcap -Y '(wlan.bssid == 00:23:69:61:00:d0) && (wlan.sa == 1c:4b:d6:69:cd:07) && (wlan.fc.type_subtype == 0x0b)' | wc -l

tshark -r wlan.pcap -Y '(wlan.bssid == 00:23:69:61:00:d0) && (wlan.sa == 1c:4b:d6:69:cd:07) && (wlan.fc.type_subtype == 0x0b)' -T fields -e frame.time_epoch | sort -n | sed -n '1p;$p' | xargs -I{} date -u -d @{} '+%F %T.%6N'
```

**W3 — Protected data burst from `1c:4b:d6:69:cd:07`** (F-11; Figure 29)

```bash
tshark -r wlan.pcap -Y '(wlan.fc.type_subtype == 0x20) && (wlan.fc.protected == 1) && (wlan.bssid == 00:23:69:61:00:d0) && (wlan.sa == 1c:4b:d6:69:cd:07)' | wc -l

tshark -r wlan.pcap -Y '(wlan.fc.type_subtype == 0x20) && (wlan.fc.protected == 1) && (wlan.bssid == 00:23:69:61:00:d0) && (wlan.sa == 1c:4b:d6:69:cd:07)' -T fields -e frame.time_epoch | sort -n | sed -n '1p;$p' | xargs -I{} date -u -d @{} '+%F %T.%6N'
```

**W4 — Disassociation frames from the AP to `1c:4b:d6:69:cd:07`** (F-13; Figure 30)

```bash
tshark -r wlan.pcap -Y '(wlan.fc.type_subtype == 0x0a) && (wlan.bssid == 00:23:69:61:00:d0) && (wlan.sa == 00:23:69:61:00:d0) && (wlan.da == 1c:4b:d6:69:cd:07)' | wc -l

tshark -r wlan.pcap -Y '(wlan.fc.type_subtype == 0x0a) && (wlan.bssid == 00:23:69:61:00:d0) && (wlan.sa == 00:23:69:61:00:d0) && (wlan.da == 1c:4b:d6:69:cd:07)' -T fields -e frame.time_epoch | sort -n | sed -n '1p;$p' | xargs -I{} date -u -d @{} '+%F %T.%6N'
```

**W5 — Broadcast deauthentication frames from the AP** (F-14; Figure 31)

```bash
tshark -r wlan.pcap -Y '(wlan.fc.type_subtype == 0x0c) && (wlan.bssid == 00:23:69:61:00:d0) && (wlan.sa == 00:23:69:61:00:d0) && (wlan.da == ff:ff:ff:ff:ff:ff)' | wc -l

tshark -r wlan.pcap -Y '(wlan.fc.type_subtype == 0x0c) && (wlan.bssid == 00:23:69:61:00:d0) && (wlan.sa == 00:23:69:61:00:d0) && (wlan.da == ff:ff:ff:ff:ff:ff)' -T fields -e frame.time_epoch | sort -n | sed -n '1p;$p' | xargs -I{} date -u -d @{} '+%F %T.%6N'
```

**W6 — Data from `de:ad:be:ef:13:37` to `00:23:69:61:00:ce`** (F-16; Figure 32)

```bash
tshark -r wlan.pcap -Y '(wlan.fc.type == 2) && (wlan.bssid == 00:23:69:61:00:d0) && (wlan.sa == de:ad:be:ef:13:37) && (wlan.da == 00:23:69:61:00:ce)' | wc -l

tshark -r wlan.pcap -Y '(wlan.fc.type == 2) && (wlan.bssid == 00:23:69:61:00:d0) && (wlan.sa == de:ad:be:ef:13:37) && (wlan.da == 00:23:69:61:00:ce)' -T fields -e frame.time_epoch | sort -n | sed -n '1p;$p' | xargs -I{} date -u -d @{} '+%F %T.%6N'
```

**W7 — Data from `00:23:69:61:00:ce` to `de:ad:be:ef:13:37`** (F-16; Figure 33)

```bash
tshark -r wlan.pcap -Y '(wlan.fc.type == 2) && (wlan.bssid == 00:23:69:61:00:d0) && (wlan.sa == 00:23:69:61:00:ce) && (wlan.da == de:ad:be:ef:13:37)' | wc -l

tshark -r wlan.pcap -Y '(wlan.fc.type == 2) && (wlan.bssid == 00:23:69:61:00:d0) && (wlan.sa == 00:23:69:61:00:ce) && (wlan.da == de:ad:be:ef:13:37)' -T fields -e frame.time_epoch | sort -n | sed -n '1p;$p' | xargs -I{} date -u -d @{} '+%F %T.%6N'
```

**W8 — Successful Association Response to `de:ad:be:ef:13:37`** (F-15; Figure 34)

```bash
tshark -r wlan.pcap -Y '(wlan.fc.type_subtype == 0x01) && (wlan.fixed.status_code == 0x0000) && (wlan.da == de:ad:be:ef:13:37)' | wc -l

tshark -r wlan.pcap -Y '(wlan.fc.type_subtype == 0x01) && (wlan.fixed.status_code == 0x0000) && (wlan.da == de:ad:be:ef:13:37)' -T fields -e frame.time_epoch | sort -n | sed -n '1p;$p' | xargs -I{} date -u -d @{} '+%F %T.%6N'
```

**R1 — Reason codes of the disassociation frames** (F-13; Figure 35)

```bash
tshark -r wlan.pcap -Y '(wlan.fc.type_subtype == 0x0a) && (wlan.bssid == 00:23:69:61:00:d0) && (wlan.sa == 00:23:69:61:00:d0) && (wlan.da == 1c:4b:d6:69:cd:07)' -T fields -e wlan.fixed.reason_code | sort | uniq -c
```

**R2 — Reason codes of the broadcast deauthentication frames** (F-14; Figure 35)

```bash
tshark -r wlan.pcap -Y '(wlan.fc.type_subtype == 0x0c) && (wlan.bssid == 00:23:69:61:00:d0) && (wlan.sa == 00:23:69:61:00:d0) && (wlan.da == ff:ff:ff:ff:ff:ff)' -T fields -e wlan.fixed.reason_code | sort | uniq -c
```

## Appendix C — Timeline (17 September 2010)

| Time | Event | Ref |
|---|---|---|
| 15:56:41.085810 | Capture begins | §5.2 |
| 15:58:51.773 | `1c:4b:d6:69:cd:07` begins repeated Authentication and Association Requests | F-10 |
| 15:59:03.242 | Broadcast deauthentication frames carrying the AP's address begin (reason 7) | F-14 |
| 15:59:42.220 | `1c:4b:d6:69:cd:07` broadcast data burst begins | F-11 |
| 15:59:42.221 | AP disassociation frames to `1c:4b:d6:69:cd:07` begin (reason 7), 1 ms later | F-13 |
| 16:00:47.612 | Last Authentication and Association Request; last disassociation frame (16:00:47.611) | F-10, F-13 |
| 16:00:50.973 | Broadcast data burst ends (42,816 frames) | F-11 |
| 16:00:57.673 | Last broadcast deauthentication frame (2,454 in total) | F-14 |
| 16:01:34.321 | AP accepts association from `de:ad:be:ef:13:37` | F-15 |
| 16:01:38.611 | `00:23:69:61:00:ce` begins sending to `de:ad:be:ef:13:37` (654 frames) | F-16 |
| 16:02:14.182 | `de:ad:be:ef:13:37` begins sending to `00:23:69:61:00:ce` (740 frames) | F-16 |
| 16:03:11.305 | Last frame `00:23:69:61:00:ce` → `de:ad:be:ef:13:37` | F-16 |
| 16:03:32.837 | Last frame `de:ad:be:ef:13:37` → `00:23:69:61:00:ce` | F-16 |
| 16:03:34.662764 | Capture ends | §5.2 |

## Appendix D — Indicator Index

| Indicator | Type | Ref |
|---|---|---|
| `00:23:69:61:00:d0` / "Ment0rNet" / channel 2 | AP (BSSID, SSID) | F-01 |
| `00:23:69:61:00:ce` | Probably the AP's management interface | F-07 |
| `00:11:22:33:44:55` | Joe's station | F-05 |
| `1c:4b:d6:69:cd:07` | Suspected attacking station (key recovery) | F-09 to F-11 |
| `de:ad:be:ef:13:37` | Suspected attacking station (hand-set address) | F-08, F-16 |

## Appendix E — Figures

Figures 1–26 are published in `figs/`. Figures 27–35 (sorted-window and reason-code captures) are not published; the commands and results they show are given in Appendix B.1.

| Fig | File | Shows |
|---|---|---|
| 1 | `figs/1-tcpdump-beacon.png` | Beacon frames |
| 2 | `figs/1-tshark-no-beacon-config-probe-response.png` | Beacon and Probe Response filter |
| 3 | `figs/1-tshark-no-beacon-config-probe-response-uniq-count.png` | BSSID count (174) |
| 4 | `figs/2-protected-flag.png` | Protected flag on a data frame |
| 5 | `figs/2-protected-count.png` | Total vs protected data frames |
| 6 | `figs/4-tshark-total-prototected-frames.png` | tshark protected count |
| 7 | `figs/3-association-response-flags.png` | Successful Association Response |
| 8 | `figs/3-successful-association-response-stats.png` | Associations per station |
| 9 | `figs/4-encrypted-frames-per-mac.png` | Frames by source |
| 10 | `figs/4-encypted-destination-frames.png` | Frames by destination |
| 11 | `figs/4-encypted-frames-source-destination-perc.png` | Frames by pair, with percentages |
| 12 | `figs/5-joe-sent-perc.png` | Joe's destinations |
| 13 | `figs/7-suspicious-type-subtype-dist.png` | `1c:4b` frame types |
| 14 | `figs/7-suspicious-association-request-start-end.png` | `1c:4b` Association Request window |
| 15 | `figs/7-suspicious-authentication-requests-start-end.png` | `1c:4b` Authentication window |
| 16 | `figs/5-strange-station-start-end.png` | Data-burst window |
| 17 | `figs/5-strange-start-end-graph.png` | I/O graph spike |
| 18 | `figs/6-management-frame-by-sender.png` | Management frames by sender |
| 19 | `figs/6-management-outbound.png` | AP management frames by recipient |
| 20 | `figs/6-management-oubound-by-subtype.png` | AP management frames by subtype |
| 21 | `figs/6-management-bssid-unknown-start-end.png` | Disassociation window |
| 22 | `figs/6-management-deauthentication-broadcast-start-end.png` | Deauthentication window |
| 23 | `figs/5-bssid-send.png` | AP data destinations |
| 24 | `figs/5-bssid-interface-send-stats.png` | `00:23:69:61:00:ce` destinations |
| 25 | `figs/5-unknown-station-send-distribution.png` | `de:ad:be:ef:13:37` destinations |
| 26 | `figs/5-strange-with-interface-start-end.png` | `de:ad:be:ef` ↔ `00:23:69:61:00:ce` window |
| 27 | `figs/8-w1-1c4b-association-request-window.png` (not published) | W1 count and sorted window |
| 28 | `figs/8-w2-1c4b-authentication-window.png` (not published) | W2 count and sorted window |
| 29 | `figs/8-w3-1c4b-data-burst-window.png` (not published) | W3 count and sorted window |
| 30 | `figs/8-w4-ap-disassociation-to-1c4b-window.png` (not published) | W4 count and sorted window |
| 31 | `figs/8-w5-ap-broadcast-deauth-window.png` (not published) | W5 count and sorted window |
| 32 | `figs/8-w6-deadbeef-to-ap-interface-window.png` (not published) | W6 count and sorted window |
| 33 | `figs/8-w7-ap-interface-to-deadbeef-window.png` (not published) | W7 count and sorted window |
| 34 | `figs/8-w8-deadbeef-association-accepted.png` (not published) | W8 count and sorted window |
| 35 | `figs/8-reason-codes.png` (not published) | R1 and R2 reason-code counts |

## Appendix F — Glossary

| Term | Meaning |
|---|---|
| AP / WAP | Wireless access point. |
| BSSID | The MAC address that identifies an AP's wireless network. |
| SSID | The human-readable network name. |
| Beacon / Probe Response | Management frames in which an AP announces itself, either periodically or in reply to a station's probe request. |
| Protected flag | Header bit showing that a frame's contents are encrypted. |
| WEP | Wired Equivalent Privacy, an obsolete 802.11 cipher whose key can be calculated once enough encrypted frames are collected. |
| IV | Initialisation vector: a per-frame value in WEP; collecting many IVs is what allows the key to be recovered. |
| ARP replay | Re-sending a captured encrypted ARP request so the AP generates new frames with new IVs. |
| Fake authentication | Repeatedly authenticating and associating so the AP will accept frames from the attacker's address. |
| Deauthentication / Disassociation | Management frames that end a station's connection. They carry no sender authentication, so they can be forged. |
| Locally administered address | A MAC address set by software or by hand, identified by bit 1 of the first byte being set. |
| ToDS / FromDS | Header flags showing whether a frame is travelling to or from the AP's wired side; used to tell injected frames from relayed ones. |
