# HackMe, Inc.: Wireless LAN Forensic Investigation

Investigation of a 7-minute 802.11 capture to explain why a company's sole Wi-Fi user kept getting disconnected and was then locked out of his own access point. Reported to professional forensic standards.

**Full report:** [`hackme-wlan-forensic-report.md`](./hackme-wlan-forensic-report.md)

> Training scenario. All people, organisations, devices and events are fictional.

---

## The case

Joe, sysadmin at HackMe, Inc., is the only user of the company's wireless access point. His connection kept dropping, and then he could no longer log in to administer the AP. He handed over a packet capture and his own MAC address. Meanwhile, a fugitive was believed to be hiding in the building next door, looking for a way to get online.

## What I found

- **One access point, encrypted.** BSSID `00:23:69:61:00:d0`, SSID "Ment0rNet", channel 2. All 59,274 data frames were encrypted, and no hidden AP was present.
- **Two stations that should not be there.** Besides Joe's station, `1c:4b:d6:69:cd:07` was accepted 68 times and `de:ad:be:ef:13:37` once.
- **An attack consistent with WEP key recovery.** Over 68 seconds, `1c:4b:d6:69:cd:07` repeatedly authenticated and associated, and sent 42,816 encrypted frames to the broadcast address, about 620 per second (72% of all data frames). This is the pattern of an ARP-replay attack, which generates enough encrypted traffic to calculate a WEP key.
- **Why Joe was dropped.** During the attack, 2,454 deauthentication frames carrying the AP's address were broadcast, which disconnects every client on the network.
- **What happened next.** 43 seconds after the attack ended, the AP accepted a station with a hand-set address (`de:ad:be:ef:13:37`). Over the next two minutes it exchanged 1,394 encrypted frames, in both directions, with what is probably the AP's own management interface. Two-way encrypted traffic indicates that station held the network key. That is consistent with an intruder logging in to the AP, which would explain Joe's lockout.
- **Conclusion.** The attack probably succeeded (Moderate to High confidence). Decrypting the capture with the recovered key is the step that would confirm it and show what the intruder did.

## Timeline (17 September 2010)

| Time | Event |
|---|---|
| 15:58:51 | Unknown station begins repeated authentication and association |
| 15:59:03 | Broadcast deauthentication flood begins; clients are disconnected |
| 15:59:42–16:00:50 | 42,816-frame broadcast burst (key-recovery traffic); the AP rejects it within 1 ms |
| 16:00:57 | Deauthentication flood ends |
| 16:01:34 | AP accepts a station with a hand-set address |
| 16:01:38–16:03:32 | That station and the AP's management interface exchange 1,394 encrypted frames |

## How the investigation was done

1. **Identify the AP.** Used Beacon and Probe Response frames, filtering on the ESS and IBSS capability bits, to rule out a hidden AP.
2. **Check encryption.** Compared the number of protected data frames with the total, using both tcpdump byte-offset filters and tshark.
3. **List the stations.** Used successful Association Responses to see which stations the AP accepted, then broke down traffic by source and destination pair.
4. **Profile each anomalous station.** Broke down its frames by type and subtype, recorded the first and last of each, and plotted traffic over time.
5. **Analyse management frames.** Examined disassociation and deauthentication frames by recipient and timing, keeping in mind that 802.11 management frames can be forged.
6. **Build the timeline.** Correlated everything above, and compared the attack's signature against the alternative of a malfunctioning device.

## What makes the report rigorous

- **Each fact is stated once.** Findings are numbered (F-01 to F-16) and every other section refers to them by ID.
- **Facts are kept separate from opinions.** Each opinion states its basis, the alternatives considered, and a confidence level from a defined scale.
- **The evidence's own limits are stated.** Because management frames can be forged, the report attributes those frames to the address they carry, not to a device. No MAC address is attributed to a person.
- **The method was audited.** Errors in the working commands were found and corrected, and the corrections are documented in the command log. The audit also found that the capture is not in strict time order, so event windows are derived from timestamps rather than file position.
- **Every hypothesis has a test.** The report names the check that would confirm or refute each opinion: reason codes, sequence-number analysis, ToDS/FromDS split, and decryption.

## Tools and skills

**Tools:** tcpdump (BPF byte-offset filters), Wireshark, tshark, capinfos, awk, sort, uniq.

**Skills:** 802.11 frame analysis (management, control and data frames) · WLAN reconnaissance · encryption assessment · anomaly detection and traffic profiling · recognising wireless attack signatures (fake authentication, ARP replay, deauthentication flood) · timeline reconstruction · evidence-based reporting.

## Repository contents

```
.
├── README.md                          # This summary
├── hackme-wlan-forensic-report.md     # Full forensic report
└── figs/                              # Screenshots cited in the report
```
