# Ann's Rendezvous: Network Forensic Investigation

Investigation of a 2,487-packet capture to find a missing suspect's accounts, contacts, communications and planned whereabouts, reported to professional forensic standards.

**Full report:** [`ann-rendezvous-forensic-report.md`](./ann-rendezvous-forensic-report.md)

> Training scenario. All people, accounts and events are fictional. Credentials are withheld from this repository.

---

## The case

After being released on bail, Ann Dercover disappeared. Investigators supplied a packet capture from her home network and her laptop's MAC address. They asked for her aliases and credentials, her contacts, transcripts of her conversations, any files she transferred, and any indication of where she went.

## What I found

- **Device.** DHCP traffic tied the supplied MAC address to the host `ann-laptop` at `192.168.30.108`.
- **Account and credentials.** The laptop logged in to the AOL account `sneakyg33ky@aol.com` seven times, over SMTP and IMAP. The mail server offered encryption (STARTTLS), but the client never used it, so the password was recovered from the traffic. It was the same for both services.
- **Communications.** In under three minutes, the account sent three emails:
  - a fake-passport request to `inter0pt1c@aol.com`;
  - "heading out of town" to `d4rktangent@gmail.com`;
  - a romantic message to `mistersekritx@aol.com` with an attachment.

  Mailbox synchronisation also showed an earlier message to Ann from `inter0pt1c@aol.com`, marked as answered.
- **File.** The attachment, `secretrendezvous.docx`, names a fountain near a rendezvous point, says the sender is bringing cash, and embeds a map of an address in **Playa del Carmen, Mexico**.
- **Conclusion.** The evidence indicates a planned meeting in Playa del Carmen with "Mr. X", and intended travel on false documents. It does not show that anyone travelled.

![Map image recovered from the email attachment](./figs/6-extracted-image.png)

## How the investigation was done

1. **Preserve the evidence.** Hashed the capture (SHA-256) and recorded its properties with `capinfos`.
2. **Profile the traffic.** Reviewed protocol statistics, which pointed to SMTP and IMAP.
3. **Attribute the host.** Used DHCP to link the MAC address, host name and IP address.
4. **Find the relevant sessions.** Searched packet content for keywords, then for every email address found.
5. **Recover credentials.** Extracted SMTP AUTH and IMAP LOGIN commands, decoded the base64 values, and matched the passwords by hash comparison rather than printing them.
6. **Reconstruct mailbox activity.** Mapped seven TCP sessions, showing each message being sent and then saved to "Sent Items".
7. **Recover and analyse files.** Exported the emails, extracted the attachment and its embedded image, read the document metadata, and hashed every derived file.
8. **Review web and DNS traffic.** Found no travel, map or booking activity, and recorded that as a negative result.
9. **Correct for clock error.** Timestamps the laptop embedded in its own web requests showed its clock running about 49 seconds slow. That fully explains the gap between each email's Date header and when it was sent.

## What makes the report rigorous

- **Each fact is stated once.** Findings are numbered (F-01 to F-18) and every other section refers to them by ID, so the report cannot contradict itself.
- **Facts are kept separate from opinions.** Each opinion states its basis, the alternative explanations considered, and a confidence level from a defined scale.
- **Key facts are confirmed independently.** Each one comes from at least two methods; for example, email content was confirmed by object export, stream reconstruction and pattern matching.
- **The work can be repeated.** Every step is in a command log, and every derived file is hashed.
- **Limits are stated.** These include that no acquisition hash was supplied with the capture, and that one anomaly remains unresolved.

## Timeline (UTC, 17 May 2011)

| Time | Event |
| :--- | :--- |
| 19:25 | Ann's inbox receives "heya" from `inter0pt1c@aol.com` |
| 19:32:03 | Laptop joins the network as `ann-laptop` (`192.168.30.108`) |
| 19:33:07 | Fake-passport request sent to `inter0pt1c@aol.com` |
| 19:34:16 | "Heading out of town" sent to `d4rktangent@gmail.com` |
| 19:35:17 | Rendezvous message and map sent to `mistersekritx@aol.com` |
| 19:35:47 | Capture ends |

## Tools and skills

**Tools:** Wireshark, tshark, capinfos, ngrep, sha256sum, base64, Thunderbird, LibreOffice, unzip, SIFT Workstation.

**Skills:** PCAP analysis · protocol analysis (DHCP, SMTP, IMAP, HTTP, DNS) · credential recovery · TCP stream reconstruction · file carving and metadata analysis · timeline reconstruction and clock-skew correction · evidence integrity and chain of custody · forensic report writing.

## Repository contents

```
.
├── README.md                              # This summary
├── ann-rendezvous-forensic-report.md      # Full forensic report (public, redacted edition)
└── figs/                                  # Screenshots cited in the report (credentials blurred)
```
