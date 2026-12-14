# Network Forensic Examination Report
## "Ann's Rendezvous": examination of `evidence-packet-analysis.pcap`

| Control | Detail |
|---|---|
| Case reference | Portfolio training case (no reference assigned) |
| Report version | 1.0 (public, redacted edition) |
| Report date | 30 November 2026 |
| Examiner | Joseph Wynn; see §4 |
| Requesting party | Investigating officers (training scenario) |
| Distribution | Public portfolio edition. Credentials are withheld (§5.4); a sealed edition holds the unredacted values. |
| Nature of matter | Training scenario. All persons, accounts and events are fictional and belong to the "Ann's Rendezvous" case study (§4.6) in Sherri Davidoff and Jonathan Ham, *Network Forensics: Tracking Hackers through Cyberspace* (Pearson, 2012). |

**Conventions used in this report**

- **EX-nn** identifies an exhibit (§5). **F-nn** is a factual finding (§8). **O-nn** is an opinion (§9).
- Each fact is stated once, in §8. Every other section refers to it by ID.
- Times are UTC by the capture clock (EX-01) unless marked otherwise. §8.7 gives the correction for the laptop clock.
- Frame numbers are Wireshark frame numbers. "Stream" means the Wireshark `tcp.stream` index.

---

## 1. Summary of Conclusions

1. The laptop with MAC address `00:21:70:4d:4f:ae` identified itself as `ann-laptop` and held IP address `192.168.30.108` throughout the capture (F-01, F-02).
2. That laptop authenticated seven times as the AOL account `sneakyg33ky@aol.com`, over SMTP and IMAP. All seven sessions used the same password, and all were sent without encryption although the mail servers offered it (F-04 to F-06).
3. In under three minutes, the account sent three emails (F-07 to F-09) and saved a copy of each to its "Sent Items" folder (F-10):
   - a request to `inter0pt1c@aol.com` for a fake passport;
   - a message to `d4rktangent@gmail.com` cancelling lunch and saying the sender was leaving town;
   - a romantic message to `mistersekritx@aol.com` with the attachment `secretrendezvous.docx`.
4. The attachment names a fountain near a rendezvous point, says the sender is bringing cash, and embeds a map of an address in Playa del Carmen, Mexico (F-13).
5. In my opinion, the evidence indicates a planned meeting in Playa del Carmen between the account's user and `mistersekritx@aol.com`, with intended travel on false documents (O-04, O-05). It does not establish that anyone travelled, and attributing the activity to Ann Dercover as a person is an inference (O-02).

---

## 2. Instructions and Scope

**Background provided.** Ann Dercover disappeared after being released on bail. Investigators supplied EX-01, a capture from her home network, and stated that her laptop's MAC address is `00:21:70:4D:4F:AE`.

**Questions put to the examiner (verbatim intent):**

| Q | Question |
|---|---|
| Q1 | Identify any online aliases or addresses, and the corresponding account credentials, that the suspect may use. |
| Q2 | Identify who Ann communicated with, including email addresses and other identifying information. |
| Q3 | Extract any transcripts of Ann's conversations. |
| Q4 | Recover any files of interest that Ann transferred or received. |
| Q5 | Determine whether there are indications of Ann's physical whereabouts, with supporting evidence. |

**In scope:** all traffic in EX-01 and any objects derived from it.

**Out of scope:**
- Acquisition of the capture, which was done by others.
- Examination of the laptop itself.
- Records held by service providers.
- Identification of the real-world persons behind any account.

**Network context supplied with the case:**
- Internal network `192.168.30.0/24`.
- DMZ `10.30.30.0/24`.
- `172.30.1.0/24` is to be treated as "the Internet".

The external mail servers observed in the capture (`64.12.168.40`, `205.188.58.10`) fall outside `172.30.1.0/24`. I record this discrepancy, but it does not affect the findings.

---

## 3. Standards Applied

The examination followed the principles of:

- **ISO/IEC 27037** (identification, collection and preservation of digital evidence);
- **ISO/IEC 27042** (analysis and interpretation of digital evidence);
- **NIST SP 800-86** (integrating forensic techniques into incident response);
- **SWGDE best-practice guidance.**

In practice, this means:

1. Original evidence was not altered. All work was done on a verified copy.
2. Each step is recorded so that another examiner can repeat it and obtain the same result (Appendix B).
3. Material findings were confirmed by at least two independent methods where possible (§7.3).
4. Fact is reported separately from opinion. Opinions state their basis, the alternatives considered, and a confidence level.

---

## 4. Examiner

Joseph Wynn. Background and other work: [joewynn.github.io](https://joewynn.github.io).

This is a training examination, conducted and reported to professional standards for portfolio purposes.

---

## 5. Evidence Register and Integrity

### 5.1 Exhibits

| ID | Item | Description | Size | SHA-256 | Derived from |
|---|---|---|---|---|---|
| EX-01 | `evidence-packet-analysis.pcap` | Packet capture of Ann's home network | 1,548 kB; 2,487 packets | `6ffbd3fb6c976c299fd7826b802e096270fd5be27e8d4d6762ef96b3e30c3b4c` | Supplied by investigators |
| EX-02 | `need a favor.eml` | Exported email | 1,400 B | `e6bee748e7886c13a30b27ebe2ea86f8eb2e909a65af3fa0632e36914ed3e059` | EX-01, IMF export |
| EX-03 | `lunch next week.eml` | Exported email | 1,460 B | `da4ecc7afef237e118b120bd47d2b275cec22864dceab4040e44324e38d9385e` | EX-01, IMF export |
| EX-04 | `rendezvous.eml` | Exported email with attachment | 282,853 B | `90049368e66b02b1c05853ff26e73b22bb50a58ef2830630cdd78d853860b1e9` | EX-01, IMF export |
| EX-05 | `(1).eml` | Exported object containing only a line break (CRLF); no evidential content | 2 B | `7eb70257593da06f682a3ddda54a9d260d4fc514f645237f5ca74b08f8da61a6` | EX-01, IMF export |
| EX-06 | `secretrendezvous.docx` | Attachment | 201 KB | `24601c174587be4ddfff0b9e6d598618c6abfcfadb16f7dd6dbd7a24aed6fec8` | EX-04 |
| EX-07 | `word/media/image1.png` | Image embedded in the attachment | Not recorded | `7dc8b5a245a0ba9e7a456e718316c4fb0ab5ae59d34833f415a429a5b8a6b437` | EX-06 |
| EX-08 | `docProps/core.xml` | Document metadata | — | `674e5bf07dfb37fc44a5320f1bc5cb174520ce15871512aa635dc505265626b5` | EX-06 |
| EX-09 | `docProps/app.xml` | Document metadata | — | `610c1232fbac75730b7df5dee3edc645885be993d193a942b8706107a9b26491` | EX-06 |

### 5.2 Properties of EX-01 (from `capinfos`)

| Property | Value |
|---|---|
| Format and encapsulation | pcap (libpcap); Ethernet; one interface |
| Timestamp precision | Microseconds |
| Snapshot length | 65,535 bytes, so packets were captured in full |
| First packet | 2011-05-17 19:32:01.419886 UTC |
| Last packet | 2011-05-17 19:35:47.318177 UTC |
| Duration | 225.898291 s |
| Strict time order | True |
| SHA-1 | `55f43dbf5bc03a2b73c9a5e5e8bffdba73e25668` |

### 5.3 Integrity verification

| Check | Result |
|---|---|
| SHA-256 of EX-01 on receipt: `sha256sum` compared with `capinfos` | Values match |
| SHA-256 of EX-01 after analysis | Not performed. EX-01 was only read, never modified, but no post-analysis hash was taken to prove it |
| Hash supplied by the acquiring party | None supplied (see §11, L-01) |

### 5.4 Handling of sensitive values

The account password recovered in F-04 to F-06 is withheld from this edition. So is its base64 form, because base64 can be decoded by anyone. Where a password needs to be compared, the report gives a SHA-256 fingerprint instead, which proves the values match without revealing them.

---

## 6. Tools and Environment

| Tool | Version | Purpose |
|---|---|---|
| SIFT Workstation (Ubuntu) | Not recorded | Analysis platform |
| Wireshark / tshark | Not recorded | Dissection, filtering, stream reconstruction, object export |
| capinfos | Not recorded | Capture metadata and hashing |
| ngrep | Not recorded | Searching packet content for patterns |
| GNU coreutils (`sha256sum`, `base64`) | Not recorded | Hashing and decoding |
| Mozilla Thunderbird | Not recorded | Rendering EX-04 and saving the attachment |
| LibreOffice Writer | Not recorded | Rendering EX-06 |
| unzip | Not recorded | Extracting the DOCX container |

Tool versions were not recorded at the time of analysis. The commands used are listed in Appendix B.

---

## 7. Methodology

### 7.1 Procedure

1. **Preservation.** Hash EX-01 and record its properties (§5).
2. **Traffic profile.** Review the Wireshark Protocol Hierarchy to see which protocols are present (F-03).
3. **Host attribution.** Filter DHCP traffic on the supplied MAC address and examine the client's request and the server's reply (F-01, F-02).
4. **Content triage.** Search with ngrep, first for keywords and then for the email addresses identified (Appendix B, steps 4–5).
5. **Authentication analysis.** Extract SMTP AUTH and IMAP LOGIN commands and follow each TCP stream in full (F-04 to F-06).
6. **Session mapping.** List every IMAP command by frame and stream to reconstruct what each session did (F-10, F-11).
7. **Object recovery.** Export email objects, save the attachment, unzip the DOCX container, and hash every derived file (F-12 to F-14).
8. **Web and DNS review.** Analyse requests, POST methods and DNS queries (F-15, F-16).
9. **Time normalisation.** Measure the laptop's clock offset from timestamps the laptop itself embedded in its traffic (F-17, F-18).

### 7.2 Time normalisation

All times are reported in UTC by the capture clock. Times written by the laptop, such as email `Date:` headers, are in UTC−06:00 and run about 49 s behind the capture clock (F-18). They are reported as recorded, with the corrected value shown where it matters.

### 7.3 Corroboration matrix

Each material fact was obtained by more than one independent method.

| Fact | Method 1 | Method 2 | Method 3 |
|---|---|---|---|
| Email content (EX-02 to EX-04) | tshark IMF export | Followed SMTP TCP stream | ngrep content match |
| Sent copies | IMAP APPEND commands (F-10) | IMAP FETCH response (F-11) | — |
| Account credentials | tshark field extraction | Followed stream, decoded manually | Hash comparison (F-06) |
| Laptop IP address | DHCP ACK (F-02) | Source address of all SMTP and IMAP sessions | — |
| Frame numbering | ngrep packet ordinals | tshark frame numbers (both give frame 1615 for the same packet) | — |
| Laptop clock offset | Email Date header vs SMTP AUTH | Browser `dt=` timestamps | Analytics cookie timestamp |

---

## 8. Examination Findings (factual)

### 8.1 Traffic profile and host attribution

**F-01 — DHCP Request (frames 2–4, 19:32:03.166 UTC).**
- Source MAC is `00:21:70:4d:4f:ae`, whose manufacturer prefix (OUI) is assigned to Dell.
- The client broadcasts three DHCP Requests, all with transaction ID `0x6a3f4b0c`.
- Option 12 gives the host name `ann-laptop`. Option 50 requests the address `192.168.30.108`. Option 60 gives the vendor class `MSFT 5.0`.
- No DHCP Discover or Offer appears in the capture.
- *Figure 3.*

**F-02 — DHCP ACK (frame 5, 19:32:03.167 UTC).**
- Sent from `192.168.30.10` (MAC `d0:d0:fd:c4:09:94`, Cisco OUI).
- Assigns `192.168.30.108` to `00:21:70:4d:4f:ae` with client name (option 81) `ann-laptop.example.com`.
- Lease 3,600 s, renewal 1,800 s, rebinding 3,150 s.
- Subnet mask `255.255.255.0`, router `192.168.30.10`, DNS server `10.30.30.20`, NetBIOS node type H-node.
- *Figure 4.*

**F-03 — Protocol hierarchy.**
- All 2,487 frames are Ethernet/IPv4.
- By packets: TCP 80.4%, UDP 19.3%, DNS 13.2%, IMAP 11.7%, SMTP 10.8%, HTTP 4.5%.
- HTTP accounts for 50.4% of bytes.
- Internet Message Format objects appear under both SMTP (3) and IMAP (2).
- *Figure 1.*

### 8.2 Authentication

**F-04 — SMTP authentication.** All three SMTP sessions run from `192.168.30.108` to `64.12.168.40:587`.

| Stream | Client port | Server banner | AUTH command frame | Password frame | Time (UTC) | Result |
|---|---|---|---|---|---|---|
| 25 | 1684 | `mtaout-ma05.r1000.mx.aol.com` | 1575 | 1579 | 19:33:06.411821 | `235 2.7.0 Authentication successful` |
| 30 | 1687 | `mtaout-ma02.r1000.mx.aol.com` | 1737 | 1741 | 19:34:15.686580 | `235 2.7.0 Authentication successful` |
| 32 | 1689 | `mtaout-ma06.r1000.mx.aol.com` | 1813 | 1817 | 19:35:16.147333 | `235 2.7.0 Authentication successful` |

In each session:
- The client greets the server with `EHLO annlaptop`.
- The server's capability list includes `250-STARTTLS`. The client does not issue `STARTTLS`.
- The client sends `AUTH LOGIN`. The username is sent base64-encoded as `c25lYWt5ZzMza3k=`, which decodes to `sneakyg33ky`. The password is likewise base64-encoded and is withheld (§5.4).
- *Figures 5, 9–11.*

**F-05 — IMAP authentication.** All four IMAP sessions run from `192.168.30.108` to `205.188.58.10:143`. Each sends `LOGIN "sneakyg33ky@aol.com" "[withheld]"` in plaintext, and each session then proceeds to further mailbox commands.

| Stream | Client port | LOGIN frame | Time (UTC) |
|---|---|---|---|
| 26 | 1685 | 1607 | 19:33:08.112857 |
| 27 | 1686 | 1633 | 19:33:20.291959 |
| 31 | 1688 | 1769 | 19:34:17.477316 |
| 33 | 1690 | 2154 | 19:35:23.535898 |

*Figures 6, 8.*

**F-06 — Password identity.**
- The decoded SMTP password (frames 1579, 1741, 1817) and the IMAP password (frames 1607, 1633, 1769, 2154) are byte-for-byte identical.
- SHA-256 fingerprint of the password, first 16 hex characters: `e73228a4bd9f3f2e`.

### 8.3 Outbound email

All three messages have:
- `From: "Ann Dercover" <sneakyg33ky@aol.com>`;
- `X-Mailer: Microsoft Outlook Express 6.00.2900.2180`;
- a `Message-ID` ending in `$6b1ea8c0@annlaptop>`;
- a quoted-printable text body plus an HTML copy of the same text.

Message bodies are reproduced in full in Appendix D.

**F-07 — "need a favor" (stream 25).**
- `MAIL FROM:<sneakyg33ky@aol.com>`; `RCPT TO:<inter0pt1c@aol.com>` (frame 1583).
- Message data sent in frame 1587 at 19:33:07.203874.
- `Date: Tue, 17 May 2011 13:32:17 -0600`.
- `Message-ID: <00ab01cc14c9$227de600$6b1ea8c0@annlaptop>`.
- Server reply: `250 2.0.0 Ok: queued as CE12AE0000B0`.
- The body asks to be "hook[ed] up quick with that fake passport".
- *Figure 9.*

**F-08 — "lunch next week" (stream 30).**
- `RCPT TO:<d4rktangent@gmail.com>` (frame 1745).
- Message data sent in frame 1749 at 19:34:16.481132.
- `Date: Tue, 17 May 2011 13:33:26 -0600`.
- `Message-ID: <00b701cc14c9$4bc95710$6b1ea8c0@annlaptop>`.
- Server reply: `queued as 1BE16E00012A`.
- The body cancels lunch: "Heading out of town."
- *Figure 10.*

**F-09 — "rendezvous" (stream 32).**
- `RCPT TO:<mistersekritx@aol.com>` (frame 1821).
- Message data sent in frame 1825 at 19:35:16.962873; the attachment begins in frame 1826.
- `Date: Tue, 17 May 2011 13:34:26 -0600`.
- `Message-ID: <00bc01cc14c9$6fd1bc60$6b1ea8c0@annlaptop>`.
- MIME type `multipart/mixed`, with the attachment `secretrendezvous.docx` (`application/octet-stream`, base64).
- The body reads "Hi sweetheart! Bring your fake passport and a bathing suit. Address attached. love, Ann".
- Server queue ID: not captured (the end of stream 32 falls outside the figure).
- *Figure 11.*

### 8.4 Mailbox activity

**F-10 — Copies saved to "Sent Items".**

| Stream | APPEND frame | Client-supplied date | Declared size | Message |
|---|---|---|---|---|
| 26 | 1613 | `17-May-2011 13:32:17 -0600` | 1,342 B | need a favor |
| 31 | 1777 | `17-May-2011 13:33:26 -0600` | 1,402 B | lunch next week |
| 33 | 2162 | `17-May-2011 13:34:26 -0600` | 282,795 B | rendezvous (with attachment) |

*Figure 8.*

**F-11 — Mailbox synchronisation (stream 27).**
- `SELECT "Sent Items"` (frame 1645).
- `UID FETCH 268:*` (frame 1651). The response (frame 1655) returns UID 272, "need a favor", with flags `$Submitted XAOL-SENT \Seen`.
- `SELECT "INBOX"` (frame 1668).
- `UID FETCH 266:*` (frame 1674), using `BODY.PEEK` of header fields only. The response (frame 1681) returns UID 265:

| Field | Value |
|---|---|
| Subject | "heya" |
| From / Sender / Reply-To | `inter0pt1c@aol.com` |
| To | `sneakyg33ky@aol.com` |
| Date | `Tue, 17 May 2011 15:25:23 -0400 (EDT)` |
| INTERNALDATE | `17-May-2011 15:25:24 -0400` (19:25:24 UTC) |
| Message-ID | `<8CDE2DF4DB7AD5B-1E10-1063@webmail-d019.sysops.aol.com>` |
| Flags | `\Answered \Seen XAOL-RECEIVED XAOL-GOODCHECK-DONE XAOL-READ` |

No message body for UID 265 is present in EX-01. *Figures 7, 8.*

### 8.5 Recovered objects

**F-12 — Exported emails.**
- The IMF export produced EX-02 to EX-05.
- EX-02 to EX-04 are each exactly 58 bytes larger than the matching APPEND size in F-10.
- The SMTP copies contain a `Message-ID:` line; the APPEND copies shown in the IMAP listing do not.
- *Figure 12.*

**F-13 — Attachment content (EX-06, EX-07).**
- EX-06 is an Office Open XML document. Unzipping it yields `word/media/image1.png` (EX-07).
- The document text reads: "Meet me at the fountain near the rendezvous point. Address below. I'm bringing all the cash."
- EX-07 is a map image showing a listing titled "Playa del Carmen", with the address "1 Av. Constituyentes 1 Calle 10 x la 5ta Avenida, Playa del Carmen, 77780, Mexico" and the phone number "01 984 873 4000".
- The image is credited "©2009 Google – Map data ©2009 INEGI".
- *Figures 13–16.*

**F-14 — Document metadata (EX-08, EX-09).**

| Field | Value |
|---|---|
| `dcterms:created` | 2011-05-17T17:05:00Z |
| `dcterms:modified` | 2011-05-17T17:06:00Z |
| `cp:revision` | 1 |
| `cp:lastModifiedBy` / creator | Empty |
| Application / AppVersion | Microsoft Office Word / 12.0000 |
| Template | Normal.dotm |
| Pages / Words / Characters / Characters with spaces | 1 / 14 / 85 / 98 |
| Company | Empty |

*Figures 17–18.*

### 8.6 Web and DNS activity

**F-15 — HTTP.**
- The only page request was `GET /` to `slashdot.org` at 19:32:21.494015.
- All other requests went to content, advertising and analytics hosts, including `a.fsdn.com`, `ad.doubleclick.net`, `googleads.g.doubleclick.net`, `pagead2.googlesyndication.com`, `www.google-analytics.com`, `jlinks.industrybrains.com`, `b.scorecardresearch.com` and `d3f8ykwhia686p.cloudfront.net`.
- No HTTP POST requests are present.
- *Figure 19.*

**F-16 — DNS.**
- `time.windows.com` was queried at 19:32:05.79.
- Between 19:32:26.9 and 19:32:27.8, queries were made for many Slashdot subdomains and external sites (for example `twitter.com`, `www.schneier.com`, `www.facebook.com`, `www.amazon.com`). None of these has a matching HTTP request.
- No query relates to travel, mapping or booking services.
- *Figure 20.*

### 8.7 Clock evidence

**F-17 — Values the laptop placed in its own traffic.** Google ad requests carry the browser's clock as `dt=` (milliseconds since 1970) and its time zone as `u_tz=-360`. An analytics cookie carries the time of the first visit.

| Capture time (UTC) | Value | Laptop clock (UTC) |
|---|---|---|
| 19:32:25.528 | `dt=1305660696241` | 19:31:36.241 |
| 19:32:26.388 | `dt=1305660697449` | 19:31:37.449 |
| 19:32:22.952 | `__utma=…1305660694…` | 19:31:34 |

The time zone value `u_tz=-360` means UTC−06:00. The screen size reported is `utmsr=1270x632`.

**F-18 — Clock offset.**
- The ad timestamps show the laptop clock running 48.9 to 49.3 s behind the capture clock.
- Each email's Date header, converted to UTC, comes about 49 s before that session's SMTP AUTH:
  - 19:32:17 vs 19:33:06.41
  - 19:33:26 vs 19:34:15.69
  - 19:34:26 vs 19:35:16.15

---

## 9. Analysis and Interpretation (opinion)

### 9.1 Confidence scale

| Level | Meaning |
|---|---|
| **High** | Supported by several independent findings, and no reasonable alternative is consistent with the evidence. |
| **Moderate** | Supported by the findings, but a reasonable alternative cannot be excluded on the network evidence alone. |
| **Low** | Consistent with the findings, but weakly supported. |

### 9.2 Opinions

**O-01 — The traffic from `192.168.30.108` came from the laptop with MAC `00:21:70:4d:4f:ae` (`ann-laptop`). Confidence: High.**
- *Basis:* F-01, F-02, and the `EHLO annlaptop` greeting and Message-ID suffix in F-04 and F-07 to F-09.
- *Alternatives considered:* MAC spoofing, which I consider unlikely because three independent identifiers (MAC, DHCP host name, mail-client host name) agree.
- *Note:* F-01 shows a DHCP Request with no Discover. This is consistent with the client reclaiming an address it held previously.

**O-02 — The user of that laptop controlled `sneakyg33ky@aol.com` and presented as "Ann Dercover". Confidence: High for control of the account; Moderate for identity as Ann Dercover.**
- *Basis:* F-04 to F-06 show successful logins with the account password. F-07 to F-09 carry the display name.
- *Alternatives considered:*
  - Another person used the laptop.
  - The credentials were shared with someone else.
- *Limitation:* network evidence attributes activity to a device and an account, not to the person at the keyboard.

**O-03 — Account credentials were exposed in transit. Confidence: High.**
- *Basis:* F-04 and F-05. SMTP AUTH LOGIN uses base64, which is an encoding, not encryption. IMAP LOGIN sent the password as plain text. The server offered STARTTLS and the client did not use it.
- *Further basis:* F-06 shows the same password is used for both sending and reading mail.

**O-04 — The account user planned to meet `mistersekritx@aol.com` at or near the Playa del Carmen address. Confidence: Moderate to High.**
- *Basis:* the email says "Address attached" (F-09); the attachment gives a meeting instruction and an address (F-13); the message to `d4rktangent@gmail.com` says the sender is "heading out of town" (F-08).
- *Alternative considered:* the meeting may not have taken place.

**O-05 — The account user intended to travel using false identity documents. Confidence: Moderate.**
- *Basis:* the passport request (F-07) and the instruction to the recipient to bring a fake passport (F-09).
- *Alternative considered:* the language could be a joke or code. Nothing in EX-01 supports that reading.

**O-06 — `mistersekritx@aol.com` is likely the "Mr. X" named by investigators, and the relationship appears romantic. Confidence: Moderate.**
- *Basis:* the form of the address, and the affectionate language in F-09.
- *Limitation:* nothing in EX-01 identifies the real person behind the account.

**O-07 — `inter0pt1c@aol.com` contacted the account user before the fake-passport request. Confidence: Moderate.**
- *Basis:* F-11 shows "heya" received at 19:25:24 UTC and flagged `\Answered`.
- *Limitation:* the content of "heya" is unknown, and nothing shows "need a favor" was the reply.

**O-08 — The roughly 49-second gap between each email's Date header and its SMTP session is caused by the laptop's clock running slow, not by the time taken to write the message. Confidence: High.**
- *Basis:* F-17 and F-18. The offset measured independently from the browser matches the email offset to within a second.
- *Consequence:* corrected for the offset, each message was sent within about one second of its Date header. This pattern fits an email client sending each message as soon as it is created.

**O-09 — The DNS burst in F-16 reflects the browser looking up links on the Slashdot page in advance (DNS prefetching), not visits to those sites. Confidence: Moderate.**
- *Basis:* roughly 100 lookups within one second, none followed by an HTTP request (F-15).

**O-10 — The exported emails EX-02 to EX-04 came from the SMTP sessions rather than the IMAP sessions. Confidence: Moderate.**
- *Basis:* each export is 58 bytes larger than its IMAP copy, and the SMTP copies carry a `Message-ID:` line that the IMAP copies lack (F-12).
- *Note:* this does not affect the message content, which is identical in both channels.

**Unresolved observation.** Outlook Express Message-IDs often encode the sending computer's IP address in reversed byte order. If that applies here, the suffix `6b1ea8c0` would decode to `192.168.30.107`, not `.108`. I have not verified the format and place no reliance on it.

---

## 10. Answers to the Investigative Questions

| Q | Answer | Basis |
|---|---|---|
| Q1 | Display name "Ann Dercover"; account `sneakyg33ky@aol.com`, used for SMTP (as `sneakyg33ky`) and IMAP. The password was recovered and is the same for both services; it is withheld in this edition. The laptop uses the host names `ann-laptop`, `ann-laptop.example.com` and `annlaptop`. | F-01, F-02, F-04 to F-06; O-02, O-03 |
| Q2 | `inter0pt1c@aol.com` (both sent to and received from), `d4rktangent@gmail.com`, and `mistersekritx@aol.com`. | F-07 to F-09, F-11; O-06, O-07 |
| Q3 | Three outbound messages were recovered in full. For one inbound message only the headers are available. | Appendix D |
| Q4 | `secretrendezvous.docx`, with its embedded map image, was sent to `mistersekritx@aol.com`. | F-09, F-13, F-14 |
| Q5 | A planned meeting near 1 Av. Constituyentes, Playa del Carmen, Mexico. The time zone setting (UTC−06:00) is a configuration, not a location. | F-13, F-17; O-04 |

---

## 11. Limitations

| ID | Limitation | Effect |
|---|---|---|
| L-01 | No acquisition hash or chain-of-custody record was supplied with EX-01. Integrity is established only from receipt onward. | The integrity of EX-01 before receipt depends on the acquiring party. |
| L-02 | The capture lasts 3 min 46 s and covers one network segment. | Activity outside that window or on other networks is unknown. |
| L-03 | The body of "heya" was not transmitted during the capture. | O-07 cannot be tested further. |
| L-04 | The SMTP and IMAP payloads were readable only because encryption was not used. | No effect on this case; noted for method. |
| L-05 | Tool versions and validation records are incomplete (§6). | Another examiner must use equivalent versions to reproduce the work exactly. |
| L-06 | The DOCX timestamps come from the clock of whichever computer created the document, which is unknown. | F-14 times are not corrected for clock offset. |
| L-07 | HTTP objects were reviewed at the request level, not file by file. | Low; no relevant requests were identified (F-15). |

---

## 12. Conclusion and Recommendations

**What the evidence supports.** Within the capture window, Ann's laptop authenticated as `sneakyg33ky@aol.com` without encryption. It sent a fake-passport request, a message saying the sender was leaving town, and a romantic rendezvous message with an attachment giving a meeting point in Playa del Carmen, Mexico (§1, §9).

**What it does not establish.**
- That anyone travelled, or when.
- The real-world identities of the contacts.
- The content of "heya".
- That Ann Dercover personally operated the laptop.

**Recommendations.**
1. Request subscriber records, login history and mailbox content from AOL and Google for all four accounts, including INBOX UID 265 ("heya") and the delivery records for queue IDs `CE12AE0000B0` and `1BE16E00012A`.
2. Notify border and travel authorities of the Playa del Carmen address and the false-passport indicators.
3. Under appropriate legal authority, treat the recovered password as a lead to other accounts the suspect may control.
4. If the laptop is seized, examine it for the source file of EX-06, the Outlook Express message store, and the browser history.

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
| Not recorded | EX-01 | Received from investigators | Joseph Wynn | SHA-256 recorded (§5.1) |
| Not recorded | EX-01 | Working copy created | Joseph Wynn | Not recorded |
| Not recorded | EX-02 to EX-09 | Derived from EX-01 or EX-06, then hashed | Joseph Wynn | Yes (§5.1) |
| Not recorded | EX-01 | Re-hash after analysis | Joseph Wynn | Not performed |

## Appendix B — Command Log

Each step below can be repeated from EX-01 alone.

| # | Purpose | Command | Output / result |
|---|---|---|---|
| 1 | Hash and capture properties | `sha256sum evidence-packet-analysis.pcap`; `capinfos evidence-packet-analysis.pcap` | §5.1, §5.2 |
| 2 | Protocol profile | Wireshark → Statistics → Protocol Hierarchy | F-03 |
| 3 | DHCP attribution | Display filter `eth.addr == 00:21:70:4D:4F:AE and dhcp` | F-01, F-02 |
| 4 | Keyword triage | `ngrep -N -t -q -I evidence-packet-analysis.pcap 'Ann Dercover\|love\|honey\|sweetheart'` | 8 packets |
| 5 | Contact sweep | `ngrep -q -I evidence-packet-analysis.pcap 'to:.*sneakyg33ky\|mistersekritx\|inter0pt1c\|d4rktangent'` | RCPT frames; frame 1681 |
| 6 | SMTP AUTH | `tshark -r evidence-packet-analysis.pcap -Y 'smtp.req.command == "AUTH"' -T fields -e frame.number -e frame.time -e tcp.stream -e smtp.req.parameter` | F-04 |
| 7 | SMTP streams | `tshark -r evidence-packet-analysis.pcap -q -z follow,tcp,ascii,25` (repeated for 30 and 32) | F-04, F-07 to F-09 |
| 8 | Base64 decoding | `echo '<value>' \| base64 -d` | F-04 |
| 9 | IMAP LOGIN | `tshark -r evidence-packet-analysis.pcap -Y 'imap.request contains "LOGIN" or imap.request contains "AUTHENTICATE"' -T fields -e frame.number -e frame.time -e tcp.stream -e imap.request` | F-05 |
| 10 | IMAP session map | `tshark -r evidence-packet-analysis.pcap -Y imap.request -T fields -e frame.number -e tcp.stream -e imap.request` | F-10, F-11 |
| 11 | Password comparison | `tshark -r evidence-packet-analysis.pcap -Y 'smtp.auth.password \|\| imap.request.password' -T fields -e frame.number -e tcp.stream -e smtp.auth.password -e imap.request.password`, then decode the SMTP values and compare SHA-256 hashes | F-06 |
| 12 | Email export | `tshark -r evidence-packet-analysis.pcap -q --export-objects imf,./imap/` | EX-02 to EX-05 |
| 13 | Attachment | Open EX-04 in Thunderbird and save to `imap/attachment/` | EX-06 |
| 14 | DOCX extraction | `unzip imap/attachment/secretrendezvous.docx` | EX-07 to EX-09 |
| 15 | Derived-file hashes | `sha256sum imap/* imap/attachment/* word/media/image1.png docProps/*.xml` | §5.1 |
| 16 | HTTP requests | `tshark -r evidence-packet-analysis.pcap -Y http.request -T fields -e frame.time -e http.host -e http.request.uri` | F-15, F-17 |
| 17 | POST check | `tshark -r evidence-packet-analysis.pcap -Y 'http.request.method == "POST"'` | No results |
| 18 | DNS queries | `tshark -r evidence-packet-analysis.pcap -Y 'dns.flags.response == 0' -T fields -e frame.time -e dns.qry.name \| sort \| uniq -c` | F-16 |

## Appendix C — Timeline

Times are UTC by the capture clock unless marked otherwise.

| Time | Event | Ref |
|---|---|---|
| 17:05:00 | EX-06 created; modified 17:06:00 *(document metadata; source clock unknown)* | F-14 |
| 19:25:24 | "heya" from `inter0pt1c@aol.com` stored in INBOX *(mail server time)* | F-11 |
| 19:32:01.42 | Capture begins | §5.2 |
| 19:32:03.17 | DHCP Request and ACK; `ann-laptop` assigned `192.168.30.108` | F-01, F-02 |
| 19:32:21.49 | Browser loads `slashdot.org/` | F-15 |
| 19:33:06.41 | SMTP AUTH succeeds (stream 25) | F-04 |
| 19:33:07.20 | "need a favor" sent to `inter0pt1c@aol.com` | F-07 |
| 19:33:08.11 | IMAP LOGIN; copy saved to Sent Items (stream 26) | F-05, F-10 |
| 19:33:20.29 | IMAP LOGIN; Sent Items and INBOX synchronised (stream 27) | F-05, F-11 |
| 19:34:15.69 | SMTP AUTH succeeds (stream 30) | F-04 |
| 19:34:16.48 | "lunch next week" sent to `d4rktangent@gmail.com` | F-08 |
| 19:34:17.48 | IMAP LOGIN; copy saved to Sent Items (stream 31) | F-05, F-10 |
| 19:35:16.15 | SMTP AUTH succeeds (stream 32) | F-04 |
| 19:35:16.96 | "rendezvous" and attachment sent to `mistersekritx@aol.com` | F-09 |
| 19:35:23.54 | IMAP LOGIN; copy saved to Sent Items (stream 33) | F-05, F-10 |
| 19:35:47.32 | Capture ends | §5.2 |

## Appendix D — Message Transcripts

Quoted-printable soft line breaks have been removed. Original spelling is preserved.

**D-1 "need a favor"** (F-07). From `sneakyg33ky@aol.com` to `inter0pt1c@aol.com`.
> Hey, can you hook me up quick with that fake passport you were taking [sic] about? - Ann

**D-2 "lunch next week"** (F-08). From `sneakyg33ky@aol.com` to `d4rktangent@gmail.com`.
> Sorry-- I can't do lunch next week after all. Heading out of town. Another time!
> -Ann

**D-3 "rendezvous"** (F-09). From `sneakyg33ky@aol.com` to `mistersekritx@aol.com`. Attachment: `secretrendezvous.docx`.
> Hi sweetheart! Bring your fake passport and a bathing suit. Address attached. love, Ann

**D-3a Attachment text** (F-13).
> Meet me at the fountain near the rendezvous point. Address below. I'm bringing all the cash.

**D-4 "heya"** (F-11). From `inter0pt1c@aol.com` to `sneakyg33ky@aol.com`.
> *Headers only. The body is not present in EX-01.*

## Appendix E — Indicator Index

| Indicator | Type | Ref |
|---|---|---|
| `sneakyg33ky@aol.com` / `sneakyg33ky` | Account / username | F-04, F-05 |
| Ann Dercover | Display name | F-07 to F-09 |
| `inter0pt1c@aol.com` | Contact | F-07, F-11 |
| `d4rktangent@gmail.com` | Contact | F-08 |
| `mistersekritx@aol.com` | Contact | F-09 |
| `00:21:70:4d:4f:ae` | MAC address (laptop) | F-01 |
| `192.168.30.108` | IP address (laptop) | F-02 |
| `ann-laptop`, `ann-laptop.example.com`, `annlaptop` | Host names | F-01, F-02, F-04 |
| `192.168.30.10` / `d0:d0:fd:c4:09:94` | DHCP server and gateway | F-02 |
| `10.30.30.20` | DNS server | F-02 |
| `64.12.168.40` | AOL SMTP submission server | F-04 |
| `205.188.58.10` | AOL IMAP server | F-05 |
| `CE12AE0000B0`, `1BE16E00012A` | SMTP queue IDs | F-07, F-08 |
| `<8CDE2DF4DB7AD5B-1E10-1063@webmail-d019.sysops.aol.com>` | Inbound Message-ID | F-11 |
| `secretrendezvous.docx`, `image1.png` | Files | F-13 |
| 1 Av. Constituyentes 1 Calle 10 x la 5ta Avenida, Playa del Carmen, 77780, Mexico | Address | F-13 |

## Appendix F — Figures

All figures are screenshots taken by the examiner from EX-01 or its derivatives. In the public edition, credentials are blurred or covered with a solid REDACTED box.

| Fig | File | Shows | Redaction |
|---|---|---|---|
| 1 | `figs/1-stats-protocol-hierarchy.png` | Protocol hierarchy | — |
| 2 | `figs/2-capinfos-evidence-file.png` | capinfos output | — |
| 3 | `figs/2-dhcp-request.png` | DHCP Request, frame 2 | — |
| 4 | `figs/3-dhcp-ack.png` | DHCP ACK, frame 5 | — |
| 5 | `figs/3-auth-streams.png` | SMTP AUTH frames | — |
| 6 | `figs/3-imap-frames-authenticate.png` | IMAP LOGIN frames | Password blurred |
| 7 | `figs/6-checking-for-other-correspondence.png` | Contact sweep, frame 1681 | — |
| 8 | `figs/5-streams-of-imaps-progress.png` | IMAP session commands | Password blurred |
| 9 | `figs/5-tcp-stream-25-need-favor.png` | Stream 25 | Base64 password covered (REDACTED box) |
| 10 | `figs/5-tcp-stream-30-lunch.png` | Stream 30 | Base64 password covered (REDACTED box) |
| 11 | `figs/5-tcp-stream-32-rendezvous.png` | Stream 32 | Base64 password covered (REDACTED box) |
| 12 | `figs/5-list-of-emails.png` | Exported objects | — |
| 13 | `figs/6-email-extract-attachment.png` | Attachment in Thunderbird | — |
| 14 | `figs/6-email-attachment-read.png` | Attachment in LibreOffice | — |
| 15 | `figs/6-email-unzip-attachment.png` | DOCX extraction | — |
| 16 | `figs/6-extracted-image.png` | EX-07 map | — |
| 17 | `figs/2-core-xml.png` | EX-08 | — |
| 18 | `figs/2-app-xml.png` | EX-09 | — |
| 19 | `figs/6-http-traffic.png` | HTTP request listing | — |
| 20 | `figs/6-dns-traffic.png` | DNS query listing | — |

In `2-imap-username-password-login.png` and the password-comparison screenshot `6-imap-smtp-pwds-same.png`, the encoded and decoded password values are covered with solid REDACTED boxes.

## Appendix G — Glossary

| Term | Meaning |
|---|---|
| DHCP | Protocol that assigns an IP address to a device joining a network; the request carries the device's MAC address and host name. |
| OUI | The first three bytes of a MAC address, which identify the hardware manufacturer. |
| SMTP / port 587 | Protocol and port an email client uses to submit outgoing mail to a server. |
| IMAP / port 143 | Protocol a client uses to read and manage mail stored on a server. |
| AUTH LOGIN | An SMTP login method that sends the username and password base64-encoded. |
| Base64 | A reversible way of writing binary data as text. It is an encoding, not encryption. |
| STARTTLS | A command that upgrades an existing connection to an encrypted one; it only takes effect if the client issues it. |
| APPEND | IMAP command that stores a message in a mailbox folder. |
| TCP stream | One connection between two endpoints, as numbered by Wireshark. |
| SHA-256 | A cryptographic hash; identical values show two files are identical. |
| Quoted-printable | An email text encoding; `=` at the end of a line marks a soft line break. |
