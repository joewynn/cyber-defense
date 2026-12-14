# Incident timeline — BOTSv4 window 2 (all UTC, Zeek/Windows time; Dragos times can differ by minutes, DQ5)

| Time | Event | Hosts | ATT&CK (Enterprise / ICS) | Evidence |
|---|---|---|---|---|
| 23:15 | Zeek capture starts (first records) | — | — | Q1 |
| 23:20–23:24 | RDP attempts with 0 bytes .2.222 → .2.200 / .2.201; .2.223 → .2.201 1.7 min | .2.222, .2.223 | role unknown (both also use Splunk Web / Dragos UI) | P3, P2 |
| 23:42–23:43 | ARP scans from 192.168.0.193 / .0.194 | 192.168.0.x | T1018 / T0846 (relation to the incident unknown) | O8 |
| 23:45:41 | RDP handshakes .2.198 → PCWORX (.2.201), cookie "administr" | .2.198 → PCWORX | T1021.001 Remote Desktop | P3, O7 |
| **23:46:13** | **RDP session .2.198 → PCWORX opens (stays open until 02:17:52)** | .2.198 → PCWORX | T1021.001 / T0886 Remote Services | P3 |
| 00:00:11, 00:00:54 | FTP login to PLC .1.30, SYST / PWD / SIZE "/", no transfer | PCWORX → .1.30 | T0846 / T0888 Remote System Information Discovery | O7 |
| 00:14:57 | Dragos: possible ARP spoofing (severity 3), involving .2.198 | .2.x | T1557.002 ARP Cache Poisoning (inferred) | O8 |
| 00:35–00:37 | 5 failed/short RDP attempts PCWORX → .1.121 | PCWORX → DESKTOP-4OMMUQM | T1110 / T1021.001 | P3 |
| 00:44–00:51 | Repeated short RDP sessions .2.198 → .1.121 ("admin") | .2.198 → DESKTOP-4OMMUQM | T1021.001 | P3 |
| 00:52:08 | Logon type 10 as Administrator on DESKTOP-4OMMUQM from .2.201 (session until 01:10:58) | PCWORX → .1.121 | T1078 Valid Accounts / T0859 | P1, P3 |
| 00:56:55–00:58:12 | Browses HMI web server .1.101 and downloads RemoteHMI_IP=[192.168.1.101_11102].exe (md5 d7b2477589e93d1e65a573d5f2a220ea) | PCWORX → .1.101 | T1105 Ingress Tool Transfer / T0867 Lateral Tool Transfer | P4 |
| 00:57:10 | Anonymous logon + share access on SCADA2 | PCWORX → SCADA2 | T1135 Network Share Discovery | P1 |
| 00:58:39 | RemoteHMI client runs, connects .1.101:11102 (671 MB stream) | PCWORX → .1.101 | T0823 Graphical User Interface (inferred) | P1, O6 |
| 01:06 | DESKTOP-4OMMUQM tries SMB to .2.223 (0 bytes) | .1.121 → .2.223 | T1021.002 (attempt) | P2 |
| 01:08:41 | FTP probe of .1.30 again | PCWORX → .1.30 | T0888 | O7 |
| 01:11:32–01:13:00 | Browses Schneider web interface .1.15 incl. /vars/all.htm (variable list); Vijeo_WebGate_Control.exe → 404 | PCWORX → .1.15 | T0861 Point & Tag Identification | P4 |
| **01:11:45** | **Modbus polling of PLC .1.30 starts (READ_COILS ~20/min until 02:17:25)** | PCWORX → .1.30 | T0801 Monitor Process State | O1 |
| 01:13:27–01:13:57 | RDP to .1.17 (short), .1.15 rejected | PCWORX | T1021.001 | P3 |
| 01:15:05–01:21:28 | RDP session on VIJEO (Admin) | PCWORX → .1.16 | T1021.001 / T0886 | P1, P3 |
| 01:23:00–01:49:14 | RDP session on UNITYPRO (Admin) | PCWORX → .1.17 | T1021.001 / T0886 | P1, P3 |
| 01:55:46–02:08:12 | RDP session on VIJEO again | PCWORX → .1.16 | T1021.001 | P1, P3 |
| 02:05:30–02:05:46 | Dragos: new Modbus/TCP communication .2.201 ↔ asset 20 (.197), severity 0 | — | (detection) | P5 |
| **02:09:08** | **Modbus session to PLC .1.197 opens; reads coils** | PCWORX → .1.197 | T0801 | O1 |
| **02:10:44–02:12:52** | **40 × WRITE_MULTIPLE_COILS** | PCWORX → .1.197 | T0855 Unauthorized Command Message | O1 |
| 02:14:07 | Reads holding registers (baseline) | PCWORX → .1.197 | T0801 | O1 |
| **02:14:32–02:17:11** | **49 × WRITE_MULTIPLE_REGISTERS; at 02:14:45 registers 1–100 read back as 100 (were 0)** | PCWORX → .1.197 | T0855, T0836 Modify Parameter | O1, P7 |
| 02:17:25 | Last Modbus read of .1.30 | PCWORX → .1.30 | — | O1 |
| 02:17:52 | RDP session .2.198 → PCWORX closes | .2.198 → PCWORX | — | P3 |


*Evidence IDs (Q, O, P) refer to query exports that are withheld from this public edition; the observations behind them are listed in [investigation-path.md](investigation-path.md).*
