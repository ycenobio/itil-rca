# ITIL Post-Incident Root Cause Analysis (RCA): INC-20261219-1021

## 1. Incident Metadata & Executive Summary
| Field | Details |
| :--- | :--- |
| **Incident ID** | `INC-20261219-1021` |
| **Report Generated** | 2026-12-19 10:21:17 UTC |
| **ITIL Priority** | P1 - Critical (Immediate Containment & RCA Required) |
| **Detection Window** | `2026-12-14T07:08:54.951956+00:00` to `2026-12-17T09:20:00+00:00` |
| **Total Correlated Events** | 27 events across 6 source entities |

### Affected Configuration Items (CIs)
- dc1 (Raspberry Pi 4 AD Domain Controller / Suricata Sensor)
- debian-host (Primary KVM Host & Management Workstation)
- kali-attacker / Simulated Database Probe Node
- kali-attacker / Simulated External Recon Node
- kali-attacker / Simulated Post-Exploitation Node

## 2. Root Cause & Technical Analysis
- **Root Cause (Privilege Escalation / Command Execution):** Network payload matched `id` returning `uid=0(root)` (`10.10.10.88`), indicating unauthenticated or post-exploit command execution.
- **Root Cause (DNS Misconfiguration Exposure):** Unauthorized TCP/53 AXFR zone transfer attempt detected from `10.10.10.75` against Active Directory DNS.
- **Root Cause (Reconnaissance / Exposed Service Probe):** Inbound port scan targeting MSSQL (TCP/1433) originated from `10.10.10.77`.
- **Root Cause (Network Discovery):** Repeated ICMP probes from `192.168.50.2` triggered network discovery rules.

## 3. Cross-Source Activity Summary (By Entity)
| Source Entity | Mapped CI | Event Count | Telemetry Feeds | Highest Severity |
| :--- | :--- | :---: | :--- | :---: |
| `192.168.50.2` | debian-host (Primary KVM Host & Management Workstation) | 7 | suricata | **LOW** |
| `10.10.10.75` | kali-attacker / Simulated External Recon Node | 2 | suricata | **MEDIUM** |
| `192.168.50.10` | dc1 (Raspberry Pi 4 AD Domain Controller / Suricata Sensor) | 11 | journald, suricata | **MEDIUM** |
| `debian` | debian-host (Primary KVM Host & Management Workstation) | 5 | journald | **MEDIUM** |
| `10.10.10.88` | kali-attacker / Simulated Post-Exploitation Node | 1 | suricata | **HIGH** |
| `10.10.10.77` | kali-attacker / Simulated Database Probe Node | 1 | suricata | **MEDIUM** |

## 4. Chronological Incident Timeline (UTC)
| Timestamp (UTC) | Source | Severity | Src -> Dest | Event Summary |
| :--- | :--- | :---: | :--- | :--- |
| `2026-12-14T07:08:54.951956+00:00` | SURICATA | **LOW** | `192.168.50.2` -> `192.168.50.10` | LAB DETECT: ICMP Ping Sweep / Probe |
| `2026-12-14T07:08:55.952884+00:00` | SURICATA | **LOW** | `192.168.50.2` -> `192.168.50.10` | LAB DETECT: ICMP Ping Sweep / Probe |
| `2026-12-14T07:44:28.115077+00:00` | SURICATA | **LOW** | `192.168.50.2` -> `192.168.50.10` | LAB DETECT: ICMP Ping Sweep / Probe |
| `2026-12-15T00:53:47.926110+00:00` | SURICATA | **MEDIUM** | `10.10.10.75` -> `192.168.50.10` | LAB DETECT: Active Directory DNS Zone Transfer (TCP/53) Attempt |
| `2026-12-15T01:00:31.733931+00:00` | SURICATA | **MEDIUM** | `192.168.50.10` -> `10.0.0.226` | ET SCAN Potential SSH Scan OUTBOUND |
| `2026-12-15T01:00:32.766018+00:00` | SURICATA | **MEDIUM** | `192.168.50.10` -> `10.0.0.226` | ET SCAN Potential SSH Scan OUTBOUND |
| `2026-12-15T01:00:33.790042+00:00` | SURICATA | **MEDIUM** | `192.168.50.10` -> `10.0.0.226` | ET SCAN Potential SSH Scan OUTBOUND |
| `2026-12-15T01:00:34.814062+00:00` | SURICATA | **MEDIUM** | `192.168.50.10` -> `10.0.0.226` | ET SCAN Potential SSH Scan OUTBOUND |
| `2026-12-15T01:00:35.838046+00:00` | SURICATA | **MEDIUM** | `192.168.50.10` -> `10.0.0.226` | ET SCAN Potential SSH Scan OUTBOUND |
| `2026-12-15T01:01:05.726061+00:00` | SURICATA | **MEDIUM** | `192.168.50.10` -> `10.0.0.226` | ET SCAN Potential SSH Scan OUTBOUND |
| `2026-12-15T01:02:00.904378+00:00` | JOURNALD | **MEDIUM** | `192.168.50.10` -> `debian` | Accepted publickey for yovanny from 192.168.50.10 port 49406 ssh2: ED25519 SHA256:GZ71KcNikUjf5jBfhK5m4mersmMG/SZWTxdtBgp9OpQ |
| `2026-12-15T01:02:00.906322+00:00` | JOURNALD | **MEDIUM** | `debian` -> `debian` | pam_unix(sshd:session): session opened for user yovanny(uid=1000) by yovanny(uid=0) |
| `2026-12-15T01:30:20.082620+00:00` | SURICATA | **LOW** | `192.168.50.2` -> `192.168.50.10` | LAB DETECT: ICMP Ping Sweep / Probe |
| `2026-12-15T08:51:34.822830+00:00` | SURICATA | **MEDIUM** | `10.10.10.75` -> `192.168.50.10` | LAB DETECT: Active Directory DNS Zone Transfer (TCP/53) Attempt |
| `2026-12-15T09:02:43.093096+00:00` | JOURNALD | **MEDIUM** | `192.168.50.10` -> `debian` | Accepted publickey for yovanny from 192.168.50.10 port 51236 ssh2: ED25519 SHA256:GZ71KcNikUjf5jBfhK5m4mersmMG/SZWTxdtBgp9OpQ |
| `2026-12-15T09:02:43.094921+00:00` | JOURNALD | **MEDIUM** | `debian` -> `debian` | pam_unix(sshd:session): session opened for user yovanny(uid=1000) by yovanny(uid=0) |
| `2026-12-15T09:20:42.575855+00:00` | SURICATA | **LOW** | `192.168.50.2` -> `192.168.50.10` | LAB DETECT: ICMP Ping Sweep / Probe |
| `2026-12-15T09:28:59.752894+00:00` | SURICATA | **LOW** | `192.168.50.2` -> `192.168.50.10` | LAB DETECT: ICMP Ping Sweep / Probe |
| `2026-12-15T09:55:19.886895+00:00` | SURICATA | **LOW** | `192.168.50.2` -> `192.168.50.10` | LAB DETECT: ICMP Ping Sweep / Probe |
| `2026-12-16T10:41:49.573339+00:00` | JOURNALD | **MEDIUM** | `192.168.50.10` -> `debian` | Accepted publickey for yovanny from 192.168.50.10 port 40850 ssh2: ED25519 SHA256:GZ71KcNikUjf5jBfhK5m4mersmMG/SZWTxdtBgp9OpQ |
| `2026-12-16T10:41:49.575214+00:00` | JOURNALD | **MEDIUM** | `debian` -> `debian` | pam_unix(sshd:session): session opened for user yovanny(uid=1000) by yovanny(uid=0) |
| `2026-12-16T10:58:24.715233+00:00` | JOURNALD | **MEDIUM** | `192.168.50.10` -> `debian` | Accepted publickey for yovanny from 192.168.50.10 port 36452 ssh2: ED25519 SHA256:GZ71KcNikUjf5jBfhK5m4mersmMG/SZWTxdtBgp9OpQ |
| `2026-12-16T10:58:24.716557+00:00` | JOURNALD | **MEDIUM** | `debian` -> `debian` | pam_unix(sshd:session): session opened for user yovanny(uid=1000) by yovanny(uid=0) |
| `2026-12-16T16:58:00+00:00` | SURICATA | **HIGH** | `10.10.10.88` -> `192.168.50.10` | ET ATTACK_RESPONSE id check returned root |
| `2026-12-17T09:19:51.638392+00:00` | JOURNALD | **MEDIUM** | `192.168.50.10` -> `debian` | Accepted publickey for yovanny from 192.168.50.10 port 58154 ssh2: ED25519 SHA256:GZ71KcNikUjf5jBfhK5m4mersmMG/SZWTxdtBgp9OpQ |
| `2026-12-17T09:19:51.639997+00:00` | JOURNALD | **MEDIUM** | `debian` -> `debian` | pam_unix(sshd:session): session opened for user yovanny(uid=1000) by yovanny(uid=0) |
| `2026-12-17T09:20:00+00:00` | SURICATA | **MEDIUM** | `10.10.10.77` -> `192.168.50.10` | ET SCAN Suspicious inbound to MSSQL port 1433 |

## 5. Corrective & Preventive Actions (ITIL Problem Management)
- **Containment:** Verify firewall rules (`ufw` / Windows Defender Firewall) block unauthorized probes from `10.10.10.0/24` to internal management interfaces.
- **DNS Hardening:** Restrict Active Directory DNS zone transfers (`AXFR`) strictly to authorized secondary name servers.
- **Egress Filtering:** Audit outbound shell/command responses (`uid=0`) on application servers and enforce strict egress ACLs.
- **Change Control Follow-Up:** Submit any resulting firewall or GPO hardening rules through formal CAB review (Sprint 10 workflow).
