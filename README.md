[![ITIL RCA CI](https://github.com)](https://github.com)](https://github.com)](https://github.com)

# Automated ITIL Post-Incident RCA & Timeline Generator (`itil-rca`)
**Author:** Yovanny Cenobio  
**Focus:** Security Operations (SecOps), Incident Response (NIST SP 800-61), & ITIL 4 Incident Management

## Overview
A lightweight Python correlation and reporting engine that parses multi-source security telemetry—combining **Suricata IDS (`eve.json`)** network alerts with **Linux `systemd-journald`** authentication/privilege logs—to reconstruct attack timelines and generate structured ITIL Post-Incident Root Cause Analysis (RCA) Markdown reports.

## Architecture & Modules
- **`log_parser.py`**: Normalizes timestamps, source/destination IPs, event types, and severity levels across Suricata `eve.json` and `journald` exports.
- **`correlator.py`**: Groups multi-vector events by source entity and time window to detect reconnaissance, brute-force, and Active Directory DNS zone transfer (`AXFR`) probes.
- **`rca_generator.py`**: Produces standardized ITIL incident reports (`incident_INC-20261219.md`) complete with executive summary, chronological event timeline, affected Configuration Items (CIs), and remediation recommendations.

## Usage
```bash
python3 rca_generator.py
```
