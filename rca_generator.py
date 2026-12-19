import argparse
from datetime import datetime, timezone
from pathlib import Path
from log_parser import parse_suricata_eve, parse_journald_json
from correlator import build_timeline, correlate_by_source

CI_MAP = {
    "192.168.50.10": "dc1 (Raspberry Pi 4 AD Domain Controller / Suricata Sensor)",
    "192.168.50.2": "debian-host (Primary KVM Host & Management Workstation)",
    "debian": "debian-host (Primary KVM Host & Management Workstation)",
    "10.10.10.75": "kali-attacker / Simulated External Recon Node",
    "10.10.10.77": "kali-attacker / Simulated Database Probe Node",
    "10.10.10.88": "kali-attacker / Simulated Post-Exploitation Node",
}


def determine_overall_priority(events: list[dict]) -> str:
    severities = {e["severity"] for e in events}
    if "HIGH" in severities:
        return "P1 - Critical (Immediate Containment & RCA Required)"
    if "MEDIUM" in severities:
        return "P2 - High (Investigation & Hardening Required)"
    return "P3 - Moderate (Routine Monitoring)"


def infer_root_cause_findings(events: list[dict]) -> list[str]:
    findings = []
    summaries = " | ".join(e["summary"].lower() for e in events)

    if "id check returned root" in summaries:
        findings.append(
            "**Root Cause (Privilege Escalation / Command Execution):** Network payload matched "
            "`id` returning `uid=0(root)` (`10.10.10.88`), indicating unauthenticated or post-exploit command execution."
        )
    if "zone transfer" in summaries:
        findings.append(
            "**Root Cause (DNS Misconfiguration Exposure):** Unauthorized TCP/53 AXFR zone transfer attempt "
            "detected from `10.10.10.75` against Active Directory DNS."
        )
    if "mssql" in summaries or "1433" in summaries:
        findings.append(
            "**Root Cause (Reconnaissance / Exposed Service Probe):** Inbound port scan targeting MSSQL (TCP/1433) "
            "originated from `10.10.10.77`."
        )
    if "ping sweep" in summaries:
        findings.append(
            "**Root Cause (Network Discovery):** Repeated ICMP probes from `192.168.50.2` triggered network discovery rules."
        )
    if not findings:
        findings.append("**Root Cause:** Routine authentication and telemetry events observed; no active exploit chain confirmed.")

    return findings


def generate_itil_rca(timeline: list[dict], clusters: dict[str, list[dict]], output_path: str) -> str:
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    incident_id = f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M')}"
    priority = determine_overall_priority(timeline)

    start_time = timeline[0]["timestamp"] if timeline else "N/A"
    end_time = timeline[-1]["timestamp"] if timeline else "N/A"

    affected_cis = sorted({CI_MAP.get(src, f"Unmapped Host ({src})") for src in clusters})
    findings = infer_root_cause_findings(timeline)

    lines = [
        f"# ITIL Post-Incident Root Cause Analysis (RCA): {incident_id}",
        "",
        "## 1. Incident Metadata & Executive Summary",
        "| Field | Details |",
        "| :--- | :--- |",
        f"| **Incident ID** | `{incident_id}` |",
        f"| **Report Generated** | {now_utc} |",
        f"| **ITIL Priority** | {priority} |",
        f"| **Detection Window** | `{start_time}` to `{end_time}` |",
        f"| **Total Correlated Events** | {len(timeline)} events across {len(clusters)} source entities |",
        "",
        "### Affected Configuration Items (CIs)",
    ]

    for ci in affected_cis:
        lines.append(f"- {ci}")

    lines.extend([
        "",
        "## 2. Root Cause & Technical Analysis",
    ])
    for finding in findings:
        lines.append(f"- {finding}")

    lines.extend([
        "",
        "## 3. Cross-Source Activity Summary (By Entity)",
        "| Source Entity | Mapped CI | Event Count | Telemetry Feeds | Highest Severity |",
        "| :--- | :--- | :---: | :--- | :---: |",
    ])

    sev_rank = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
    for src, items in clusters.items():
        ci_name = CI_MAP.get(src, "External / Unmapped Node")
        feeds = ", ".join(sorted({i["source"] for i in items}))
        top_sev = max(items, key=lambda x: sev_rank.get(x["severity"], 0))["severity"]
        lines.append(f"| `{src}` | {ci_name} | {len(items)} | {feeds} | **{top_sev}** |")

    lines.extend([
        "",
        "## 4. Chronological Incident Timeline (UTC)",
        "| Timestamp (UTC) | Source | Severity | Src -> Dest | Event Summary |",
        "| :--- | :--- | :---: | :--- | :--- |",
    ])

    for event in timeline:
        safe_summary = event["summary"].replace("|", "\\|")
        lines.append(
            f"| `{event['timestamp']}` | {event['source'].upper()} | **{event['severity']}** | "
            f"`{event['src_ip']}` -> `{event['dest_ip']}` | {safe_summary} |"
        )

    lines.extend([
        "",
        "## 5. Corrective & Preventive Actions (ITIL Problem Management)",
        "- **Containment:** Verify firewall rules (`ufw` / Windows Defender Firewall) block unauthorized probes from `10.10.10.0/24` to internal management interfaces.",
        "- **DNS Hardening:** Restrict Active Directory DNS zone transfers (`AXFR`) strictly to authorized secondary name servers.",
        "- **Egress Filtering:** Audit outbound shell/command responses (`uid=0`) on application servers and enforce strict egress ACLs.",
        "- **Change Control Follow-Up:** Submit any resulting firewall or GPO hardening rules through formal CAB review (Sprint 10 workflow).",
        "",
    ])

    report_text = "\n".join(lines)
    Path(output_path).write_text(report_text, encoding="utf-8")
    return output_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Automated ITIL Post-Incident RCA & Timeline Generator")
    parser.add_argument("--eve", default="sample_eve.json", help="Path to Suricata eve.json log")
    parser.add_argument("--journal", default="sample_journal.json", help="Path to journald JSON export")
    parser.add_argument("--out", default="latest_itil_rca.md", help="Output Markdown RCA file path")
    args = parser.parse_args()

    suricata_events = parse_suricata_eve(args.eve)
    journal_events = parse_journald_json(args.journal)

    timeline = build_timeline(suricata_events + journal_events)
    clusters = correlate_by_source(timeline)

    out_file = generate_itil_rca(timeline, clusters, args.out)
    print(f"[+] Successfully generated ITIL RCA report: {out_file}")
