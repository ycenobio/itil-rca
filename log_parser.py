import json
import re
from datetime import datetime, timezone
from pathlib import Path

IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def normalize_timestamp(raw_ts: str) -> str:
    """Convert Suricata ISO timestamps or journald microsecond epochs to UTC ISO-8601."""
    if not raw_ts:
        return datetime.now(timezone.utc).isoformat()
    try:
        if str(raw_ts).isdigit():
            dt = datetime.fromtimestamp(int(raw_ts) / 1_000_000, tz=timezone.utc)
            return dt.isoformat()
        dt = datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).isoformat()
    except ValueError:
        return str(raw_ts)


def parse_suricata_eve(file_path: str) -> list[dict]:
    """Read Suricata eve.json line-by-line and extract normalized alert events."""
    events = []
    severity_map = {1: "HIGH", 2: "MEDIUM", 3: "LOW"}
    path = Path(file_path)

    if not path.exists():
        print(f"[!] File not found: {file_path}")
        return events

    with path.open("r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                print(f"[!] Skipping malformed JSON on line {line_num}")
                continue

            if record.get("event_type") != "alert":
                continue

            alert_info = record.get("alert", {})
            sev_num = alert_info.get("severity", 3)

            events.append({
                "timestamp": normalize_timestamp(record.get("timestamp", "")),
                "source": "suricata",
                "severity": severity_map.get(sev_num, "LOW"),
                "event_type": alert_info.get("category", "Network Alert"),
                "src_ip": record.get("src_ip", "N/A"),
                "dest_ip": record.get("dest_ip", "N/A"),
                "summary": alert_info.get("signature", "Unknown Suricata Alert"),
            })

    return events


def parse_journald_json(file_path: str) -> list[dict]:
    """Read journald JSON export and extract security-relevant events with IP extraction."""
    events = []
    path = Path(file_path)

    if not path.exists():
        print(f"[!] File not found: {file_path}")
        return events

    with path.open("r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                print(f"[!] Skipping malformed JSON on line {line_num}")
                continue

            message = str(record.get("MESSAGE", ""))
            unit = record.get("_SYSTEMD_UNIT", record.get("SYSLOG_IDENTIFIER", "system"))
            hostname = record.get("_HOSTNAME", "localhost")

            keywords = ("sudo", "Failed password", "Accepted", "session opened", "authentication failure")
            if not any(kw.lower() in message.lower() for kw in keywords):
                continue

            ip_match = IP_PATTERN.search(message)
            extracted_src = ip_match.group(0) if ip_match else hostname
            severity = "HIGH" if "failed" in message.lower() or "failure" in message.lower() else "MEDIUM"

            events.append({
                "timestamp": normalize_timestamp(record.get("__REALTIME_TIMESTAMP", "")),
                "source": "journald",
                "severity": severity,
                "event_type": f"Host Event ({unit})",
                "src_ip": extracted_src,
                "dest_ip": hostname,
                "summary": message,
            })

    return events
