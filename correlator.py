import json
from collections import defaultdict
from log_parser import parse_suricata_eve, parse_journald_json


def build_timeline(events: list[dict]) -> list[dict]:
    """Sort normalized events chronologically by ISO-8601 UTC timestamp."""
    return sorted(events, key=lambda e: e["timestamp"])


def correlate_by_source(events: list[dict]) -> dict[str, list[dict]]:
    """Group sorted events by source IP/host to trace attack or admin sequences."""
    clusters = defaultdict(list)
    for event in build_timeline(events):
        clusters[event["src_ip"]].append(event)
    return dict(clusters)


if __name__ == "__main__":
    suricata_events = parse_suricata_eve("sample_eve.json")
    journal_events = parse_journald_json("sample_journal.json")

    timeline = build_timeline(suricata_events + journal_events)
    clusters = correlate_by_source(timeline)

    print(f"Total Timeline Events: {len(timeline)} (Suricata: {len(suricata_events)}, journald: {len(journal_events)})")
    print(f"Unique Source Entities: {len(clusters)}\n")

    for src, items in clusters.items():
        sources_involved = sorted({item["source"] for item in items})
        print(f"=== Source: {src} | Events: {len(items)} | Feeds: {', '.join(sources_involved)} ===")
        for item in items[-5:]:
            print(f"  [{item['timestamp']}] [{item['source'].upper()}] [{item['severity']}] {item['summary']}")
        print()
