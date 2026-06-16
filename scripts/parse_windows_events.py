#!/usr/bin/env python3
"""Parse sample Windows Security Event logs and generate triage alerts.

This script is intentionally simple and beginner-friendly. It analyzes a CSV
of synthetic Windows Security Event records and flags common SOC triage patterns:
- repeated failed logons from the same source IP and account
- possible password spraying from one IP across multiple accounts
- successful logon after repeated failed attempts
- after-hours administrator activity
- service-account login attempts from unexpected external IPs
- account creation outside normal business hours
"""

from __future__ import annotations

import argparse
import csv
from collections import defaultdict
from datetime import datetime, time
from pathlib import Path

FAILED_LOGON = "4625"
SUCCESS_LOGON = "4624"
ACCOUNT_LOCKOUT = "4740"
SPECIAL_PRIVILEGES = "4672"
ACCOUNT_CREATED = "4720"

BUSINESS_START = time(7, 0)
BUSINESS_END = time(18, 0)
PRIVATE_PREFIXES = ("10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.", "192.168.")


def parse_timestamp(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%d %H:%M:%S")


def is_after_hours(timestamp: datetime) -> bool:
    current = timestamp.time()
    return current < BUSINESS_START or current > BUSINESS_END


def is_external_ip(ip: str) -> bool:
    return not ip.startswith(PRIVATE_PREFIXES)


def load_rows(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def analyze(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    alerts: list[dict[str, str]] = []
    failed_by_ip_account: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)
    failed_by_ip: dict[str, set[str]] = defaultdict(set)
    service_account_external: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)

    for row in rows:
        if row["event_id"] == FAILED_LOGON:
            failed_by_ip_account[(row["source_ip"], row["account"])].append(row)
            failed_by_ip[row["source_ip"]].add(row["account"])
            if row["account"].startswith("svc_") and is_external_ip(row["source_ip"]):
                service_account_external[(row["source_ip"], row["account"])].append(row)

    for (source_ip, account), events in failed_by_ip_account.items():
        if len(events) >= 5:
            alerts.append({
                "severity": "Medium",
                "rule": "Repeated failed logons",
                "entity": account,
                "source_ip": source_ip,
                "evidence": f"{len(events)} failed logons for {account} from {source_ip}",
                "recommendation": "Validate with the user, review account lockout status, and block or investigate the source if unauthorized.",
            })

    for source_ip, accounts in failed_by_ip.items():
        if len(accounts) >= 5:
            alerts.append({
                "severity": "Medium",
                "rule": "Possible password spraying",
                "entity": ", ".join(sorted(accounts)),
                "source_ip": source_ip,
                "evidence": f"Failed logons from {source_ip} targeted {len(accounts)} different accounts.",
                "recommendation": "Review authentication logs across systems, confirm no successful logons followed, and consider blocking the source.",
            })

    # Find successful logons that occur after at least three failures for the same user/IP.
    failures_seen: dict[tuple[str, str], int] = defaultdict(int)
    for row in sorted(rows, key=lambda item: parse_timestamp(item["timestamp"])):
        key = (row["source_ip"], row["account"])
        if row["event_id"] == FAILED_LOGON:
            failures_seen[key] += 1
        elif row["event_id"] == SUCCESS_LOGON and failures_seen[key] >= 3:
            alerts.append({
                "severity": "High",
                "rule": "Successful logon after repeated failures",
                "entity": row["account"],
                "source_ip": row["source_ip"],
                "evidence": f"Successful logon for {row['account']} after {failures_seen[key]} failed attempts from same source.",
                "recommendation": "Treat as possible account compromise until validated; review session activity and reset credentials if unauthorized.",
            })

        timestamp = parse_timestamp(row["timestamp"])
        if row["event_id"] in {SUCCESS_LOGON, SPECIAL_PRIVILEGES} and is_after_hours(timestamp):
            if "admin" in row["account"].lower() or row["event_id"] == SPECIAL_PRIVILEGES:
                alerts.append({
                    "severity": "High",
                    "rule": "After-hours privileged activity",
                    "entity": row["account"],
                    "source_ip": row["source_ip"],
                    "evidence": f"{row['event_name']} for {row['account']} at {row['timestamp']}.",
                    "recommendation": "Verify change ticket or approved maintenance; review privileged session activity.",
                })

        if row["event_id"] == ACCOUNT_CREATED and is_after_hours(timestamp):
            alerts.append({
                "severity": "High",
                "rule": "Account created outside normal hours",
                "entity": row["account"],
                "source_ip": row["source_ip"],
                "evidence": f"Account {row['account']} created at {row['timestamp']} on {row['workstation']}.",
                "recommendation": "Validate account creation request, disable if unauthorized, and review administrator actions.",
            })


    for (source_ip, account), events in service_account_external.items():
        alerts.append({
            "severity": "Medium",
            "rule": "Service account authentication from external source",
            "entity": account,
            "source_ip": source_ip,
            "evidence": f"Service account {account} had {len(events)} failed authentication attempt(s) from external IP {source_ip}.",
            "recommendation": "Confirm expected service-account source ranges and restrict interactive or external authentication where possible.",
        })

    return alerts


def write_alerts(alerts: list[dict[str, str]], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ["severity", "rule", "entity", "source_ip", "evidence", "recommendation"]
    with output_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(alerts)


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze synthetic Windows Security Event logs.")
    parser.add_argument("--input", default="sample-logs/windows_security_events_sample.csv", help="Path to Windows event CSV")
    parser.add_argument("--output", default="outputs/windows_alerts.csv", help="Path to output alert CSV")
    args = parser.parse_args()

    rows = load_rows(Path(args.input))
    alerts = analyze(rows)
    write_alerts(alerts, Path(args.output))
    print(f"Generated {len(alerts)} Windows alerts at {args.output}")


if __name__ == "__main__":
    main()
