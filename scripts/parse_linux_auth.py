#!/usr/bin/env python3
"""Parse synthetic Linux auth.log data and generate SOC-style alerts."""

from __future__ import annotations

import argparse
import csv
import re
from collections import defaultdict
from datetime import datetime, time
from pathlib import Path

YEAR = 2026
BUSINESS_START = time(7, 0)
BUSINESS_END = time(18, 0)
PRIVATE_PREFIXES = ("10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.", "192.168.")

FAILED_PATTERN = re.compile(r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2}).*Failed password for (invalid user )?(?P<user>[\w.\-]+) from (?P<ip>[\d.]+)")
ACCEPTED_PATTERN = re.compile(r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2}).*Accepted (password|publickey) for (?P<user>[\w.\-]+) from (?P<ip>[\d.]+)")
SUDO_PATTERN = re.compile(r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2}).*sudo:\s+(?P<user>[\w.\-]+)\s+:.*COMMAND=(?P<command>.+)$")


def parse_time(month: str, day: str, value: str) -> datetime:
    return datetime.strptime(f"{YEAR} {month} {day} {value}", "%Y %b %d %H:%M:%S")


def is_after_hours(timestamp: datetime) -> bool:
    return timestamp.time() < BUSINESS_START or timestamp.time() > BUSINESS_END


def is_external_ip(ip: str) -> bool:
    return not ip.startswith(PRIVATE_PREFIXES)


def parse_lines(path: Path) -> list[dict[str, str]]:
    events = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if match := FAILED_PATTERN.search(line):
            timestamp = parse_time(match.group("month"), match.group("day"), match.group("time"))
            events.append({"timestamp": timestamp, "type": "failed_ssh", "user": match.group("user"), "source_ip": match.group("ip"), "command": "", "raw": line})
        elif match := ACCEPTED_PATTERN.search(line):
            timestamp = parse_time(match.group("month"), match.group("day"), match.group("time"))
            events.append({"timestamp": timestamp, "type": "accepted_ssh", "user": match.group("user"), "source_ip": match.group("ip"), "command": "", "raw": line})
        elif match := SUDO_PATTERN.search(line):
            timestamp = parse_time(match.group("month"), match.group("day"), match.group("time"))
            events.append({"timestamp": timestamp, "type": "sudo", "user": match.group("user"), "source_ip": "local", "command": match.group("command"), "raw": line})
    return events


def analyze(events: list[dict[str, object]]) -> list[dict[str, str]]:
    alerts: list[dict[str, str]] = []
    failed_by_ip_user: dict[tuple[str, str], list[dict[str, object]]] = defaultdict(list)
    failed_by_ip: dict[str, set[str]] = defaultdict(set)

    for event in events:
        if event["type"] == "failed_ssh":
            ip = str(event["source_ip"])
            user = str(event["user"])
            failed_by_ip_user[(ip, user)].append(event)
            failed_by_ip[ip].add(user)

    for (source_ip, user), attempts in failed_by_ip_user.items():
        if len(attempts) >= 5:
            alerts.append({
                "severity": "Medium",
                "rule": "Repeated failed SSH logins",
                "entity": user,
                "source_ip": source_ip,
                "evidence": f"{len(attempts)} failed SSH attempts for {user} from {source_ip}.",
                "recommendation": "Review for brute-force activity, validate no successful login followed, and consider blocking the source.",
            })

    for source_ip, users in failed_by_ip.items():
        if len(users) >= 5:
            alerts.append({
                "severity": "Medium",
                "rule": "Possible SSH password spraying",
                "entity": ", ".join(sorted(users)),
                "source_ip": source_ip,
                "evidence": f"Failed SSH attempts from {source_ip} targeted {len(users)} accounts.",
                "recommendation": "Check for successful logins from the same source and strengthen MFA/lockout protections.",
            })

    failures_seen: dict[tuple[str, str], int] = defaultdict(int)
    for event in sorted(events, key=lambda item: item["timestamp"]):
        key = (str(event["source_ip"]), str(event["user"]))
        if event["type"] == "failed_ssh":
            failures_seen[key] += 1
        elif event["type"] == "accepted_ssh" and failures_seen[key] >= 3:
            alerts.append({
                "severity": "High",
                "rule": "Successful SSH login after repeated failures",
                "entity": str(event["user"]),
                "source_ip": str(event["source_ip"]),
                "evidence": f"Accepted SSH login after {failures_seen[key]} failed attempts for same user/source.",
                "recommendation": "Treat as possible compromise, review commands executed after login, and reset credentials if unauthorized.",
            })

        if event["type"] == "accepted_ssh" and is_after_hours(event["timestamp"]):
            if str(event["user"]).lower() == "root" or is_external_ip(str(event["source_ip"])):
                alerts.append({
                    "severity": "High",
                    "rule": "After-hours SSH login",
                    "entity": str(event["user"]),
                    "source_ip": str(event["source_ip"]),
                    "evidence": f"SSH login for {event['user']} at {event['timestamp']}.",
                    "recommendation": "Validate approved maintenance or user activity; review commands executed during the session.",
                })

        if event["type"] == "sudo":
            command = str(event["command"])
            if any(sensitive in command for sensitive in ["/etc/shadow", "usermod", "useradd"]):
                alerts.append({
                    "severity": "High",
                    "rule": "Sensitive sudo command",
                    "entity": str(event["user"]),
                    "source_ip": "local",
                    "evidence": f"User {event['user']} executed sudo command: {command}",
                    "recommendation": "Confirm business justification, review prior authentication activity, and validate account privileges.",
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
    parser = argparse.ArgumentParser(description="Analyze synthetic Linux auth.log entries.")
    parser.add_argument("--input", default="sample-logs/linux_auth_sample.log", help="Path to Linux auth.log sample")
    parser.add_argument("--output", default="outputs/linux_alerts.csv", help="Path to output alert CSV")
    args = parser.parse_args()

    events = parse_lines(Path(args.input))
    alerts = analyze(events)
    write_alerts(alerts, Path(args.output))
    print(f"Parsed {len(events)} Linux auth events")
    print(f"Generated {len(alerts)} Linux alerts at {args.output}")


if __name__ == "__main__":
    main()
