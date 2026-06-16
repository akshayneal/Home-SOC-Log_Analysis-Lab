#!/usr/bin/env python3
"""Combine generated alert CSV files into a Markdown daily triage summary."""

from __future__ import annotations

import argparse
import csv
from collections import Counter
from pathlib import Path


def read_alerts(paths: list[Path]) -> list[dict[str, str]]:
    alerts: list[dict[str, str]] = []
    for path in paths:
        if not path.exists():
            continue
        with path.open(newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                row["source_file"] = path.name
                alerts.append(row)
    return alerts


def write_summary(alerts: list[dict[str, str]], output_path: Path) -> None:
    severity_counts = Counter(alert["severity"] for alert in alerts)
    lines = [
        "# Daily Alert Summary",
        "",
        "## Scope",
        "This summary combines alerts generated from synthetic Windows Security Event and Linux auth.log samples.",
        "",
        "## Alert Counts by Severity",
        "",
    ]

    if severity_counts:
        for severity, count in sorted(severity_counts.items()):
            lines.append(f"- {severity}: {count}")
    else:
        lines.append("- No alerts generated.")

    lines.extend(["", "## Alert Details", ""])
    if alerts:
        lines.append("| Severity | Rule | Entity | Source IP | Evidence |")
        lines.append("|---|---|---|---|---|")
        for alert in alerts:
            lines.append(f"| {alert['severity']} | {alert['rule']} | {alert['entity']} | {alert['source_ip']} | {alert['evidence']} |")
    else:
        lines.append("No alert details available.")

    lines.extend([
        "",
        "## Analyst Notes",
        "- High-severity alerts should be validated first, especially successful logins after repeated failures and privileged activity outside normal business hours.",
        "- Medium-severity alerts should be correlated with account lockouts, VPN logs, endpoint activity, and known maintenance windows.",
        "- This lab uses synthetic data and demonstrates triage workflow rather than production monitoring.",
    ])

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate Markdown alert summary from CSV outputs.")
    parser.add_argument("--inputs", nargs="*", default=["outputs/windows_alerts.csv", "outputs/linux_alerts.csv"], help="Alert CSV files")
    parser.add_argument("--output", default="outputs/daily_alert_summary.md", help="Output Markdown file")
    args = parser.parse_args()

    alerts = read_alerts([Path(item) for item in args.inputs])
    write_summary(alerts, Path(args.output))
    print(f"Wrote summary for {len(alerts)} alerts to {args.output}")


if __name__ == "__main__":
    main()
