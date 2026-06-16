# Lab Setup

## Purpose

This lab is designed to be easy to run on a personal computer without needing a full SIEM, enterprise network, or production log source.

## Requirements

- Python 3.10 or newer
- Basic command-line access
- A text editor such as VS Code

No external Python packages are required. The scripts only use the Python standard library.

## Setup Steps

1. Download or clone this repository.
2. Open a terminal in the project root directory.
3. Run the Windows log parser:

```bash
python scripts/parse_windows_events.py
```

4. Run the Linux auth log parser:

```bash
python scripts/parse_linux_auth.py
```

5. Generate the combined alert summary:

```bash
python scripts/generate_alert_summary.py
```

6. Review the generated files in the `outputs/` folder.

## Suggested Review Process

1. Open `outputs/daily_alert_summary.md`.
2. Review high-severity alerts first.
3. Compare alert evidence against the raw sample logs.
4. Complete an incident report using `templates/incident_report_template.md`.
5. Use `reports/remediation_checklist.md` to recommend next steps.

## Optional Improvements

Future versions of this lab could add:

- PowerShell log collection examples.
- Sysmon sample events.
- Failed VPN login examples.
- Sigma-style detection rules.
- Splunk queries or Elastic queries.
- A small dashboard for alert review.
