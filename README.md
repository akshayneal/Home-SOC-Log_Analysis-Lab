# Home SOC Log Analysis Lab

## Project Overview

This project is a beginner-friendly Home SOC-style log analysis lab focused on authentication monitoring, alert triage, incident documentation, and remediation planning. The lab uses synthetic Windows Security Event logs and Linux `auth.log` entries to simulate common security operations scenarios, including repeated failed logons, possible password spraying, after-hours privileged activity, service-account misuse, and successful logins after repeated failures.

The goal of this project is to demonstrate a practical cybersecurity operations workflow: collect logs, parse events, apply detection logic, generate alerts, document findings, and recommend remediation steps.

## Important Note on Data

This project uses synthetic/sample logs created for a controlled learning environment. The logs are not from a production system and do not represent real users, real incidents, or real company assets. The purpose is to demonstrate log analysis methodology, detection logic, incident response documentation, and security communication skills.

## Skills Demonstrated

- Windows and Linux authentication log analysis
- Security alert triage
- Incident documentation
- Basic detection engineering logic
- Identification of brute-force and password-spraying patterns
- Recognition of suspicious privileged activity
- Risk-based severity assignment
- Plain-language remediation recommendations
- Python scripting for cybersecurity workflows
- MITRE ATT&CK mapping

## Repository Structure

```text
home-soc-log-analysis-lab/
├── README.md
├── sample-logs/
│   ├── windows_security_events_sample.csv
│   ├── linux_auth_sample.log
│   └── sample_alerts.csv
├── scripts/
│   ├── parse_windows_events.py
│   ├── parse_linux_auth.py
│   └── generate_alert_summary.py
├── outputs/
│   ├── windows_alerts.csv
│   ├── linux_alerts.csv
│   └── daily_alert_summary.md
├── reports/
│   ├── incident_report_bruteforce_attempt.md
│   ├── daily_alert_summary.md
│   └── remediation_checklist.md
├── documentation/
│   ├── detection_logic.md
│   ├── lab_setup.md
│   ├── mitre_attack_mapping.md
│   └── screenshots
└── templates/
    ├── alert_triage_template.md
    └── incident_report_template.md
```

## Detection Scenarios Included

This lab includes detection logic for the following scenarios:

1. Repeated failed Windows logons from the same source IP and account.
2. Repeated failed SSH logins from the same source IP and account.
3. Possible password spraying from one source IP across multiple accounts.
4. Successful login after repeated failed attempts.
5. After-hours privileged login or privilege assignment.
6. Service-account authentication from an unexpected external source.
7. Sensitive Linux `sudo` commands following suspicious authentication.
8. Account creation outside normal business hours.

## How to Run the Lab

From the project root directory, run:

```bash
python scripts/parse_windows_events.py
python scripts/parse_linux_auth.py
python scripts/generate_alert_summary.py
```

The scripts will generate alert outputs in the `outputs/` folder.

## Expected Outputs

After running the scripts, the project should produce:

- `outputs/windows_alerts.csv`
- `outputs/linux_alerts.csv`
- `outputs/daily_alert_summary.md`

These files summarize suspicious activity detected in the sample logs.

## Example Alert Types

| Severity | Rule | Example Evidence |
|---|---|---|
| Medium | Repeated failed logons | Multiple failed attempts for one user from one source IP |
| Medium | Possible password spraying | One source IP targeting several accounts |
| High | Successful login after repeated failures | A successful login after multiple failed attempts from the same source |
| High | After-hours privileged activity | Administrator or root login outside normal business hours |
| High | Sensitive sudo command | Use of commands affecting user accounts or sensitive credential files |

## Analyst Workflow

1. Review generated alerts by severity.
2. Validate whether the activity was expected or unauthorized.
3. Correlate related Windows and Linux activity by user, source IP, and time.
4. Document findings in an incident report.
5. Recommend remediation actions.
6. Escalate high-severity events for further review.

## Limitations

- The data is synthetic and intentionally simplified.
- The scripts are not a replacement for a SIEM platform.
- The detection rules are basic and designed for learning.
- Real environments require additional context, such as asset criticality, user behavior baselines, endpoint telemetry, VPN logs, and identity-provider logs.

