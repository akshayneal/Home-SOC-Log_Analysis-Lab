# Quickstart

## 1. Open the project folder

```bash
cd home-soc-log-analysis-lab
```

## 2. Run the Windows event parser

```bash
python scripts/parse_windows_events.py
```

Expected output:

```text
Generated 7 Windows alerts at outputs/windows_alerts.csv
```

## 3. Run the Linux auth parser

```bash
python scripts/parse_linux_auth.py
```

Expected output:

```text
Parsed 26 Linux auth events
Generated 8 Linux alerts at outputs/linux_alerts.csv
```

## 4. Generate the combined summary

```bash
python scripts/generate_alert_summary.py
```

Expected output:

```text
Wrote summary for 15 alerts to outputs/daily_alert_summary.md
```

## 5. Review the results

Open these files:

- `outputs/windows_alerts.csv`
- `outputs/linux_alerts.csv`
- `outputs/daily_alert_summary.md`

## 6. Use the templates

Use the templates in the `templates/` folder to practice documenting an alert or incident.
