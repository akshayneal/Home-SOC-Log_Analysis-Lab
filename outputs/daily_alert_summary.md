# Daily Alert Summary

## Scope
This summary combines alerts generated from synthetic Windows Security Event and Linux auth.log samples.

## Alert Counts by Severity

- High: 10
- Medium: 5

## Alert Details

| Severity | Rule | Entity | Source IP | Evidence |
|---|---|---|---|---|
| Medium | Repeated failed logons | jdoe | 203.0.113.55 | 6 failed logons for jdoe from 203.0.113.55 |
| Medium | Possible password spraying | asmith, bpatel, cnguyen, drodriguez, ewilliams, fchen | 198.51.100.23 | Failed logons from 198.51.100.23 targeted 6 different accounts. |
| High | After-hours privileged activity | admin.local | 192.168.1.50 | Successful Logon for admin.local at 2026-06-10 18:42:12. |
| High | After-hours privileged activity | admin.local | 192.168.1.50 | Special Privileges Assigned for admin.local at 2026-06-10 18:45:39. |
| High | Successful logon after repeated failures | temp.contractor | 203.0.113.77 | Successful logon for temp.contractor after 3 failed attempts from same source. |
| High | Account created outside normal hours | helpdesk.temp | 192.168.1.52 | Account helpdesk.temp created at 2026-06-11 23:58:49 on DC-01. |
| Medium | Service account authentication from external source | svc_backup | 203.0.113.90 | Service account svc_backup had 3 failed authentication attempt(s) from external IP 203.0.113.90. |
| Medium | Repeated failed SSH logins | admin | 203.0.113.55 | 6 failed SSH attempts for admin from 203.0.113.55. |
| Medium | Possible SSH password spraying | asmith, bpatel, cnguyen, drodriguez, jdoe | 198.51.100.23 | Failed SSH attempts from 198.51.100.23 targeted 5 accounts. |
| High | After-hours SSH login | root | 192.168.1.50 | SSH login for root at 2026-06-10 18:50:37. |
| High | Sensitive sudo command | root | local | User root executed sudo command: /usr/sbin/useradd helpdesk.temp |
| High | Successful SSH login after repeated failures | temp.contractor | 203.0.113.77 | Accepted SSH login after 3 failed attempts for same user/source. |
| High | After-hours SSH login | temp.contractor | 203.0.113.77 | SSH login for temp.contractor at 2026-06-11 02:18:03. |
| High | Sensitive sudo command | temp.contractor | local | User temp.contractor executed sudo command: /bin/cat /etc/shadow |
| High | Sensitive sudo command | helpdesk.temp | local | User helpdesk.temp executed sudo command: /usr/sbin/usermod -aG sudo helpdesk.temp |

## Analyst Notes
- High-severity alerts should be validated first, especially successful logins after repeated failures and privileged activity outside normal business hours.
- Medium-severity alerts should be correlated with account lockouts, VPN logs, endpoint activity, and known maintenance windows.
- This lab uses synthetic data and demonstrates triage workflow rather than production monitoring.
