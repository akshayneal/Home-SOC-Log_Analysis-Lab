# Incident Report: Possible Successful Login After Repeated Failed Attempts

## Date and Time Detected

2026-06-11 02:18

## Analyst

Akshay Shankar

## Severity

High

## Affected Account or Asset

- Account: `temp.contractor`
- Source IP: `203.0.113.77`
- Host: `WIN-WKS-11` and `ubuntu-lab`

## Summary

The sample logs show repeated failed login attempts for the `temp.contractor` account from source IP `203.0.113.77`, followed by a successful login. The Linux authentication log also shows a sensitive `sudo` command shortly after the successful login. In a real environment, this pattern would require immediate validation because it may indicate credential compromise, unauthorized access, or misuse of a contractor account.

This report is based on synthetic lab data and is intended to demonstrate incident documentation workflow.

## Evidence Reviewed

- Windows Security Event ID 4625: failed logons for `temp.contractor`
- Windows Security Event ID 4624: successful logon for `temp.contractor`
- Linux `auth.log`: failed SSH attempts for `temp.contractor`
- Linux `auth.log`: accepted SSH login for `temp.contractor`
- Linux `sudo`: attempted read of `/etc/shadow`

## Timeline

| Time | Event |
|---|---|
| 2026-06-11 02:16:03 | Windows failed logon for `temp.contractor` from `203.0.113.77` |
| 2026-06-11 02:16:24 | Windows failed logon for `temp.contractor` from `203.0.113.77` |
| 2026-06-11 02:16:46 | Windows failed logon for `temp.contractor` from `203.0.113.77` |
| 2026-06-11 02:17:15 | Windows successful logon for `temp.contractor` from `203.0.113.77` |
| 2026-06-11 02:17:09 | Linux failed SSH login for `temp.contractor` from `203.0.113.77` |
| 2026-06-11 02:17:24 | Linux failed SSH login for `temp.contractor` from `203.0.113.77` |
| 2026-06-11 02:17:39 | Linux failed SSH login for `temp.contractor` from `203.0.113.77` |
| 2026-06-11 02:18:03 | Linux accepted SSH login for `temp.contractor` from `203.0.113.77` |
| 2026-06-11 02:18:28 | Linux `sudo` command attempts to read `/etc/shadow` |

## Initial Assessment

The pattern is suspicious because a successful login occurred shortly after repeated failed attempts from the same source IP. The activity occurred outside normal business hours and was followed by a sensitive command involving `/etc/shadow`. In a real investigation, this should be treated as a possible account compromise until validated.

## Recommended Actions

1. Validate whether the contractor was expected to access systems at this time.
2. Disable or temporarily restrict the account if the activity is not immediately verified.
3. Reset the account password and review MFA status.
4. Review endpoint, VPN, identity-provider, and firewall logs for related activity.
5. Review commands executed after login and check for persistence or privilege escalation.
6. Confirm whether the account should have sudo privileges.
7. Block the source IP if it is confirmed unauthorized.
8. Document final disposition and lessons learned.

## Escalation Needed

Yes. The activity includes after-hours access, successful login after failures, and a sensitive privileged command. These factors justify escalation to a security analyst, system owner, or identity administrator in a real environment.

## Closure Notes

For this lab, the event remains classified as a simulated high-severity suspicious authentication incident. The main learning objective is to document evidence, organize the timeline, assign severity, and recommend realistic containment and remediation steps.
