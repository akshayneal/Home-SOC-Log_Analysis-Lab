# Detection Logic

## Purpose

This document explains the detection rules used in the Home SOC Log Analysis Lab. The rules are intentionally simple and designed to demonstrate how a junior analyst might identify suspicious authentication behavior from Windows and Linux logs.

## Business-Hours Assumption

For this lab, normal business hours are defined as 7:00 AM to 6:00 PM local time. Activity outside this window is not automatically malicious, but privileged or unusual activity after hours receives higher scrutiny.

## Rule 1: Repeated Failed Logons

**Data sources:**
- Windows Security Event ID 4625
- Linux SSH failed password entries

**Logic:**
- Flag when the same source IP fails to authenticate against the same account five or more times.

**Why it matters:**
- Repeated failures may indicate password guessing, brute-force attempts, stale credentials, or unauthorized access attempts.

**Severity:** Medium

**Recommended analyst action:**
- Validate with the user.
- Review whether an account lockout occurred.
- Check whether a successful login followed.
- Consider blocking or investigating the source IP if activity is unauthorized.

## Rule 2: Possible Password Spraying

**Data sources:**
- Windows Security Event ID 4625
- Linux SSH failed password entries

**Logic:**
- Flag when one source IP attempts failed logons across five or more different accounts.

**Why it matters:**
- Password spraying attempts to avoid lockout by trying common passwords across many accounts.

**Severity:** Medium

**Recommended analyst action:**
- Correlate across identity-provider, VPN, endpoint, and firewall logs.
- Review whether any attempts succeeded.
- Enforce MFA and lockout protections.
- Block source IP if unauthorized.

## Rule 3: Successful Login After Repeated Failures

**Data sources:**
- Windows Security Event IDs 4625 and 4624
- Linux SSH failed and accepted password entries

**Logic:**
- Flag when a successful login occurs after three or more failed attempts for the same user and same source IP.

**Why it matters:**
- This pattern may indicate that an attacker guessed or obtained a valid password.

**Severity:** High

**Recommended analyst action:**
- Treat as possible account compromise until validated.
- Review activity after login.
- Reset credentials if unauthorized.
- Check for lateral movement or privilege escalation.

## Rule 4: After-Hours Privileged Activity

**Data sources:**
- Windows Security Event IDs 4624 and 4672
- Linux accepted SSH entries

**Logic:**
- Flag administrator, root, or special-privilege activity outside normal business hours.

**Why it matters:**
- Privileged activity outside normal hours can be legitimate maintenance, but it should be validated because privileged accounts carry higher risk.

**Severity:** High

**Recommended analyst action:**
- Validate against a change ticket or maintenance window.
- Review commands or administrative actions taken during the session.
- Escalate if the activity is not approved.

## Rule 5: Service-Account Authentication From External Source

**Data sources:**
- Windows Security Event ID 4625
- Linux SSH failed password entries

**Logic:**
- Flag service-account login attempts from external IP addresses.

**Why it matters:**
- Service accounts should usually be restricted to known systems and should not be used for interactive or external authentication.

**Severity:** Medium

**Recommended analyst action:**
- Confirm expected source ranges.
- Disable interactive login for service accounts where possible.
- Rotate service-account credentials if exposure is suspected.

## Rule 6: Sensitive Sudo Command

**Data sources:**
- Linux sudo entries

**Logic:**
- Flag use of commands that access credential files or modify accounts, including `/etc/shadow`, `useradd`, and `usermod`.

**Why it matters:**
- Sensitive sudo commands may indicate account manipulation, privilege escalation, or credential access.

**Severity:** High

**Recommended analyst action:**
- Validate business justification.
- Review preceding authentication activity.
- Confirm whether the user should have sudo privileges.
- Escalate if the activity is unexpected.

## Rule 7: Account Creation Outside Normal Hours

**Data sources:**
- Windows Security Event ID 4720
- Linux sudo commands involving user creation

**Logic:**
- Flag account creation or account modification activity outside normal business hours.

**Why it matters:**
- Unauthorized account creation can be a persistence technique.

**Severity:** High

**Recommended analyst action:**
- Validate the account creation request.
- Disable the account if unauthorized.
- Review administrator activity and related logs.
