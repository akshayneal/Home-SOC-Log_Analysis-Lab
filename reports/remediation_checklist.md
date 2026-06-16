# Remediation Checklist

## Repeated Failed Logons

- Validate whether the user mistyped credentials or expected login activity.
- Review account lockout status.
- Check for successful logins from the same source IP.
- Review source IP reputation and ownership.
- Block the source IP if unauthorized and appropriate.
- Reset credentials if compromise is suspected.
- Confirm MFA is enabled.

## Possible Password Spraying

- Identify all targeted accounts.
- Check whether any authentication attempts succeeded.
- Review identity-provider, VPN, and endpoint logs.
- Enforce MFA for affected users.
- Review lockout and conditional-access policies.
- Notify users if credential exposure is suspected.
- Block or rate-limit suspicious source IPs.

## Successful Login After Repeated Failures

- Treat as possible compromise until validated.
- Contact the user or account owner.
- Review session activity after login.
- Reset password if unauthorized.
- Revoke active sessions or tokens if supported.
- Review privilege changes and lateral movement indicators.
- Escalate to incident response if suspicious activity continues.

## After-Hours Privileged Activity

- Confirm whether the action was tied to an approved maintenance window.
- Review change tickets or manager approval.
- Review commands and administrative actions during the session.
- Confirm least-privilege access is appropriate.
- Disable or restrict unnecessary privileged accounts.
- Require MFA for administrator access.

## Service-Account Authentication From Unexpected Source

- Confirm expected service-account use cases and source systems.
- Restrict service-account login to approved hosts.
- Disable interactive login where possible.
- Rotate service-account credentials if exposure is suspected.
- Review whether the account has excessive privileges.
- Document owner, purpose, and expiration requirements for the service account.

## Account Creation or Modification Outside Normal Hours

- Validate the account creation request.
- Confirm the account owner, manager, and business purpose.
- Disable the account if unauthorized.
- Review administrator activity around the same time.
- Check group membership and privilege assignments.
- Review whether the activity indicates persistence.
