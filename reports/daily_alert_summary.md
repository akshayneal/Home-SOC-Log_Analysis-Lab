# Daily Alert Summary

## Scope

This report summarizes suspicious authentication and account activity observed in the synthetic Windows and Linux sample logs.

## Key Findings

- Multiple failed login attempts were observed against individual accounts.
- One source IP attempted authentication across several different accounts, consistent with possible password spraying.
- A successful login occurred after repeated failed attempts for `temp.contractor`.
- After-hours privileged activity was observed involving administrative/root access.
- Sensitive sudo commands were observed after suspicious authentication activity.
- Service-account authentication attempts occurred from an unexpected external source.

## Highest Priority Alert

The highest-priority alert is the `temp.contractor` activity from `203.0.113.77`, because it combines several risk factors:

- repeated failed login attempts,
- successful login after failures,
- after-hours activity,
- external source IP,
- sensitive sudo command involving `/etc/shadow`.

## Recommended Next Steps

1. Validate whether the affected account activity was expected.
2. Review related identity, endpoint, VPN, and firewall logs.
3. Reset credentials and revoke active sessions if unauthorized.
4. Review privileged access and sudo permissions.
5. Document the incident and escalate if additional suspicious activity is found.

## Lab Note

This report uses synthetic data and is intended to demonstrate a SOC-style triage and documentation workflow.
