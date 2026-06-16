# MITRE ATT&CK Mapping

This lab maps common authentication and account activity patterns to relevant MITRE ATT&CK techniques. The mapping is educational and based on the simulated behavior in the sample logs.

| Lab Scenario | MITRE Technique | Technique ID | Why It Applies |
|---|---|---:|---|
| Repeated failed logons against one account | Brute Force | T1110 | Multiple failed attempts against one account can indicate password guessing or brute-force activity. |
| Password spraying across multiple accounts | Password Spraying | T1110.003 | One source IP trying multiple users can indicate an attempt to avoid lockouts while testing common credentials. |
| Successful login after repeated failures | Valid Accounts | T1078 | A successful login after repeated failures may indicate use of valid credentials. |
| After-hours admin or root login | Valid Accounts | T1078 | Suspicious privileged account use can indicate misuse of valid credentials. |
| Sensitive sudo command after suspicious login | Account Discovery / OS Credential Dumping | T1087 / T1003 | Commands involving account manipulation or credential files may indicate discovery or credential access behavior. |
| New account created outside business hours | Create Account | T1136 | Unauthorized account creation can be used for persistence. |
| Service-account login attempts from unexpected sources | Valid Accounts | T1078 | Service-account misuse can indicate credential abuse or attempted unauthorized access. |

## Notes

MITRE ATT&CK mappings should not be treated as proof of malicious behavior by themselves. They help analysts describe observed behavior and structure investigation steps. Real investigations require additional evidence, context, and validation.
