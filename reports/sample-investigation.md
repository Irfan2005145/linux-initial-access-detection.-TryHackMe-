# Sample SOC Investigation Report — SSH Authentication Anomaly

> Training-only report based on synthetic logs in this repository. Replace details with evidence from your own authorized lab before publishing as a personal case study.

## 1. Executive summary
The sample authentication log contains a short burst of failed SSH password attempts from `198.51.100.77`, targeting multiple usernames. A successful password-based SSH login for `ubuntu` is then recorded from the same source. This warrants investigation as possible successful password guessing. No post-login command history or independent identity validation is included, so compromise is not confirmed.

## 2. Scope and evidence
- Host: `lab-ubuntu` (synthetic)
- Source: `data/auth.log`
- Timezone: UTC
- Detection: five or more failed password events from one source within ten minutes
- Evidence: synthetic training log entries

## 3. Observed timeline
| Time (UTC) | Event | Source |
|---|---|---|
| 09:12:01 | Failed password; invalid user `oracle` | 198.51.100.77 |
| 09:12:08 | Failed password; invalid user `admin` | 198.51.100.77 |
| 09:12:15 | Failed password; invalid user `test` | 198.51.100.77 |
| 09:12:22 | Failed password; invalid user `deploy` | 198.51.100.77 |
| 09:12:29 | Failed password; user `ubuntu` | 198.51.100.77 |
| 09:13:02 | Accepted password for `ubuntu` | 198.51.100.77 |

## 4. Analysis
**Observed:** Five failed password events from one source occur within approximately 28 seconds, target several usernames, and are followed by accepted password authentication for `ubuntu`.
**Assessment:** Consistent with automated password guessing followed by successful authentication; the accepted event raises investigation priority.
**Important:** This synthetic example uses an RFC 5737 documentation IP range, not a real attacker indicator.
**Unknown:** Whether the account owner recognizes the login, whether the source is approved, what commands ran, and whether privilege escalation/persistence/data access occurred.

## 5. Severity and confidence
- Suggested triage priority: High, pending validation.
- Confidence that a failure burst occurred: High within this synthetic sample.
- Confidence that the account was compromised: Undetermined.

## 6. Recommended next steps
1. Validate the login with the account owner and authorized source inventory.
2. Review session, sudo, shell, and auditd records after login.
3. Check for unauthorized SSH key/account changes.
4. If unauthorized access is confirmed, follow incident response procedures.
5. Review SSH exposure, password authentication, root-login policy, and rate limiting.
6. Add SIEM correlation for repeated failures followed by success, with approved-source suppression.

## 7. Lessons learned
Authentication logs are a starting point. Correlate login events with identity context and post-authentication activity before declaring a breach.
