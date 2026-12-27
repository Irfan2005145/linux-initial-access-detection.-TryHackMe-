# SOC Investigation Playbook

## Phase 1 — Validate the alert
- Record alert name, detection time, host, timezone, and log source.
- Confirm the host is in scope and the log file is complete.
- Preserve an original copy of relevant logs; analyze a working copy.
- Record parsing errors or missing telemetry.

## Phase 2 — Scope SSH activity
```bash
grep -E 'Failed password|Invalid user|Accepted password|Accepted publickey' auth.log
python3 scripts/analyze_ssh.py auth.log --threshold 5 --window-minutes 10
```
Record first/last failure, source IPs, targeted usernames, failure count/window, successful events, authentication method, and root logins.

## Phase 3 — Determine whether access was successful
A successful login is an authentication event, not automatically a confirmed breach. Verify account ownership, source IP, login time, authentication method, sudo/command activity, and changes to SSH keys, accounts, cron jobs, services, or startup files.

## Phase 4 — Investigate web entry points
```bash
grep -E 'whoami|id|uname|curl|wget|/etc/passwd|%3B' nginx_access.log
python3 scripts/analyze_nginx.py nginx_access.log
```
Correlate request time with application logs and auditd process events. A suspicious URI is a clue, not proof of execution.

## Phase 5 — Trace process ancestry
Trace suspicious child process to parent and grandparent. Record PID, PPID, executable, command line, user identity, event time, and audit event serial.

## Phase 6 — Assess impact and respond
If unauthorized access is confirmed, follow the organization's incident response process: preserve evidence, notify the incident lead, contain using approved procedures, rotate credentials/revoke exposed keys, patch or disable the exploited service, review persistence/lateral movement/data access, and restore from trusted sources if integrity is uncertain.

Do not automatically block an IP or disable an account solely from a heuristic alert without checking operational impact and authorization.

## Phase 7 — Close with an evidence-based report
Use `reports/sample-investigation.md` as a structure. Distinguish observed facts, interpretation, unknowns, and conclusion/confidence.
