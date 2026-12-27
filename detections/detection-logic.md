# Detection Logic and Triage Rationale

## 1. SSH password-failure burst
**Logic:** Group `Failed password` events by source IP. Flag a source with at least five failures inside ten minutes (configurable).
**Why it matters:** Repeated guesses against one or more accounts can indicate password spraying or brute-force activity.
**False positives:** Approved scanners, administrator mistakes, monitoring systems, misconfigured automation, NAT gateways.
**Triage:** Check targeted usernames, source ownership, time window, successful logins, account status, and subsequent commands.

## 2. Successful login after failure burst
Highlight successful SSH authentication from an IP that generated a threshold failure burst. This warrants prompt review but does not prove that the success resulted from those attempts; NAT may combine multiple users.
**Triage:** Confirm account owner, expected source, method, session activity, sudo usage, and persistence changes.

## 3. Successful root SSH login
Highlight `Accepted ... for root`. Confirm policy/change approval and review source, method, time, and commands.

## 4. Suspicious Nginx request target
Flag request targets containing command-like tokens such as `;whoami`, `|id`, `curl`, or `/etc/passwd`, including URL-encoded separators. Access logs show requests, not necessarily successful server-side execution.
**Triage:** Correlate application logs, response status/size, auditd events, process ancestry, and file/network activity.

## 5. Web service process spawning shell/tools
Investigate audit events where a web application process is parent/ancestor of a shell, downloader, or unexpected utility. Validate process chain, service account, command line, timestamp, and related request.

## MITRE ATT&CK mapping
| Evidence pattern | Possible technique | Caution |
|---|---|---|
| Repeated password guesses | T1110 — Brute Force | Confirm authentication event pattern |
| Abuse of exposed remote access | T1133 — External Remote Services | Exposure alone is not an intrusion |
| Exploitation of public web app | T1190 — Exploit Public-Facing Application | Request probing alone does not prove exploitation |
| Unexpected shell/interpreter execution | T1059 — Command and Scripting Interpreter | Context and parent process matter |
