# Linux Threat Detection 1 — explained walkthrough notes

This document turns the room's investigation themes into a repeatable SOC L1 workflow. The supplied screenshots in [`../screenshots/`](../screenshots/README.md) are the owner's own captures.

## 1. SSH authentication: what the logs tell you

On Debian/Ubuntu systems, OpenSSH authentication messages are commonly written to `/var/log/auth.log`. Review them with:

```bash
sudo grep 'sshd' /var/log/auth.log
sudo grep -E 'Failed password|Invalid user' /var/log/auth.log
sudo grep -E 'Accepted password|Accepted publickey' /var/log/auth.log
```

- `Failed password`: an authentication attempt failed.
- `Invalid user`: the requested account name was not recognized.
- `Accepted password`: password authentication succeeded.
- `Accepted publickey`: public-key authentication succeeded.

For each event, record timestamp, username, source IP, source port, result, and authentication method. Repeated failures from one source may indicate guessing, but can also result from user error, automation, scanners, or shared NAT.

## 2. Brute-force-style activity

Group failures by source and inspect the time interval. A configurable example rule in this repository flags five or more failed password events from one IP within ten minutes:

```bash
python3 scripts/analyze_ssh.py data/auth.log --threshold 5 --window-minutes 10
```

Look for a successful login from the same source after the failure burst. Treat this as a correlation lead, not proof that the preceding attempts caused the success. Verify the account owner, expected source, and post-login activity.

## 3. Nginx access-log review

Nginx access logs record client requests, status codes, response sizes, and user-agent strings. Search for command-like input:

```bash
sudo grep -Ei 'whoami|id|uname|curl|wget|/etc/passwd|%3B|%7C' /var/log/nginx/access.log
```

URL encoding can hide separators in a request. Decode the request target during analysis and inspect the complete URI, source, timestamp, response, and application context. A suspicious request does not establish that the server executed it.

## 4. Auditd and process execution

Linux Audit can record process execution through `execve` events. Useful fields include:
- `pid`: process ID
- `ppid`: parent process ID
- `uid` / `auid`: process user and login identity context
- `exe`: executable path
- `proctitle`: command-line representation
- audit event timestamp and serial

Search an audit key or executable:

```bash
sudo ausearch -k exec -i
sudo ausearch -i -x whoami
```

Build a parent-child chain and correlate it with the web request time. See [`auditd-process-tree.md`](auditd-process-tree.md).

## 5. Build a defensible SOC conclusion

Separate the report into observed evidence, interpretation, unknowns, and recommended next steps. Do not label an event a confirmed compromise unless independent evidence supports that conclusion.

## Data provenance note

The screenshots document the user's learning-room session. The text logs in `../data/` are synthetic examples created for parser demonstrations; they are not extracted from the TryHackMe target.