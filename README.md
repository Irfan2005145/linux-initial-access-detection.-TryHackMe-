# Linux Threat Detection 1 — Walkthrough

A short SOC Analyst learning write-up based on the TryHackMe **Linux Threat Detection 1** room.

**Topics:** SSH authentication logs · brute-force investigation · Nginx access logs · auditd process tracing

> This repository documents a learning-room walkthrough. Screenshots are personal captures from the room; they are not raw log exports. No scripts, synthetic datasets, or claims of a real-world incident are included.

## 1. SSH authentication logs

On Ubuntu, SSH authentication events are commonly recorded in `/var/log/auth.log`.

```bash
sudo grep 'sshd' /var/log/auth.log
sudo grep -E 'Failed password|Invalid user' /var/log/auth.log
sudo grep -E 'Accepted password|Accepted publickey' /var/log/auth.log
```

- **Failed password:** an authentication attempt failed.
- **Invalid user:** the requested account does not exist.
- **Accepted password / publickey:** authentication succeeded.

Note the timestamp, username, source IP, and authentication result.

## 2. Brute-force investigation

Look for repeated failures from the same source, especially when multiple usernames are targeted. Then check whether a successful login follows.

A burst of failures is a **suspicious pattern**, not proof of compromise. Validate whether the source and account are expected, then review activity after the login.

## 3. Nginx access logs

Nginx access logs can help identify unusual requests and command-like input.

```bash
sudo grep -Ei 'whoami|id|uname|curl|wget|/etc/passwd' /var/log/nginx/access.log
```

Review the request, source, timestamp, and response. A suspicious request does not prove that a command executed on the server; correlate it with host-level evidence.

## 4. auditd and process tracing

Auditd can record process execution. Useful fields include:

- `pid`: process ID
- `ppid`: parent process ID
- `exe`: executable path
- `uid` / `auid`: user identity context

Example searches:

```bash
sudo ausearch -i -x whoami
sudo ausearch -i --pid <PID>
sudo ausearch -i --ppid <PARENT_PID>
```

Follow parent process IDs to understand which process launched a command. Correlate timestamps with the related web request. Do not rely on a PID alone because PIDs can be reused.

## 5. SOC takeaway

1. Review failed and successful SSH logins.
2. Identify repeated failures and check for a later success.
3. Inspect suspicious Nginx requests.
4. Use auditd to check for related process execution.
5. Separate observed evidence from assumptions in your conclusion.

**Key lesson:** a suspicious login pattern or web request is an investigation lead, not confirmation of a breach. Correlate multiple log sources before reaching a conclusion.

## Screenshots

See the [walkthrough screenshot index](screenshots/README.md). Add the room screenshots to the `screenshots/` folder to display the evidence alongside this write-up.

## Learning source

[TryHackMe — Linux Threat Detection 1](https://tryhackme.com/room/linuxthreatdetection1)

This is an independent learning write-up and is not affiliated with or endorsed by TryHackMe.
