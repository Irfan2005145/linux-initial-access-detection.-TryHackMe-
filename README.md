# Linux Initial Access Detection & Investigation

**SOC Analyst L1 portfolio project | Linux | SSH | Nginx | auditd | Python**

A practical blue-team project based on the learning objectives of TryHackMe's **Linux Threat Detection 1** room. It documents how to review SSH authentication logs, identify brute-force-like patterns, inspect suspicious web requests, and trace process execution using auditd.

> **Evidence and data provenance:** The images in `screenshots/` are the repository owner's own screenshots captured during their TryHackMe room session. They are included as visual learning evidence. The log files in `data/` are separate synthetic examples created for this repository; they are **not** extracted from the TryHackMe machine and are **not** the data shown in the screenshots. The Python scripts analyze only the included sample log files unless you provide another authorized log path.

## Project objectives

- Explain the role of SSH authentication logs and identify accepted vs failed logins.
- Group SSH failures by source and time window to flag brute-force-like behavior.
- Highlight a successful login that follows a suspicious failure burst.
- Inspect Nginx request targets for command-like input.
- Understand how auditd process execution records and parent-child relationships support investigation.
- Correlate evidence into a cautious, timestamped SOC investigation.

## Repository map

```text
linux-initial-access-detection/
├── README.md
├── requirements.txt
├── .gitignore
├── data/                         # synthetic training logs only
│   ├── auth.log
│   ├── nginx_access.log
│   └── auditd_sample.txt
├── scripts/
│   ├── analyze_ssh.py
│   └── analyze_nginx.py
├── detections/
│   └── detection-logic.md
├── docs/
│   ├── lab-setup.md
│   ├── room-walkthrough-notes.md
│   ├── investigation-playbook.md
│   └── auditd-process-tree.md
├── reports/
│   └── sample-investigation.md
├── screenshots/                  # owner's TryHackMe screenshots
│   ├── README.md
│   └── *.webp
└── tests/
    └── test_analyzers.py
```

## Skills demonstrated

| Area | Practical evidence |
|---|---|
| Linux log analysis | `grep`, `auth.log`, Nginx access logs |
| SSH monitoring | Failed/accepted authentication, username, source IP, method |
| Detection engineering | Time-window threshold and correlation heuristic |
| Web security monitoring | Suspicious request-target review |
| Host investigation | auditd execution events and process ancestry |
| SOC workflow | Triage, timeline, confidence, false-positive analysis, report |
| Python | Offline parsers and unit tests |

## Requirements

- Linux VM (Ubuntu recommended)
- Python 3.9 or later
- OpenSSH server for generating SSH authentication telemetry
- `auditd` for process execution telemetry
- Nginx for the optional web-log section
- A separate analyst VM/terminal is optional

The Python analyzers use only the Python standard library; no pip packages are required.

## Quick start

```bash
git clone "https://github.com/Irfan2005145/linux-initial-access-detection..git"
cd linux-initial-access-detection
python3 scripts/analyze_ssh.py data/auth.log
python3 scripts/analyze_nginx.py data/nginx_access.log
python3 -m unittest discover -s tests -v
```

Customize the SSH detection window:

```bash
python3 scripts/analyze_ssh.py data/auth.log --threshold 5 --window-minutes 10
```

## Walkthrough: analyst workflow

### 1. Review SSH events

```bash
sudo grep 'sshd' /var/log/auth.log
sudo grep -E 'Failed password|Invalid user' /var/log/auth.log
sudo grep -E 'Accepted password|Accepted publickey' /var/log/auth.log
sudo grep -E 'session opened|session closed' /var/log/auth.log
```

Record the timestamp/timezone, username, source IP, source port, authentication result, and method. Compare failures and successes, then validate whether the source and account are expected. See [`docs/room-walkthrough-notes.md`](docs/room-walkthrough-notes.md).

### 2. Detect repeated SSH failures

The included parser groups failed password events by source IP, identifies bursts within a configurable window, and highlights accepted logins from a source that triggered a burst. This is a triage signal only. Review account ownership, VPN/jump-host inventories, NAT, approved scanners, and post-login activity before drawing a conclusion.

### 3. Inspect Nginx requests

```bash
sudo grep -Ei 'whoami|id|uname|curl|wget|/etc/passwd|%3B|%7C' /var/log/nginx/access.log
python3 scripts/analyze_nginx.py data/nginx_access.log
```

The parser flags command-like strings in request targets. Access logs do not prove that the application executed the supplied input. Correlate with application logs and host telemetry.

### 4. Trace suspicious process execution

```bash
sudo ausearch -i -x whoami
sudo ausearch -i --pid <PID>
sudo ausearch -i --ppid <PARENT_PID>
```

Follow PPID relationships to understand which process launched the command. Validate timestamps and audit event context because PIDs can be reused. See [`docs/auditd-process-tree.md`](docs/auditd-process-tree.md).

### 5. Write the SOC finding

Use [`reports/sample-investigation.md`](reports/sample-investigation.md) as a structure, not as a claim about your TryHackMe host. Keep facts, hypotheses, unknowns, severity, and confidence separate.

## Detection catalogue

| Detection | Signal | Suggested triage |
|---|---|---|
| SSH failure burst | Repeated failed passwords from one source in a short window | Medium |
| Success after failure burst | Accepted login from a source that recently triggered a burst | High |
| Root SSH login | Accepted SSH authentication for root | High |
| Suspicious web request | Shell-like token in an HTTP request target | Medium |
| Web process launches shell/tool | Web application process is parent/ancestor of unexpected executable | High |

Priority is contextual, not an automatic severity verdict. See [`detections/detection-logic.md`](detections/detection-logic.md).

## Screenshots and evidence

The `screenshots/` directory is intended to contain the 12 screenshots supplied for this project. Open [`screenshots/README.md`](screenshots/README.md) for the ordered index and a caption for each image. The screenshots show the room context and the user's terminal/task evidence. They are not synthetic and were not fabricated by the repository scripts.

Before publishing, review images for personal information, credentials, private keys, tokens, and any lab details you do not want public. Never upload private keys or real secrets.

## Safety and limitations

- Use only systems you own or are authorized to test. Keep intentionally vulnerable services inside an isolated lab network.
- The sample logs are synthetic. They are suitable for demonstrating parser behavior, not for proving a real incident.
- The scripts use simple regular expressions and heuristics; they are not a production SIEM or EDR.
- Suspicious requests and login patterns require corroboration. Do not claim compromise from a single indicator.
- The sample investigation report describes only the synthetic sample data.

## Future improvements

1. Ingest Ubuntu logs into Splunk or Wazuh.
2. Build SPL/KQL queries, dashboards, and alert rules for the same detections.
3. Correlate SSH, sudo, Nginx, and auditd events into a unified timeline.
4. Add JSON/CSV case exports, allowlists, and tests for rotated logs and alternate timestamp formats.
5. Re-run the lab in your own Ubuntu/Kali VM setup and add a separate report based on those newly collected logs.

## Learning source and attribution

Learning objectives and investigation themes were informed by [TryHackMe — Linux Threat Detection 1](https://tryhackme.com/room/linuxthreatdetection1). This is an independent learning/portfolio project, not affiliated with or endorsed by TryHackMe. TryHackMe room content and branding remain theirs; the screenshots are the repository owner's captures.
