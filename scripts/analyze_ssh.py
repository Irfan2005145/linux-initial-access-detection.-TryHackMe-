#!/usr/bin/env python3
"""Offline triage of common OpenSSH authentication messages in auth.log."""
import argparse
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

TIMESTAMP_RE = re.compile(r"^(?P<ts>\S+)\s+")
SSHD_RE = re.compile(r"sshd\[(?P<pid>\d+)\]:\s+(?P<msg>.*)")
FAILED_RE = re.compile(r"Failed password for (?:(?:invalid user)\s+)?(?P<user>\S+) from (?P<ip>\S+)")
INVALID_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")
ACCEPTED_RE = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+)")

def parse_timestamp(value):
    value = value.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(value)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None

def parse_events(path):
    events = []
    for line_no, raw in enumerate(Path(path).read_text(errors="replace").splitlines(), 1):
        ts_match, ssh_match = TIMESTAMP_RE.match(raw), SSHD_RE.search(raw)
        if not ts_match or not ssh_match:
            continue
        ts = parse_timestamp(ts_match.group("ts"))
        if ts is None:
            continue
        msg = ssh_match.group("msg")
        failed, accepted, invalid = FAILED_RE.search(msg), ACCEPTED_RE.search(msg), INVALID_RE.search(msg)
        if failed:
            events.append({"kind":"failed","time":ts,"user":failed.group("user"),"ip":failed.group("ip"),"method":"password","line":line_no})
        elif accepted:
            events.append({"kind":"accepted","time":ts,"user":accepted.group("user"),"ip":accepted.group("ip"),"method":accepted.group("method"),"line":line_no})
        elif invalid:
            events.append({"kind":"invalid_user","time":ts,"user":invalid.group("user"),"ip":invalid.group("ip"),"method":None,"line":line_no})
    return sorted(events, key=lambda e:e["time"])

def analyze(events, threshold=5, window_minutes=10):
    window = timedelta(minutes=window_minutes)
    failures_by_ip = defaultdict(list)
    for event in events:
        if event["kind"] == "failed":
            failures_by_ip[event["ip"]].append(event)
    bursts = {}
    for ip, failures in failures_by_ip.items():
        for idx, event in enumerate(failures):
            recent = [f for f in failures[idx:] if f["time"]-event["time"] <= window]
            if len(recent) >= threshold:
                bursts[ip] = recent
                break
    follow_on_success = []
    for event in events:
        if event["kind"] == "accepted" and event["ip"] in bursts:
            if any(f["time"] <= event["time"] for f in bursts[event["ip"]]):
                follow_on_success.append(event)
    return failures_by_ip, bursts, follow_on_success

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile")
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--window-minutes", type=int, default=10)
    args = parser.parse_args()
    if args.threshold < 1 or args.window_minutes < 1:
        parser.error("threshold and window-minutes must be positive")
    events = parse_events(args.logfile)
    failures, bursts, successes = analyze(events, args.threshold, args.window_minutes)
    print("=== SSH AUTHENTICATION TRIAGE ===")
    print(f"Parsed relevant events: {len(events)}")
    print("\n[Failed authentication by source IP]")
    if not failures: print("No failed password events parsed.")
    for ip, rows in sorted(failures.items()):
        print(f"- {ip}: {len(rows)} failures; targeted users: {', '.join(sorted({r['user'] for r in rows}))}")
    print(f"\n[Failure bursts: >= {args.threshold} in {args.window_minutes} minutes]")
    if not bursts: print("No bursts met the configured threshold.")
    for ip, rows in sorted(bursts.items()):
        print(f"- {ip}: {len(rows)} failures from {rows[0]['time'].isoformat()} through {rows[-1]['time'].isoformat()}")
    print("\n[Successful logins after a flagged failure burst]")
    if not successes: print("No matching follow-on successes found.")
    for e in successes: print(f"- {e['time'].isoformat()} user={e['user']} source={e['ip']} method={e['method']} line={e['line']}")
    print("\n[Successful root SSH logins]")
    roots = [e for e in events if e["kind"]=="accepted" and e["user"]=="root"]
    if not roots: print("No successful root SSH login parsed.")
    for e in roots: print(f"- {e['time'].isoformat()} source={e['ip']} method={e['method']} line={e['line']}")
    print("\nTriage note: a heuristic match is not proof of compromise. Validate account ownership, source, timing, MFA/key policy, and post-login activity.")

if __name__ == "__main__":
    main()
