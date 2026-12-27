#!/usr/bin/env python3
"""Flag suspicious command-like strings in Nginx access-log request lines."""
import argparse
import re
from pathlib import Path
from urllib.parse import unquote

REQUEST_RE = re.compile(r'"(?P<method>[A-Z]+)\s+(?P<target>\S+)\s+HTTP/[^"]+"')
IP_RE = re.compile(r"^(?P<ip>\S+)")
SUSPICIOUS = re.compile(r"(^|[;&|\x60$])\s*(whoami|id|uname|ls|cat|curl|wget|bash|sh)\b|/etc/passwd", re.I)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile")
    args = parser.parse_args()
    count = 0
    print("=== NGINX REQUEST TRIAGE ===")
    for line_no, line in enumerate(Path(args.logfile).read_text(errors="replace").splitlines(), 1):
        req, ip = REQUEST_RE.search(line), IP_RE.search(line)
        if not req or not ip: continue
        decoded = unquote(req.group("target"))
        if SUSPICIOUS.search(decoded):
            count += 1
            print(f"- line={line_no} source={ip.group('ip')} method={req.group('method')} target={decoded}")
    if count == 0: print("No request targets matched the simple command-like pattern.")
    print(f"Flagged requests: {count}")
    print("Triage note: suspicious input is not proof of command execution. Correlate with application and auditd/process logs.")

if __name__ == "__main__":
    main()
