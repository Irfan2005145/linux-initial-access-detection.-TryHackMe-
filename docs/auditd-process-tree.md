# Understanding an auditd process tree

## Why process ancestry matters

A web request containing a command-like string is only an indicator. Host telemetry can help determine whether a process actually launched a shell or utility. Auditd records may include a process ID, parent process ID, executable, user identity, command-line information, and event time.

## Illustrative example

The synthetic excerpt in [`../data/auditd_sample.txt`](../data/auditd_sample.txt) represents this ancestry:

```text
web service process (python3, PID 3898)
  └── shell (dash, PID 3905)
        └── whoami (PID 3907)
```

- The web service process has PID 3898.
- The shell process has PPID 3898 and PID 3905.
- The `whoami` process has PPID 3905 and PID 3907.

This is an illustrative ancestry pattern only. It does not establish that the application was exploited. Correlate process timestamps with the web request and validate whether the application is expected to execute shell commands.

## Investigation approach

1. Find the relevant audit event and note its timestamp and serial.
2. Record `pid`, `ppid`, `exe`, `proctitle`, `uid`, and `auid`.
3. Locate the parent process using the PPID and nearby event time.
4. Continue until the process chain reaches the expected service or system parent.
5. Correlate the chain with application and web access logs.
6. Preserve the original audit records and document uncertainty.

## Important caveats

- PIDs are reused. Correlate timestamps and audit event serials, not PID alone.
- `auid=unset` can occur for service processes and is not inherently malicious.
- Audit rules may not have been enabled when the activity occurred.
- Missing events do not prove that a command did not run.
- Process title formatting and available fields vary by audit configuration and distribution.