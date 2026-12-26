# SOC Log Analyzer

A Python command-line tool for offline **Security Operations Center (SOC) triage** of Linux OpenSSH authentication logs. It identifies bursts of failed logins, correlates subsequent successful logins for the same source and account, and creates evidence-linked incident reports.

This is a defensive, AI-assisted learning project. Its code, examples and tests are intended to be studied and verified; alerts do not establish that a system was compromised.

## What it demonstrates

- Parsing common OpenSSH `Failed` and `Accepted` authentication messages.
- Normalizing timestamps to UTC and grouping IPv4/IPv6 addresses.
- Detecting repeated failures using configurable rolling time windows.
- Correlating later accepted logins without printing usernames or raw logs.
- Exporting readable text and structured JSON incident reports with evidence line numbers.
- Handling malformed log records and bounding local file input.
- Automated unit tests, end-to-end CLI tests and GitHub Actions.

The analyzer is read-only with respect to logs. It uses Python's standard library, does not scan or connect to hosts, and does not modify firewall rules or block addresses.

## Quick start

Python 3.11 or later; no dependencies necessary.

```bash
git clone https://github.com/mansaMark-hash/soc-log-analyzer.git
cd soc-log-analyzer
python3 soc_analyzer.py examples/ssh-auth-synthetic.log
```

Expected summary for the bundled **fictional** 14-line log:

```text
SOC LOG ANALYZER | SSH authentication triage
Rule: >= 5 failures in 300 seconds
Lines: 14 | Parsed: 13 | Ignored: 1
Failures: 11 | Accepted: 2
Incidents: 2

SSH-0001 [HIGH] 203.0.113.9
  UTC: 2026-12-01T09:00:01Z to 2026-12-01T09:00:45Z
  Failures: 5 | Distinct accounts: 2
  Evidence (first/last by time): lines 2, 6
  Subsequent matching accepted logins: 1
  First matching accepted login: line 7

SSH-0002 [MEDIUM] 198.51.100.5
  UTC: 2026-12-01T09:10:00Z to 2026-12-01T09:10:22Z
  Failures: 5 | Distinct accounts: 1
  Evidence (first/last by time): lines 10, 14
  Subsequent matching accepted logins: 0
```

The sample uses documentation-only IP address ranges and invented accounts. Neither IP represents an actual incident.

## Commands

```bash
# Options and help
python3 soc_analyzer.py --help

# Customize the alerting rule
python3 soc_analyzer.py examples/ssh-auth-synthetic.log --threshold 3 --window-seconds 60

# Generate JSON locally for a later investigation
mkdir -p reports
python3 soc_analyzer.py examples/ssh-auth-synthetic.log --format json > reports/incident-report.json

# Legacy syslog logs lack a year and timezone; specify both correctly.
python3 soc_analyzer.py examples/ssh-auth-legacy-synthetic.log --legacy-year 2026 --legacy-utc-offset +03:00

# Automated tests
python3 -m unittest discover -s tests -v
```

| Argument | Meaning |
| --- | --- |
| `logfile` | Path to a local UTF-8 regular text file |
| `--threshold` | Failures per source IP; from 2 to 1000 (default 5) |
| `--window-seconds` | Inclusive rolling window; from 1 to 86400 seconds (default 300) |
| `--legacy-year` | Explicit year for legacy syslog entries |
| `--legacy-utc-offset` | Fixed UTC offset for legacy entries (default `Z`) |
| `--format` | `text` (default) or `json` |

Successful report generation exits with code 0, whether or not there are alerts. Invalid options or unreadable/oversized input exit with code 2 and an error on stderr. A missing year for legacy SSH logs is an error rather than silently assuming the current year. Files over 20 MiB, 200,000 lines, or 16 KiB per line are rejected.

## Detection logic

A source IP triggers a **medium** review priority if it generates at least the configured number of authentication failures in an inclusive rolling window. Overlapping threshold windows share evidence and are merged so one burst does not generate an alert for every login attempt.

If an accepted login from that source for an account in the burst occurs after the last failed event and within the same configured duration, the priority becomes **high**. This is a triage heuristic: legitimate password mistakes, shared IP addresses and automated key retries can produce similar patterns.

Only use logs you are authorized to access; review actual reports locally. Although raw log lines and account names are omitted, source IP addresses, event timestamps and line references may still be sensitive. Do not upload real logs or generated real incident reports to GitHub.

## Limitations

- Supports common traditional and ISO-timestamped OpenSSH log lines with `sshd[PID]` or `sshd-session[PID]` prefixes. PAM-only, journald JSON, other services, gzip and other distributions/formats are not parsed.
- Legacy logs must be from a single calendar year and one fixed offset. Split input at year changes or offset changes (e.g. daylight savings), or convert to ISO timestamps first.
- The rule does not reliably find distributed low-rate attempts or determine whether an account was actually misused. Logs can be incomplete, duplicated, tampered with, or affected by clock drift. Only parsed entries count; review the ignored count.
- This is an educational, single-host offline analyzer, not a production SIEM. Source addresses may represent several users behind NAT or a proxy.
- It does not collect logs, monitor live traffic, attempt logins, or alter a system.

## Project layout

```text
soc-log-analyzer/
├── soc_analyzer.py
├── examples/
│   ├── ssh-auth-synthetic.log
│   └── ssh-auth-legacy-synthetic.log
├── tests/
│   └── test_soc_analyzer.py
├── docs/
│   ├── architecture.md
│   └── investigation-demo.md
├── .github/workflows/tests.yml
├── .gitignore
└── README.md
```

Read [architecture and report fields](docs/architecture.md) or follow the [fictional incident investigation](docs/investigation-demo.md) for a portfolio walkthrough.
