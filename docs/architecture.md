# Architecture

The analyzer uses a small, inspectable pipeline rather than a black-box score.

```text
Authorized local log
        |
        v
bounded_lines()     file/line/encoding checks
        |
        v
parse_event()       parse known SSH messages; normalize time and IP
        |
        v
analyze()           retain recognized events; summarize ignored entries
        |
        v
summarize()         per-source failures; rolling window; contextual success
        |
        v
text / JSON         evidence line references; no raw log bodies or usernames
```

## Event representation

Each recognized event contains its UTC datetime, canonical IP, account, success/failure flag and original source line number. Account names are retained only in process memory for correlation, not returned in the report. Events are sorted by UTC time and original line number to provide deterministic ordering, including for records in an unsorted input.

## Rolling windows

For each IP, walk its time-ordered failures while maintaining a deque of event indices. For each newest failure, discard older entries with a timestamp difference greater than the configured window; the boundary is inclusive. If the active deque meets the threshold, its start and end are incident evidence. Merge with the previous window if the windows share a failure index. This retains distinct qualifying bursts while counting merged failures only once.

Later accepted logins from that same source are checked against the accounts involved in an incident. A matching accepted login must follow the incident's last failure (timestamp, then line number) and occur within the configured window. The rule increases the priority from medium to high. This contextual signal is not proof of malicious activity.

The sorting cost is approximately O(n log n) in recognized events; the per-source failure scan is linear. Memory is O(n) in recognized events. File limits cap the quantity of retained data. A report lists incident spans and evidence boundaries; it does not persist logs.

## JSON schema (version 1)

The top-level JSON object contains `schema_version`, `parameters`, `summary`, `incidents` and `limitations`.

- `parameters`: threshold and window duration in seconds.
- `summary`: lines read, recognized events, ignored lines, failed and accepted authentications, and number of incidents.
- `incidents`: sorted by first event UTC timestamp, then source IP and line; numbered sequentially per report.

Each incident includes:

| Field | Interpretation |
| --- | --- |
| `incident_id` | Local sequential ID, not globally unique |
| `rule` | Stable name of the alerting rule |
| `severity` | Medium or high triage priority, not a confirmed incident verdict |
| `source_ip` | Canonical IP of the observed SSH peer |
| `first_seen_utc`, `last_seen_utc` | First and last failure timestamps within the merged qualifying burst |
| `failure_count` | Count of failures in the merged evidence |
| `distinct_account_count` | Count of different observed account tokens in evidence |
| `first_evidence_line`, `last_evidence_line` | Original line numbers for earliest/latest evidence by timestamp (not necessarily increasing in unsorted logs) |
| `subsequent_matching_success_count` | Accepted events for a matching account during follow-up |
| `first_matching_success_line` | Original line of the first contextual accepted event or null |

## Privacy and security design

- No network calls, shell invocation, elevated privileges or destructive operations.
- Recognized IPs are parsed with Python's IP address library. Scoped IPv6 interface identifiers are ignored. Raw account and hostname tokens never enter the report.
- Text reports include only typed/normalized values controlled by the parser; unsupported lines are counted and ignored.
- Input is strictly UTF-8 and bounded by 20 MiB, 16 KiB per line and 200,000 lines. Invalid encoding and over-limit files produce explicit failures rather than partial, misleading reports.
- Reports still contain potentially sensitive IP addresses and timestamps; keep true incidents private according to your organization's policies. The public repository should contain only fictional training inputs.
