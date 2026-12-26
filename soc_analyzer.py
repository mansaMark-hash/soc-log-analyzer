#!/usr/bin/env python3
"""Offline triage of SSH authentication logs; does not connect to a network."""

from __future__ import annotations

import argparse
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import re
import sys
from typing import Iterable

MONTHS = {name: i for i, name in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1
)}
LEGACY_PREFIX = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>[0-9]{1,2})\s+"
    r"(?P<clock>[0-9]{2}:[0-9]{2}:[0-9]{2})\s+\S+\s+"
    r"sshd(?:-session)?\[[0-9]+\]:\s+(?P<body>.*)$"
)
ISO_PREFIX = re.compile(
    r"^(?P<stamp>\d{4}-\d{2}-\d{2}T\S+)\s+\S+\s+"
    r"sshd(?:-session)?\[[0-9]+\]:\s+(?P<body>.*)$"
)
SSH_EVENT = re.compile(
    r"^(?P<result>Failed|Accepted) (?P<method>password|publickey|keyboard-interactive(?:/pam)?) "
    r"for (?:invalid user )?(?P<user>[^\s]{1,128}) from (?P<address>[^\s]{1,64}) "
    r"port (?P<port>[0-9]{1,5})(?: ssh2(?:[: ].*)?)?$"
)

MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_LINE_BYTES = 16384
MAX_LINES = 200_000


class InputError(ValueError):
    """A supplied input or option is invalid."""


@dataclass(frozen=True)
class Event:
    stamp: datetime
    address: str
    user: str
    success: bool
    line_number: int


def utc_offset(value: str) -> timezone:
    """Parse a fixed signed HH:MM UTC offset, not a timezone/DST rule."""
    if value == "Z":
        return timezone.utc
    match = re.fullmatch(r"([+-])([0-9]{2}):([0-9]{2})", value)
    if not match:
        raise ValueError("UTC offset must be Z or a signed HH:MM value")
    sign, hours, minutes = match.groups()
    if int(hours) > 23 or int(minutes) > 59:
        raise ValueError("UTC offset must be less than 24 hours")
    delta = timedelta(hours=int(hours), minutes=int(minutes))
    return timezone(delta if sign == "+" else -delta)


def parse_event(line: str, line_number: int, legacy_year: int | None,
                legacy_offset: timezone) -> Event | None:
    """Parse supported OpenSSH messages; ignore other or malformed lines."""
    match = ISO_PREFIX.fullmatch(line.rstrip("\r\n"))
    if match:
        try:
            stamp = datetime.fromisoformat(match["stamp"].replace("Z", "+00:00"))
            if stamp.tzinfo is None:
                return None
        except ValueError:
            return None
    else:
        match = LEGACY_PREFIX.fullmatch(line.rstrip("\r\n"))
        if not match:
            return None
        if legacy_year is None:
            raise InputError(
                f"Line {line_number}: legacy syslog timestamp requires --legacy-year."
            )
        try:
            hour, minute, second = map(int, match["clock"].split(":"))
            stamp = datetime(legacy_year, MONTHS[match["month"]],
                             int(match["day"]), hour, minute, second,
                             tzinfo=legacy_offset)
        except (KeyError, ValueError):
            return None

    item = SSH_EVENT.fullmatch(match["body"])
    if not item:
        return None
    try:
        # Scope identifiers are local interface names; reject them instead of
        # storing additional arbitrary source text in reports.
        if "%" in item["address"] or not 1 <= int(item["port"]) <= 65535:
            return None
        ip = ipaddress.ip_address(item["address"])
        # Treat IPv4-mapped IPv6 and their IPv4 form as the same source.
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
    except ValueError:
        return None
    return Event(stamp.astimezone(timezone.utc), str(ip), item["user"],
                 item["result"] == "Accepted", line_number)


def bounded_lines(path: Path) -> Iterable[str]:
    """Read at most MAX_FILE_BYTES/MAX_LINES; require a regular file."""
    if not path.is_file():
        raise InputError("Input must be a readable regular file.")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise InputError(f"Input exceeds {MAX_FILE_BYTES} bytes.")
    total = 0
    with path.open("rb") as source:
        for number in range(1, MAX_LINES + 2):
            raw = source.readline(MAX_LINE_BYTES + 1)
            if not raw:
                return
            if number > MAX_LINES:
                raise InputError(f"Input exceeds {MAX_LINES} lines.")
            if len(raw) > MAX_LINE_BYTES:
                raise InputError(f"Line {number} exceeds {MAX_LINE_BYTES} bytes.")
            total += len(raw)
            if total > MAX_FILE_BYTES:
                raise InputError(f"Input exceeds {MAX_FILE_BYTES} bytes.")
            try:
                yield raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise InputError(f"Line {number}: input is not UTF-8.") from exc


def iso_utc(stamp: datetime) -> str:
    return stamp.isoformat().replace("+00:00", "Z")


def summarize(events: list[Event], threshold: int, window_seconds: int) -> list[dict]:
    """Identify overlapping threshold windows per source, merging their evidence.

    A source becomes alert-worthy if at least threshold failures fall in an
    inclusive rolling window. Consecutive alert-worthy windows that share at
    least one failed event are merged, avoiding a flood of duplicate alerts.
    """
    window = timedelta(seconds=window_seconds)
    failures: dict[str, list[Event]] = defaultdict(list)
    successes: dict[str, list[Event]] = defaultdict(list)
    for event in sorted(events, key=lambda e: (e.stamp, e.line_number)):
        (successes if event.success else failures)[event.address].append(event)

    incidents = []
    for address, source_events in failures.items():
        active: deque[int] = deque()
        bursts: list[tuple[int, int]] = []
        for i, event in enumerate(source_events):
            active.append(i)
            while event.stamp - source_events[active[0]].stamp > window:
                active.popleft()
            if len(active) < threshold:
                continue
            first = active[0]
            if bursts and first <= bursts[-1][1]:
                # Union of overlapping windows; not simply counting all
                # failures across a source's lifetime.
                bursts[-1] = (bursts[-1][0], i)
            else:
                bursts.append((first, i))

        # Sweep successes once per source. A success counts only for an
        # account already seen in its prior burst.
        possible_successes = successes.get(address, [])
        cursor = 0
        for start, end in bursts:
            evidence = source_events[start:end + 1]
            first, last = evidence[0].stamp, evidence[-1].stamp
            users = {event.user for event in evidence}
            while cursor < len(possible_successes) and possible_successes[cursor].stamp < last:
                cursor += 1
            matched = []
            # Search the inclusive follow-up window after the burst's last
            # failure, retaining only a count and first evidence line.
            j = cursor
            while j < len(possible_successes):
                success = possible_successes[j]
                if success.stamp - last > window:
                    break
                if (success.stamp, success.line_number) > (last, evidence[-1].line_number) and success.user in users:
                    matched.append(success.line_number)
                j += 1

            incidents.append({
                "rule": "repeated_ssh_authentication_failures",
                "severity": "high" if matched else "medium",
                "source_ip": address,
                "first_seen_utc": iso_utc(first),
                "last_seen_utc": iso_utc(last),
                "failure_count": len(evidence),
                "distinct_account_count": len(users),
                "first_evidence_line": evidence[0].line_number,
                "last_evidence_line": evidence[-1].line_number,
                "subsequent_matching_success_count": len(matched),
                "first_matching_success_line": matched[0] if matched else None,
            })
    incidents.sort(key=lambda record: (record["first_seen_utc"], record["source_ip"],
                                       record["first_evidence_line"]))
    return incidents


def analyze(lines: Iterable[str], *, threshold: int = 5,
            window_seconds: int = 300, legacy_year: int | None = None,
            legacy_offset: timezone = timezone.utc) -> dict:
    if not 2 <= threshold <= 1000:
        raise InputError("Threshold must be between 2 and 1000.")
    if not 1 <= window_seconds <= 86400:
        raise InputError("Window must be between 1 and 86400 seconds.")
    if legacy_year is not None and not 2 <= legacy_year <= 9998:
        raise InputError("Legacy year must be between 2 and 9998.")
    events: list[Event] = []
    total = 0
    for total, line in enumerate(lines, 1):
        try:
            event = parse_event(line, total, legacy_year, legacy_offset)
        except OverflowError:
            # A timestamp at a datetime boundary may overflow converting to UTC.
            event = None
        if event is not None:
            events.append(event)

    incidents = summarize(events, threshold, window_seconds)
    failed_count = sum(not event.success for event in events)
    return {
        "schema_version": 1,
        "parameters": {"threshold": threshold, "window_seconds": window_seconds},
        "summary": {
            "lines_read": total,
            "recognized_events": len(events),
            "ignored_lines": total - len(events),
            "failed_authentications": failed_count,
            "accepted_authentications": len(events) - failed_count,
            "incidents": len(incidents),
        },
        "incidents": [
            {"incident_id": f"SSH-{i:04d}", **record}
            for i, record in enumerate(incidents, 1)
        ],
        "limitations": (
            "Alerts are triage signals, not proof of compromise. Log completeness, "
            "time accuracy and authorization must be reviewed."
        ),
    }


def render_text(report: dict) -> str:
    s = report["summary"]
    parameters = report["parameters"]
    lines = [
        "SOC LOG ANALYZER | SSH authentication triage",
        f"Rule: >= {parameters['threshold']} failures in {parameters['window_seconds']} seconds",
        f"Lines: {s['lines_read']} | Parsed: {s['recognized_events']} | Ignored: {s['ignored_lines']}",
        f"Failures: {s['failed_authentications']} | Accepted: {s['accepted_authentications']}",
        f"Incidents: {s['incidents']}",
    ]
    for item in report["incidents"]:
        lines.extend([
            "",
            f"{item['incident_id']} [{item['severity'].upper()}] {item['source_ip']}",
            f"  UTC: {item['first_seen_utc']} to {item['last_seen_utc']}",
            f"  Failures: {item['failure_count']} | Distinct accounts: {item['distinct_account_count']}",
            f"  Evidence (first/last by time): lines {item['first_evidence_line']}, {item['last_evidence_line']}",
            f"  Subsequent matching accepted logins: {item['subsequent_matching_success_count']}",
        ])
        if item["first_matching_success_line"] is not None:
            lines.append(f"  First matching accepted login: line {item['first_matching_success_line']}")
    if not report["incidents"]:
        lines.append("No threshold-based alerts in the supported log entries.")
    lines.extend(["", report["limitations"]])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile", type=Path, help="UTF-8 local SSH authentication log")
    parser.add_argument("--threshold", type=int, default=5, help="failures per source (default: 5)")
    parser.add_argument("--window-seconds", type=int, default=300,
                        help="inclusive rolling window (default: 300 seconds)")
    parser.add_argument("--legacy-year", type=int, help="year for year-less syslog timestamps")
    parser.add_argument("--legacy-utc-offset", default="Z",
                        help="fixed offset for legacy timestamps, e.g. +03:00 (default: Z)")
    parser.add_argument("--format", choices=("text", "json"), default="text",
                        help="stdout report format")
    args = parser.parse_args(argv)
    try:
        report = analyze(
            bounded_lines(args.logfile),
            threshold=args.threshold,
            window_seconds=args.window_seconds,
            legacy_year=args.legacy_year,
            legacy_offset=utc_offset(args.legacy_utc_offset),
        )
    except (InputError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2) if args.format == "json" else render_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
