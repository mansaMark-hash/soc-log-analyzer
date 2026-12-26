from datetime import timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from soc_analyzer import analyze, bounded_lines, InputError, parse_event, utc_offset

ROOT = Path(__file__).resolve().parents[1]


def line(second, source="192.0.2.5", user="student", result="Failed", method="password"):
    return (
        f"2026-12-01T09:{second // 60:02}:{second % 60:02}Z lab sshd[42]: "
        f"{result} {method} for {user} from {source} port 50000 ssh2"
    )


class ParsingTests(unittest.TestCase):
    def test_rfc3339_offset_converted_to_utc(self):
        log = line(0).replace("09:00:00Z", "12:00:00+03:00")
        event = parse_event(log, 1, None, timezone.utc)
        self.assertEqual(event.stamp.isoformat(), "2026-12-01T09:00:00+00:00")

    def test_legacy_year_required(self):
        with self.assertRaises(InputError):
            analyze(["Dec  1 12:00:00 lab sshd[10]: Failed password for user from 192.0.2.1 port 123 ssh2"])

    def test_legacy_timezone(self):
        report = analyze(
            (ROOT / "examples/ssh-auth-legacy-synthetic.log").read_text().splitlines(),
            legacy_year=2026, legacy_offset=utc_offset("+03:00"),
        )
        self.assertEqual(report["incidents"][0]["first_seen_utc"], "2026-12-01T09:00:00Z")

    def test_bad_addresses_ports_and_dates_ignored(self):
        bad = [
            line(0, source="example.invalid"),
            line(0, source="fe80::1%eth0"),
            line(0).replace("50000", "99999"),
            line(0).replace("12-01", "12-99"),
            line(0).replace("00:00Z", "00:00"),
        ]
        self.assertEqual(analyze(bad)["summary"]["recognized_events"], 0)

    def test_ipv4_mapped_and_ipv4_group_together(self):
        report = analyze([line(0, "192.0.2.4"), line(1, "::ffff:192.0.2.4")], threshold=2)
        self.assertEqual(report["incidents"][0]["source_ip"], "192.0.2.4")

    def test_ipv6_canonicalization(self):
        report = analyze([line(0, "2001:db8::1"), line(1, "2001:0db8:0:0:0:0:0:1")], threshold=2)
        self.assertEqual(report["incidents"][0]["failure_count"], 2)

    def test_modern_sshd_session_and_publickey(self):
        log = line(0, result="Accepted", method="publickey").replace("sshd[42]", "sshd-session[42]") + ": ED25519 SHA256:example"
        event = parse_event(log, 1, None, timezone.utc)
        self.assertTrue(event.success)

    def test_invalid_offset(self):
        for value in ("UTC", "+03:60", "+24:00", "+3:00"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                utc_offset(value)


class DetectionTests(unittest.TestCase):
    def test_inclusive_window(self):
        report = analyze([line(0), line(300)], threshold=2, window_seconds=300)
        self.assertEqual(report["summary"]["incidents"], 1)

    def test_outside_window(self):
        self.assertEqual(analyze([line(0), line(301)], threshold=2)["summary"]["incidents"], 0)

    def test_distinct_bursts_do_not_merge(self):
        report = analyze([line(10), line(11), line(100), line(101)], threshold=2, window_seconds=5)
        self.assertEqual([i["failure_count"] for i in report["incidents"]], [2, 2])

    def test_overlapping_windows_merge_without_double_count(self):
        report = analyze([line(n) for n in (0, 5, 10, 15, 20)], threshold=3, window_seconds=10)
        self.assertEqual(report["summary"]["incidents"], 1)
        self.assertEqual(report["incidents"][0]["failure_count"], 5)

    def test_sources_isolated(self):
        report = analyze([line(0, "192.0.2.2"), line(1, "192.0.2.3")], threshold=2)
        self.assertEqual(report["summary"]["incidents"], 0)

    def test_out_of_order_log_sorted_by_timestamp(self):
        report = analyze([line(9), line(3), line(5)], threshold=3, window_seconds=10)
        incident = report["incidents"][0]
        self.assertEqual((incident["first_evidence_line"], incident["last_evidence_line"]), (2, 1))

    def test_matching_success_escalates_but_no_username_leak(self):
        report = analyze(
            [line(0, user="private_demo"), line(1, user="private_demo"),
             line(2, user="private_demo", result="Accepted")], threshold=2
        )
        incident = report["incidents"][0]
        self.assertEqual(incident["severity"], "high")
        self.assertEqual(incident["first_matching_success_line"], 3)
        self.assertNotIn("private_demo", json.dumps(report))

    def test_unrelated_success_not_escalated(self):
        report = analyze([line(0), line(1), line(2, user="other", result="Accepted")], threshold=2)
        self.assertEqual(report["incidents"][0]["severity"], "medium")

    def test_same_time_success_order_uses_line(self):
        prior = analyze([line(0, result="Accepted"), line(0), line(0)], threshold=2)
        later = analyze([line(0), line(0), line(0, result="Accepted")], threshold=2)
        self.assertEqual(prior["incidents"][0]["severity"], "medium")
        self.assertEqual(later["incidents"][0]["severity"], "high")

    def test_success_window_inclusive(self):
        within = analyze([line(0), line(1), line(301, result="Accepted")], threshold=2)
        outside = analyze([line(0), line(1), line(302, result="Accepted")], threshold=2)
        self.assertEqual(within["incidents"][0]["severity"], "high")
        self.assertEqual(outside["incidents"][0]["severity"], "medium")

    def test_empty_input(self):
        report = analyze([])
        self.assertEqual(report["summary"]["lines_read"], 0)
        self.assertEqual(report["incidents"], [])

    def test_invalid_limits(self):
        with self.assertRaises(InputError):
            analyze([], threshold=0)
        with self.assertRaises(InputError):
            analyze([], window_seconds=0)


class FileAndCliTests(unittest.TestCase):
    def test_bounded_line_and_strict_encoding(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "demo.log"
            file.write_bytes(b"x" * 10 + b"\n")
            with patch("soc_analyzer.MAX_LINE_BYTES", 5), self.assertRaises(InputError):
                list(bounded_lines(file))
            file.write_bytes(b"\xff\n")
            with self.assertRaises(InputError):
                list(bounded_lines(file))

    def test_file_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "demo.log"
            file.write_bytes(b"x" * 10)
            with patch("soc_analyzer.MAX_FILE_BYTES", 5), self.assertRaises(InputError):
                list(bounded_lines(file))

    def test_line_count_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "demo.log"
            file.write_text("one\ntwo\nthree\n")
            with patch("soc_analyzer.MAX_LINES", 2), self.assertRaises(InputError):
                list(bounded_lines(file))

    def invoke(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "soc_analyzer.py"), *args],
            cwd=ROOT, capture_output=True, text=True, timeout=10
        )

    def test_cli_demo_json_report(self):
        res = self.invoke("examples/ssh-auth-synthetic.log", "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        report = json.loads(res.stdout)
        self.assertEqual(report["summary"], {
            "lines_read": 14, "recognized_events": 13, "ignored_lines": 1,
            "failed_authentications": 11, "accepted_authentications": 2, "incidents": 2,
        })
        self.assertEqual([i["severity"] for i in report["incidents"]], ["high", "medium"])

    def test_cli_demo_text_report(self):
        res = self.invoke("examples/ssh-auth-synthetic.log")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("SSH-0001 [HIGH] 203.0.113.9", res.stdout)

    def test_cli_missing_file_error(self):
        res = self.invoke("nonexistent-placeholder.log", "--format", "json")
        self.assertEqual(res.returncode, 2)
        self.assertEqual(res.stdout, "")
        self.assertIn("Input must be", res.stderr)

    def test_cli_legacy_explicit_year(self):
        res = self.invoke("examples/ssh-auth-legacy-synthetic.log")
        self.assertEqual(res.returncode, 2)
        res = self.invoke("examples/ssh-auth-legacy-synthetic.log", "--legacy-year", "2026",
                          "--legacy-utc-offset", "+03:00", "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(res.stdout)["incidents"][0]["first_seen_utc"],
                         "2026-12-01T09:00:00Z")


if __name__ == "__main__":
    unittest.main()
