"""Tests for Tito LogEye. Run with: python3 -m unittest discover -s tests"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import logeye  # noqa: E402

TZ = timezone.utc
RESOLVER = lambda: logeye.TimeResolver(2026, TZ)  # noqa: E731


def event(minutes, action="fail", user="root", ip="203.0.113.5", detail="", service="ssh"):
    return logeye.Event(
        ts=datetime(2026, 12, 10, 3, 0, tzinfo=TZ) + timedelta(minutes=minutes),
        service=service,
        action=action,
        user=user,
        src_ip=ip,
        source="test.log",
        line_no=1,
        raw="line",
        detail=detail,
    )


class TimestampTests(unittest.TestCase):
    def test_syslog_timestamp(self):
        resolver = RESOLVER()
        stamp = resolver.from_line("Dec 10 03:14:22 web01 sshd[1]: Failed password")
        self.assertEqual(stamp, datetime(2026, 12, 10, 3, 14, 22, tzinfo=TZ))

    def test_year_rolls_over(self):
        resolver = RESOLVER()
        first = resolver.from_line("Dec 31 23:59:59 host sshd[1]: x")
        second = resolver.from_line("Jan  1 00:00:05 host sshd[1]: x")
        self.assertEqual(first.year, 2026)
        self.assertEqual(second.year, 2027)

    def test_iso_timestamp_with_offset(self):
        resolver = logeye.TimeResolver(2026, timezone.utc)
        stamp = resolver.from_line("2026-12-10T03:14:22.123456+02:00 host sshd[1]: x")
        self.assertEqual(stamp.hour, 1)
        self.assertEqual(stamp.minute, 14)


class ParserTests(unittest.TestCase):
    def parse(self, line):
        return logeye.parse_line(line, RESOLVER(), "auth.log", 1, None, False)

    def test_failed_password(self):
        parsed = self.parse("Dec 10 03:14:22 web01 sshd[2411]: Failed password for invalid user admin from 203.0.113.45 port 51234 ssh2")
        self.assertEqual(parsed.action, "fail")
        self.assertEqual(parsed.user, "admin")
        self.assertEqual(parsed.src_ip, "203.0.113.45")
        self.assertEqual(parsed.detail, "invalid user")

    def test_accepted_password(self):
        parsed = self.parse("Dec 10 03:14:22 web01 sshd[2411]: Accepted password for deploy from 198.51.100.7 port 51234 ssh2")
        self.assertEqual(parsed.action, "success")
        self.assertEqual(parsed.detail, "password")

    def test_sudo_failure(self):
        parsed = self.parse("Dec 10 03:14:22 web01 sudo:   deploy : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/ls")
        self.assertEqual(parsed.action, "sudo_fail")
        self.assertEqual(parsed.user, "deploy")

    def test_sudo_success(self):
        parsed = self.parse("Dec 10 03:14:22 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/apt update")
        self.assertEqual(parsed.action, "sudo_ok")

    def test_unrelated_line_is_ignored(self):
        self.assertIsNone(self.parse("Dec 10 03:14:22 web01 cron[900]: (root) CMD (run-parts /etc/cron.hourly)"))

    def test_web_line(self):
        parsed = logeye.parse_web(
            datetime(2026, 12, 10, tzinfo=TZ),
            '198.51.100.23 - - [10/Dec/2026:04:00:07 +0200] "POST /wp-login.php HTTP/1.1" 401 512 "-" "python-requests/2.31"',
            "access.log",
            7,
        )
        self.assertEqual(parsed.action, "web_auth_fail")
        self.assertEqual(parsed.status, 401)
        self.assertEqual(parsed.path, "/wp-login.php")


class DetectionTests(unittest.TestCase):
    cfg = logeye.Config()

    def test_brute_force(self):
        events = [event(i * 0.2) for i in range(15)]
        findings = logeye.detect_brute_force(events, self.cfg)
        self.assertEqual(len(findings), 1)
        self.assertIn(findings[0].severity, ("medium", "high", "critical"))
        self.assertEqual(findings[0].details["failures"], 15)

    def test_no_brute_force_below_threshold(self):
        events = [event(i) for i in range(4)]
        self.assertEqual(logeye.detect_brute_force(events, self.cfg), [])

    def test_spray(self):
        events = [event(i * 0.5, user="user%d" % i) for i in range(12)]
        findings = logeye.detect_spray(events, self.cfg)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")

    def test_distributed_attack(self):
        events = [event(i * 0.5, user="admin", ip="45.70.%d.9" % i) for i in range(9)]
        findings = logeye.detect_distributed(events, self.cfg)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].details["user"], "admin")

    def test_success_after_failures_is_critical(self):
        events = [event(i, user="deploy", ip="45.77.1.9") for i in range(5)]
        events.append(event(6, action="success", user="deploy", ip="45.77.1.9", detail="password"))
        findings = logeye.detect_success_after_failure(events, self.cfg)
        self.assertTrue(any(f.severity == "critical" for f in findings))

    def test_clean_login_is_not_flagged(self):
        events = [event(0, action="success", user="deploy", ip="10.0.0.5", detail="publickey")]
        self.assertEqual(logeye.detect_success_after_failure(events, self.cfg), [])

    def test_first_seen_source(self):
        events = [event(0, action="success", user="mona", ip="197.32.10.5", detail="publickey")]
        findings, observed = logeye.detect_first_seen(events, {"10.0.0.1"})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")
        self.assertIn("197.32.10.5", observed)
        self.assertIn("10.0.0.1", observed)

    def test_known_source_is_quiet(self):
        events = [event(0, action="success", user="mona", ip="197.32.10.5", detail="publickey")]
        findings, _ = logeye.detect_first_seen(events, {"197.32.10.5"})
        self.assertEqual(findings, [])

    def test_web_brute_force(self):
        events = []
        for i in range(25):
            item = event(i * 0.1, ip="198.51.100.23")
            item.service = "web"
            item.action = "web_auth_fail"
            item.path = "/wp-login.php"
            events.append(item)
        findings = logeye.detect_web(events, self.cfg)
        self.assertEqual(len(findings), 1)

    def test_dedupe_drops_brute_force_covered_by_spray(self):
        events = [event(i * 0.5, user="user%d" % i) for i in range(12)]
        findings = logeye.detect_brute_force(events, self.cfg) + logeye.detect_spray(events, self.cfg)
        kept = logeye.dedupe(findings)
        self.assertEqual([f.rule for f in kept], ["password-spray"])


class LabelMapTests(unittest.TestCase):
    def test_longest_prefix_wins(self):
        labels = logeye.LabelMap([("10.0.0.0/8", "Office-LAN"), ("10.20.0.0/16", "Datacenter")])
        self.assertEqual(labels.lookup("10.20.0.14"), "Datacenter")
        self.assertEqual(labels.lookup("10.30.0.14"), "Office-LAN")
        self.assertIsNone(labels.lookup("192.0.2.1"))

    def test_unexpected_location_skips_private_addresses(self):
        labels = logeye.LabelMap([("10.0.0.0/8", "Office-LAN")])
        events = [event(0, action="success", user="deploy", ip="10.20.0.14", detail="publickey")]
        findings = logeye.detect_geo(events, labels, ["Egypt"], logeye.Config())
        self.assertEqual(findings, [])

    def test_unexpected_location(self):
        labels = logeye.LabelMap([("45.0.0.0/8", "Singapore/Singapore")])
        events = [event(0, action="success", user="deploy", ip="45.77.1.9", detail="password")]
        findings = logeye.detect_geo(events, labels, ["Egypt"], logeye.Config())
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule, "unexpected-location")


class EndToEndTests(unittest.TestCase):
    def test_cli_writes_json_and_markdown(self):
        auth = os.path.join(ROOT, "examples", "auth.log")
        access = os.path.join(ROOT, "examples", "access.log")
        geo = os.path.join(ROOT, "examples", "geo.csv")
        with tempfile.TemporaryDirectory() as tmp:
            json_path = os.path.join(tmp, "report.json")
            md_path = os.path.join(tmp, "report.md")
            result = subprocess.run(
                [sys.executable, os.path.join(ROOT, "logeye.py"), auth, access,
                 "--geo-csv", geo, "--expected-label", "Egypt", "--tz", "Africa/Cairo",
                 "--year", "2026", "--json", json_path, "--markdown", md_path, "--fail-on", "high"],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            with open(json_path, encoding="utf-8") as handle:
                report = json.load(handle)
            rules = {finding["rule"] for finding in report["findings"]}
            self.assertIn("success-after-failures", rules)
            self.assertIn("password-spray", rules)
            self.assertIn("ssh-brute-force", rules)
            self.assertIn("web-login-brute-force", rules)
            self.assertEqual(report["counts"]["web_rejected"], 28)
            with open(md_path, encoding="utf-8") as handle:
                self.assertIn("Recommended fix", handle.read())

    def test_missing_file_is_reported(self):
        result = subprocess.run(
            [sys.executable, os.path.join(ROOT, "logeye.py"), "/nonexistent/auth.log"],
            capture_output=True, text=True,
        )
        self.assertIn("cannot read", result.stderr)


if __name__ == "__main__":
    unittest.main()
