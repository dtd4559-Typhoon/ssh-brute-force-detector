import tempfile
import unittest
from pathlib import Path

from detect import SAMPLE, analyze, parse_line


def login(second, outcome="Failed", user="deploy", host="jump-01", ip="203.0.113.42"):
    return (f"Oct 14 09:{second // 60:02}:{second % 60:02} {host} sshd[4]: "
            f"{outcome} password for {user} from {ip} port 54000 ssh2")


class DetectionTests(unittest.TestCase):
    def report(self, lines, **options):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "auth.log"
            path.write_text("\n".join(lines), encoding="utf-8")
            return analyze(path, threshold=2, **options)

    def test_sample_preserves_line_numbers(self):
        data = analyze(SAMPLE)
        self.assertEqual((len(data["events"]), data["ignored"]), (13, 2))
        first, second = data["alerts"]
        self.assertEqual(first["failure_lines"], [4, 5, 6, 7, 8])
        self.assertEqual(first["accepted_line"], 9)
        self.assertEqual(second["priority"], "medium")
        self.assertEqual(second["failure_lines"], [11, 12, 13, 14, 15])

    def test_boundary_inclusive_and_sorting(self):
        result = self.report([login(300), login(0)])
        self.assertEqual(result["alerts"][0]["failure_lines"], [2, 1])
        self.assertEqual(self.report([login(0), login(301)])["alerts"], [])

    def test_unrelated_successes(self):
        for change in ({"user": "root"}, {"host": "other"}, {"ip": "192.0.2.1"}):
            with self.subTest(change=change):
                rows = [login(0), login(3), login(5, "Accepted", **change)]
                self.assertIsNone(self.report(rows)["alerts"][0]["accepted_line"])

    def test_isolated_keys(self):
        rows = [login(0), login(2, host="other"), login(4, user="lina"), login(6, ip="::1")]
        self.assertEqual(self.report(rows)["alerts"], [])

    def test_suppress_repeat_then_reset(self):
        rows = [login(0), login(1), login(2), login(3, "Accepted"), login(4), login(5)]
        a, b = self.report(rows)["alerts"]
        self.assertEqual(a["failure_lines"], [1, 2, 3])
        self.assertEqual(b["failure_lines"], [5, 6])

    def test_expired_acceptance(self):
        result = self.report([login(0), login(1), login(302, "Accepted")])
        self.assertEqual(result["alerts"][0]["priority"], "medium")

    def test_bad_rows(self):
        rows = ["noise", login(1, ip="bad"), login(2).replace("54000", "99999")]
        result = self.report(rows)
        self.assertEqual(result["rejected_lines"], [2, 3])
        self.assertEqual(result["ignored"], 1)

    def test_modern_sshd_ipv6_and_offset(self):
        line = ("2026-10-14T11:01:09+02:00 host sshd-session[9]: "
                "Accepted publickey for lina from 2001:db8:0::1 port 9010 ssh2")
        row = parse_line(line, 1, 2025)
        self.assertEqual(row["time"], "2026-10-14T09:01:09+00:00")
        self.assertEqual(row["src"], "2001:db8::1")

    def test_invalid_configuration(self):
        with self.assertRaises(ValueError):
            analyze(SAMPLE, threshold=0)
        with self.assertRaises(ValueError):
            analyze(SAMPLE, seconds=-1)
