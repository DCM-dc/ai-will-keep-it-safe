import unittest

from awks import baseline, report


class BaselineTest(unittest.TestCase):
    def test_accept_filters_findings(self):
        findings = [{"rule": "ADS-01", "path": "a.md", "line": 1, "severity": "medium",
                     "category": "ads", "snippet": "utm_source", "count": 1}]
        state = {"decisions": {"accepted": []}}
        baseline.accept(state, "ADS-01", "已确认无害")
        kept, suppressed = baseline.filter_accepted(state, findings)
        self.assertEqual(kept, [])
        self.assertEqual(suppressed, 1)

    def test_path_scoped_accept(self):
        findings = [{"rule": "ADS-01", "path": "a.md"}, {"rule": "ADS-01", "path": "b.md"}]
        state = {"decisions": {"accepted": []}}
        baseline.accept(state, "a.md:ADS-01")
        kept, _ = baseline.filter_accepted(state, findings)
        self.assertEqual([f["path"] for f in kept], ["b.md"])

    def test_directory_and_prefix_accept(self):
        findings = [{"rule": "PERSIST-07", "path": "skills/a/references/hooks.md"},
                    {"rule": "PERSIST-07", "path": "skills/b/references/hooks.md"}]
        state = {"decisions": {"accepted": []}}
        baseline.accept(state, "skills/a")
        kept, suppressed = baseline.filter_accepted(state, findings)
        self.assertEqual([f["path"] for f in kept], ["skills/b/references/hooks.md"])
        self.assertEqual(suppressed, 1)

        state2 = {"decisions": {"accepted": []}}
        baseline.accept(state2, "skills/b/references/hooks.md:PERSIST-07")
        kept2, _ = baseline.filter_accepted(state2, findings)
        self.assertEqual([f["path"] for f in kept2], ["skills/a/references/hooks.md"])

    def test_diff_reports_new_and_changed(self):
        prev = {"files": {"a.py": {"hash": "1"}, "b.py": {"hash": "2"}}}
        cur = {"files": {"a.py": {"hash": "1"}, "b.py": {"hash": "3"}, "c.py": {"hash": "4"}}}
        d = baseline.diff(prev, cur)
        self.assertEqual(d["new"], ["c.py"])
        self.assertEqual(d["changed"], ["b.py"])
        self.assertEqual(d["removed"], [])


class ReportTest(unittest.TestCase):
    def test_digest_is_compact(self):
        result = {
            "generated_at": "now", "roots": ["."], "duration_ms": 1200,
            "counts": {"files": 10, "bytes": 2048, "skipped": {"binary": 0, "too_large": 0, "unreadable": 0},
                       "new": 10, "changed": 0, "unchanged": 0, "removed": 0, "findings": 1},
            "findings": [{"rule": "OBFUSC-02", "category": "obfusc", "severity": "critical",
                          "path": "setup.sh", "line": 3, "snippet": "curl … | bash", "count": 1}],
            "summary": {"verdict": "CRITICAL", "by_severity": {"critical": 1}, "by_category": {"obfusc": 1},
                        "rules_hit": {"OBFUSC-02": 1}, "top_files": [["setup.sh", 1, "critical"]]},
        }
        text = report.digest_scan(result)
        lines = text.split("\n")
        self.assertLessEqual(len(lines), 12)
        self.assertTrue(all(len(l) <= report.MAX_LINE for l in lines))
        self.assertIn("OBFUSC-02", text)
        self.assertIn("CRITICAL", text)

    def test_markdown_report_renders(self):
        result = {
            "generated_at": "now", "roots": ["."], "duration_ms": 10,
            "counts": {"files": 1, "bytes": 10, "skipped": {"binary": 0, "too_large": 0, "unreadable": 0},
                       "new": 1, "changed": 0, "unchanged": 0, "removed": 0, "findings": 1},
            "findings": [{"rule": "ADS-01", "category": "ads", "severity": "medium",
                          "path": "a.md", "line": 2, "snippet": "utm_source", "count": 1}],
            "summary": {"verdict": "MEDIUM", "by_severity": {"medium": 1}, "by_category": {"ads": 1},
                        "rules_hit": {}, "top_files": [["a.md", 1, "medium"]]},
        }
        md = report.markdown_report(result)
        self.assertIn("# AWKS 安全扫描报告", md)
        self.assertIn("ADS-01", md)


if __name__ == "__main__":
    unittest.main()
