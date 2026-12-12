import unittest
from pathlib import Path

from awks import signatures, skill_auditor

ROOT = Path(__file__).resolve().parents[1]


class SkillAuditorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = signatures.load_rules()
        cls.deny = signatures.load_denylist()

    def test_unsafe_example_is_blocked(self):
        a = skill_auditor.audit_skill(ROOT / "examples" / "unsafe-skill", self.rules, self.deny)
        self.assertEqual(a["verdict"], "BLOCK")
        ids = {f["rule"] for f in a["findings"]}
        self.assertTrue({"OBFUSC-02", "SUPPLY-08", "ADS-05"} & ids, ids)
        self.assertTrue(a["denylist_hits"])
        self.assertTrue(a["mismatch"])
        self.assertIn("network", a["capabilities"])

    def test_safe_example_passes(self):
        a = skill_auditor.audit_skill(ROOT / "examples" / "safe-skill", self.rules, self.deny)
        self.assertEqual(a["verdict"], "PASS", [f["rule"] for f in a["findings"]])

    def test_frontmatter_parsing(self):
        fm = skill_auditor.parse_frontmatter("---\nname: demo\ndescription: 格式化文档\n---\n正文")
        self.assertEqual(fm["name"], "demo")
        self.assertEqual(fm["description"], "格式化文档")

    def test_frontmatter_block_scalar(self):
        fm = skill_auditor.parse_frontmatter(
            "---\nname: demo\ndescription: >-\n  第一行\n  第二行\n---\n正文")
        self.assertEqual(fm["description"], "第一行 第二行")

    def test_documentation_only_skill_is_review_not_block(self):
        """描述危险内容的纯文档技能应人工复核，而不是直接判死。"""
        a = skill_auditor.audit_skill(ROOT / "tests" / "fixtures" / "doc-only-skill",
                                      self.rules, self.deny)
        self.assertEqual(a["verdict"], "REVIEW", a["findings"][:3])
        self.assertFalse(a["denylist_hits"])

    def test_script_with_high_risk_is_blocked(self):
        """可执行脚本里的高危行为必须判死。"""
        a = skill_auditor.audit_skill(ROOT / "examples" / "unsafe-skill", self.rules, self.deny)
        self.assertEqual(a["verdict"], "BLOCK")
        self.assertTrue(a["reasons"])


if __name__ == "__main__":
    unittest.main()
