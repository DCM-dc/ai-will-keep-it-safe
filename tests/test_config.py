import json
import os
import tempfile
import unittest
from pathlib import Path

from awks import config


class ConfigTest(unittest.TestCase):
    def test_shipped_defaults(self):
        cfg = config.load()
        for key in ("whats_new", "scan.max_findings", "scan.incremental", "audit.block_score",
                    "guard.ask", "paths.state_dir", "update.repo", "first_run.whats_new_asked"):
            self.assertIsNotNone(config.get(cfg, key), key)
        self.assertEqual(config.get(cfg, "whats_new"), "no")
        self.assertIs(config.get(cfg, "first_run.whats_new_asked"), False)
        self.assertEqual(config.validate(cfg), [])

    def test_merge_keeps_user_values_and_adds_new_keys(self):
        merged = config.merge_defaults({"scan": {"max_findings": 3}, "future_key": 1})
        self.assertEqual(merged["scan"]["max_findings"], 3)
        self.assertIs(merged["scan"]["redact"], True)
        self.assertEqual(merged["future_key"], 1)
        self.assertEqual(merged["guard"]["ask"], "block")

    def test_merge_ignores_doc_keys(self):
        merged = config.merge_defaults({"_doc": {"x": "y"}, "whats_new": "always"})
        self.assertNotIn("_doc", merged)
        self.assertEqual(merged["whats_new"], "always")

    def test_set_and_get_dotted(self):
        cfg = config.load()
        config.set_value(cfg, "audit.block_score", 80)
        config.set_value(cfg, "capabilities.overrides.skills", "deny")
        self.assertEqual(config.get(cfg, "audit.block_score"), 80)
        self.assertEqual(config.get(cfg, "capabilities.overrides.skills"), "deny")
        self.assertIsNone(config.get(cfg, "nope.here"))
        self.assertEqual(config.get(cfg, "nope.here", "fallback"), "fallback")

    def test_validate_rejects_bad_values(self):
        cfg = config.load()
        cfg["whats_new"] = "sometimes"
        cfg["guard"]["ask"] = "ignore"
        cfg["scan"]["max_findings"] = -1
        errors = config.validate(cfg)
        self.assertEqual(len(errors), 3)

    def test_save_and_load_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            cfg = config.load()
            config.set_value(cfg, "whats_new", "ask_me")
            config.set_value(cfg, "first_run.whats_new_asked", True)
            config.save(cfg, path)
            loaded = config.load(path)
            self.assertEqual(config.get(loaded, "whats_new"), "ask_me")
            self.assertIs(config.get(loaded, "first_run.whats_new_asked"), True)
            self.assertNotIn("_doc", json.loads(path.read_text(encoding="utf-8")))

    def test_parse_value(self):
        self.assertIs(config.parse_value("true"), True)
        self.assertIs(config.parse_value("false"), False)
        self.assertEqual(config.parse_value("12"), 12)
        self.assertEqual(config.parse_value("always"), "always")
        self.assertEqual(config.parse_value('["a","b"]'), ["a", "b"])
        self.assertEqual(config.parse_value('{"skills":"deny"}'), {"skills": "deny"})

    def test_describe_lists_every_leaf(self):
        rows = config.describe(config.load())
        keys = {k for k, _, _ in rows}
        self.assertIn("whats_new", keys)
        self.assertIn("scan.max_findings", keys)
        self.assertIn("guard.ask", keys)
        self.assertTrue(all(not k.startswith("_") for k in keys))


if __name__ == "__main__":
    unittest.main()
