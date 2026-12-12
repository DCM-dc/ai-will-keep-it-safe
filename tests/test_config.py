import json
import tempfile
import unittest
from pathlib import Path

from awks import config


class ConfigTest(unittest.TestCase):
    def test_shipped_defaults(self):
        cfg = config.load()
        for key in ("whats_new", "first_run.whats_new_asked", "update.repo", "inventory.max_entries",
                    "inventory.max_bytes", "review.max_files_per_run", "guard.log",
                    "capabilities.overrides", "paths.state_dir"):
            self.assertIsNotNone(config.get(cfg, key), key)
        self.assertEqual(config.get(cfg, "whats_new"), "no")
        self.assertIs(config.get(cfg, "first_run.whats_new_asked"), False)
        self.assertEqual(config.validate(cfg), [])
        self.assertNotIn("scan", cfg)
        self.assertNotIn("audit", cfg)

    def test_merge_keeps_user_values_and_adds_new_keys(self):
        merged = config.merge_defaults({"inventory": {"max_entries": 3}, "future_key": 1})
        self.assertEqual(merged["inventory"]["max_entries"], 3)
        self.assertEqual(merged["inventory"]["max_bytes"], 2097152)
        self.assertEqual(merged["future_key"], 1)
        self.assertIs(merged["guard"]["log"], True)

    def test_merge_ignores_doc_keys(self):
        merged = config.merge_defaults({"_doc": {"x": "y"}, "whats_new": "always"})
        self.assertNotIn("_doc", merged)
        self.assertEqual(merged["whats_new"], "always")

    def test_migrate_drops_keys_from_older_version(self):
        old = {"config_version": 1, "whats_new": "ask_me",
               "scan": {"max_findings": 5}, "audit": {"block_score": 60},
               "guard": {"ask": "block", "log": False}}
        cfg = config.migrate(old)
        self.assertNotIn("scan", cfg)
        self.assertNotIn("audit", cfg)
        self.assertNotIn("ask", cfg["guard"])      # 旧版本里已不存在的嵌套键也去掉
        self.assertIs(cfg["guard"]["log"], False)  # 用户改过的值保留
        self.assertEqual(cfg["whats_new"], "ask_me")
        self.assertEqual(cfg["config_version"], config.CONFIG_VERSION)

    def test_unknown_nested_keys_are_dropped_in_current_version(self):
        cfg = config.migrate({"config_version": config.CONFIG_VERSION,
                              "guard": {"ask": "block", "log": False}})
        self.assertNotIn("ask", cfg["guard"])
        self.assertIs(cfg["guard"]["log"], False)

    def test_migrate_keeps_unknown_keys_from_newer_version(self):
        cfg = config.migrate({"config_version": config.CONFIG_VERSION + 1, "tomorrow": {"x": 1}})
        self.assertEqual(cfg["tomorrow"], {"x": 1})

    def test_set_and_get_dotted(self):
        cfg = config.load()
        config.set_value(cfg, "review.max_files_per_run", 10)
        config.set_value(cfg, "capabilities.overrides.skills", "deny")
        self.assertEqual(config.get(cfg, "review.max_files_per_run"), 10)
        self.assertEqual(config.get(cfg, "capabilities.overrides.skills"), "deny")
        self.assertIsNone(config.get(cfg, "nope.here"))
        self.assertEqual(config.get(cfg, "nope.here", "fallback"), "fallback")

    def test_validate_rejects_bad_values(self):
        cfg = config.load()
        cfg["whats_new"] = "sometimes"
        cfg["inventory"]["max_entries"] = -1
        cfg["guard"]["log"] = "yes"
        self.assertEqual(len(config.validate(cfg)), 3)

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
        self.assertEqual(config.parse_value("12"), 12)
        self.assertEqual(config.parse_value("always"), "always")
        self.assertEqual(config.parse_value('["a","b"]'), ["a", "b"])

    def test_describe_lists_every_leaf(self):
        rows = config.describe(config.load())
        keys = {k for k, _, _ in rows}
        self.assertIn("whats_new", keys)
        self.assertIn("inventory.max_entries", keys)
        self.assertIn("review.max_files_per_run", keys)
        self.assertTrue(all(not k.startswith("_") for k in keys))


if __name__ == "__main__":
    unittest.main()
