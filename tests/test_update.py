import importlib.util
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("awks_update", ROOT / "scripts" / "update.py")
update = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(update)


def _tarball(files: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, content in files.items():
            data = content.encode("utf-8") if isinstance(content, str) else content
            info = tarfile.TarInfo(name="ai-will-keep-it-safe-HEAD/" + name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class UpdateTest(unittest.TestCase):
    def test_parse_version_orders(self):
        self.assertLess(update.parse_version("1.1.0"), update.parse_version("1.2.0"))
        self.assertLess(update.parse_version("v1.9.9"), update.parse_version("2.0.0"))
        self.assertEqual(update.parse_version("1.2"), update.parse_version("1.2.0"))
        self.assertIsNone(update.parse_version(""))

    def test_parse_ls_remote(self):
        self.assertEqual(update.parse_ls_remote("9e54624abc\trefs/heads/main\n"), "9e54624abc")
        self.assertIsNone(update.parse_ls_remote(""))

    def test_decide_table(self):
        self.assertEqual(update.decide("always", "update_available"), "apply")
        self.assertEqual(update.decide("always", "up_to_date"), "none")
        self.assertEqual(update.decide("always", "unknown"), "skip")
        self.assertEqual(update.decide("ask_me", "update_available"), "ask")
        self.assertEqual(update.decide("ask_me", "up_to_date"), "none")
        self.assertEqual(update.decide("no", "update_available"), "skip")

    def test_check_by_commit(self):
        orig_local, orig_remote = update.local_head, update.remote_head
        try:
            update.local_head = lambda root=None: ("aaa", "git")
            update.remote_head = lambda repo, branch, timeout=20: ("aaa", "git")
            self.assertEqual(update.check()["status"], "up_to_date")
            update.remote_head = lambda repo, branch, timeout=20: ("bbb", "git")
            self.assertEqual(update.check()["status"], "update_available")
        finally:
            update.local_head, update.remote_head = orig_local, orig_remote

    def test_check_unknown_without_network(self):
        orig = (update.local_head, update.remote_head, update.remote_version)
        try:
            update.local_head = lambda root=None: (None, "none")
            update.remote_head = lambda repo, branch, timeout=20: (None, "none")
            update.remote_version = lambda repo, branch, timeout=20: None
            self.assertEqual(update.check()["status"], "unknown")
        finally:
            update.local_head, update.remote_head, update.remote_version = orig

    def test_apply_from_tarball_keeps_user_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "skill"
            root.mkdir()
            (root / "config.json").write_text(json.dumps({
                "config_version": 2, "whats_new": "ask_me",
                "inventory": {"max_entries": 5}}), encoding="utf-8")
            (root / "SKILL.md").write_text("old", encoding="utf-8")
            tar = _tarball({
                "SKILL.md": "new",
                "VERSION.json": json.dumps({"version": "9.9.9"}),
                "config.json": json.dumps({"config_version": 2, "whats_new": "no",
                                           "inventory": {"max_entries": 40, "max_bytes": 123},
                                           "brand_new": {"k": 1}}),
                "scripts/awks/__init__.py": "x = 1",
                "data/guard-rules.json": "{}",
            })
            res = update.apply_from_tarball(root, tar, commit="cafe1234", repo="o/r", branch="main")
            self.assertIn("SKILL.md", res["replaced"])
            self.assertEqual((root / "SKILL.md").read_text(encoding="utf-8"), "new")
            self.assertTrue((root / "scripts" / "awks" / "__init__.py").exists())
            cfg = json.loads((root / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(cfg["whats_new"], "ask_me")            # 用户的选择保留
            self.assertEqual(cfg["inventory"]["max_entries"], 5)    # 用户改过的值保留
            self.assertEqual(cfg["inventory"]["max_bytes"], 123)    # 新版本带来的键补上
            self.assertEqual(cfg["brand_new"], {"k": 1})
            rec = json.loads((root / "install.json").read_text(encoding="utf-8"))
            self.assertEqual(rec["commit"], "cafe1234")
            self.assertEqual(rec["version"], "9.9.9")

    def test_apply_from_tarball_drops_keys_of_older_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "skill"
            root.mkdir()
            (root / "config.json").write_text(json.dumps({
                "config_version": 1, "whats_new": "always", "scan": {"max_findings": 5}}),
                encoding="utf-8")
            tar = _tarball({"config.json": json.dumps({"config_version": 2, "whats_new": "no"})})
            update.apply_from_tarball(root, tar)
            cfg = json.loads((root / "config.json").read_text(encoding="utf-8"))
            self.assertNotIn("scan", cfg)
            self.assertEqual(cfg["whats_new"], "always")

    def test_apply_from_tarball_rejects_path_traversal(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            data = b"x"
            info = tarfile.TarInfo(name="../escape.txt")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "skill"
            root.mkdir()
            with self.assertRaises(ValueError):
                update.apply_from_tarball(root, buf.getvalue())


if __name__ == "__main__":
    unittest.main()
