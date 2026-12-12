import shutil
import tempfile
import unittest
from pathlib import Path

from awks import fingerprint


class FingerprintTest(unittest.TestCase):
    def build(self, files):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        for name, content in files.items():
            p = d / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        return d

    def test_ai_repo_traits(self):
        d = self.build({
            "README.md": "# 项目\n",
            "docs/guide.md": "说明\n",
            "src/utils_patch_v2.py": "# TODO: 临时方案\nimport json\nDATA = json.load(open('a.json'))\nd = {'a': 1}\n",
            "src/utils_old.py": "def f():\n  return 1\n",
            "src/demo.py": "# 修复：这里被覆盖了\nimport json\nprint(json.loads('{}'))\n",
            "src/main.py": "def g():\n    return 2\n",
            "hello_world.py": "print('hi')\n",
            "foo.py": "x = {}\n",
            ".claude/settings.json": "{}\n",
            "AGENTS.md": "规则\n",
        })
        p = fingerprint.fingerprint([d])
        sids = {s["id"] for s in p["situations"]}
        self.assertIn("S1", sids)
        self.assertIn("S4", sids)
        self.assertIn("S5", sids)
        self.assertIn("S8", sids)
        self.assertFalse(p["tests"])

    def test_clean_repo_has_few_situations(self):
        d = self.build({
            "README.md": "# ok\n", "LICENSE": "MIT\n", "CHANGELOG.md": "v1\n",
            "SECURITY.md": "x\n", "docs/a.md": "x\n",
            "src/app.py": "def add(a, b):\n    return a + b\n",
            "tests/test_app.py": "def test_add():\n    assert 1 + 1 == 2\n",
            "requirements.txt": "requests==2.31.0\n",
        })
        p = fingerprint.fingerprint([d])
        self.assertTrue(p["tests"])
        self.assertEqual(p["docs"]["score"], 5)
        self.assertNotIn("S4", {s["id"] for s in p["situations"]})


if __name__ == "__main__":
    unittest.main()
