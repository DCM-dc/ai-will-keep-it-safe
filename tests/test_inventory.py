import shutil
import tempfile
import unittest
from pathlib import Path

from awks import inventory


class InventoryTest(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.state = self.d / ".awks" / "files.json"  # .awks 是默认忽略目录，与实际用法一致

    def write(self, rel, text):
        p = self.d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    def test_inventory_groups_by_top_level_directory(self):
        self.write("src/a.py", "x")
        self.write("src/b.py", "y")
        self.write("docs/c.md", "z")
        self.write("root.txt", "r")
        entries = {e["path"]: e for e in inventory.inventory([self.d])}
        self.assertEqual(entries["src"]["files"], 2)
        self.assertEqual(entries["docs"]["files"], 1)
        self.assertEqual(entries["(root files)"]["files"], 1)
        self.assertEqual(entries["src"]["top_ext"][0][0], ".py")

    def test_changed_detects_new_modified_removed(self):
        self.write("a.txt", "one")
        self.write("b.txt", "two")
        first = inventory.changed([self.d], state_path=self.state)
        self.assertEqual(sorted(first["new"]), ["a.txt", "b.txt"])
        self.assertEqual(first["changed"], [])
        self.write("a.txt", "one changed")
        self.write("c.txt", "three")
        (self.d / "b.txt").unlink()
        second = inventory.changed([self.d], state_path=self.state)
        self.assertEqual(second["new"], ["c.txt"])
        self.assertEqual(second["changed"], ["a.txt"])
        self.assertEqual(second["removed"], ["b.txt"])
        self.assertEqual(second["unchanged"], 0)
        third = inventory.changed([self.d], state_path=self.state)
        self.assertEqual((third["new"], third["changed"], third["removed"]), ([], [], []))
        self.assertEqual(third["unchanged"], 2)

    def test_changed_without_state_treats_everything_as_new(self):
        self.write("a.txt", "one")
        res = inventory.changed([self.d], state_path=None)
        self.assertEqual(res["new"], ["a.txt"])
        self.assertIsNone(res["state"])

    def test_no_update_keeps_the_record(self):
        self.write("a.txt", "one")
        inventory.changed([self.d], state_path=self.state)
        self.write("b.txt", "two")
        res = inventory.changed([self.d], state_path=self.state, update_state=False)
        self.assertEqual(res["new"], ["b.txt"])
        again = inventory.changed([self.d], state_path=self.state)
        self.assertEqual(again["new"], ["b.txt"])

    def test_ignore_patterns(self):
        self.write("vendor/x.sh", "x")
        self.write("keep.sh", "y")
        entries = {e["path"] for e in inventory.inventory([self.d], ignore_patterns=["vendor/"])}
        self.assertEqual(entries, {"(root files)"})


if __name__ == "__main__":
    unittest.main()
