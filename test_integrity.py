import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


CLI = Path(__file__).with_name("integrity.py")


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.parent = Path(tmp.name)
        self.root = self.parent / "watched"
        self.root.mkdir()
        self.manifest = self.parent / "baseline.json"

    def invoke(self, action, *args, manifest=None):
        return subprocess.run([sys.executable, str(CLI), action, str(self.root),
                               str(manifest or self.manifest), *args],
                              text=True, capture_output=True, timeout=8)

    def baseline(self, *args):
        result = self.invoke("baseline", *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return self.manifest.read_bytes()

    def changes(self, status=1):
        result = self.invoke("check")
        self.assertEqual(result.returncode, status, result.stderr)
        return {row["path"]: row["changes"] for row in json.loads(result.stdout)["changes"]}

    def test_content_mode_add_remove(self):
        edited = self.root / "edit"
        edited.write_text("demo")
        edited.chmod(0o600)
        (self.root / "retire").touch()
        self.baseline()
        self.assertEqual(self.changes(0), {})
        edited.write_text("other")
        edited.chmod(0o644)
        (self.root / "retire").unlink()
        (self.root / "new").touch()
        self.assertEqual(self.changes(), {
            "edit": ["content", "permissions"], "new": ["added"], "retire": ["removed"]})

    def test_links_are_not_followed_and_type_changes(self):
        external = self.parent / "private"
        external.write_text("contents not tracked")
        link = self.root / "alias"
        link.symlink_to(external)
        (self.root / "replace").mkdir()
        initial = self.baseline()
        external.write_text("other contents also not tracked")
        self.assertEqual(self.changes(0), {})
        link.unlink()
        link.symlink_to(self.parent / "not-present")
        (self.root / "replace").rmdir()
        (self.root / "replace").touch()
        self.assertEqual(self.changes(), {"alias": ["link_target"], "replace": ["type"]})
        self.assertNotIn(b"contents not tracked", initial)

    def test_baseline_persists_exclusion(self):
        runtime = self.root / "runtime"
        runtime.mkdir()
        (runtime / "pid").touch()
        self.baseline("--exclude", "runtime")
        (runtime / "pid").write_text("6543")
        self.assertEqual(self.changes(0), {})

    def test_refuses_self_watch_and_overwrite(self):
        inside = self.root / "baseline.json"
        self.assertEqual(self.invoke("baseline", manifest=inside).returncode, 2)
        self.assertFalse(inside.exists())
        original = self.baseline()
        self.assertEqual(self.invoke("baseline").returncode, 2)
        self.assertEqual(self.manifest.read_bytes(), original)
        self.assertEqual(self.manifest.stat().st_mode & 0o077, 0)

    def test_bad_manifests_are_rejected(self):
        for invalid in [
            '{"version": 1, "version": 1, "exclude": [], "entries": {}}',
            '{"version": 1, "exclude": [], "entries": {"../outside":{"kind":"dir","mode":0}}}',
            '{"version": true, "exclude": [], "entries": {}}',
        ]:
            self.manifest.write_text(invalid)
            self.assertEqual(self.invoke("check").returncode, 2)


if __name__ == "__main__":
    unittest.main()
