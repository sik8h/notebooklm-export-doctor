import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import notebooklm_export_doctor as ned


class DoctorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, data):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, bytes):
            p.write_bytes(data)
        else:
            p.write_text(data, encoding="utf-8")
        return p

    def codes(self, result):
        return [f.code for f in result.findings]

    def test_clean_folder(self):
        self.write("a.md", "# hello\n")
        self.write("sub/b.txt", "world\n")
        r = ned.scan(self.root)
        self.assertEqual(r.findings, [])
        self.assertEqual(len(r.files), 2)

    def test_empty_file_and_duplicate(self):
        self.write("empty.md", "")
        self.write("x.md", "same")
        self.write("y.md", "same")
        r = ned.scan(self.root)
        self.assertIn("NED001", self.codes(r))
        self.assertIn("NED002", self.codes(r))

    def test_broken_json(self):
        self.write("bad.json", "{not json")
        self.write("good.json", '{"a": 1}')
        r = ned.scan(self.root)
        self.assertEqual(self.codes(r), ["NED003"])

    def test_broken_zip_and_good_zip(self):
        self.write("bad.zip", b"not a zip at all")
        with zipfile.ZipFile(self.root / "good.zip", "w") as zf:
            zf.writestr("a.txt", "hi")
        r = ned.scan(self.root)
        self.assertEqual(self.codes(r), ["NED004"])
        self.assertEqual(r.findings[0].path, "bad.zip")

    def test_case_collision(self):
        self.write("Note.md", "one")
        self.write("note.md", "two")
        r = ned.scan(self.root)
        # On case-insensitive filesystems the second write overwrites;
        # only assert when both files really exist.
        if len(r.files) == 2:
            self.assertIn("NED005", self.codes(r))

    def test_temp_and_long_path(self):
        self.write("download.part", "partial")
        self.write("a" * 245 + ".md", "long")
        r = ned.scan(self.root)
        self.assertIn("NED011", self.codes(r))
        self.assertIn("NED012", self.codes(r))

    def test_invalid_utf8_text(self):
        self.write("bad.md", b"\xff\xfe\x00bad")
        r = ned.scan(self.root)
        self.assertIn("NED013", self.codes(r))

    def test_empty_folder(self):
        r = ned.scan(self.root)
        self.assertEqual(self.codes(r), ["NED010"])

    def test_manifest_roundtrip_missing_changed_added(self):
        self.write("a.md", "alpha")
        self.write("b.md", "beta")
        manifest = ned.make_manifest(ned.scan(self.root))
        self.assertEqual(manifest["file_count"], 2)
        # change a, delete b, add c
        self.write("a.md", "alpha changed")
        (self.root / "b.md").unlink()
        self.write("c.md", "gamma")
        findings = ned.compare_manifest(ned.scan(self.root), manifest)
        codes = {(f.code, f.path) for f in findings}
        self.assertIn(("NED007", "a.md"), codes)
        self.assertIn(("NED006", "b.md"), codes)
        self.assertIn(("NED008", "c.md"), codes)

    def test_cli_snapshot_and_check(self):
        self.write("notes/a.md", "hello")
        manifest = self.root / "manifest.json"
        rc = ned.main(["snapshot", str(self.root), "-o", str(manifest)])
        self.assertEqual(rc, 0)
        data = json.loads(manifest.read_text(encoding="utf-8"))
        # manifest must not list itself
        self.assertEqual([f["path"] for f in data["files"]], ["notes/a.md"])
        rc = ned.main(["check", str(self.root), "-m", str(manifest)])
        self.assertEqual(rc, 0)
        # snapshot refuses overwrite without --force
        rc = ned.main(["snapshot", str(self.root), "-o", str(manifest)])
        self.assertEqual(rc, 2)
        rc = ned.main(["snapshot", str(self.root), "-o", str(manifest),
                       "--force"])
        self.assertEqual(rc, 0)

    def test_cli_check_failure_exit_code(self):
        self.write("bad.json", "{oops")
        rc = ned.main(["check", str(self.root)])
        self.assertEqual(rc, 1)
        rc = ned.main(["check", str(self.root), "--fail-on", "never"])
        self.assertEqual(rc, 0)

    def test_cli_missing_folder_and_bad_manifest(self):
        self.assertEqual(ned.main(["check", str(self.root / "nope")]), 2)
        bad = self.write("manifest.json", "not json")
        self.assertEqual(
            ned.main(["check", str(self.root), "-m", str(bad)]), 2)

    def test_json_and_github_render(self):
        self.write("bad.json", "{oops")
        r = ned.scan(self.root)
        gh = ned.render_github(r.findings)
        self.assertIn("::error file=bad.json,title=NED003::", gh)
        text = ned.render_text(r, r.findings)
        self.assertIn("1 error(s)", text)

    def test_symlink_not_followed(self):
        target = self.write("real.md", "data")
        try:
            (self.root / "link.md").symlink_to(target)
        except OSError:
            self.skipTest("symlinks unavailable")
        r = ned.scan(self.root)
        self.assertIn("NED009", self.codes(r))
        self.assertEqual([f.path for f in r.files], ["real.md"])


if __name__ == "__main__":
    unittest.main()


class RegressionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "exp"
        self.root.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_symlink_dir_reported(self):
        (self.root / "a.md").write_text("hi")
        outside = Path(self.tmp.name) / "out"
        outside.mkdir()
        (outside / "x.md").write_text("secret")
        try:
            (self.root / "linkdir").symlink_to(outside, target_is_directory=True)
        except OSError:
            self.skipTest("symlinks unavailable")
        r = ned.scan(self.root)
        self.assertIn("NED009", [f.code for f in r.findings])

    def test_bad_manifest_schema_exit_2(self):
        (self.root / "a.md").write_text("hi")
        for payload in ('{"files": null}', '{"files": "abc"}',
                        '{"files": [{"path": 1, "size": 1, "sha256": "x"}]}'):
            m = Path(self.tmp.name) / "m.json"
            m.write_text(payload)
            self.assertEqual(ned.main(["check", str(self.root), "-m", str(m)]), 2)

    def test_snapshot_refuses_overwrite_note(self):
        note = self.root / "a.md"
        note.write_text("hi")
        rc = ned.main(["snapshot", str(self.root), "-o", str(note), "--force"])
        self.assertEqual(rc, 2)
        self.assertEqual(note.read_text(), "hi")


class CliGuardTest(unittest.TestCase):
    def test_deep_json_manifest_exit_2(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t) / "exp"
            root.mkdir()
            (root / "a.md").write_text("hi")
            m = Path(t) / "m.json"
            m.write_text("[" * 50000 + "]" * 50000)
            self.assertEqual(ned.main(["check", str(root), "-m", str(m)]), 2)

    def test_surrogate_manifest_path_exit_2(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t) / "exp"
            root.mkdir()
            (root / "a.md").write_text("hi")
            m = Path(t) / "m.json"
            m.write_text('{"files":[{"path":"\\ud800.md","size":1,'
                         '"sha256":"x"}]}')
            self.assertEqual(ned.main(["check", str(root), "-m", str(m)]), 2)
