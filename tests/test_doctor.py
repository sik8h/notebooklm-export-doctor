import contextlib
import hashlib
import io
import json
import lzma
import os
import subprocess
import sys
import tempfile
import unicodedata
import unittest
import warnings
import zipfile
import zlib
from pathlib import Path
from unittest import mock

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

    def test_bom_only_text_file_is_empty(self):
        # A lone byte-order mark decodes to no content, so the file
        # is empty (NED001) even though it is 2-4 bytes, not 0.
        self.write("utf8.md", b"\xef\xbb\xbf")
        self.write("utf8-again.md", b"\xef\xbb\xbf")
        self.write("utf16le.txt", b"\xff\xfe")
        self.write("utf16be.txt", b"\xfe\xff")
        self.write("utf32le.csv", b"\xff\xfe\x00\x00")
        self.write("utf32be.xml", b"\x00\x00\xfe\xff")
        # BOM plus real content (or a second BOM, which decodes to
        # a U+FEFF character) is not empty.
        self.write("content.md", b"\xef\xbb\xbfhello\n")
        self.write("double-bom.md", b"\xef\xbb\xbf\xef\xbb\xbf")
        r = ned.scan(self.root)
        empty = {f.path for f in r.findings if f.code == "NED001"}
        self.assertEqual(empty, {"utf8.md", "utf8-again.md",
                                 "utf16le.txt", "utf16be.txt",
                                 "utf32le.csv", "utf32be.xml"})
        # Like 0-byte files, BOM-only files are not also reported
        # as duplicates of each other.
        self.assertNotIn("NED002", self.codes(r))
        self.assertNotIn("NED013", self.codes(r))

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
        # No BOM, so this is neither UTF-8 nor BOM-marked UTF-16.
        self.write("bad.md", b"\x80\x81\xffbad")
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


class UpgradeFixesTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / "export"
        self.root.mkdir()
        (self.root / "a.md").write_bytes(b"hello\n")
        (self.root / "bad.json").write_bytes(b"{oops")

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            rc = ned.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def set_version(self, path, version):
        data = json.loads(path.read_text(encoding="utf-8"))
        data["version"] = version
        path.write_text(json.dumps(data), encoding="utf-8")

    def test_older_manifest_is_accepted_and_still_finds_damage(self):
        (self.root / "bad.json").unlink()
        manifest = self.tmp / "manifest.json"
        self.assertEqual(self.run_main(
            "snapshot", str(self.root), "-o", str(manifest))[0], 0)
        self.set_version(manifest, "0.1.0")
        check = ("check", str(self.root), "-m", str(manifest))
        self.assertEqual(self.run_main(*check)[0], 0)
        (self.root / "a.md").write_bytes(b"damaged\n")
        rc, out, _ = self.run_main(*check)
        self.assertEqual(rc, 1)
        self.assertIn("NED007", out)

    def test_manifest_as_written_by_0_1_0(self):
        # 0.1.0 recorded no links section.
        (self.root / "bad.json").unlink()
        manifest = self.tmp / "manifest.json"
        manifest.write_text(json.dumps({
            "tool": "notebooklm-export-doctor", "version": "0.1.0",
            "file_count": 1, "total_bytes": 6,
            "files": [{"path": "a.md", "size": 6, "sha256":
                       hashlib.sha256(b"hello\n").hexdigest()}],
        }), encoding="utf-8")
        rc, _, err = self.run_main(
            "check", str(self.root), "-m", str(manifest))
        self.assertEqual(rc, 0, err)

    def test_older_baseline_is_accepted(self):
        baseline = self.tmp / "baseline.json"
        self.run_main("check", str(self.root),
                      "--write-baseline", str(baseline))
        self.set_version(baseline, "0.1.0")
        rc, _, err = self.run_main(
            "check", str(self.root), "--baseline", str(baseline))
        self.assertEqual(rc, 0, err)

    def test_unknown_versions_are_refused(self):
        manifest = self.tmp / "manifest.json"
        self.run_main("snapshot", str(self.root), "-o", str(manifest),
                      "--fail-on", "never")
        major, minor, patch = ned._version_tuple(ned.__version__)
        for version in (f"{major}.{minor}.{patch + 1}",
                        f"{major + 1}.0.0", "0.0.9", "0.1", "0.1.0rc1",
                        "", None, 1, ["0.1.0"], "0.1.0\n"):
            with self.subTest(version=version):
                self.set_version(manifest, version)
                rc, _, err = self.run_main(
                    "check", str(self.root), "-m", str(manifest))
                self.assertEqual(rc, 2)
                self.assertIn("manifest version", err)

    def test_zip_bomb_is_reported_without_decompressing(self):
        (self.root / "bad.json").unlink()
        with zipfile.ZipFile(self.root / "bomb.zip", "w",
                             zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("zeros.bin", bytes(4_000_000))
        with mock.patch.object(ned, "MAX_ZIP_EXPANDED_BYTES", 1_000_000), \
                mock.patch.object(zipfile.ZipFile, "testzip",
                                  side_effect=AssertionError):
            result = ned.scan(self.root)
        self.assertEqual(
            [(f.code, f.severity, f.path) for f in result.findings],
            [("NED004", "warning", "bomb.zip")])
        self.assertIn("4000000 bytes", result.findings[0].message)

    def test_large_ordinary_zip_is_still_checked(self):
        # Over the size limit but not compressed: CRCs are verified.
        (self.root / "bad.json").unlink()
        path = self.root / "media.zip"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr("audio.bin", b"\x55" * 2_000_000)
        with mock.patch.object(ned, "MAX_ZIP_EXPANDED_BYTES", 1_000_000):
            self.assertEqual(ned.scan(self.root).findings, [])
            data = bytearray(path.read_bytes())
            data[1_000_000] ^= 1
            path.write_bytes(data)
            findings = ned.scan(self.root).findings
        self.assertEqual([(f.code, f.severity) for f in findings],
                         [("NED004", "error")])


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

    def test_negative_manifest_size_and_total_bytes_exit_2(self):
        (self.root / "a.md").write_text("hi")
        base = ned.make_manifest(ned.scan(self.root))
        cases = []
        # Consistent negative size + total_bytes used to slip past
        # schema validation and surface as NED007 (exit 1).
        payload = json.loads(json.dumps(base))
        payload["files"][0]["size"] = -1
        payload["total_bytes"] = -1
        cases.append((payload, "manifest schema is invalid"))
        payload = json.loads(json.dumps(base))
        payload["files"][0]["size"] = -1
        del payload["total_bytes"]
        cases.append((payload, "manifest schema is invalid"))
        payload = json.loads(json.dumps(base))
        payload["total_bytes"] = -1
        cases.append((payload, "manifest counts are invalid"))
        for payload, message in cases:
            with self.subTest(message=message, payload=payload):
                m = Path(self.tmp.name) / "m.json"
                m.write_text(json.dumps(payload))
                with contextlib.redirect_stdout(io.StringIO()), \
                        contextlib.redirect_stderr(io.StringIO()) as err:
                    rc = ned.main(["check", str(self.root), "-m", str(m)])
                self.assertEqual(rc, 2)
                self.assertIn(message, err.getvalue())
        # The unmodified (non-negative) manifest is still accepted.
        m = Path(self.tmp.name) / "m.json"
        m.write_text(json.dumps(base))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(
                ned.main(["check", str(self.root), "-m", str(m)]), 0)

    def test_empty_manifest_entry_path_exit_2(self):
        # An entry with path "" names no file; it used to pass
        # schema validation and surface as NED006 (missing "")
        # plus NED008 for the real file (exit 1).
        (self.root / "a.md").write_text("hi")
        base = ned.make_manifest(ned.scan(self.root))
        cases = []
        payload = json.loads(json.dumps(base))
        payload["files"][0]["path"] = ""
        cases.append(payload)
        payload = json.loads(json.dumps(base))
        payload["links"] = [{"path": "", "kind": "symlink",
                             "target": "a.md"}]
        payload["link_count"] = 1
        cases.append(payload)
        for payload in cases:
            with self.subTest(payload=payload):
                m = Path(self.tmp.name) / "m.json"
                m.write_text(json.dumps(payload))
                with contextlib.redirect_stdout(io.StringIO()), \
                        contextlib.redirect_stderr(io.StringIO()) as err:
                    rc = ned.main(["check", str(self.root), "-m", str(m)])
                self.assertEqual(rc, 2)
                self.assertIn("manifest schema is invalid",
                              err.getvalue())
        # The unmodified manifest is still accepted.
        m = Path(self.tmp.name) / "m.json"
        m.write_text(json.dumps(base))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(
                ned.main(["check", str(self.root), "-m", str(m)]), 0)

    def test_github_percent_filename_not_double_encoded(self):
        # Finding paths already escape "%" as "%25"; the github
        # renderer must not escape that "%" again, or GitHub's one
        # decode points at pct%25c.md instead of pct%c.md.
        (self.root / "pct%c.md").write_text("")
        (self.root / "pct%25c.md").write_text("")
        gh = ned.render_github(ned.scan(self.root).findings)
        self.assertIn("file=pct%25c.md,title=NED001", gh)
        self.assertIn("file=pct%2525c.md,title=NED001", gh)
        self.assertNotIn("pct%252525c.md", gh)
        # Stray "%" in a message is still encoded, and the usual
        # attribute escapes still apply.
        finding = ned.Finding("NED001", "warning", "a:b,c.md",
                              "100% sure\nnext")
        gh = ned.render_github([finding])
        self.assertIn("file=a%3Ab%2Cc.md,title=NED001::"
                      "100%25 sure%0Anext", gh)

    def test_manifest_tool_and_version_mismatch_exit_2(self):
        (self.root / "a.md").write_text("hi")
        base = ned.make_manifest(ned.scan(self.root))
        cases = []
        payload = json.loads(json.dumps(base))
        payload["tool"] = "other-tool"
        cases.append((payload, "manifest was written by"))
        payload = json.loads(json.dumps(base))
        del payload["tool"]
        cases.append((payload, "manifest was written by"))
        payload = json.loads(json.dumps(base))
        payload["version"] = "9.9.9"
        cases.append((payload, "manifest version"))
        payload = json.loads(json.dumps(base))
        del payload["version"]
        cases.append((payload, "manifest version"))
        for payload, message in cases:
            with self.subTest(message=message, payload=payload):
                m = Path(self.tmp.name) / "m.json"
                m.write_text(json.dumps(payload))
                with contextlib.redirect_stdout(io.StringIO()), \
                        contextlib.redirect_stderr(io.StringIO()) as err:
                    rc = ned.main(["check", str(self.root), "-m", str(m)])
                self.assertEqual(rc, 2)
                self.assertIn(message, err.getvalue())
        # The unmodified manifest is still accepted.
        m = Path(self.tmp.name) / "m.json"
        m.write_text(json.dumps(base))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(
                ned.main(["check", str(self.root), "-m", str(m)]), 0)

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

    def test_empty_folder_arg_check_exit_2(self):
        # Path("") is ".", so without this guard an empty argument
        # would scan the whole current working directory tree.
        with contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit) as ctx:
                ned.main(["check", ""])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("must not be empty", err.getvalue())

    def test_empty_folder_arg_snapshot_exit_2_no_manifest(self):
        with tempfile.TemporaryDirectory() as t:
            m = Path(t) / "m.json"
            with contextlib.redirect_stderr(io.StringIO()) as err:
                with self.assertRaises(SystemExit) as ctx:
                    ned.main(["snapshot", "", "-o", str(m)])
            self.assertEqual(ctx.exception.code, 2)
            self.assertIn("must not be empty", err.getvalue())
            self.assertFalse(m.exists())

    def test_empty_path_option_exit_2_not_silently_ignored(self):
        # An empty path value (a failed shell variable expansion)
        # used to be treated as "option not given": the manifest
        # comparison, report, or baseline was silently skipped
        # and check still exited 0 on a clean-looking result.
        with tempfile.TemporaryDirectory() as t:
            root = Path(t) / "exp"
            root.mkdir()
            (root / "a.md").write_text("hi")
            cases = [
                ["check", str(root), "--manifest="],
                ["check", str(root), "--manifest", ""],
                ["check", str(root), "-m", ""],
                ["check", str(root), "--output="],
                ["check", str(root), "-o", ""],
                ["check", str(root), "--baseline="],
                ["check", str(root), "--write-baseline="],
                ["snapshot", str(root), "--output="],
                ["snapshot", str(root), "-o", ""],
            ]
            for argv in cases:
                with self.subTest(argv=argv):
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), \
                            contextlib.redirect_stderr(err):
                        with self.assertRaises(SystemExit) as ctx:
                            ned.main(argv)
                    self.assertEqual(ctx.exception.code, 2)
                    self.assertIn("path must not be empty",
                                  err.getvalue())
                    self.assertEqual(out.getvalue(), "")


class LocalFixTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "exp"
        self.root.mkdir()
        (self.root / "a.md").write_text("hi")

    def tearDown(self):
        self.tmp.cleanup()

    def test_corrupt_zip_exceptions_become_ned004(self):
        with zipfile.ZipFile(self.root / "x.zip", "w") as zf:
            zf.writestr("a.txt", "hi")
        for exc in (zlib.error("corrupt deflate"),
                    lzma.LZMAError("corrupt lzma"),
                    NotImplementedError("unsupported compression")):
            with self.subTest(exc=type(exc).__name__):
                with mock.patch.object(zipfile.ZipFile, "testzip",
                                       side_effect=exc):
                    r = ned.scan(self.root)
                self.assertIn(("NED004", "x.zip"),
                              {(f.code, f.path) for f in r.findings})

    def test_symlink_recorded_and_deletion_detected(self):
        try:
            (self.root / "link.md").symlink_to(self.root / "a.md")
        except OSError:
            self.skipTest("symlinks unavailable")
        manifest = ned.make_manifest(ned.scan(self.root))
        self.assertEqual(manifest["link_count"], 1)
        self.assertEqual(manifest["links"][0]["path"], "link.md")
        self.assertEqual(manifest["links"][0]["kind"], "symlink")
        (self.root / "link.md").unlink()
        findings = ned.compare_manifest(ned.scan(self.root), manifest)
        self.assertIn(("NED006", "link.md"),
                      {(f.code, f.path) for f in findings})

    def test_symlink_target_change_detected(self):
        (self.root / "b.md").write_text("bye")
        try:
            (self.root / "link.md").symlink_to(self.root / "a.md")
        except OSError:
            self.skipTest("symlinks unavailable")
        manifest = ned.make_manifest(ned.scan(self.root))
        (self.root / "link.md").unlink()
        (self.root / "link.md").symlink_to(self.root / "b.md")
        findings = ned.compare_manifest(ned.scan(self.root), manifest)
        self.assertIn(("NED007", "link.md"),
                      {(f.code, f.path) for f in findings})

    def test_special_file_recorded_and_deletion_detected(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo unavailable")
        try:
            os.mkfifo(self.root / "pipe")
        except OSError:
            self.skipTest("mkfifo unavailable")
        manifest = ned.make_manifest(ned.scan(self.root))
        self.assertEqual([(e["path"], e["kind"]) for e in manifest["links"]],
                         [("pipe", "special")])
        (self.root / "pipe").unlink()
        findings = ned.compare_manifest(ned.scan(self.root), manifest)
        self.assertIn(("NED006", "pipe"),
                      {(f.code, f.path) for f in findings})

    def test_legacy_manifest_without_links_skips_link_compare(self):
        manifest = ned.make_manifest(ned.scan(self.root))
        del manifest["links"], manifest["link_count"]
        try:
            (self.root / "link.md").symlink_to(self.root / "a.md")
        except OSError:
            self.skipTest("symlinks unavailable")
        findings = ned.compare_manifest(ned.scan(self.root), manifest)
        self.assertNotIn("NED008", [f.code for f in findings])

    def test_snapshot_replace_failure_keeps_old_manifest(self):
        out = Path(self.tmp.name) / "manifest.json"
        self.assertEqual(
            ned.main(["snapshot", str(self.root), "-o", str(out)]), 0)
        before = out.read_text(encoding="utf-8")
        with mock.patch.object(ned.os, "replace",
                               side_effect=OSError("replace failed")):
            rc = ned.main(["snapshot", str(self.root), "-o", str(out),
                           "--force"])
        self.assertEqual(rc, 2)
        self.assertEqual(out.read_text(encoding="utf-8"), before)
        leftovers = [p.name for p in Path(self.tmp.name).iterdir()
                     if p.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])


class LocalFix2Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "exp"
        self.root.mkdir()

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

    def pairs(self, result):
        return {(f.code, f.path) for f in result.findings}

    def test_nonstandard_json_constants_rejected(self):
        for name, payload in (("nan.json", '{"a": NaN}'),
                              ("inf.json", '{"a": Infinity}'),
                              ("ninf.json", '{"a": -Infinity}')):
            self.write(name, payload)
        self.write("good.json", '{"a": 1.5}')
        r = ned.scan(self.root)
        for name in ("nan.json", "inf.json", "ninf.json"):
            self.assertIn(("NED003", name), self.pairs(r))
        self.assertNotIn(("NED003", "good.json"), self.pairs(r))

    def test_duplicate_json_keys_rejected(self):
        self.write("dup.json", '{"a": 1, "a": 2}')
        self.write("nested.json", '{"x": {"b": 1, "b": 2}}')
        r = ned.scan(self.root)
        self.assertIn(("NED003", "dup.json"), self.pairs(r))
        self.assertIn(("NED003", "nested.json"), self.pairs(r))

    def test_empty_json_zip_pdf_are_errors(self):
        self.write("empty.json", b"")
        self.write("empty.zip", b"")
        self.write("empty.docx", b"")
        self.write("empty.pdf", b"")
        r = ned.scan(self.root)
        sev = {(f.code, f.path): f.severity for f in r.findings}
        self.assertEqual(sev[("NED003", "empty.json")], "error")
        self.assertEqual(sev[("NED004", "empty.zip")], "error")
        self.assertEqual(sev[("NED004", "empty.docx")], "error")
        self.assertEqual(sev[("NED015", "empty.pdf")], "error")

    def test_bom_and_utf16_json_and_text_accepted(self):
        self.write("bom.json", b'\xef\xbb\xbf{"a": 1}')
        self.write("u16.json", '{"a": 1}'.encode("utf-16"))
        self.write("u16be.json", b"\xfe\xff" + '{"a": 1}'.encode("utf-16-be"))
        self.write("bom.md", b"\xef\xbb\xbf# hello\n")
        self.write("u16.md", "# hello\n".encode("utf-16"))
        self.write("u16.txt", "world\n".encode("utf-16"))
        r = ned.scan(self.root)
        self.assertEqual(r.findings, [])

    def test_broken_utf16_still_flagged(self):
        # UTF-16LE BOM followed by an odd trailing byte.
        self.write("bad.md", b"\xff\xfeh\x00i")
        self.write("bad.json", b"\xff\xfe{\x00")
        r = ned.scan(self.root)
        self.assertIn(("NED013", "bad.md"), self.pairs(r))
        self.assertIn(("NED003", "bad.json"), self.pairs(r))

    def test_manifest_nfd_path_matches_nfc_file(self):
        import unicodedata
        nfc = unicodedata.normalize("NFC", "café.md")
        nfd = unicodedata.normalize("NFD", "café.md")
        self.assertNotEqual(nfc, nfd)
        self.write(nfc, "hi")
        manifest = ned.make_manifest(ned.scan(self.root))
        manifest["files"][0]["path"] = nfd
        findings = ned.compare_manifest(ned.scan(self.root), manifest)
        self.assertEqual(findings, [])
        # Both forms listed at once is a duplicate entry.
        manifest["files"].append(dict(manifest["files"][0], path=nfc))
        findings = ned.compare_manifest(ned.scan(self.root), manifest)
        self.assertIn("NED014", [f.code for f in findings])

    def test_pdf_magic_and_trailer(self):
        self.write("good.pdf", b"%PDF-1.7\n1 0 obj\n%%EOF\n")
        self.write("notpdf.pdf", b"hello, not a pdf %%EOF")
        self.write("trunc.pdf", b"%PDF-1.7\n1 0 obj\n")
        r = ned.scan(self.root)
        self.assertNotIn(("NED015", "good.pdf"), self.pairs(r))
        self.assertIn(("NED015", "notpdf.pdf"), self.pairs(r))
        self.assertIn(("NED015", "trunc.pdf"), self.pairs(r))

    def _zip(self, name, members):
        with zipfile.ZipFile(self.root / name, "w") as zf:
            for member, data in members.items():
                zf.writestr(member, data)

    def test_zip_family_required_members(self):
        ct = {"[Content_Types].xml": "<Types/>"}
        self._zip("good.docx", {**ct, "word/document.xml": "<w/>"})
        self._zip("fake.docx", {"a.txt": "hi"})
        self._zip("good.xlsx", {**ct, "xl/workbook.xml": "<w/>"})
        self._zip("fake.xlsx", {"a.txt": "hi"})
        self._zip("good.pptx", {**ct, "ppt/presentation.xml": "<p/>"})
        self._zip("fake.pptx", {"a.txt": "hi"})
        r = ned.scan(self.root)
        for name in ("good.docx", "good.xlsx", "good.pptx"):
            self.assertNotIn(("NED004", name), self.pairs(r))
        for name in ("fake.docx", "fake.xlsx", "fake.pptx"):
            self.assertIn(("NED004", name), self.pairs(r))

    def test_epub_structure(self):
        self._zip("good.epub", {
            "mimetype": "application/epub+zip",
            "META-INF/container.xml": "<container/>"})
        self._zip("badmime.epub", {
            "mimetype": "text/plain",
            "META-INF/container.xml": "<container/>"})
        self._zip("nocontainer.epub", {
            "mimetype": "application/epub+zip"})
        r = ned.scan(self.root)
        self.assertNotIn(("NED004", "good.epub"), self.pairs(r))
        self.assertIn(("NED004", "badmime.epub"), self.pairs(r))
        self.assertIn(("NED004", "nocontainer.epub"), self.pairs(r))

    def test_manifest_strict_and_bom(self):
        self.write("a.md", "hi")
        manifest = ned.make_manifest(ned.scan(self.root))
        m = Path(self.tmp.name) / "m.json"
        m.write_bytes(b"\xef\xbb\xbf" +
                      json.dumps(manifest).encode("utf-8"))
        self.assertEqual(
            ned.main(["check", str(self.root), "-m", str(m)]), 0)
        m.write_text('{"files": [], "files": []}', encoding="utf-8")
        self.assertEqual(
            ned.main(["check", str(self.root), "-m", str(m)]), 2)
        m.write_text('{"files": NaN}', encoding="utf-8")
        self.assertEqual(
            ned.main(["check", str(self.root), "-m", str(m)]), 2)


class LocalFix3Test(unittest.TestCase):
    """Large .md/.json files must not be loaded whole into memory."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "exp"
        self.root.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, data):
        p = self.root / rel
        if isinstance(data, bytes):
            p.write_bytes(data)
        else:
            p.write_text(data, encoding="utf-8")
        return p

    def pairs(self, result):
        return {(f.code, f.path) for f in result.findings}

    def test_scan_never_reads_whole_file(self):
        self.write("a.md", "# hello\n")
        self.write("b.json", '{"a": 1}')
        self.write("c.md", "world\n".encode("utf-16"))
        with mock.patch.object(
                Path, "read_bytes",
                side_effect=AssertionError("whole-file read")):
            r = ned.scan(self.root)
        self.assertEqual(r.findings, [])

    def test_text_validation_chunk_boundaries(self):
        payloads = [
            b"\xef\xbb\xbf# \xed\x95\x9c\n",          # UTF-8 BOM + Hangul
            "# \U0001F600\n".encode("utf-16"),        # surrogate pair
            "# \U0001F600\n".encode("utf-32"),
            b"\x00\x00\xfe\xff" + "# hi\n".encode("utf-32-be"),
        ]
        for i, data in enumerate(payloads):
            p = self.write(f"t{i}.md", data)
            for chunk in (1, 2, 3, 5):
                with self.subTest(i=i, chunk=chunk):
                    ned._validate_text_file(p, chunk_size=chunk)

    def test_text_validation_truncated_at_eof(self):
        for name, data in (("u8.md", "한".encode()[:-1]),
                           ("u16.md", b"\xff\xfeh\x00i"),
                           ("u16s.md", b"\xff\xfe\x00\xd8")):
            p = self.write(name, data)
            with self.subTest(name=name):
                with self.assertRaises(UnicodeDecodeError):
                    ned._validate_text_file(p, chunk_size=2)
        r = ned.scan(self.root)
        for name in ("u8.md", "u16.md", "u16s.md"):
            self.assertIn(("NED013", name), self.pairs(r))

    def test_large_text_scanned_to_the_end(self):
        self.write("big.md", b"a" * 2_000_000 + b"\n")
        self.write("bad.md", b"a" * 2_000_000 + b"\xff")
        r = ned.scan(self.root)
        self.assertNotIn(("NED013", "big.md"), self.pairs(r))
        self.assertIn(("NED013", "bad.md"), self.pairs(r))

    def test_json_over_cap_reported_not_loaded(self):
        payload = '{"a": "' + "x" * 100 + '"}'
        self.write("big.json", payload)
        self.write("small.json", '{"a": 1}')
        with mock.patch.object(ned, "MAX_JSON_BYTES", 32):
            r = ned.scan(self.root)
        self.assertIn(("NED003", "big.json"), self.pairs(r))
        self.assertNotIn(("NED003", "small.json"), self.pairs(r))
        msg = [f.message for f in r.findings if f.path == "big.json"][0]
        self.assertIn("32 byte limit", msg)
        self.assertIn("not checked", msg)

    def test_json_exactly_at_cap_accepted(self):
        payload = '{"a": "' + "x" * 50 + '"}'
        p = self.write("exact.json", payload)
        self.assertEqual(
            ned._load_json_file(p, max_bytes=len(payload)),
            {"a": "x" * 50})
        with self.assertRaises(ned.JsonTooLargeError):
            ned._load_json_file(p, max_bytes=len(payload) - 1)

    def test_json_encodings_chunk_boundaries(self):
        payloads = [
            b'\xef\xbb\xbf{"a": "\xed\x95\x9c"}',
            '{"a": "\U0001F600"}'.encode("utf-16"),
            '{"a": 1}'.encode("utf-32"),
        ]
        for i, data in enumerate(payloads):
            p = self.write(f"j{i}.json", data)
            with self.subTest(i=i):
                value = ned._load_json_file(p, chunk_size=1)
                self.assertIn("a", value)

    def test_manifest_over_cap_exit_2(self):
        self.write("a.md", "hi")
        manifest = ned.make_manifest(ned.scan(self.root))
        m = Path(self.tmp.name) / "m.json"
        m.write_text(json.dumps(manifest) + " " * 500, encoding="utf-8")
        with mock.patch.object(ned, "MAX_MANIFEST_BYTES", 64):
            rc = ned.main(["check", str(self.root), "-m", str(m)])
        self.assertEqual(rc, 2)

    def test_manifest_cap_is_64_mib(self):
        # Lowered from 256 MiB: parsing peaks at ~5.5x RSS (~6.0x
        # with comparison/rendering), so 256 MiB could exhaust
        # small machines.
        self.assertEqual(ned.MAX_MANIFEST_BYTES, 64 * 1024 * 1024)
        self.assertEqual(ned.MAX_MANIFEST_BYTES, ned.MAX_JSON_BYTES)

    def test_snapshot_warns_when_manifest_over_read_cap(self):
        self.write("a.md", "hi")
        m = Path(self.tmp.name) / "m.json"
        err = io.StringIO()
        with mock.patch.object(ned, "MAX_MANIFEST_BYTES", 10), \
                contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(err):
            rc = ned.main(["snapshot", str(self.root), "-o", str(m)])
        self.assertEqual(rc, 0)
        self.assertTrue(m.exists())
        self.assertIn("over the 10-byte read cap", err.getvalue())
        # ...and check then refuses that manifest.
        with mock.patch.object(ned, "MAX_MANIFEST_BYTES", 10), \
                contextlib.redirect_stderr(io.StringIO()):
            rc = ned.main(["check", str(self.root), "-m", str(m)])
        self.assertEqual(rc, 2)

    def test_epub_huge_mimetype_member_streamed(self):
        with zipfile.ZipFile(self.root / "big.epub", "w") as zf:
            zf.writestr("mimetype",
                        b"application/epub+zip" + b" " * 1_000_000 + b"x")
            zf.writestr("META-INF/container.xml", "<container/>")
        with zipfile.ZipFile(self.root / "good.epub", "w") as zf:
            zf.writestr("mimetype", "application/epub+zip")
            zf.writestr("META-INF/container.xml", "<container/>")
        r = ned.scan(self.root)
        self.assertIn(("NED004", "big.epub"), self.pairs(r))
        self.assertNotIn(("NED004", "good.epub"), self.pairs(r))


class LocalFix5Test(unittest.TestCase):
    """Non-ASCII paths must not crash output on a narrow encoding."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "exp"
        self.root.mkdir()
        (self.root / "한.md").write_text("", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *argv):
        env = dict(os.environ, PYTHONIOENCODING="ascii",
                   PYTHONUTF8="0", PYTHONCOERCECLOCALE="0")
        return subprocess.run(
            [sys.executable, str(Path(ned.__file__).resolve()), *argv],
            capture_output=True, env=env)

    def test_ascii_stdout_check_and_snapshot(self):
        # Empty 한.md is a warning; default --fail-on error means rc 0.
        for argv in (["check", str(self.root)],
                     ["check", str(self.root), "--format", "json"],
                     ["snapshot", str(self.root), "-o",
                      str(Path(self.tmp.name) / "manifest.json")]):
            with self.subTest(argv=argv):
                proc = self.run_cli(*argv)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertNotIn(b"Traceback", proc.stderr)
                self.assertIn(rb"\ud55c.md", proc.stdout)

    def test_ascii_stderr_error_path(self):
        proc = self.run_cli("check", str(self.root / "없는폴더"))
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertNotIn(b"Traceback", proc.stderr)
        self.assertIn(rb"\uc5c6\ub294\ud3f4\ub354", proc.stderr)

    @unittest.skipUnless(Path("/dev/full").exists(),
                         "needs /dev/full")
    def test_stdout_write_failure_exit_2_not_120(self):
        # A small report sits in the stdout buffer; if the final
        # flush fails (full disk), the exit code must stay in the
        # documented 0/1/2 set (2), not Python's shutdown-flush 120.
        cli = str(Path(ned.__file__).resolve())
        for argv in (["check", str(self.root)],
                     ["check", str(self.root), "--format", "json"],
                     ["--help"], ["--version"]):
            # Unbuffered, the write itself fails instead of the flush.
            for unbuffered in ("", "1"):
                with self.subTest(argv=argv, unbuffered=unbuffered):
                    env = {**os.environ, "PYTHONUNBUFFERED": unbuffered}
                    with open("/dev/full", "wb") as full:
                        proc = subprocess.run(
                            [sys.executable, cli, *argv], env=env,
                            stdout=full, stderr=subprocess.PIPE)
                    self.assertEqual(proc.returncode, 2, proc.stderr)
                    self.assertIn(b"error:", proc.stderr)
                    self.assertNotIn(b"Exception ignored", proc.stderr)
        # Same when the failing stream is stderr itself.
        with open("/dev/full", "wb") as full:
            proc = subprocess.run(
                [sys.executable, cli, "check",
                 str(self.root / "nope")],
                stdout=subprocess.PIPE, stderr=full)
        self.assertEqual(proc.returncode, 2)


class LocalFix6Test(unittest.TestCase):
    """Independent-review findings: PDF tail, link-target collision,
    OOXML/EPUB structure, manifest permissions."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "exp"
        self.root.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, data):
        p = self.root / rel
        if isinstance(data, bytes):
            p.write_bytes(data)
        else:
            p.write_text(data, encoding="utf-8")
        return p

    def pairs(self, result):
        return {(f.code, f.path) for f in result.findings}

    def test_pdf_eof_with_large_trailing_data(self):
        self.write("trailing.pdf",
                   b"%PDF-1.7\n1 0 obj\n%%EOF\n" + b"x" * 300_000)
        self.write("trunc.pdf", b"%PDF-1.7\n" + b"x" * 300_000)
        r = ned.scan(self.root)
        self.assertNotIn(("NED015", "trailing.pdf"), self.pairs(r))
        self.assertIn(("NED015", "trunc.pdf"), self.pairs(r))

    def test_pdf_eof_search_cap_still_bounded(self):
        self.write("within.pdf", b"%PDF-1.7\n%%EOF\n" + b"x" * 3_000)
        self.write("beyond.pdf", b"%PDF-1.7\n%%EOF\n" + b"x" * 10_000)
        with mock.patch.object(ned, "PDF_EOF_SEARCH_BYTES", 4096):
            r = ned.scan(self.root)
        self.assertNotIn(("NED015", "within.pdf"), self.pairs(r))
        self.assertIn(("NED015", "beyond.pdf"), self.pairs(r))

    @unittest.skipIf(os.name == "nt", "Windows cannot create these names")
    def test_link_target_percent_escaping_no_collision(self):
        self.assertEqual(ned._encode_surrogates("%FF"), "%25FF")
        self.assertEqual(ned._encode_surrogates("\udcff"), "%FF")
        self.assertEqual(ned._encode_surrogates("100%"), "100%25")
        self.assertEqual(ned._encode_surrogates("plain"), "plain")
        os.symlink("%FF", self.root / "literal")
        os.symlink(b"\xff", os.fsencode(self.root / "rawbyte"))
        targets = {link.path: link.target
                   for link in ned.scan(self.root).links}
        self.assertEqual(targets["literal"], "%25FF")
        self.assertEqual(targets["rawbyte"], "%FF")

    def test_ooxml_requires_content_types(self):
        cases = {"a.docx": "word/document.xml",
                 "b.xlsx": "xl/workbook.xml",
                 "c.pptx": "ppt/presentation.xml"}
        for name, member in cases.items():
            with zipfile.ZipFile(self.root / name, "w") as zf:
                zf.writestr(member, "<x/>")
        r = ned.scan(self.root)
        for name in cases:
            self.assertIn(("NED004", name), self.pairs(r))
            msg = [f.message for f in r.findings if f.path == name][0]
            self.assertIn("[Content_Types].xml", msg)

    def test_epub_mimetype_must_be_stored(self):
        with zipfile.ZipFile(self.root / "deflated.epub", "w",
                             zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("mimetype", "application/epub+zip")
            zf.writestr("META-INF/container.xml", "<container/>")
        with zipfile.ZipFile(self.root / "stored.epub", "w",
                             zipfile.ZIP_STORED) as zf:
            zf.writestr("mimetype", "application/epub+zip")
            zf.writestr("META-INF/container.xml", "<container/>")
        r = ned.scan(self.root)
        self.assertIn(("NED004", "deflated.epub"), self.pairs(r))
        msg = [f.message for f in r.findings
               if f.path == "deflated.epub"][0]
        self.assertIn("stored uncompressed", msg)
        self.assertNotIn(("NED004", "stored.epub"), self.pairs(r))

    @unittest.skipIf(os.name == "nt", "POSIX permission bits")
    def test_new_manifest_respects_umask(self):
        self.write("a.md", "hi")
        out = Path(self.tmp.name) / "m.json"
        old_mask = os.umask(0o077)
        try:
            rc = ned.main(["snapshot", str(self.root), "-o", str(out)])
        finally:
            os.umask(old_mask)
        self.assertEqual(rc, 0)
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        out2 = Path(self.tmp.name) / "m2.json"
        old_mask = os.umask(0o022)
        try:
            rc = ned.main(["snapshot", str(self.root), "-o", str(out2)])
        finally:
            os.umask(old_mask)
        self.assertEqual(rc, 0)
        self.assertEqual(out2.stat().st_mode & 0o777, 0o644)

    @unittest.skipIf(os.name == "nt", "POSIX permission bits")
    def test_existing_manifest_permissions_preserved(self):
        self.write("a.md", "hi")
        out = Path(self.tmp.name) / "m.json"
        out.write_text("{}", encoding="utf-8")
        os.chmod(out, 0o640)
        old_mask = os.umask(0o077)
        try:
            rc = ned.main(["snapshot", str(self.root), "-o", str(out),
                           "--force"])
        finally:
            os.umask(old_mask)
        self.assertEqual(rc, 0)
        self.assertEqual(out.stat().st_mode & 0o777, 0o640)


class SarifFormatTest(unittest.TestCase):
    """--format sarif: SARIF 2.1.0 structure and level mapping."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "exp"
        self.root.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def run_sarif(self, *extra):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = ned.main(["check", str(self.root),
                           "--format", "sarif", *extra])
        # Stdout must be the SARIF document alone, nothing appended.
        return rc, json.loads(buf.getvalue())

    def test_structure_and_level_mapping(self):
        (self.root / "bad.json").write_text("{oops")      # NED003 error
        (self.root / "empty.md").write_text("")           # NED001 warning
        rc, doc = self.run_sarif()
        self.assertEqual(rc, 1)
        self.assertEqual(doc["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", doc["$schema"])
        self.assertEqual(len(doc["runs"]), 1)
        run = doc["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "notebooklm-export-doctor")
        self.assertEqual(driver["version"], ned.__version__)
        rule_ids = [r["id"] for r in driver["rules"]]
        self.assertEqual(rule_ids,
                         [f"NED{i:03d}" for i in range(1, 19)])
        for rule in driver["rules"]:
            self.assertTrue(rule["shortDescription"]["text"])
            self.assertIn(rule["defaultConfiguration"]["level"],
                          ("error", "warning", "note"))
        by_id = {r["ruleId"]: r for r in run["results"]}
        self.assertEqual(set(by_id), {"NED001", "NED003"})
        self.assertEqual(by_id["NED003"]["level"], "error")
        self.assertEqual(by_id["NED001"]["level"], "warning")
        for result in run["results"]:
            self.assertIn(result["ruleId"], rule_ids)
            self.assertTrue(result["message"]["text"])
            uri = result["locations"][0]["physicalLocation"][
                "artifactLocation"]["uri"]
            self.assertIn(uri, ("bad.json", "empty.md"))

    def test_clean_folder_empty_results_and_exit_0(self):
        (self.root / "a.md").write_text("hi")
        rc, doc = self.run_sarif()
        self.assertEqual(rc, 0)
        self.assertEqual(doc["runs"][0]["results"], [])
        self.assertEqual(len(doc["runs"][0]["tool"]["driver"]["rules"]),
                         18)

    def test_fail_on_never_keeps_sarif_and_exit_0(self):
        (self.root / "bad.json").write_text("{oops")
        rc, doc = self.run_sarif("--fail-on", "never")
        self.assertEqual(rc, 0)
        results = doc["runs"][0]["results"]
        self.assertEqual([(r["ruleId"], r["level"]) for r in results],
                         [("NED003", "error")])

    def test_info_severity_maps_to_note(self):
        doc = json.loads(ned.render_sarif(
            [ned.Finding("NED010", "info", ".", "note-level finding")]))
        result = doc["runs"][0]["results"][0]
        self.assertEqual(result["level"], "note")
        self.assertEqual(result["locations"][0]["physicalLocation"]
                         ["artifactLocation"]["uri"], ".")

    @unittest.skipIf(os.name == "nt", "Windows cannot create these names")
    def test_uri_percent_encodes_unsafe_characters(self):
        # Empty files -> NED001 findings carrying each tricky name.
        (self.root / "a b#c%d?.md").write_text("")
        (self.root / "back\\slash.md").write_text("")
        (self.root / "100%.md").write_text("")
        sub = self.root / "한글 폴더"
        sub.mkdir()
        (sub / "빈 파일.md").write_text("")
        rc, doc = self.run_sarif()
        self.assertEqual(rc, 0)  # warnings only, --fail-on error
        uris = {r["locations"][0]["physicalLocation"]
                ["artifactLocation"]["uri"]
                for r in doc["runs"][0]["results"]}
        self.assertEqual(uris, {
            # Literal "%" was already "%25" in the finding path and
            # must not be double-encoded to "%2525".
            "a%20b%23c%25d%3F.md",
            "back%5Cslash.md",
            "100%25.md",
            "%ED%95%9C%EA%B8%80%20%ED%8F%B4%EB%8D%94/"
            "%EB%B9%88%20%ED%8C%8C%EC%9D%BC.md",
        })

    def test_uri_keeps_existing_percent_triplets(self):
        # "%FF" (raw non-UTF-8 byte) stays single-encoded, while a
        # stray "%" that is not a triplet gets encoded.
        doc = json.loads(ned.render_sarif([
            ned.Finding("NED013", "warning", "%FF.md", "raw byte"),
            ned.Finding("NED001", "warning", "a%zz.md", "stray"),
            ned.Finding("NED001", "warning", "a:b.md", "colon"),
        ]))
        uris = [r["locations"][0]["physicalLocation"]
                ["artifactLocation"]["uri"]
                for r in doc["runs"][0]["results"]]
        self.assertEqual(uris, ["%FF.md", "a%25zz.md", "a%3Ab.md"])


class ExcludePatternTest(unittest.TestCase):
    """--exclude glob patterns for snapshot and check."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "exp"
        self.root.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, data="hi"):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(data, encoding="utf-8")
        return p

    def test_scan_excludes_files_and_folder_subtree(self):
        self.write("keep.md")
        self.write("skip.tmp", "")            # would be NED001/NED011
        self.write("sub/skip2.tmp", "")
        self.write("cache/bad.json", "{oops")  # would be NED003
        self.write("cache/deep/note.md")
        r = ned.scan(self.root, exclude_patterns=["*.tmp", "cache"])
        self.assertEqual([f.path for f in r.files], ["keep.md"])
        self.assertEqual(r.findings, [])

    def test_pattern_semantics_relative_path(self):
        self.write("keep.md", "one")
        self.write("sub/keep.md", "two")
        self.write("notes/a.md", "three")
        self.write("notes/deep/b.md", "four")
        # A bare name matches only at the top level.
        r = ned.scan(self.root, exclude_patterns=["keep.md"])
        self.assertEqual([f.path for f in r.files],
                         ["notes/a.md", "notes/deep/b.md", "sub/keep.md"])
        # fnmatch '*' crosses '/', so notes/*.md also covers nested.
        r = ned.scan(self.root, exclude_patterns=["notes/*.md", "./sub/"])
        self.assertEqual([f.path for f in r.files], ["keep.md"])

    def test_snapshot_and_check_with_repeated_exclude(self):
        self.write("a.md")
        self.write("b.log", "log")
        self.write("cache/c.md", "cached")
        manifest = Path(self.tmp.name) / "manifest.json"
        rc = ned.main(["snapshot", str(self.root), "-o", str(manifest),
                       "--exclude", "*.log", "--exclude", "cache"])
        self.assertEqual(rc, 0)
        data = json.loads(manifest.read_text(encoding="utf-8"))
        self.assertEqual([f["path"] for f in data["files"]], ["a.md"])
        # Excluded files changing or appearing must not be findings.
        self.write("b.log", "changed")
        self.write("cache/new.md", "new")
        rc = ned.main(["check", str(self.root), "-m", str(manifest),
                       "--exclude", "*.log", "--exclude", "cache"])
        self.assertEqual(rc, 0)

    def test_manifest_entry_excluded_later_no_false_positive(self):
        self.write("a.md")
        self.write("gone.md", "bye")
        manifest = Path(self.tmp.name) / "manifest.json"
        self.assertEqual(
            ned.main(["snapshot", str(self.root), "-o", str(manifest)]), 0)
        # Without --exclude the deletion is NED006 (exit 1)...
        (self.root / "gone.md").unlink()
        self.assertEqual(
            ned.main(["check", str(self.root), "-m", str(manifest)]), 1)
        # ...but excluding it afterwards ignores the manifest entry.
        self.assertEqual(
            ned.main(["check", str(self.root), "-m", str(manifest),
                      "--exclude", "gone.md"]), 0)

    def test_compare_excluded_duplicates_and_links_ignored(self):
        self.write("a.md")
        try:
            (self.root / "link.md").symlink_to(self.root / "a.md")
        except OSError:
            self.skipTest("symlinks unavailable")
        manifest = ned.make_manifest(ned.scan(self.root))
        # Duplicate the excluded entries: still no NED014/NED006.
        manifest["files"].append(
            {"path": "gone.md", "size": 1, "sha256": "x"})
        manifest["files"].append(
            {"path": "gone.md", "size": 1, "sha256": "x"})
        manifest["links"].append(
            {"path": "link.md", "kind": "symlink", "target": "a.md"})
        findings = ned.compare_manifest(
            ned.scan(self.root, exclude_patterns=["gone.md", "link.md"]),
            manifest, ["gone.md", "link.md"])
        self.assertEqual(findings, [])

    def test_excluded_symlink_not_scanned_or_recorded(self):
        self.write("a.md")
        try:
            (self.root / "link.md").symlink_to(self.root / "a.md")
        except OSError:
            self.skipTest("symlinks unavailable")
        r = ned.scan(self.root, exclude_patterns=["link.md"])
        self.assertEqual(r.links, [])
        self.assertEqual(r.findings, [])
        self.assertEqual(ned.make_manifest(r)["link_count"], 0)

    def test_percent_filename_manifest_entry_excluded(self):
        self.write("a.md")
        self.write("100%.md", "pct")
        manifest = Path(self.tmp.name) / "manifest.json"
        self.assertEqual(
            ned.main(["snapshot", str(self.root), "-o", str(manifest)]), 0)
        (self.root / "100%.md").unlink()
        # Manifest stores 100%25.md; the user's pattern uses the
        # real filename and must still suppress the NED006.
        self.assertEqual(
            ned.main(["check", str(self.root), "-m", str(manifest),
                      "--exclude", "100%.md"]), 0)

    def test_empty_exclude_pattern_rejected(self):
        self.write("a.md")
        for argv in (["check", str(self.root), "--exclude", ""],
                     ["check", str(self.root), "--exclude", "/"],
                     ["snapshot", str(self.root), "-o",
                      str(Path(self.tmp.name) / "m.json"),
                      "--exclude", "./"]):
            with self.subTest(argv=argv):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as ctx:
                        ned.main(argv)
                self.assertEqual(ctx.exception.code, 2)



class CheckOutputTest(unittest.TestCase):
    """check --output: report to a file, one stdout line, same exit code."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "exp"
        self.root.mkdir()
        self.report = Path(self.tmp.name) / "report.txt"

    def tearDown(self):
        self.tmp.cleanup()

    def run_check(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            rc = ned.main(["check", str(self.root), *extra])
        return rc, out.getvalue(), err.getvalue()

    def test_text_report_to_file_stdout_one_line(self):
        (self.root / "a.md").write_text("hi")
        (self.root / "empty.md").write_text("")       # NED001 warning
        rc_plain, plain, _ = self.run_check()
        rc, stdout, _ = self.run_check("--output", str(self.report))
        self.assertEqual((rc_plain, rc), (0, 0))
        # The file holds exactly what stdout would have shown.
        self.assertEqual(self.report.read_text(encoding="utf-8"), plain)
        self.assertIn("NED001", plain)
        lines = stdout.splitlines()
        self.assertEqual(len(lines), 1)
        self.assertIn("0 error(s), 1 warning(s)", lines[0])
        self.assertIn(str(self.report), lines[0])
        self.assertNotIn("NED001", stdout)

    def test_json_and_sarif_and_github_formats_to_file(self):
        (self.root / "bad.json").write_text("{oops")  # NED003 error
        for fmt in ("json", "sarif", "github"):
            with self.subTest(fmt=fmt):
                rc, stdout, _ = self.run_check(
                    "--format", fmt, "-o", str(self.report))
                self.assertEqual(rc, 1)  # exit code preserved
                self.assertEqual(len(stdout.splitlines()), 1)
                body = self.report.read_text(encoding="utf-8")
                self.assertTrue(body.endswith("\n"))
                if fmt == "json":
                    doc = json.loads(body)
                    self.assertEqual(
                        [f["code"] for f in doc["findings"]], ["NED003"])
                elif fmt == "sarif":
                    doc = json.loads(body)
                    self.assertEqual(doc["version"], "2.1.0")
                    self.assertEqual(
                        doc["runs"][0]["results"][0]["ruleId"], "NED003")
                else:
                    self.assertIn("::error file=bad.json", body)
                    self.assertNotIn("::error", stdout)
        # --fail-on still governs the exit code with --output.
        rc, _, _ = self.run_check("--fail-on", "never",
                                  "--output", str(self.report))
        self.assertEqual(rc, 0)

    def test_clean_folder_exit_0(self):
        (self.root / "a.md").write_text("hi")
        rc, stdout, _ = self.run_check("--output", str(self.report))
        self.assertEqual(rc, 0)
        self.assertIn("result: 0 error(s), 0 warning(s), 0 info",
                      self.report.read_text(encoding="utf-8"))
        self.assertIn("report written to", stdout)

    def test_overwrite_replaces_and_keeps_permissions(self):
        (self.root / "a.md").write_text("hi")
        self.report.write_text("old report\n", encoding="utf-8")
        if os.name == "posix":
            self.report.chmod(0o640)
        rc, _, _ = self.run_check("--output", str(self.report))
        self.assertEqual(rc, 0)
        self.assertNotIn("old report",
                         self.report.read_text(encoding="utf-8"))
        if os.name == "posix":
            self.assertEqual(
                self.report.stat().st_mode & 0o777, 0o640)

    def test_write_failure_exit_2_and_existing_file_preserved(self):
        (self.root / "a.md").write_text("hi")
        # Parent folder does not exist: nothing is created.
        missing = Path(self.tmp.name) / "nope" / "report.txt"
        rc, stdout, stderr = self.run_check("--output", str(missing))
        self.assertEqual(rc, 2)
        self.assertEqual(stdout, "")
        self.assertIn("cannot write report", stderr)
        self.assertFalse(missing.exists())
        # A failure at replace time keeps the old report byte-for-byte
        # and leaves no temp file behind.
        self.report.write_text("previous\n", encoding="utf-8")
        with mock.patch.object(ned.os, "replace",
                               side_effect=OSError("boom")):
            rc, stdout, stderr = self.run_check(
                "--output", str(self.report))
        self.assertEqual(rc, 2)
        self.assertEqual(stdout, "")
        self.assertIn("cannot write report", stderr)
        self.assertEqual(self.report.read_text(encoding="utf-8"),
                         "previous\n")
        leftovers = [p.name for p in Path(self.tmp.name).iterdir()
                     if p.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])

    def test_output_symlink_and_directory_refused(self):
        (self.root / "a.md").write_text("hi")
        target = Path(self.tmp.name) / "target.txt"
        target.write_text("keep\n", encoding="utf-8")
        link = Path(self.tmp.name) / "link.txt"
        try:
            link.symlink_to(target)
        except OSError:
            self.skipTest("symlinks unavailable")
        rc, _, stderr = self.run_check("--output", str(link))
        self.assertEqual(rc, 2)
        self.assertIn("symbolic link", stderr)
        self.assertEqual(target.read_text(encoding="utf-8"), "keep\n")
        rc, _, stderr = self.run_check("--output", str(self.root))
        self.assertEqual(rc, 2)
        self.assertIn("not a regular file", stderr)

    def test_output_inside_checked_folder_is_excluded(self):
        (self.root / "a.md").write_text("hi")
        inside = self.root / "report.txt"
        inside.write_text("", encoding="utf-8")  # would be NED001
        manifest = Path(self.tmp.name) / "manifest.json"
        # Empty report.txt is a warning only, so snapshot succeeds and
        # the manifest lists it.
        self.assertEqual(
            ned.main(["snapshot", str(self.root), "-o", str(manifest)]),
            0)
        rc, stdout, _ = self.run_check("-m", str(manifest),
                                       "--output", str(inside))
        # No NED001 for the old empty report, no NED006/NED007 for the
        # manifest entry it replaces: the report does not check itself.
        self.assertEqual(rc, 0)
        body = inside.read_text(encoding="utf-8")
        self.assertIn("checked 1 file(s)", body)
        self.assertIn("result: 0 error(s), 0 warning(s), 0 info", body)

    def test_output_inside_existing_data_file_refused(self):
        note = self.root / "note.md"
        note.write_text("precious", encoding="utf-8")
        # Without a manifest the data file is not listed anywhere,
        # yet it must not be silently replaced by the report.
        rc, stdout, stderr = self.run_check("--output", str(note))
        self.assertEqual(rc, 2)
        self.assertEqual(stdout, "")
        self.assertIn("would overwrite a file inside", stderr)
        self.assertEqual(note.read_text(encoding="utf-8"), "precious")
        # Same when a manifest lists it, and for binary content.
        manifest = Path(self.tmp.name) / "manifest.json"
        self.assertEqual(
            ned.main(["snapshot", str(self.root), "-o", str(manifest)]),
            0)
        rc, _, stderr = self.run_check("-m", str(manifest),
                                       "--output", str(note))
        self.assertEqual(rc, 2)
        self.assertIn("would overwrite a file inside", stderr)
        self.assertEqual(note.read_text(encoding="utf-8"), "precious")
        blob = self.root / "blob.bin"
        blob.write_bytes(b"\x89PNG\r\n\x1a\n\x00\xff")
        rc, _, _ = self.run_check("--output", str(blob))
        self.assertEqual(rc, 2)
        self.assertEqual(blob.read_bytes(), b"\x89PNG\r\n\x1a\n\x00\xff")

    def test_output_inside_new_and_existing_report_allowed(self):
        (self.root / "a.md").write_text("hi")
        (self.root / "empty.md").write_text("")  # NED001, github line
        inside = self.root / "report.txt"
        # New report file inside the folder: allowed.
        rc, _, _ = self.run_check("--output", str(inside))
        self.assertEqual(rc, 0)
        self.assertIn("checked 2 file(s)",
                      inside.read_text(encoding="utf-8"))
        # Replacing that report (not listed in any manifest) is
        # allowed again, whatever format the previous run used.
        for fmt in ("text", "json", "github", "sarif"):
            with self.subTest(fmt=fmt):
                rc, _, _ = self.run_check("--format", fmt,
                                          "--output", str(inside))
                self.assertEqual(rc, 0)
                rc, _, _ = self.run_check("--output", str(inside))
                self.assertEqual(rc, 0)
                self.assertIn("result: 0 error(s), 1 warning(s)",
                              inside.read_text(encoding="utf-8"))

    def test_output_inside_empty_placeholder_allowed(self):
        (self.root / "a.md").write_text("hi")
        inside = self.root / "report.txt"
        inside.write_text("", encoding="utf-8")
        rc, _, _ = self.run_check("--output", str(inside))
        self.assertEqual(rc, 0)
        self.assertIn("checked 1 file(s)",
                      inside.read_text(encoding="utf-8"))

    def test_tool_files_inside_folder_not_cross_overwritten(self):
        # A manifest, baseline, and JSON report inside the folder
        # all name this tool, so each overwrite guard used to
        # accept the other kinds: --output replaced a manifest or
        # baseline, --write-baseline replaced a JSON report, and
        # snapshot --force replaced a baseline or JSON report (or
        # a data file holding only {"tool": ...}). Cross-kind
        # replacement is refused (exit 2, file untouched); same-
        # kind regeneration keeps working.
        (self.root / "a.md").write_text("hi")
        (self.root / "empty.md").write_text("")  # NED001 warning

        def run(*argv):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(err):
                rc = ned.main(list(argv))
            return rc, out.getvalue(), err.getvalue()

        manifest = self.root / "manifest.json"
        baseline = self.root / "baseline.json"
        report = self.root / "report.json"
        self.assertEqual(run("snapshot", str(self.root),
                             "-o", str(manifest))[0], 0)
        self.assertEqual(self.run_check(
            "--write-baseline", str(baseline))[0], 0)
        self.assertEqual(self.run_check(
            "--format", "json", "--output", str(report))[0], 0)
        cross = [
            ("manifest->report", manifest,
             lambda: self.run_check("--output", str(manifest))),
            ("baseline->report", baseline,
             lambda: self.run_check("--output", str(baseline))),
            ("report->baseline", report,
             lambda: self.run_check(
                 "--write-baseline", str(report))),
            ("manifest->baseline", manifest,
             lambda: self.run_check(
                 "--write-baseline", str(manifest))),
            ("baseline->manifest", baseline,
             lambda: run("snapshot", str(self.root),
                         "-o", str(baseline), "--force")),
            ("report->manifest", report,
             lambda: run("snapshot", str(self.root),
                         "-o", str(report), "--force")),
        ]
        for label, target, attempt in cross:
            with self.subTest(label=label):
                before = target.read_bytes()
                rc, _, stderr = attempt()
                self.assertEqual(rc, 2)
                self.assertIn("would overwrite a file inside", stderr)
                self.assertEqual(target.read_bytes(), before)
        # A data file naming only the tool is not a manifest.
        tool_only = self.root / "tool-only.json"
        tool_only.write_text('{"tool": "notebooklm-export-doctor"}',
                             encoding="utf-8")
        rc, _, stderr = run("snapshot", str(self.root),
                            "-o", str(tool_only), "--force")
        self.assertEqual(rc, 2)
        self.assertIn("would overwrite a file inside", stderr)
        self.assertEqual(
            tool_only.read_text(encoding="utf-8"),
            '{"tool": "notebooklm-export-doctor"}')
        # Same-kind regeneration still works for all three.
        self.assertEqual(run("snapshot", str(self.root),
                             "-o", str(manifest), "--force")[0], 0)
        self.assertEqual(self.run_check(
            "--write-baseline", str(baseline))[0], 0)
        self.assertEqual(self.run_check(
            "--format", "json", "--output", str(report))[0], 0)
        self.assertEqual(self.run_check(
            "--output", str(report))[0], 0)

    def test_output_same_as_manifest_refused(self):
        (self.root / "a.md").write_text("hi")
        manifest = Path(self.tmp.name) / "manifest.json"
        self.assertEqual(
            ned.main(["snapshot", str(self.root), "-o", str(manifest)]),
            0)
        before = manifest.read_bytes()
        rc, _, stderr = self.run_check("-m", str(manifest),
                                       "--output", str(manifest))
        self.assertEqual(rc, 2)
        self.assertIn("same file as the manifest", stderr)
        self.assertEqual(manifest.read_bytes(), before)



class BaselineTest(unittest.TestCase):
    """check --baseline/--write-baseline: known-findings suppression."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "exp"
        self.root.mkdir()
        self.baseline = Path(self.tmp.name) / "baseline.json"

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, data="hi"):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(data, encoding="utf-8")
        return p

    def run_check(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            rc = ned.main(["check", str(self.root), *extra])
        return rc, out.getvalue(), err.getvalue()

    def write_baseline_file(self, entries, path=None):
        path = path or self.baseline
        path.write_text(json.dumps({
            "tool": "notebooklm-export-doctor",
            "version": ned.__version__,
            "findings": [{"code": c, "path": p} for c, p in entries],
        }), encoding="utf-8")
        return path

    def test_write_baseline_then_suppress_all_formats(self):
        self.write("bad.json", "{oops")       # NED003 error
        self.write("empty.md", "")            # NED001 warning
        # Recording a baseline does not suppress this run.
        rc, out, err = self.run_check(
            "--write-baseline", str(self.baseline))
        self.assertEqual(rc, 1)
        self.assertIn("wrote baseline", err)
        self.assertIn("2 finding(s)", err)
        data = json.loads(self.baseline.read_text(encoding="utf-8"))
        self.assertEqual(data["tool"], "notebooklm-export-doctor")
        self.assertEqual(data["version"], ned.__version__)
        self.assertEqual(data["findings"], [
            {"code": "NED001", "path": "empty.md"},
            {"code": "NED003", "path": "bad.json"},
        ])

        rc, out, _ = self.run_check("--baseline", str(self.baseline))
        self.assertEqual(rc, 0)
        self.assertNotIn("NED003", out)
        self.assertIn("result: 0 error(s), 0 warning(s), 0 info, "
                      "2 suppressed (baseline)", out)

        rc, out, _ = self.run_check("--baseline", str(self.baseline),
                                    "--format", "json")
        self.assertEqual(rc, 0)
        doc = json.loads(out)
        self.assertEqual(doc["findings"], [])
        self.assertEqual(doc["suppressed"], 2)
        self.assertEqual(
            {(f["code"], f["path"]) for f in doc["suppressed_findings"]},
            {("NED001", "empty.md"), ("NED003", "bad.json")})

        rc, out, _ = self.run_check("--baseline", str(self.baseline),
                                    "--format", "github")
        self.assertEqual(rc, 0)
        self.assertNotIn("::error", out)
        self.assertIn("2 suppressed (baseline)", out)

        rc, out, _ = self.run_check("--baseline", str(self.baseline),
                                    "--format", "sarif")
        self.assertEqual(rc, 0)
        run = json.loads(out)["runs"][0]
        self.assertEqual(run["properties"]["suppressed"], 2)
        self.assertEqual(run["properties"]["summary"]["suppressed"], 2)
        self.assertEqual(len(run["results"]), 2)
        for result in run["results"]:
            self.assertEqual(result["suppressions"][0]["kind"],
                             "external")
            self.assertEqual(result["suppressions"][0]["status"],
                             "accepted")

    def test_one_entry_suppresses_one_finding(self):
        findings = [
            ned.Finding("NED014", "error", "a.md", "duplicate"),
            ned.Finding("NED014", "error", "a.md", "duplicate"),
            ned.Finding("NED001", "warning", "b.md", "empty"),
        ]
        kept, suppressed = ned.apply_baseline(
            findings, [("NED014", "a.md")])
        self.assertEqual([f.code for f in kept], ["NED014", "NED001"])
        self.assertEqual(len(suppressed), 1)
        # Path matching is NFC-normalized, like manifest paths.
        import unicodedata
        nfd = unicodedata.normalize("NFD", "한글.md")
        kept, suppressed = ned.apply_baseline(
            [ned.Finding("NED001", "warning", "한글.md", "empty")],
            [("NED001", nfd)])
        self.assertEqual(kept, [])
        self.assertEqual(len(suppressed), 1)

    def test_mismatch_and_stale_entries_reported_once_as_info(self):
        self.write("bad.json", "{oops")
        self.write_baseline_file([
            ("NED003", "other.json"),   # right code, wrong path
            ("NED001", "gone.md"),      # no such finding
        ])
        rc, out, _ = self.run_check("--baseline", str(self.baseline),
                                    "--format", "json")
        self.assertEqual(rc, 1)  # the real error still fails
        doc = json.loads(out)
        self.assertEqual(doc["suppressed"], 0)
        stale = [f for f in doc["findings"] if f["code"] == "NED016"]
        self.assertEqual(len(stale), 1)
        self.assertEqual(stale[0]["severity"], "info")
        self.assertIn("2 baseline entries", stale[0]["message"])

        # Stale entries alone never fail, even --fail-on warning,
        # and GitHub format shows them as a notice.
        (self.root / "bad.json").write_text('{"ok": true}')
        rc, out, _ = self.run_check("--baseline", str(self.baseline),
                                    "--format", "github",
                                    "--fail-on", "warning")
        self.assertEqual(rc, 0)
        self.assertIn("::notice file=.,title=NED016::", out)
        self.assertIn("0 suppressed (baseline)", out)

    def test_invalid_baseline_is_usage_error(self):
        self.write("a.md")
        cases = {
            "missing.json": None,
            "broken.json": "{not json",
            "list.json": "[]",
            "no-findings.json": "{}",
            "findings-not-list.json": '{"findings": {}}',
            "entry-missing-path.json":
                '{"findings": [{"code": "NED001"}]}',
            "entry-bad-code.json":
                '{"findings": [{"code": 1, "path": "x"}]}',
            "entry-empty-path.json":
                '{"findings": [{"code": "NED001", "path": ""}]}',
            "wrong-tool.json": '{"tool": "other", "findings": []}',
            "duplicate-key.json":
                '{"findings": [], "findings": []}',
            "nan.json": '{"findings": NaN}',
            "deep.json":
                '{"findings": ' + "[" * 10000 + "]" * 10000 + "}",
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                path = Path(self.tmp.name) / name
                if text is not None:
                    path.write_text(text, encoding="utf-8")
                rc, out, err = self.run_check("--baseline", str(path))
                self.assertEqual(rc, 2)
                self.assertEqual(out, "")
                self.assertIn("baseline", err)
                self.assertNotIn("Traceback", err)
        # A directory or symlink is not a baseline either.
        rc, _, err = self.run_check("--baseline", str(self.root))
        self.assertEqual(rc, 2)
        self.assertIn("baseline", err)

    def test_baseline_entry_code_must_be_a_check_code(self):
        self.write("a.md")
        for code in ("NED000", "NED019", "NED999", "ned001",
                     "NED001 ", " NED001", "NED01", "NED0001"):
            with self.subTest(code=code):
                self.write_baseline_file([(code, "a.md")])
                rc, out, err = self.run_check(
                    "--baseline", str(self.baseline))
                self.assertEqual(rc, 2)
                self.assertEqual(out, "")
                self.assertIn("NED001-NED018", err)
                self.assertNotIn("Traceback", err)
        # The boundary codes are valid baseline entries; with no
        # matching finding they are stale NED016 info, not errors.
        for code in ("NED001", "NED018"):
            with self.subTest(code=code):
                self.write_baseline_file([(code, "gone.md")])
                rc, out, err = self.run_check(
                    "--baseline", str(self.baseline))
                self.assertEqual(rc, 0)
                self.assertIn("NED016", out)
                self.assertEqual(err, "")

    def test_write_baseline_bad_target_and_overwrite(self):
        self.write("empty.md", "")
        rc, _, err = self.run_check(
            "--write-baseline", str(self.root))
        self.assertEqual(rc, 2)
        self.assertIn("baseline", err)
        rc, _, err = self.run_check(
            "--write-baseline",
            str(Path(self.tmp.name) / "nope" / "base.json"))
        self.assertEqual(rc, 2)
        self.assertIn("baseline", err)
        link = Path(self.tmp.name) / "link.json"
        missing = Path(self.tmp.name) / "missing-target.json"
        try:
            link.symlink_to(missing)
        except OSError:
            self.skipTest("symlinks unavailable")
        rc, _, err = self.run_check("--write-baseline", str(link))
        self.assertEqual(rc, 2)
        self.assertIn("baseline", err)
        self.assertFalse(missing.exists())
        # Overwriting an existing baseline is announced, and the
        # file keeps its permissions.
        self.baseline.write_text("{}", encoding="utf-8")
        if os.name == "posix":
            self.baseline.chmod(0o640)
        rc, _, err = self.run_check(
            "--write-baseline", str(self.baseline))
        self.assertEqual(rc, 0)  # warning only
        self.assertIn("overwrote existing baseline", err)
        if os.name == "posix":
            self.assertEqual(
                self.baseline.stat().st_mode & 0o777, 0o640)

    def test_baseline_inside_folder_excluded_and_guarded(self):
        self.write("bad.json", "{oops")
        inside = self.root / "baseline.json"
        rc, _, _ = self.run_check("--write-baseline", str(inside))
        self.assertEqual(rc, 1)
        # The baseline does not check itself on the next run.
        rc, out, _ = self.run_check("--baseline", str(inside))
        self.assertEqual(rc, 0)
        self.assertIn("checked 1 file(s)", out)
        self.assertIn("1 suppressed (baseline)", out)
        # An existing data file inside the folder is not replaced.
        note = self.write("note.md", "precious")
        rc, _, err = self.run_check("--write-baseline", str(note))
        self.assertEqual(rc, 2)
        self.assertIn("would overwrite a file inside", err)
        self.assertEqual(note.read_text(encoding="utf-8"), "precious")
        # The report must not be the baseline file either.
        rc, _, err = self.run_check("--baseline", str(inside),
                                    "--output", str(inside))
        self.assertEqual(rc, 2)
        self.assertIn("same file as the baseline", err)

    def test_regenerate_in_place_drops_stale_entries(self):
        self.write("bad.json", "{oops")
        self.write_baseline_file([
            ("NED003", "bad.json"),
            ("NED001", "gone.md"),
        ])
        rc, out, err = self.run_check(
            "--baseline", str(self.baseline),
            "--write-baseline", str(self.baseline))
        self.assertEqual(rc, 0)
        self.assertIn("overwrote existing baseline", err)
        self.assertIn("NED016", out)  # stale notice this run...
        data = json.loads(self.baseline.read_text(encoding="utf-8"))
        # ...but it is not recorded into the regenerated baseline.
        self.assertEqual(data["findings"],
                         [{"code": "NED003", "path": "bad.json"}])
        rc, out, _ = self.run_check("--baseline", str(self.baseline))
        self.assertEqual(rc, 0)
        self.assertNotIn("NED016", out)

    def test_new_finding_still_fails_and_warning_suppressed(self):
        self.write("empty.md", "")
        rc, _, _ = self.run_check(
            "--write-baseline", str(self.baseline))
        self.assertEqual(rc, 0)
        rc, _, _ = self.run_check("--baseline", str(self.baseline),
                                  "--fail-on", "warning")
        self.assertEqual(rc, 0)
        self.write("bad.json", "{oops")
        rc, out, _ = self.run_check("--baseline", str(self.baseline))
        self.assertEqual(rc, 1)
        self.assertIn("NED003", out)
        self.assertIn("1 suppressed (baseline)", out)

    def test_baseline_covers_manifest_findings(self):
        self.write("a.md", "alpha")
        self.write("b.md", "beta")
        manifest = Path(self.tmp.name) / "manifest.json"
        self.assertEqual(
            ned.main(["snapshot", str(self.root), "-o", str(manifest)]),
            0)
        (self.root / "a.md").unlink()  # NED006
        rc, _, _ = self.run_check("-m", str(manifest),
                                  "--write-baseline",
                                  str(self.baseline))
        self.assertEqual(rc, 1)
        rc, out, _ = self.run_check("-m", str(manifest),
                                    "--baseline", str(self.baseline))
        self.assertEqual(rc, 0)
        self.assertIn("1 suppressed (baseline)", out)
        # The manifest itself cannot be the baseline target.
        before = manifest.read_bytes()
        rc, _, err = self.run_check("-m", str(manifest),
                                    "--write-baseline", str(manifest))
        self.assertEqual(rc, 2)
        self.assertIn("same file as the baseline", err)
        self.assertEqual(manifest.read_bytes(), before)

    def test_baseline_count_in_output_file_summary(self):
        self.write("bad.json", "{oops")
        self.run_check("--write-baseline", str(self.baseline))
        report = Path(self.tmp.name) / "report.txt"
        rc, stdout, _ = self.run_check("--baseline", str(self.baseline),
                                       "--output", str(report))
        self.assertEqual(rc, 0)
        self.assertEqual(len(stdout.splitlines()), 1)
        self.assertIn("1 suppressed (baseline)", stdout)
        self.assertIn("1 suppressed (baseline)",
                      report.read_text(encoding="utf-8"))

    def test_baseline_cap_is_64_mib(self):
        # Same rationale as the manifest cap: a baseline is parsed
        # whole, peaking at ~5.5x RSS, so 256 MiB could exhaust
        # small machines.
        self.assertEqual(ned.MAX_BASELINE_BYTES, 64 * 1024 * 1024)
        self.assertEqual(ned.MAX_BASELINE_BYTES, ned.MAX_MANIFEST_BYTES)
        self.assertEqual(ned.MAX_BASELINE_BYTES, ned.MAX_JSON_BYTES)

    def test_baseline_over_cap_exit_2(self):
        self.write("bad.json", "{oops")
        self.write_baseline_file([("NED003", "bad.json")])
        with mock.patch.object(ned, "MAX_BASELINE_BYTES", 64):
            rc, _, err = self.run_check(
                "--baseline", str(self.baseline))
        self.assertEqual(rc, 2)
        self.assertIn("cannot read baseline", err)

    def test_write_baseline_warns_when_over_read_cap(self):
        self.write("bad.json", "{oops")
        with mock.patch.object(ned, "MAX_BASELINE_BYTES", 10):
            rc, _, err = self.run_check(
                "--write-baseline", str(self.baseline))
        self.assertEqual(rc, 1)  # recording run still fails
        self.assertTrue(self.baseline.exists())
        self.assertIn("over the 10-byte read cap", err)
        # ...and --baseline then refuses that baseline.
        with mock.patch.object(ned, "MAX_BASELINE_BYTES", 10):
            rc, _, _ = self.run_check(
                "--baseline", str(self.baseline))
        self.assertEqual(rc, 2)


class ThinCodeRegressionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, data):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data, encoding="utf-8")
        return path

    def test_duplicate_group_of_three_reports_n_minus_one(self):
        for name in ("f0.md", "f1.md", "f2.md"):
            self.write(name, "same content\n")

        result = ned.scan(self.root)
        duplicates = [f for f in result.findings if f.code == "NED002"]

        self.assertEqual(len(result.findings), 2)
        self.assertEqual(len(duplicates), 2)  # N - 1 for N = 3
        self.assertEqual({f.path for f in duplicates}, {"f1.md", "f2.md"})
        self.assertTrue(all(f.severity == "warning" for f in duplicates))
        self.assertTrue(all("duplicate content of f0.md" in f.message
                            for f in duplicates))

    def test_case_only_filename_collision_is_one_error(self):
        self.write("Note.md", "one\n")
        self.write("note.md", "two\n")
        if {p.name for p in self.root.iterdir()} != {"Note.md", "note.md"}:
            self.skipTest("filesystem does not preserve case-only names")

        result = ned.scan(self.root)
        collisions = [f for f in result.findings if f.code == "NED005"]

        self.assertEqual(len(result.files), 2)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(len(collisions), 1)
        self.assertEqual(collisions[0].severity, "error")
        self.assertIn(collisions[0].path, {"Note.md", "note.md"})
        self.assertIn("filename collides with", collisions[0].message)

    def test_long_path_boundary_240_ok_241_warns(self):
        path_240 = "a" * 237 + ".md"
        path_241 = "b" * 238 + ".md"
        self.assertEqual(len(path_240), 240)
        self.assertEqual(len(path_241), 241)
        self.write(path_240, "at the limit\n")
        self.write(path_241, "over the limit\n")

        result = ned.scan(self.root)
        long_paths = [f for f in result.findings if f.code == "NED012"]

        self.assertEqual(len(result.findings), 1)
        self.assertEqual(len(long_paths), 1)
        self.assertEqual(long_paths[0].severity, "warning")
        self.assertEqual(long_paths[0].path, path_241)
        self.assertIn("relative path is 241 characters",
                      long_paths[0].message)

    @unittest.skipIf(sys.platform == "win32",
                     "path length limits prevent this depth")
    def test_deeply_nested_tree_scans_quickly(self):
        # Regression: recomputing each entry's relative path with
        # Path.relative_to (and re-testing every parent folder
        # against --exclude patterns) made scanning cubic in the
        # depth -- one file 600 folders down took about 18
        # seconds, 800 about 30, and 1,200 did not finish in 20.
        import time
        cur = self.root
        for _ in range(600):
            cur = cur / "d"
            cur.mkdir()
        (cur / "a.md").write_text("hello\n", encoding="utf-8")
        start = time.perf_counter()
        result = ned.scan(self.root)
        excluded = ned.scan(self.root,
                            exclude_patterns=["*.tmp", "cache"])
        elapsed = time.perf_counter() - start
        self.assertEqual(len(result.files), 1)
        self.assertEqual([f.code for f in result.findings],
                         ["NED012"])
        self.assertEqual(len(excluded.files), 1)
        self.assertLess(elapsed, 5)

    def test_percent_escaping_does_not_inflate_long_path(self):
        # Finding/manifest paths escape "%" as "%25", but NED012
        # measures the actual relative path: 80 "%" + ".md" is
        # 83 characters on disk, not the escaped 243.
        self.write("%" * 80 + ".md", "percent\n")
        # A genuinely over-limit percent path still warns, with
        # the actual (241), not escaped (441), length.
        over = "%" * 100 + "a" * 138 + ".md"
        self.assertEqual(len(over), 241)
        self.write(over, "over the limit\n")

        result = ned.scan(self.root)
        long_paths = [f for f in result.findings if f.code == "NED012"]

        self.assertEqual(len(long_paths), 1)
        self.assertEqual(long_paths[0].path,
                         over.replace("%", "%25"))
        self.assertIn("relative path is 241 characters",
                      long_paths[0].message)

    def test_collision_includes_symlinks_and_special_files(self):
        # NED005 used to register only regular files and plain
        # folders, so a symlink or FIFO colliding (case / NFC)
        # with a file, folder, symlink, or FIFO passed with only
        # the NED009 not-checked warning.
        def file_symlink(root):
            (root / "Note.md").write_text("one\n")
            (root / "note.md").symlink_to(root / "Note.md")

        def file_fifo(root):
            (root / "Note.md").write_text("one\n")
            os.mkfifo(root / "note.md")

        def folder_symlink(root):
            (root / "Docs").mkdir()
            (root / "docs").symlink_to(root / "Docs",
                                       target_is_directory=True)

        def symlink_symlink(root):
            (root / "target.md").write_text("x\n")
            (root / "Note.md").symlink_to(root / "target.md")
            (root / "note.md").symlink_to(root / "target.md")

        def symlink_fifo(root):
            (root / "Note.md").symlink_to(root / "missing.md")
            os.mkfifo(root / "note.md")

        def nfc_file_nfd_symlink(root):
            nfc = unicodedata.normalize("NFC", "café.md")
            nfd = unicodedata.normalize("NFD", "café.md")
            (root / nfc).write_text("one\n")
            (root / nfd).symlink_to(root / nfc)

        cases = [
            ("file-symlink", file_symlink),
            ("file-FIFO", file_fifo),
            ("folder-symlink", folder_symlink),
            ("symlink-symlink", symlink_symlink),
            ("symlink-FIFO", symlink_fifo),
            ("NFC-file-NFD-symlink", nfc_file_nfd_symlink),
        ]
        for name, setup in cases:
            with self.subTest(case=name):
                if "FIFO" in name and not hasattr(os, "mkfifo"):
                    continue
                root = self.root / name
                root.mkdir()
                try:
                    setup(root)
                except OSError:
                    continue  # symlinks unavailable on this system
                if len(list(root.iterdir())) < 2:
                    continue  # names not preserved on this filesystem
                result = ned.scan(root)
                collisions = [f for f in result.findings
                              if f.code == "NED005"]
                self.assertEqual(len(collisions), 1)
                self.assertEqual(collisions[0].severity, "error")


class ObservationHardeningTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            rc = ned.main(list(args))
        return rc, out.getvalue(), err.getvalue()

    def test_baseline_version_mismatch_or_missing_exit_2(self):
        (self.root / "a.md").write_text("")
        baseline = self.root / "baseline.json"
        rc, _, _ = self.run_main(
            "check", str(self.root), "--write-baseline", str(baseline))
        self.assertEqual(rc, 0)
        base = json.loads(baseline.read_text(encoding="utf-8"))
        for mutate in (lambda d: d.update(version="9.9.9"),
                       lambda d: d.pop("version")):
            payload = json.loads(json.dumps(base))
            mutate(payload)
            baseline.write_text(json.dumps(payload), encoding="utf-8")
            rc, _, err = self.run_main(
                "check", str(self.root), "--baseline", str(baseline))
            self.assertEqual(rc, 2)
            self.assertIn("does not match this tool", err)
        baseline.write_text(json.dumps(base), encoding="utf-8")
        rc, out, _ = self.run_main(
            "check", str(self.root), "--baseline", str(baseline))
        self.assertEqual(rc, 0)
        self.assertIn("1 suppressed (baseline)", out)

    def test_github_control_characters_percent_encoded(self):
        finding = ned.Finding("NED001", "warning", "a\x01b\x7fc.md",
                              "bad\x02name")
        gh = ned.render_github([finding])
        self.assertIn("file=a%01b%7Fc.md,title=NED001::bad%02name", gh)
        self.assertNotIn("\x01", gh)
        self.assertNotIn("\x7f", gh)

    @unittest.skipIf(os.name == "nt", "Windows cannot create these names")
    def test_windows_reserved_and_trailing_names_warn_ned017(self):
        for name in ("CON.md", "aux.txt", "com1", "LPT9.md",
                     "note .md", "trailing.", "space "):
            (self.root / name).write_text(f"content of {name}\n")
        (self.root / "normal.md").write_text("normal\n")
        (self.root / "console.md").write_text("console\n")
        result = ned.scan(self.root)
        warned = {f.path for f in result.findings
                  if f.code == "NED017"}
        self.assertEqual(warned, {"CON.md", "aux.txt", "com1",
                                  "LPT9.md", "note .md",
                                  "trailing.", "space "})
        self.assertTrue(all(
            f.severity == "warning" for f in result.findings
            if f.code == "NED017"))
        rules = {r[0]: r[1] for r in ned.SARIF_RULES}
        self.assertEqual(rules["NED017"], "warning")

    def test_epub_mimetype_must_be_first_member(self):
        with zipfile.ZipFile(self.root / "late.epub", "w") as zf:
            zf.writestr("META-INF/container.xml", "<x/>")
            zf.writestr("mimetype", "application/epub+zip",
                        compress_type=zipfile.ZIP_STORED)
        with zipfile.ZipFile(self.root / "good.epub", "w") as zf:
            zf.writestr("mimetype", "application/epub+zip",
                        compress_type=zipfile.ZIP_STORED)
            zf.writestr("META-INF/container.xml", "<x/>")
        result = ned.scan(self.root)
        pairs = {(f.code, f.path) for f in result.findings}
        self.assertIn(("NED004", "late.epub"), pairs)
        self.assertNotIn(("NED004", "good.epub"), pairs)
        message = [f.message for f in result.findings
                   if f.path == "late.epub"][0]
        self.assertIn("not the first member", message)

    def test_manifest_and_baseline_path_spelling_normalized(self):
        (self.root / "sub").mkdir()
        (self.root / "sub" / "b.md").write_text("hello\n")
        (self.root / "empty.md").write_text("")
        manifest = self.root / "manifest.json"
        rc, _, _ = self.run_main(
            "snapshot", str(self.root), "-o", str(manifest))
        self.assertEqual(rc, 0)
        data = json.loads(manifest.read_text(encoding="utf-8"))
        for entry in data["files"]:
            if entry["path"] == "sub/b.md":
                entry["path"] = "./sub//./b.md"
        manifest.write_text(json.dumps(data), encoding="utf-8")
        rc, out, _ = self.run_main(
            "check", str(self.root), "-m", str(manifest))
        self.assertEqual(rc, 0)
        self.assertNotIn("NED006", out)
        self.assertNotIn("NED008", out)
        baseline = self.root / "baseline.json"
        baseline.write_text(json.dumps({
            "tool": "notebooklm-export-doctor",
            "version": ned.__version__,
            "findings": [{"code": "NED001", "path": "./empty.md"}],
        }), encoding="utf-8")
        rc, out, _ = self.run_main(
            "check", str(self.root), "--baseline", str(baseline))
        self.assertEqual(rc, 0)
        self.assertIn("1 suppressed (baseline)", out)
        self.assertNotIn("NED016", out)

    def test_epub_duplicate_mimetype_member_is_ned004(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with zipfile.ZipFile(self.root / "dup.epub", "w") as zf:
                zf.writestr("mimetype", "application/epub+zip",
                            compress_type=zipfile.ZIP_STORED)
                zf.writestr("mimetype", "application/epub+zip",
                            compress_type=zipfile.ZIP_STORED)
                zf.writestr("META-INF/container.xml", "<x/>")
        result = ned.scan(self.root)
        dup = [f for f in result.findings if f.path == "dup.epub"]
        self.assertEqual([f.code for f in dup], ["NED004"])
        self.assertIn("duplicate mimetype", dup[0].message)

    def test_manifest_generated_at_must_be_string(self):
        (self.root / "a.md").write_text("hello\n")
        manifest = self.root / "manifest.json"
        rc, _, _ = self.run_main(
            "snapshot", str(self.root), "-o", str(manifest))
        self.assertEqual(rc, 0)
        data = json.loads(manifest.read_text(encoding="utf-8"))
        data["generated_at"] = 12345
        manifest.write_text(json.dumps(data), encoding="utf-8")
        rc, _, err = self.run_main(
            "check", str(self.root), "-m", str(manifest))
        self.assertEqual(rc, 2)
        self.assertIn("manifest schema is invalid", err)
        data["generated_at"] = "2026-12-20T00:00:00+09:00"
        manifest.write_text(json.dumps(data), encoding="utf-8")
        rc, _, _ = self.run_main(
            "check", str(self.root), "-m", str(manifest))
        self.assertEqual(rc, 0)

    def test_baseline_without_tool_is_refused(self):
        (self.root / "empty.md").write_text("")
        baseline = self.root / "baseline.json"
        rc, _, _ = self.run_main(
            "check", str(self.root), "--write-baseline", str(baseline))
        self.assertEqual(rc, 0)
        data = json.loads(baseline.read_text(encoding="utf-8"))
        del data["tool"]
        baseline.write_text(json.dumps(data), encoding="utf-8")
        rc, _, err = self.run_main(
            "check", str(self.root), "--baseline", str(baseline))
        self.assertEqual(rc, 2)
        self.assertIn("was written by None", err)
        data["tool"] = "notebooklm-export-doctor"
        baseline.write_text(json.dumps(data), encoding="utf-8")
        rc, out, _ = self.run_main(
            "check", str(self.root), "--baseline", str(baseline))
        self.assertEqual(rc, 0)
        self.assertIn("1 suppressed (baseline)", out)

    def test_json_report_or_manifest_is_not_a_baseline(self):
        # A JSON report names this tool and its findings entries
        # otherwise load as baseline entries, so passing one to
        # --baseline used to suppress the findings it lists.
        (self.root / "empty.md").write_text("")
        report = self.root / "report.json"
        rc, _, _ = self.run_main(
            "check", str(self.root), "--format", "json",
            "--output", str(report))
        self.assertEqual(rc, 0)
        rc, out, err = self.run_main(
            "check", str(self.root), "--baseline", str(report))
        self.assertEqual(rc, 2)
        self.assertIn("is not a baseline", err)
        self.assertNotIn("suppressed", out)
        manifest = self.root / "manifest.json"
        rc, _, _ = self.run_main(
            "snapshot", str(self.root), "-o", str(manifest))
        self.assertEqual(rc, 0)
        rc, _, err = self.run_main(
            "check", str(self.root), "--baseline", str(manifest))
        self.assertEqual(rc, 2)
        self.assertIn("is not a baseline", err)
        # Either marker key alone refuses, and a genuine baseline
        # (neither key) still suppresses.
        baseline = self.root / "baseline.json"
        payload = {
            "tool": "notebooklm-export-doctor",
            "version": ned.__version__,
            "findings": [{"code": "NED001", "path": "empty.md"}],
        }
        for key in ("root", "files"):
            marked = dict(payload, **{key: "x"})
            baseline.write_text(json.dumps(marked),
                                encoding="utf-8")
            rc, _, err = self.run_main(
                "check", str(self.root), "--baseline",
                str(baseline))
            self.assertEqual(rc, 2)
            self.assertIn("is not a baseline", err)
        baseline.write_text(json.dumps(payload), encoding="utf-8")
        rc, out, _ = self.run_main(
            "check", str(self.root), "--baseline", str(baseline))
        self.assertEqual(rc, 0)
        self.assertIn("1 suppressed (baseline)", out)

    def test_manifest_generated_at_must_not_be_blank(self):
        (self.root / "a.md").write_text("hello\n")
        manifest = self.root / "manifest.json"
        rc, _, _ = self.run_main(
            "snapshot", str(self.root), "-o", str(manifest))
        self.assertEqual(rc, 0)
        data = json.loads(manifest.read_text(encoding="utf-8"))
        data["generated_at"] = "   "
        manifest.write_text(json.dumps(data), encoding="utf-8")
        rc, _, err = self.run_main(
            "check", str(self.root), "-m", str(manifest))
        self.assertEqual(rc, 2)
        self.assertIn("manifest schema is invalid", err)

    def test_manifest_entry_path_dot_is_schema_error(self):
        (self.root / "a.md").write_text("hello\n")
        manifest = self.root / "manifest.json"
        rc, _, _ = self.run_main(
            "snapshot", str(self.root), "-o", str(manifest))
        self.assertEqual(rc, 0)
        data = json.loads(manifest.read_text(encoding="utf-8"))
        for section in ("files", "links"):
            entry = dict(data["files"][0]) if section == "files" \
                else {"path": ".", "kind": "special", "target": None}
            entry["path"] = "."
            bad = dict(data)
            bad[section] = [entry]
            if section == "links":
                bad["link_count"] = 1
            manifest.write_text(json.dumps(bad), encoding="utf-8")
            rc, _, err = self.run_main(
                "check", str(self.root), "-m", str(manifest))
            self.assertEqual(rc, 2, section)
            self.assertIn("manifest schema is invalid", err)
        manifest.write_text(json.dumps(data), encoding="utf-8")
        rc, _, _ = self.run_main(
            "check", str(self.root), "-m", str(manifest))
        self.assertEqual(rc, 0)

    def test_zip_special_member_warns_ned018(self):
        modes = [("fifo", 0o010644, "FIFO"),
                 ("char", 0o020644, "character device"),
                 ("block", 0o060644, "block device"),
                 ("sock", 0o140755, "socket")]
        with zipfile.ZipFile(self.root / "special.zip", "w") as zf:
            for name, mode, _label in modes:
                info = zipfile.ZipInfo(name)
                info.create_system = 3  # Unix mode in external_attr
                info.external_attr = mode << 16
                zf.writestr(info, "x")
            folder = zipfile.ZipInfo("folder/")
            folder.create_system = 3
            folder.external_attr = 0o040755 << 16
            zf.writestr(folder, "")
            regular = zipfile.ZipInfo("regular.txt")
            regular.create_system = 3
            regular.external_attr = 0o100644 << 16
            zf.writestr(regular, "ok")
            # Same bits from a non-Unix creator are not a mode.
            dos = zipfile.ZipInfo("dos.txt")
            dos.create_system = 0
            dos.external_attr = 0o010644 << 16
            zf.writestr(dos, "ok")
        result = ned.scan(self.root)
        special = [f for f in result.findings if f.code == "NED018"]
        self.assertEqual(len(special), 4)
        self.assertTrue(all(f.path == "special.zip" for f in special))
        self.assertTrue(all(f.severity == "warning" for f in special))
        messages = " ".join(f.message for f in special)
        for _name, _mode, label in modes:
            self.assertIn(label, messages)
        rc, _, _ = self.run_main("check", str(self.root))
        self.assertEqual(rc, 0)  # warning only, default --fail-on error
        rc, _, _ = self.run_main(
            "check", str(self.root), "--fail-on", "warning")
        self.assertEqual(rc, 1)

    def test_snapshot_fail_on_never_records_error_folder(self):
        (self.root / "a.json").write_text("{bad")
        manifest = Path(self.tmp.name) / "m.json"
        # Default and --fail-on warning still refuse an error folder.
        for extra in ((), ("--fail-on", "warning")):
            rc, _, err = self.run_main(
                "snapshot", str(self.root), "-o", str(manifest), *extra)
            self.assertEqual(rc, 1)
            self.assertIn("snapshot refused", err)
            self.assertFalse(manifest.exists())
        rc, out, _ = self.run_main(
            "snapshot", str(self.root), "-o", str(manifest),
            "--fail-on", "never")
        self.assertEqual(rc, 0)
        self.assertTrue(manifest.exists())
        self.assertIn("NED003", out)
        data = json.loads(manifest.read_text(encoding="utf-8"))
        self.assertEqual([e["path"] for e in data["files"]], ["a.json"])

    @unittest.skipIf(os.name == "nt", "Windows cannot create these names")
    def test_windows_forbidden_chars_and_superscript_reserved_ned017(self):
        names = ("a:b.md", "a*b.md", "a?b.md", "a<b>.md", "a|b.md",
                 'a"b.md', "a\\b.md", "note.md:stream",
                 "LPT¹.txt", "COM¹.txt", "com²", "lpt³.md")
        for name in names:
            (self.root / name).write_text(f"content of {name}\n")
        (self.root / "normal.md").write_text("normal\n")
        (self.root / "com10.md").write_text("com10\n")
        result = ned.scan(self.root)
        warned = {f.path for f in result.findings
                  if f.code == "NED017"}
        self.assertEqual(warned, set(names))
        ads = [f.message for f in result.findings
               if f.path == "note.md:stream"][0]
        self.assertIn("alternate data stream", ads)

    @unittest.skipIf(os.name == "nt", "Windows cannot create these names")
    def test_control_char_filename_warns_ned017(self):
        # Windows forbids 0x01-0x1F in names, like the punctuation
        # above; DEL (0x7F) is outside that range and stays clean.
        names = ("a\x01b.md", "a\x1bb.md", "a\x1fb.md")
        for name in names:
            (self.root / name).write_text(f"content of {name!r}\n")
        (self.root / "a\x7fb.md").write_text("del\n")
        (self.root / "normal.md").write_text("normal\n")
        result = ned.scan(self.root)
        warned = {f.path for f in result.findings
                  if f.code == "NED017"}
        self.assertEqual(warned, set(names))
        message = [f.message for f in result.findings
                   if f.path == "a\x01b.md"][0]
        self.assertIn(r"'\x01'", message)
        self.assertNotIn("\x01", message)

    def test_duplicate_required_member_and_epub_mimetype_exact(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with zipfile.ZipFile(self.root / "dup.docx", "w") as zf:
                zf.writestr("[Content_Types].xml", "<x/>")
                zf.writestr("word/document.xml", "<x/>")
                zf.writestr("word/document.xml", "<y/>")
            with zipfile.ZipFile(self.root / "dup.xlsx", "w") as zf:
                zf.writestr("[Content_Types].xml", "<x/>")
                zf.writestr("[Content_Types].xml", "<y/>")
                zf.writestr("xl/workbook.xml", "<x/>")
        with zipfile.ZipFile(self.root / "newline.epub", "w") as zf:
            zf.writestr("mimetype", "application/epub+zip\n",
                        compress_type=zipfile.ZIP_STORED)
            zf.writestr("META-INF/container.xml", "<x/>")
        with zipfile.ZipFile(self.root / "exact.epub", "w") as zf:
            zf.writestr("mimetype", "application/epub+zip",
                        compress_type=zipfile.ZIP_STORED)
            zf.writestr("META-INF/container.xml", "<x/>")
        result = ned.scan(self.root)
        pairs = {(f.code, f.path) for f in result.findings}
        self.assertIn(("NED004", "dup.docx"), pairs)
        self.assertIn(("NED004", "dup.xlsx"), pairs)
        self.assertIn(("NED004", "newline.epub"), pairs)
        self.assertNotIn(("NED004", "exact.epub"), pairs)
        dup = [f.message for f in result.findings
               if f.path == "dup.docx"][0]
        self.assertIn("duplicate required member", dup)
        self.assertIn("word/document.xml", dup)

    def test_zip_member_path_escape_warns_ned018(self):
        with zipfile.ZipFile(self.root / "evil.zip", "w") as zf:
            zf.writestr("../evil.txt", "x")
            zf.writestr("/abs.txt", "y")
            zf.writestr("sub/../../evil2.txt", "z")
            zf.writestr("ok.txt", "w")
        with zipfile.ZipFile(self.root / "good.zip", "w") as zf:
            zf.writestr("sub/ok.txt", "w")
            zf.writestr("..hidden/ok.txt", "v")
        result = ned.scan(self.root)
        escaped = [f for f in result.findings if f.code == "NED018"]
        self.assertEqual(len(escaped), 3)
        self.assertTrue(all(f.path == "evil.zip" for f in escaped))
        self.assertTrue(all(f.severity == "warning" for f in escaped))
        messages = " ".join(f.message for f in escaped)
        self.assertIn("../evil.txt", messages)
        self.assertIn("/abs.txt", messages)
        rules = {r[0]: r[1] for r in ned.SARIF_RULES}
        self.assertEqual(rules["NED018"], "warning")
        rc, _, _ = self.run_main("check", str(self.root))
        self.assertEqual(rc, 0)  # warning only, default --fail-on error
        rc, _, _ = self.run_main(
            "check", str(self.root), "--fail-on", "warning")
        self.assertEqual(rc, 1)

    def test_zip_symlink_member_warns_ned018(self):
        with zipfile.ZipFile(self.root / "link.zip", "w") as zf:
            info = zipfile.ZipInfo("link")
            info.create_system = 3  # Unix: external_attr is a mode
            info.external_attr = 0o120777 << 16
            zf.writestr(info, "/etc/passwd")
            zf.writestr("ok.txt", "ok")
        with zipfile.ZipFile(self.root / "good.zip", "w") as zf:
            regular = zipfile.ZipInfo("regular.txt")
            regular.create_system = 3
            regular.external_attr = 0o100644 << 16
            zf.writestr(regular, "ok")
            # The same mode bits from a non-Unix creator system are
            # not a Unix mode and must not be read as a symlink.
            dos = zipfile.ZipInfo("dos.txt")
            dos.create_system = 0
            dos.external_attr = 0o120777 << 16
            zf.writestr(dos, "ok")
        result = ned.scan(self.root)
        links = [f for f in result.findings if f.code == "NED018"]
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0].path, "link.zip")
        self.assertEqual(links[0].severity, "warning")
        self.assertIn("symbolic link", links[0].message)
        self.assertIn("link", links[0].message)
        rc, _, _ = self.run_main("check", str(self.root))
        self.assertEqual(rc, 0)  # warning only, default --fail-on error
        rc, _, _ = self.run_main(
            "check", str(self.root), "--fail-on", "warning")
        self.assertEqual(rc, 1)

    def test_manifest_generated_at_must_not_be_empty(self):
        (self.root / "a.md").write_text("hello\n")
        manifest = self.root / "manifest.json"
        rc, _, _ = self.run_main(
            "snapshot", str(self.root), "-o", str(manifest))
        self.assertEqual(rc, 0)
        data = json.loads(manifest.read_text(encoding="utf-8"))
        data["generated_at"] = ""
        manifest.write_text(json.dumps(data), encoding="utf-8")
        rc, _, err = self.run_main(
            "check", str(self.root), "-m", str(manifest))
        self.assertEqual(rc, 2)
        self.assertIn("manifest schema is invalid", err)
        data["generated_at"] = "2026-12-20T00:00:00+09:00"
        manifest.write_text(json.dumps(data), encoding="utf-8")
        rc, _, _ = self.run_main(
            "check", str(self.root), "-m", str(manifest))
        self.assertEqual(rc, 0)

    def test_dotdot_path_spelling_normalized_inside_root(self):
        # a/../b.md names b.md inside the folder; it used to be
        # reported as NED006 (missing a/../b.md) plus NED008 for
        # the real b.md, and a baseline a/../empty.md entry did
        # not suppress NED001. A .. that escapes the folder is
        # preserved and still never matches.
        (self.root / "b.md").write_text("hello\n")
        (self.root / "empty.md").write_text("")
        manifest = self.root / "manifest.json"
        rc, _, _ = self.run_main(
            "snapshot", str(self.root), "-o", str(manifest))
        self.assertEqual(rc, 0)
        data = json.loads(manifest.read_text(encoding="utf-8"))
        for entry in data["files"]:
            if entry["path"] == "b.md":
                entry["path"] = "a/../b.md"
        manifest.write_text(json.dumps(data), encoding="utf-8")
        rc, out, _ = self.run_main(
            "check", str(self.root), "-m", str(manifest))
        self.assertEqual(rc, 0)
        self.assertNotIn("NED006", out)
        self.assertNotIn("NED008", out)
        baseline = self.root / "baseline.json"
        baseline.write_text(json.dumps({
            "tool": "notebooklm-export-doctor",
            "version": ned.__version__,
            "findings": [{"code": "NED001",
                          "path": "a/../empty.md"}],
        }), encoding="utf-8")
        rc, out, _ = self.run_main(
            "check", str(self.root), "--baseline", str(baseline))
        self.assertEqual(rc, 0)
        self.assertIn("1 suppressed (baseline)", out)
        self.assertNotIn("NED016", out)
        # Escaping spellings are preserved, not resolved away.
        self.assertEqual(ned._normalize_rel_path("../b.md"), "../b.md")
        self.assertEqual(
            ned._normalize_rel_path("a/../../b.md"), "../b.md")
        for entry in data["files"]:
            if entry["path"] == "a/../b.md":
                entry["path"] = "../b.md"
        manifest.write_text(json.dumps(data), encoding="utf-8")
        rc, out, _ = self.run_main(
            "check", str(self.root), "-m", str(manifest))
        self.assertEqual(rc, 1)
        self.assertIn("NED006", out)
        self.assertIn("NED008", out)

    def test_manifest_link_target_empty_or_missing_exit_2(self):
        # snapshot always records a link target (the destination
        # for a symlink, null for a special file); an empty or
        # missing target used to surface as NED007/NED006 instead
        # of a schema refusal.
        (self.root / "a.md").write_text("hello\n")
        manifest = self.root / "manifest.json"
        rc, _, _ = self.run_main(
            "snapshot", str(self.root), "-o", str(manifest))
        self.assertEqual(rc, 0)
        data = json.loads(manifest.read_text(encoding="utf-8"))
        bad_links = [
            {"path": "link.md", "kind": "symlink", "target": ""},
            {"path": "link.md", "kind": "symlink"},
            {"path": "link.md", "kind": "symlink", "target": None},
            {"path": "fifo", "kind": "special", "target": ""},
            {"path": "fifo", "kind": "special"},
        ]
        for link in bad_links:
            bad = dict(data)
            bad["links"] = [link]
            bad["link_count"] = 1
            manifest.write_text(json.dumps(bad), encoding="utf-8")
            rc, _, err = self.run_main(
                "check", str(self.root), "-m", str(manifest))
            self.assertEqual(rc, 2, link)
            self.assertIn("manifest schema is invalid", err)
        # A special file with a null target is what snapshot
        # writes: accepted (reported missing, not refused).
        good = dict(data)
        good["links"] = [{"path": "fifo", "kind": "special",
                          "target": None}]
        good["link_count"] = 1
        manifest.write_text(json.dumps(good), encoding="utf-8")
        rc, out, _ = self.run_main(
            "check", str(self.root), "-m", str(manifest))
        self.assertEqual(rc, 1)
        self.assertIn("NED006", out)

    def test_manifest_generated_at_must_be_iso8601_datetime(self):
        (self.root / "a.md").write_text("hello\n")
        manifest = self.root / "manifest.json"
        rc, _, _ = self.run_main(
            "snapshot", str(self.root), "-o", str(manifest))
        self.assertEqual(rc, 0)
        data = json.loads(manifest.read_text(encoding="utf-8"))
        for value in ("not-a-date", "2026-12-20",
                      "2026-13-01T00:00:00", "2026-12-20T25:00:00",
                      " 2026-12-20T00:00:00+09:00"):
            data["generated_at"] = value
            manifest.write_text(json.dumps(data), encoding="utf-8")
            rc, _, err = self.run_main(
                "check", str(self.root), "-m", str(manifest))
            self.assertEqual(rc, 2, value)
            self.assertIn("manifest schema is invalid", err)
        for value in ("2026-12-20T00:00:00+09:00",
                      "2026-12-20T00:00:00Z",
                      "2026-12-20T00:00:00.123456789+09:00",
                      "2024-02-29T23:59:59"):
            data["generated_at"] = value
            manifest.write_text(json.dumps(data), encoding="utf-8")
            rc, _, _ = self.run_main(
                "check", str(self.root), "-m", str(manifest))
            self.assertEqual(rc, 0, value)

    def test_zip_duplicate_member_name_is_ned004(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with zipfile.ZipFile(self.root / "dup.zip", "w") as zf:
                zf.writestr("x.txt", "one")
                zf.writestr("x.txt", "two")
        rc, out, _ = self.run_main("check", str(self.root))
        self.assertEqual(rc, 1)
        self.assertIn("NED004", out)

    def test_pdf_header_needs_numeric_version(self):
        (self.root / "bad.pdf").write_bytes(b"%PDF-X.Y\nbody\n%%EOF\n")
        rc, out, _ = self.run_main("check", str(self.root))
        self.assertEqual(rc, 1)
        self.assertIn("NED015", out)
        (self.root / "bad.pdf").write_bytes(b"%PDF-1.7\nbody\n%%EOF\n")
        rc, out, _ = self.run_main("check", str(self.root))
        self.assertEqual(rc, 0)
        self.assertNotIn("NED015", out)

    def test_json_number_overflow_is_ned003_and_rejected_in_manifest(self):
        (self.root / "a.json").write_text('{"x": 1e400}')
        rc, out, _ = self.run_main("check", str(self.root))
        self.assertEqual(rc, 1)
        self.assertIn("NED003", out)
        (self.root / "a.json").write_text('{"x": -1e400}')
        rc, out, _ = self.run_main("check", str(self.root))
        self.assertEqual(rc, 1)
        self.assertIn("NED003", out)
        # A large but finite exponent still parses.
        (self.root / "a.json").write_text('{"x": 1e308}')
        rc, out, _ = self.run_main("check", str(self.root))
        self.assertEqual(rc, 0)
        self.assertNotIn("NED003", out)
        # Manifest and baseline parsing share the strict loader.
        (self.root / "a.json").unlink()
        (self.root / "a.md").write_bytes(b"hi\n")
        manifest = self.root / "manifest.json"
        rc, _, _ = self.run_main(
            "snapshot", str(self.root), "-o", str(manifest))
        self.assertEqual(rc, 0)
        text = manifest.read_text(encoding="utf-8")
        manifest.write_text(text.replace('"size": 3', '"size": 1e400'),
                            encoding="utf-8")
        rc, _, err = self.run_main(
            "check", str(self.root), "-m", str(manifest))
        self.assertEqual(rc, 2)
        self.assertIn("cannot read manifest", err)
        baseline = self.root / "baseline.json"
        baseline.write_text(
            '{"tool": "notebooklm-export-doctor", "version": "'
            + ned.__version__ + '", "findings": [], "x": 1e400}',
            encoding="utf-8")
        rc, _, _ = self.run_main(
            "check", str(self.root), "--baseline", str(baseline))
        self.assertEqual(rc, 2)

    def test_manifest_sha256_must_be_lowercase_hex_64(self):
        (self.root / "a.md").write_text("hi\n")
        manifest = self.root / "manifest.json"
        rc, _, _ = self.run_main(
            "snapshot", str(self.root), "-o", str(manifest))
        self.assertEqual(rc, 0)
        base = json.loads(manifest.read_text(encoding="utf-8"))
        good = base["files"][0]["sha256"]
        for bad in ("z" * 65, good.upper(), good[:-1], "x"):
            payload = json.loads(json.dumps(base))
            payload["files"][0]["sha256"] = bad
            manifest.write_text(json.dumps(payload), encoding="utf-8")
            rc, _, err = self.run_main(
                "check", str(self.root), "-m", str(manifest))
            self.assertEqual(rc, 2, bad)
            self.assertIn("manifest schema is invalid", err)
        manifest.write_text(json.dumps(base), encoding="utf-8")
        rc, _, _ = self.run_main(
            "check", str(self.root), "-m", str(manifest))
        self.assertEqual(rc, 0)

    def test_manifest_special_link_with_string_target_exit_2(self):
        (self.root / "a.md").write_text("hi\n")
        manifest = self.root / "manifest.json"
        rc, _, _ = self.run_main(
            "snapshot", str(self.root), "-o", str(manifest))
        self.assertEqual(rc, 0)
        base = json.loads(manifest.read_text(encoding="utf-8"))
        payload = json.loads(json.dumps(base))
        payload["links"] = [{"path": "fifo", "kind": "special",
                             "target": "somewhere"}]
        payload["link_count"] = 1
        manifest.write_text(json.dumps(payload), encoding="utf-8")
        rc, _, err = self.run_main(
            "check", str(self.root), "-m", str(manifest))
        self.assertEqual(rc, 2)
        self.assertIn("manifest schema is invalid", err)
        # The null target snapshot records stays valid (NED006 for
        # the missing special file, not a schema refusal).
        payload["links"][0]["target"] = None
        manifest.write_text(json.dumps(payload), encoding="utf-8")
        rc, out, _ = self.run_main(
            "check", str(self.root), "-m", str(manifest))
        self.assertEqual(rc, 1)
        self.assertIn("NED006", out)

    @unittest.skipIf(os.name == "nt", "Windows strips these endings")
    def test_trailing_space_or_dot_name_still_content_checked(self):
        # Windows strips trailing spaces/dots, so the extension
        # before them decides the content check; previously only
        # the NED017 name warning fired and broken content passed.
        (self.root / "bad.json ").write_text("{oops")
        (self.root / "bad2.json.").write_text("{oops2")
        (self.root / "good.json ").write_text('{"ok": true}')
        (self.root / "bad.zip ").write_bytes(b"not a zip")
        (self.root / "bad.md.").write_bytes(b"\xff\xfe\x00")
        result = ned.scan(self.root)
        pairs = {(f.code, f.path) for f in result.findings}
        self.assertIn(("NED003", "bad.json "), pairs)
        self.assertIn(("NED003", "bad2.json."), pairs)
        self.assertNotIn(("NED003", "good.json "), pairs)
        self.assertIn(("NED004", "bad.zip "), pairs)
        self.assertIn(("NED013", "bad.md."), pairs)
        for name in ("bad.json ", "bad2.json.", "good.json ",
                     "bad.zip ", "bad.md."):
            self.assertIn(("NED017", name), pairs)

    def test_zip_empty_member_name_is_ned004(self):
        with zipfile.ZipFile(self.root / "empty-name.zip", "w") as zf:
            # A ZipInfo, because writestr("") itself fails before 3.12.
            zf.writestr(zipfile.ZipInfo(""), "x")
            zf.writestr("ok.txt", "y")
        with zipfile.ZipFile(self.root / "good.zip", "w") as zf:
            zf.writestr("ok.txt", "y")
        result = ned.scan(self.root)
        pairs = {(f.code, f.path) for f in result.findings}
        self.assertIn(("NED004", "empty-name.zip"), pairs)
        self.assertNotIn(("NED004", "good.zip"), pairs)
        message = [f.message for f in result.findings
                   if f.path == "empty-name.zip"
                   and f.code == "NED004"][0]
        self.assertIn("empty member name", message)

    def test_zip_member_path_collisions_are_ned004(self):
        # Distinct member names that resolve to one extracted
        # path (./, //, a/../ spellings) or differ only in case
        # or NFC/NFD normalization overwrite each other on
        # extraction, like an exact duplicate name.
        cases = {
            "dot.zip": ["a/b.txt", "./a/b.txt"],
            "slash.zip": ["a/b.txt", "a//b.txt"],
            "dotdot.zip": ["a/b.txt", "a/c/../b.txt"],
            "case.zip": ["A.txt", "a.txt"],
            "nfc.zip": ["\u00e9.txt", "e\u0301.txt"],
            # Windows strips trailing spaces/dots from each
            # path segment, so these land on one extracted path.
            "space.zip": ["a.txt", "a.txt "],
            "dotend.zip": ["a.txt", "a.txt."],
            "segment.zip": ["a/b.txt", "a /b.txt"],
            "segmentdot.zip": ["a/b.txt", "a./b.txt"],
        }
        for name, members in cases.items():
            with zipfile.ZipFile(self.root / name, "w") as zf:
                for member in members:
                    zf.writestr(member, "x")
        with zipfile.ZipFile(self.root / "good.zip", "w") as zf:
            zf.writestr("a/b.txt", "x")
            zf.writestr("a/C.txt", "y")
            zf.writestr("a/", "")
        result = ned.scan(self.root)
        pairs = {(f.code, f.path) for f in result.findings}
        for name in cases:
            self.assertIn(("NED004", name), pairs, name)
        self.assertNotIn(("NED004", "good.zip"), pairs)
        message = [f.message for f in result.findings
                   if f.path == "case.zip"
                   and f.code == "NED004"][0]
        self.assertIn("collide", message)

    def test_zip_member_name_with_nul_byte_is_ned004(self):
        # zipfile truncates member names at a NUL byte when
        # reading, so "a\0b.txt" surfaces as plain "a"; only the
        # raw local/central headers still carry the damage.
        # Craft it by patching a same-length name in place.
        def write_patched(name, patch):
            path = self.root / name
            with zipfile.ZipFile(path, "w") as zf:
                zf.writestr("aXb.txt", "x")
                zf.writestr("ok.txt", "y")
            path.write_bytes(patch(path.read_bytes()))

        write_patched(
            "both.zip",
            lambda data: data.replace(b"aXb.txt", b"a\x00b.txt"))

        def central_only(data):
            i = data.rfind(b"aXb.txt")
            return data[:i] + b"a\x00b.txt" + data[i + 7:]

        write_patched("central.zip", central_only)
        # A NUL in member data or the archive comment is not a
        # member name and must not be reported.
        with zipfile.ZipFile(self.root / "good.zip", "w") as zf:
            zf.writestr("ok.txt", b"a\x00b")
            zf.comment = b"x\x00y"
        result = ned.scan(self.root)
        pairs = {(f.code, f.path) for f in result.findings}
        self.assertIn(("NED004", "both.zip"), pairs)
        self.assertIn(("NED004", "central.zip"), pairs)
        self.assertNotIn(("NED004", "good.zip"), pairs)
        message = [f.message for f in result.findings
                   if f.path == "both.zip"
                   and f.code == "NED004"][0]
        self.assertIn("NUL byte", message)

    def test_zip_member_name_with_control_char_is_ned004(self):
        # Extractors disagree on rejecting, stripping, or
        # keeping control characters in a member name.
        with zipfile.ZipFile(self.root / "ctrl.zip", "w") as zf:
            zf.writestr("a\x01b.txt", "x")
        with zipfile.ZipFile(self.root / "del.zip", "w") as zf:
            zf.writestr("a\x7fb.txt", "x")
        # A control character in member data or the archive
        # comment is not a member name and must not be reported.
        with zipfile.ZipFile(self.root / "good.zip", "w") as zf:
            zf.writestr("ok.txt", b"a\x01b")
            zf.comment = b"x\x01y"
        result = ned.scan(self.root)
        pairs = {(f.code, f.path) for f in result.findings}
        self.assertIn(("NED004", "ctrl.zip"), pairs)
        self.assertIn(("NED004", "del.zip"), pairs)
        self.assertNotIn(("NED004", "good.zip"), pairs)
        message = [f.message for f in result.findings
                   if f.path == "ctrl.zip"
                   and f.code == "NED004"][0]
        self.assertIn("control character", message)
