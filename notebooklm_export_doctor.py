#!/usr/bin/env python3
"""Offline integrity checker for exported NotebookLM folders.

No login, no network, no Google account access. It only reads a local
folder you already exported or synced, and reports missing, changed,
duplicate, empty, or broken files. Standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
import unicodedata
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

__version__ = "0.1.0"

TEXT_SUFFIXES = {".md", ".txt", ".csv", ".tsv", ".html", ".htm", ".xml"}
TEMP_SUFFIXES = (".tmp", ".part", ".crdownload", ".download", ".partial")
SEVERITY_ORDER = {"info": 0, "warning": 1, "error": 2}


@dataclass
class Finding:
    code: str
    severity: str
    path: str
    message: str

    def to_dict(self):
        return {"code": self.code, "severity": self.severity,
                "path": self.path, "message": self.message}


@dataclass
class FileEntry:
    path: str
    size: int
    sha256: str

    def to_dict(self):
        return {"path": self.path, "size": self.size, "sha256": self.sha256}


@dataclass
class ScanResult:
    root: str
    files: list = field(default_factory=list)
    findings: list = field(default_factory=list)


def _is_symlink(path: Path) -> bool:
    try:
        return path.is_symlink()
    except OSError:
        return False


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 256), b""):
            h.update(chunk)
    return h.hexdigest()


def iter_files(root: Path, exclude: set, walk_errors: list | None = None):
    def _onerror(exc):
        if walk_errors is not None:
            walk_errors.append(exc)
    for dirpath, dirnames, filenames in os.walk(
            root, followlinks=False, onerror=_onerror):
        dirnames.sort()
        # Do not descend into symlinked directories.
        kept = []
        for d in dirnames:
            dp = Path(dirpath) / d
            yield dp  # dirs: symlink reported, plain dirs collision-checked
            if not _is_symlink(dp):
                kept.append(d)
        dirnames[:] = kept
        for name in sorted(filenames):
            p = Path(dirpath) / name
            try:
                if p.resolve() in exclude:
                    continue
            except (OSError, RuntimeError):
                pass
            yield p


def scan(root: Path, exclude: set | None = None) -> ScanResult:
    exclude = exclude or set()
    root_str = str(root)
    if any(0xD800 <= ord(c) <= 0xDFFF for c in root_str):
        raw = root_str.encode("utf-8", "surrogateescape")
        root_str = "".join("%25" if b == 37 else chr(b) if b < 128 else f"%{b:02X}" for b in raw)
    result = ScanResult(root=root_str)
    seen_hash: dict = {}
    seen_folded: dict = {}

    walk_errors: list = []
    for p in iter_files(root, exclude, walk_errors):
        try:
            _is_dir = p.is_dir()
        except OSError:
            _is_dir = False
        if _is_dir and not _is_symlink(p):
            rel_dir = p.relative_to(root).as_posix()
            if not any(0xD800 <= ord(c) <= 0xDFFF for c in rel_dir):
                rel_dir = rel_dir.replace("%", "%25")
            if any(0xD800 <= ord(c) <= 0xDFFF for c in rel_dir):
                raw = rel_dir.encode("utf-8", "surrogateescape")
                rel_dir = "".join("%25" if b == 37 else chr(b) if b < 128
                                  else f"%{b:02X}" for b in raw)
                result.findings.append(Finding(
                    "NED013", "warning", rel_dir,
                    "folder name is not valid UTF-8"))
            folded_dir = unicodedata.normalize("NFC", rel_dir).casefold()
            if folded_dir in seen_folded and seen_folded[folded_dir] != rel_dir:
                result.findings.append(Finding(
                    "NED005", "error", rel_dir,
                    f"folder name collides with {seen_folded[folded_dir]} on "
                    "case-insensitive or NFC-normalizing filesystems"))
            else:
                seen_folded.setdefault(folded_dir, rel_dir)
            continue
        rel = p.relative_to(root).as_posix()
        if not any(0xD800 <= ord(c) <= 0xDFFF for c in rel):
            rel = rel.replace("%", "%25")
        if any(0xD800 <= ord(c) <= 0xDFFF for c in rel):
            result.findings.append(Finding(
                "NED013", "warning",
                "".join("%25" if b == 37 else chr(b) if b < 128
                        else f"%{b:02X}"
                        for b in rel.encode("utf-8", "surrogateescape")),
                "filename is not valid UTF-8"))
            raw = rel.encode("utf-8", "surrogateescape")
            rel = "".join("%25" if b == 37 else chr(b) if b < 128 else f"%{b:02X}" for b in raw)
        if _is_symlink(p):
            result.findings.append(Finding(
                "NED009", "warning", rel,
                "symbolic link; target content was not checked"))
            continue
        try:
            mode = p.lstat().st_mode
        except OSError as exc:
            result.findings.append(Finding(
                "NED009", "error", rel, f"unreadable file: {exc.strerror or exc}"))
            continue
        if not stat.S_ISREG(mode):
            result.findings.append(Finding(
                "NED009", "warning", rel,
                "special file (FIFO/device/socket); content was not checked"))
            continue
        try:
            size = p.stat().st_size
            digest = _sha256(p)
        except OSError as exc:
            result.findings.append(Finding(
                "NED009", "error", rel, f"unreadable file: {exc.strerror or exc}"))
            continue
        result.files.append(FileEntry(rel, size, digest))

        if size == 0:
            result.findings.append(Finding(
                "NED001", "warning", rel, "empty file (0 bytes)"))
        elif digest in seen_hash:
            result.findings.append(Finding(
                "NED002", "warning", rel,
                f"duplicate content of {seen_hash[digest]}"))
        else:
            seen_hash[digest] = rel

        parts = rel.split("/")
        for i in range(1, len(parts)):
            prefix = "/".join(parts[:i])
            pf = unicodedata.normalize("NFC", prefix).casefold()
            if pf in seen_folded and seen_folded[pf] != prefix:
                result.findings.append(Finding(
                    "NED005", "error", rel,
                    f"folder name collides with {seen_folded[pf]} on "
                    "case-insensitive or NFC-normalizing filesystems"))
            else:
                seen_folded.setdefault(pf, prefix)
        folded = unicodedata.normalize("NFC", rel).casefold()
        if folded in seen_folded and seen_folded[folded] != rel:
            result.findings.append(Finding(
                "NED005", "error", rel,
                f"filename collides with {seen_folded[folded]} on "
                "case-insensitive or NFC-normalizing filesystems"))
        else:
            seen_folded.setdefault(folded, rel)

        if rel.lower().endswith(TEMP_SUFFIXES):
            result.findings.append(Finding(
                "NED011", "warning", rel,
                "looks like an unfinished download or temporary file"))
        if len(rel) > 240:
            result.findings.append(Finding(
                "NED012", "warning", rel,
                f"relative path is {len(rel)} characters; may break on Windows"))

        suffix = p.suffix.lower()
        if not suffix and p.name.startswith(".") and len(p.name) > 1:
            suffix = "." + p.name[1:].lower()
        if suffix == ".json" and size > 0:
            try:
                json.loads(p.read_text(encoding="utf-8"))
            except (ValueError, UnicodeDecodeError, RecursionError) as exc:
                result.findings.append(Finding(
                    "NED003", "error", rel, f"broken JSON: {exc}"))
        elif suffix == ".zip" and size > 0:
            try:
                with zipfile.ZipFile(p) as zf:
                    bad = zf.testzip()
                if bad is not None:
                    result.findings.append(Finding(
                        "NED004", "error", rel, f"corrupt ZIP member: {bad}"))
            except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
                result.findings.append(Finding(
                    "NED004", "error", rel, f"broken ZIP: {exc}"))
        elif suffix in TEXT_SUFFIXES and size > 0:
            try:
                p.read_bytes().decode("utf-8")
            except UnicodeDecodeError:
                result.findings.append(Finding(
                    "NED013", "warning", rel, "text file is not valid UTF-8"))

    for exc in walk_errors:
        bad = getattr(exc, "filename", None) or str(root)
        try:
            rel_bad = Path(bad).relative_to(root).as_posix()
        except ValueError:
            rel_bad = str(bad)
        if any(0xD800 <= ord(c) <= 0xDFFF for c in rel_bad):
            raw = rel_bad.encode("utf-8", "surrogateescape")
            rel_bad = "".join("%25" if b == 37 else chr(b) if b < 128
                              else f"%{b:02X}" for b in raw)
        else:
            rel_bad = rel_bad.replace("%", "%25")
        result.findings.append(Finding(
            "NED009", "error", rel_bad,
            f"folder could not be read: {exc.strerror or exc}"))
    if not result.files:
        result.findings.append(Finding(
            "NED010", "warning", ".", "no files found in this folder"))
    result.files.sort(key=lambda f: f.path)
    result.findings.sort(key=lambda f: (f.path, f.code))
    return result


def make_manifest(result: ScanResult) -> dict:
    return {
        "tool": "notebooklm-export-doctor",
        "version": __version__,
        "file_count": len(result.files),
        "total_bytes": sum(f.size for f in result.files),
        "files": [f.to_dict() for f in result.files],
    }


def compare_manifest(result: ScanResult, manifest: dict) -> list:
    findings = []
    expected = {}
    for entry in manifest["files"]:
        path = entry["path"]
        if path.startswith("./"):
            path = path[2:]
        if path in expected:
            findings.append(Finding(
                "NED014", "error", path,
                "duplicate path entry in the manifest"))
            continue
        expected[path] = entry
    actual = {f.path: f for f in result.files}
    for path in sorted(expected):
        if path not in actual:
            findings.append(Finding(
                "NED006", "error", path,
                "file listed in the manifest is missing"))
        else:
            exp, act = expected[path], actual[path]
            if exp.get("sha256") != act.sha256 or exp.get("size") != act.size:
                findings.append(Finding(
                    "NED007", "error", path,
                    "file changed since the snapshot (size or hash differs)"))
    for path in sorted(actual):
        if path not in expected:
            findings.append(Finding(
                "NED008", "warning", path,
                "file is not listed in the manifest (added since snapshot)"))
    return findings


def render_text(result: ScanResult, findings: list) -> str:
    lines = [f"checked {len(result.files)} file(s), "
             f"{sum(f.size for f in result.files)} byte(s) in {result.root}"]
    for f in findings:
        lines.append(f"{f.severity.upper()} {f.code} {f.path}: {f.message}")
    counts = {s: sum(1 for f in findings if f.severity == s)
              for s in ("error", "warning", "info")}
    lines.append(f"result: {counts['error']} error(s), "
                 f"{counts['warning']} warning(s), {counts['info']} info")
    return "\n".join(lines)


def render_github(findings: list) -> str:
    lines = []
    for f in findings:
        level = "error" if f.severity == "error" else "warning"
        def esc(v, attr=False):
            v = v.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
            if attr:
                v = v.replace(":", "%3A").replace(",", "%2C")
            return v
        lines.append(f"::{level} file={esc(f.path, True)},"
                     f"title={f.code}::{esc(f.message)}")
    return "\n".join(lines)


def _fail(findings: list, fail_on: str) -> bool:
    if fail_on == "never":
        return False
    threshold = SEVERITY_ORDER[fail_on]
    return any(SEVERITY_ORDER[f.severity] >= threshold for f in findings)


def cmd_snapshot(args) -> int:
    root = Path(args.folder)
    try:
        is_dir = root.is_dir()
    except (OSError, RuntimeError):
        is_dir = False
    if not is_dir:
        print(f"error: not a folder: {root}", file=sys.stderr)
        return 2
    out = Path(args.output)
    if _is_symlink(out):
        print(f"error: output is a symbolic link: {out}", file=sys.stderr)
        return 2
    if out.exists() and not stat.S_ISREG(out.lstat().st_mode):
        print(f"error: output is not a regular file: {out}", file=sys.stderr)
        return 2
    if out.exists():
        scan_errors: list = []
        for existing in iter_files(root, {out.resolve()}, scan_errors):
            try:
                _is_file = existing.is_file()
            except OSError:
                _is_file = False
            if _is_file and not _is_symlink(existing):
                try:
                    if os.path.samefile(existing, out):
                        print("error: output is the same file as a file "
                              f"inside the checked folder: {existing}",
                              file=sys.stderr)
                        return 2
                except OSError:
                    pass
        if scan_errors:
            print("error: part of the checked folder could not be read; "
                  "refusing to overwrite the output", file=sys.stderr)
            return 2
    if out.exists() and root.resolve() in out.resolve().parents:
        try:
            prev = json.loads(out.read_text(encoding="utf-8"))
            is_manifest = isinstance(prev, dict) and prev.get("tool") == \
                "notebooklm-export-doctor"
        except (OSError, ValueError, UnicodeDecodeError):
            is_manifest = False
        if not is_manifest:
            print("error: output would overwrite a file inside the "
                  f"checked folder: {out}", file=sys.stderr)
            return 2
    if out.exists() and not args.force:
        print(f"error: output already exists (use --force): {out}",
              file=sys.stderr)
        return 2
    exclude = {out.resolve()} if out.parent.resolve() == root.resolve() or \
        root.resolve() in out.resolve().parents else set()
    result = scan(root, exclude)
    if any(f.severity == "error" for f in result.findings):
        for f in result.findings:
            print(f"{f.severity.upper()} {f.code} {f.path}: {f.message}")
        print("error: snapshot refused; the folder has errors and the "
              "manifest would be incomplete", file=sys.stderr)
        return 1
    manifest = make_manifest(result)
    try:
        out.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                       encoding="utf-8")
    except OSError as exc:
        print(f"error: cannot write manifest: {exc}", file=sys.stderr)
        return 2
    print(f"snapshot: {manifest['file_count']} file(s), "
          f"{manifest['total_bytes']} byte(s) -> {out}")
    for f in result.findings:
        print(f"{f.severity.upper()} {f.code} {f.path}: {f.message}")
    return 1 if _fail(result.findings, args.fail_on) else 0


def cmd_check(args) -> int:
    root = Path(args.folder)
    try:
        is_dir = root.is_dir()
    except (OSError, RuntimeError):
        is_dir = False
    if not is_dir:
        print(f"error: not a folder: {root}", file=sys.stderr)
        return 2
    exclude = set()
    manifest = None
    if args.manifest:
        mpath = Path(args.manifest)
        if _is_symlink(mpath) or (mpath.exists() and
                not stat.S_ISREG(mpath.lstat().st_mode)):
            print("error: manifest is not a regular file", file=sys.stderr)
            return 2
        try:
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError, RecursionError) as exc:
            print(f"error: cannot read manifest: {exc}", file=sys.stderr)
            return 2
        if not isinstance(manifest, dict) or \
                not isinstance(manifest.get("files"), list) or any(
                    not isinstance(e, dict)
                    or not isinstance(e.get("path"), str)
                    or any(0xD800 <= ord(c) <= 0xDFFF
                           for c in e.get("path", ""))
                    or not isinstance(e.get("size"), int)
                    or isinstance(e.get("size"), bool)
                    or not isinstance(e.get("sha256"), str)
                    for e in manifest["files"]):
            print("error: manifest schema is invalid", file=sys.stderr)
            return 2
        if any(k in manifest and (not isinstance(manifest[k], int)
                or isinstance(manifest[k], bool))
               for k in ("file_count", "total_bytes")):
            print("error: manifest counts are invalid", file=sys.stderr)
            return 2
        if ("file_count" in manifest and manifest["file_count"] !=
                len(manifest["files"])) or ("total_bytes" in manifest and
                manifest["total_bytes"] != sum(e["size"]
                                               for e in manifest["files"])):
            print("error: manifest counts do not match its file list",
                  file=sys.stderr)
            return 2
        exclude = {mpath.resolve()}
    result = scan(root, exclude)
    findings = list(result.findings)
    if manifest is not None:
        findings += compare_manifest(result, manifest)
        findings.sort(key=lambda f: (f.path, f.code))
    if args.format == "json":
        print(json.dumps({
            "tool": "notebooklm-export-doctor", "version": __version__,
            "root": result.root, "file_count": len(result.files),
            "total_bytes": sum(f.size for f in result.files),
            "findings": [f.to_dict() for f in findings],
        }, ensure_ascii=False, indent=2))
    elif args.format == "github":
        text = render_github(findings)
        if text:
            print(text)
        print(render_text(result, findings).splitlines()[-1])
    else:
        print(render_text(result, findings))
    return 1 if _fail(findings, args.fail_on) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="notebooklm-export-doctor",
        description="Offline integrity checker for exported NotebookLM folders. "
                    "No login, no network.")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_snap = sub.add_parser("snapshot", help="write a manifest of a folder")
    p_snap.add_argument("folder")
    p_snap.add_argument("--output", "-o", required=True,
                        help="manifest JSON path to write")
    p_snap.add_argument("--force", action="store_true",
                        help="overwrite an existing manifest")
    p_snap.add_argument("--fail-on", choices=["error", "warning", "never"],
                        default="error")
    p_snap.set_defaults(func=cmd_snapshot)

    p_check = sub.add_parser("check", help="check a folder, optionally "
                                           "against a manifest")
    p_check.add_argument("folder")
    p_check.add_argument("--manifest", "-m",
                         help="manifest JSON from the snapshot command")
    p_check.add_argument("--format", choices=["text", "json", "github"],
                         default="text")
    p_check.add_argument("--fail-on", choices=["error", "warning", "never"],
                         default="error")
    p_check.set_defaults(func=cmd_check)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (OSError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
