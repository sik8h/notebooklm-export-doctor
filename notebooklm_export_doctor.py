#!/usr/bin/env python3
"""Offline integrity checker for exported NotebookLM folders.

No login, no network, no Google account access. It only reads a local
folder you already exported or synced, and reports missing, changed,
duplicate, empty, or broken files. Standard library only.
"""
from __future__ import annotations

import argparse
import codecs
import fnmatch
import hashlib
import json
import lzma
import os
import re
import stat
import sys
import tempfile
import unicodedata
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote

__version__ = "0.2.0"

TEXT_SUFFIXES = {".md", ".txt", ".csv", ".tsv", ".html", ".htm", ".xml"}
# ZIP-container formats and the member that must exist for the file to
# really be that format (a plain ZIP renamed to .docx is broken).
ZIP_REQUIRED_MEMBERS = {
    ".zip": (),
    ".docx": ("[Content_Types].xml", "word/document.xml"),
    ".xlsx": ("[Content_Types].xml", "xl/workbook.xml"),
    ".pptx": ("[Content_Types].xml", "ppt/presentation.xml"),
    ".epub": ("mimetype", "META-INF/container.xml"),
}
TEMP_SUFFIXES = (".tmp", ".part", ".crdownload", ".download", ".partial")
# Names Windows reserves for devices, with or without an extension
# (CON.md is as unusable there as CON), plus the trailing space/dot
# that Windows strips, so "note .md" and "note." cannot round-trip.
# Windows also treats the superscript digits in COM¹-COM³ and
# LPT¹-LPT³ as the reserved COM1-COM3 / LPT1-LPT3, and forbids
# < > : " / \ | ? * in names outright (":" additionally splits an
# NTFS alternate data stream, so "note.md:stream" would not be a
# plain file there). The control characters 0x01-0x1F are forbidden
# there too (0x00 cannot occur in a filename at all).
WINDOWS_RESERVED_NAMES = (
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)})
WINDOWS_FORBIDDEN_CHARS = '<>:"/\\|?*'
_SUPERSCRIPT_DIGITS = str.maketrans("¹²³", "123")


def _windows_name_problem(name: str) -> str | None:
    forbidden = [c for c in WINDOWS_FORBIDDEN_CHARS if c in name]
    # repr() below renders control characters escaped ('\x01'), so
    # the finding message never carries the raw byte.
    forbidden += sorted({c for c in name if "\x01" <= c <= "\x1f"})
    if forbidden:
        shown = " ".join(repr(c) for c in forbidden)
        extra = (" (':' also separates an NTFS alternate data stream)"
                 if ":" in forbidden else "")
        return (f"filename contains character(s) Windows forbids "
                f"({shown}){extra}; may break on Windows")
    stem = name.split(".", 1)[0].rstrip(" .").upper()
    stem = stem.translate(_SUPERSCRIPT_DIGITS)
    if stem in WINDOWS_RESERVED_NAMES:
        return (f"filename is a Windows reserved name ({stem}); "
                "may break on Windows")
    # A trailing space/dot counts before the extension too
    # ("note .md"): Windows strips it from the stem as well.
    base = name[:name.rfind(".")] if "." in name[1:] else name
    if name != name.rstrip(" .") or (
            base.strip(" .") and base != base.rstrip(" .")):
        return ("filename ends with a space or dot; "
                "may break on Windows")
    return None


def _effective_suffix(name: str) -> str:
    # Windows strips trailing spaces/dots, so "bad.json " and
    # "bad.json." name the same file as "bad.json" there. Judge the
    # extension after stripping them too, or the content checks
    # (JSON/ZIP/PDF/text) would silently skip such a file and only
    # the NED017 name warning would fire.
    trimmed = name.rstrip(" .")
    suffix = Path(trimmed).suffix.lower()
    if not suffix and trimmed.startswith(".") and len(trimmed) > 1:
        suffix = "." + trimmed[1:].lower()
    return suffix


SEVERITY_ORDER = {"info": 0, "warning": 1, "error": 2}
# Files are read in chunks so a huge note cannot exhaust memory.
# Text is validated streaming with no size limit; JSON must be parsed
# whole, so it gets a hard cap instead. Over-cap JSON is reported,
# never loaded. The manifest and baseline caps match the JSON cap:
# measured on a 2 GiB-class machine, parsing a manifest peaks at
# about 5.5x its size in RSS (about 6.0x including comparison and
# report rendering; a 240 MiB manifest peaked at 1,445 MiB), so
# the old 256 MiB caps could exhaust small machines. A baseline is
# parsed whole the same way, so it gets the same cap. At 64 MiB
# the worst case is roughly 390 MiB. A real snapshot manifest is
# indent=2, so it holds fewer entries per byte than the compact
# test manifests measured.
CHUNK_SIZE = 256 * 1024
MAX_JSON_BYTES = 64 * 1024 * 1024
MAX_MANIFEST_BYTES = 64 * 1024 * 1024
MAX_BASELINE_BYTES = 64 * 1024 * 1024
# CRC-checking a ZIP decompresses every member. A real archive that
# expands to more than this is still checked in full; one that also
# expands this many times over its own size is a decompression bomb
# (DEFLATE reaches 1000x), which would keep the check busy for hours.
MAX_ZIP_EXPANDED_BYTES = 1024 * 1024 * 1024
MAX_ZIP_EXPANSION_RATIO = 100
# Oldest release whose manifests and baselines mean the same thing to
# this one. Raise it when either format changes incompatibly.
OLDEST_COMPATIBLE_VERSION = (0, 1, 0)
BASELINE_STALE_CODE = "NED016"
# Baseline entries may only name a check this tool can emit.
# Anything else (NED000, NED019, lowercase, padded spellings) is a
# hand-editing mistake, not a stale entry to report as NED016.
BASELINE_CODE_RE = re.compile(r"NED0(?:0[1-9]|1[0-8])\Z")
# %%EOF may be followed by trailing data (comments, signatures,
# appended updates), so search this far back from the end of a PDF
# instead of only the last couple of KiB. The cap stays bounded so a
# huge file is never scanned whole just for its trailer.
PDF_EOF_SEARCH_BYTES = 1024 * 1024
# A PDF header is %PDF-<major>.<minor> (e.g. %PDF-1.7, %PDF-2.0);
# %PDF-X.Y or %PDF-1 alone is not a version a reader can use.
PDF_HEADER_RE = re.compile(rb"%PDF-[0-9]+\.[0-9]+(?![0-9.])")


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
class LinkEntry:
    # Symlinks and special files have no checked content, but recording
    # them in a separate manifest array keeps snapshot succeeding as
    # before while making their later deletion detectable; manifests
    # without "links" (older versions) skip link comparison entirely.
    path: str
    kind: str  # "symlink" or "special"
    target: str | None = None

    def to_dict(self):
        return {"path": self.path, "kind": self.kind, "target": self.target}


@dataclass
class ScanResult:
    root: str
    files: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    links: list = field(default_factory=list)


_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def _has_surrogate(text: str) -> bool:
    # A regex search in C, not a Python-level loop over every
    # character: scan tests every entry's full relative path, so
    # the loop made deeply nested trees quadratic in depth.
    return _SURROGATE_RE.search(text) is not None


def _is_symlink(path: Path) -> bool:
    try:
        return path.is_symlink()
    except OSError:
        return False


def _encode_surrogates(text: str) -> str:
    # "%" is always escaped, even without surrogates, so a literal
    # "%FF" target ("%25FF") cannot collide with a raw 0xFF byte
    # target ("%FF"). Compatibility: a manifest written before this
    # escaping stored "%"-containing targets unescaped, so such a
    # link reports NED007 once after upgrading; re-snapshot to fix.
    if not _has_surrogate(text):
        return text.replace("%", "%25")
    raw = text.encode("utf-8", "surrogateescape")
    return "".join("%25" if b == 37 else chr(b) if b < 128
                   else f"%{b:02X}" for b in raw)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK_SIZE), b""):
            h.update(chunk)
    return h.hexdigest()


class JsonTooLargeError(ValueError):
    """JSON file exceeds the byte cap; it was not loaded."""


def _iter_decoded_chunks(path: Path, chunk_size: int = CHUNK_SIZE,
                         max_bytes: int | None = None):
    """Yield decoded text pieces, reading at most chunk_size at a time.

    Encoding is UTF-8 (BOM optional) or BOM-marked UTF-16/UTF-32, as
    Windows tools often export those; anything else must be plain
    UTF-8, so undecodable bytes still raise UnicodeDecodeError,
    including a truncated multi-byte sequence at end of file.
    With max_bytes, JsonTooLargeError is raised as soon as the file
    grows past the cap, without reading the rest.
    """
    with path.open("rb") as fh:
        # The UTF-32 BOMs are 4 bytes and share a prefix with UTF-16,
        # so peek at 4 bytes (or EOF) before choosing a decoder.
        first = fh.read(chunk_size)
        while len(first) < 4:
            more = fh.read(min(chunk_size, 4 - len(first)))
            if not more:
                break
            first += more
        total = len(first)
        if max_bytes is not None and total > max_bytes:
            raise JsonTooLargeError(
                f"file is larger than the {max_bytes} byte limit; "
                "content was not checked")
        if first.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
            encoding = "utf-32"
        elif first.startswith((b"\xff\xfe", b"\xfe\xff")):
            encoding = "utf-16"
        else:
            encoding = "utf-8-sig"
        decoder = codecs.getincrementaldecoder(encoding)()
        yield decoder.decode(first)
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise JsonTooLargeError(
                    f"file is larger than the {max_bytes} byte limit; "
                    "content was not checked")
            yield decoder.decode(chunk)
        yield decoder.decode(b"", final=True)


def _validate_text_file(path: Path, chunk_size: int = CHUNK_SIZE) -> None:
    """Check a text file decodes, streaming; decoded text is discarded."""
    for _piece in _iter_decoded_chunks(path, chunk_size):
        pass


# A text file holding only a byte-order mark decodes to no content
# at all, so it is empty in every way that matters even though its
# size is 2-4 bytes rather than 0. These are the exact BOM byte
# sequences _iter_decoded_chunks recognises (UTF-8, UTF-16 LE/BE,
# UTF-32 LE/BE); a second BOM would decode to a U+FEFF character,
# which is content, so only the lone-BOM files match.
_BOM_ONLY_BYTES = {
    b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff",
    b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff",
}


def _is_bom_only_text_file(path: Path, size: int, suffix: str) -> bool:
    if suffix not in TEXT_SUFFIXES or size not in (2, 3, 4):
        return False
    try:
        return path.read_bytes() in _BOM_ONLY_BYTES
    except OSError:
        # The streaming validation below reports the unreadable
        # file as NED009; do not guess at emptiness here.
        return False


def _strict_json_loads(text: str):
    """json.loads, but NaN/Infinity and duplicate keys are errors.

    Python's default parser accepts those non-standard extensions,
    which other JSON readers reject or silently collapse. A number
    whose exponent overflows to infinity (``1e400``) is likewise
    rejected: it is finite in the text but not in any reader that
    parses it into a double, so the value would silently change.
    """
    def _reject_constant(name):
        raise ValueError(f"non-standard JSON constant: {name}")

    def _finite_float(text):
        value = float(text)
        if value in (float("inf"), float("-inf")):
            raise ValueError(f"JSON number out of range: {text}")
        return value

    def _no_duplicate_keys(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate JSON key: {key!r}")
            obj[key] = value
        return obj

    return json.loads(text, parse_constant=_reject_constant,
                      parse_float=_finite_float,
                      object_pairs_hook=_no_duplicate_keys)


def _load_json_file(path: Path, max_bytes: int = MAX_JSON_BYTES,
                    chunk_size: int = CHUNK_SIZE):
    """Strict-parse a JSON file read in chunks, capped at max_bytes.

    JSON parsing needs the whole document, so memory is bounded by
    the cap rather than by however large the file on disk is.
    """
    size = path.stat().st_size
    if size > max_bytes:
        raise JsonTooLargeError(
            f"file is {size} bytes, larger than the {max_bytes} byte "
            "limit; content was not checked")
    parts = list(_iter_decoded_chunks(path, chunk_size, max_bytes))
    return _strict_json_loads("".join(parts))


def _version_tuple(version) -> tuple | None:
    """(major, minor, patch) of an X.Y.Z string, else None."""
    if not isinstance(version, str):
        return None
    match = re.fullmatch(r"([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})",
                         version)
    return tuple(int(part) for part in match.groups()) if match else None


def _version_problem(version) -> str | None:
    """Why a file written by this tool's `version` cannot be read.

    Files from an older compatible release are fine: refusing them
    would force users to record a new reference after every upgrade,
    baking in whatever got damaged since the last one. A newer
    release may have changed the format, so it is not guessed at.
    """
    parsed = _version_tuple(version)
    if parsed is None:
        return (f"version {version!r} does not match this tool "
                f"({__version__}): it is missing or not valid")
    if parsed > _version_tuple(__version__):
        return (f"version {version!r} does not match this tool "
                f"({__version__}): it is newer; upgrade the tool")
    if parsed < OLDEST_COMPATIBLE_VERSION:
        return (f"version {version!r} does not match this tool "
                f"({__version__}): it is too old; record it again")
    return None


def _normalize_rel_path(path: str) -> str:
    """Canonical form of a manifest/baseline relative POSIX path.

    Hand-edited manifests and baselines may spell one file several
    ways (``./a.md``, ``sub//b.md``, ``sub/./b.md``, ``a/../b.md``);
    collapse those to the spelling the scanner produces so
    comparison and baseline suppression do not depend on which
    spelling was written. A ``..`` segment that resolves inside the
    folder cancels the segment before it, but one that would escape
    the folder is preserved (``a/../../b.md`` becomes ``../b.md``),
    as is a leading ``/``, so absolute or escaping paths still never
    match a file inside the folder.
    """
    absolute = path.startswith("/")
    parts = []
    for seg in path.split("/"):
        if seg in ("", "."):
            continue
        if seg == ".." and parts and parts[-1] != "..":
            parts.pop()
        elif seg == ".." and absolute:
            continue  # "/.." is still the root, like POSIX resolution
        else:
            parts.append(seg)
    normalized = "/".join(parts) or "."
    return "/" + normalized if absolute else normalized


_ISO8601_DATETIME_RE = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[Tt ]"
    r"(\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?"
    r"([Zz]|[+-]\d{2}(?::?\d{2})?)?")


def _is_iso8601_datetime(value: str) -> bool:
    """True for an ISO 8601 date-time such as 2026-12-20T00:00:00+09:00.

    A date alone is not a date-time, and out-of-range fields
    (month 13, hour 25) are refused, so a hand-edited manifest
    cannot claim a ``generated_at`` that is not the timestamp it
    purports to be. Checked with a pattern plus field ranges
    instead of ``datetime.fromisoformat`` so the verdict does not
    depend on the Python version's parser leniency.
    """
    match = _ISO8601_DATETIME_RE.fullmatch(value)
    if match is None:
        return False
    year, month, day, hour, minute = (
        int(match.group(i)) for i in range(1, 6))
    second = int(match.group(6)) if match.group(6) else 0
    # Days per month, with the Gregorian leap-year rule for February.
    month_days = [31, 29 if year % 4 == 0 and (
        year % 100 != 0 or year % 400 == 0) else 28,
        31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    if not (1 <= month <= 12 and 1 <= day <= month_days[month - 1]
            and hour <= 23 and minute <= 59 and second <= 60):
        return False
    offset = match.group(7)
    if offset and offset not in ("Z", "z"):
        digits = offset[1:].replace(":", "")
        offset_hour = int(digits[:2])
        offset_minute = int(digits[2:]) if len(digits) > 2 else 0
        if offset_hour > 23 or offset_minute > 59:
            return False
    return True


def _path_key(path: str) -> str:
    # Manifests written on one OS may store NFD paths while the folder
    # on another OS yields NFC (or vice versa); compare normalized.
    # The spelling is canonicalized the same way for manifest,
    # baseline, and on-disk paths (see _normalize_rel_path).
    return unicodedata.normalize("NFC", _normalize_rel_path(path))


def _normalize_pattern(pattern: str) -> str:
    while pattern.startswith("./"):
        pattern = pattern[2:]
    return unicodedata.normalize("NFC", pattern.rstrip("/"))


def _normalized_patterns(patterns) -> tuple:
    return tuple(pat for pat in
                 (_normalize_pattern(p) for p in patterns or ()) if pat)


def _pattern_matches_self(rel: str, normalized_patterns) -> bool:
    """True if rel itself matches a pre-normalized --exclude pattern.

    Only the path itself is tested, not its parent folders; the
    walker prunes a matching folder before descending, so a path
    under a matching folder is never reached and testing parents
    again would only repeat that work for every entry (which made
    scanning a deeply nested tree cubic in its depth).
    """
    if not normalized_patterns:
        return False
    rel = unicodedata.normalize("NFC", rel)
    return any(fnmatch.fnmatchcase(rel, pat)
               for pat in normalized_patterns)


def _pattern_matches(rel: str, patterns) -> bool:
    """True if a relative POSIX path matches an --exclude pattern.

    Matching is fnmatchcase against the whole relative path, so ``*``
    also crosses ``/`` (``*.tmp`` matches at any depth). A pattern
    matching a parent folder excludes everything under it, so naming
    a folder (``cache`` or ``cache/``) prunes its whole subtree.
    """
    normalized = _normalized_patterns(patterns)
    if not normalized:
        return False
    rel = unicodedata.normalize("NFC", rel)
    if any(fnmatch.fnmatchcase(rel, pat) for pat in normalized):
        return True
    # Parent folders, built up one segment at a time instead of
    # re-joining every prefix from scratch.
    prefix = ""
    for seg in rel.split("/")[:-1]:
        prefix = seg if not prefix else prefix + "/" + seg
        if any(fnmatch.fnmatchcase(prefix, pat) for pat in normalized):
            return True
    return False


def _manifest_path_excluded(path: str, patterns) -> bool:
    # Manifest paths escape "%" as "%25" (see scan), while the user
    # writes the pattern against the real filename, so also try the
    # pattern with "%" escaped the same way.
    path = _normalize_rel_path(path)
    if _pattern_matches(path, patterns):
        return True
    escaped = [p.replace("%", "%25") for p in patterns or () if "%" in p]
    return bool(escaped) and _pattern_matches(path, escaped)


def iter_files(root: Path, exclude: set, walk_errors: list | None = None,
               exclude_patterns=()):
    """Yield (path, relative POSIX path, name, is_dir, is_symlink).

    The relative path is carried along from the walk instead of
    being recomputed per entry, and entries are classified from
    the directory listing (``os.scandir``) instead of stat-ing
    each full path again: ``Path.relative_to`` walks the parent
    chain constructing a Path per level, and a stat of a path
    800 folders deep makes the kernel resolve all 800 components,
    so doing either for every entry of a deeply nested tree made
    scanning cubic in the depth -- a single file 800 folders
    down took about 30 seconds. The traversal order matches the
    old ``os.walk`` one: a folder's subfolders (sorted), then its
    files (sorted), then each subfolder in turn. Symlinked and
    excluded folders are yielded or pruned respectively but never
    descended into.
    """
    patterns = _normalized_patterns(exclude_patterns)
    stack = [(str(root), "")]
    while stack:
        dirpath, rel_dirpath = stack.pop()
        try:
            with os.scandir(dirpath) as it:
                entries = list(it)
        except OSError as exc:
            if walk_errors is not None:
                walk_errors.append(exc)
            continue
        dirs = []
        files = []
        for entry in entries:
            try:
                is_dir = entry.is_dir()
            except OSError:
                is_dir = False
            (dirs if is_dir else files).append(entry)
        dirs.sort(key=lambda e: e.name)
        files.sort(key=lambda e: e.name)
        # A matching folder is pruned here, so entries below it are
        # never reached and only each entry's own path needs
        # testing against the patterns.
        kept = []
        for entry in dirs:
            rel_dir = rel_dirpath + "/" + entry.name \
                if rel_dirpath else entry.name
            if _pattern_matches_self(rel_dir, patterns):
                continue
            try:
                is_link = entry.is_symlink()
            except OSError:
                is_link = False
            # dirs: symlink reported, plain dirs collision-checked
            yield entry.path, rel_dir, entry.name, True, is_link
            if not is_link:
                kept.append((entry.path, rel_dir))
        for entry in files:
            rel = rel_dirpath + "/" + entry.name \
                if rel_dirpath else entry.name
            if _pattern_matches_self(rel, patterns):
                continue
            if exclude:
                try:
                    if Path(entry.path).resolve() in exclude:
                        continue
                except (OSError, RuntimeError):
                    pass
            try:
                is_link = entry.is_symlink()
            except OSError:
                is_link = False
            yield entry.path, rel, entry.name, False, is_link
        stack.extend(reversed(kept))

def _epub_mimetype_ok(zf: zipfile.ZipFile) -> bool:
    """Stream-check the EPUB mimetype member without loading it whole.

    The content must be exactly b"application/epub+zip" -- the EPUB
    spec allows no surrounding whitespace, so even a trailing
    newline is a mismatch. A crafted member could decompress to
    gigabytes, so reading stops as soon as the content is longer
    than the expected value or differs from it.
    """
    expected = b"application/epub+zip"
    seen = bytearray()
    with zf.open("mimetype") as fh:
        while len(seen) <= len(expected):
            chunk = fh.read(min(CHUNK_SIZE, len(expected) + 1 - len(seen)))
            if not chunk:
                break
            seen += chunk
    return bytes(seen) == expected


def _zip_member_escapes(name: str) -> bool:
    """True if a ZIP member name would land outside the extract folder.

    This tool never extracts, so such a member is harmless here, but
    another tool unpacking the archive naively could write outside
    the destination ("../evil.txt", "/abs.txt", "C:\\evil.txt").
    Both "/" and "\\" count as separators, since Windows extractors
    honour the latter.
    """
    if name.startswith(("/", "\\")):
        return True
    if len(name) >= 2 and name[1] == ":" and name[0].isalpha():
        return True
    return ".." in name.replace("\\", "/").split("/")


def _zip_member_collision_key(name: str) -> str:
    """Key under which two ZIP member names land on one path.

    Extractors resolve ``./`` prefixes, duplicate slashes, and
    ``a/../`` segments before writing, Windows extractors also
    treat ``\\`` as a separator and strip trailing spaces and
    dots from each path segment, and case-insensitive or
    NFC-normalizing filesystems fold names that differ only in
    case or Unicode normalization. Two distinct member names
    sharing this key therefore overwrite each other on
    extraction even though neither name is duplicated exactly.
    A pure ``.`` or ``..`` segment is kept as is, so an escaping
    path does not fold onto an absolute one.
    """
    normalized = _normalize_rel_path(name.replace("\\", "/"))
    stripped = "/".join(
        seg if seg in (".", "..") else seg.rstrip(" .")
        for seg in normalized.split("/"))
    normalized = _normalize_rel_path(stripped)
    return unicodedata.normalize("NFC", normalized).casefold()


def _zip_member_name_has_control(name: str) -> bool:
    """True if a ZIP member name contains a control character.

    Extractors disagree on rejecting, stripping, or keeping
    control characters (other than NUL, which has its own
    check) in a member name, so the extracted result can
    differ by tool.
    """
    return any(unicodedata.category(ch) == "Cc" for ch in name)


def _zip_member_name_has_nul(zf: zipfile.ZipFile) -> bool:
    """True if a raw ZIP member name contains a NUL byte.

    zipfile truncates member names at the first NUL when reading,
    so "a\\x00b.txt" surfaces as plain "a" and the damage is
    invisible through namelist(); extractors disagree on
    truncating, rejecting, or keeping the rest of the name, so
    the extracted result can differ by tool. The local and
    central-directory headers are therefore read raw, following
    their declared name lengths, so a NUL in member data, an
    extra field, or a comment does not count. A header that does
    not parse as expected simply ends that part of the check
    rather than guessing.
    """
    fh = zf.fp
    if fh is None:
        return False
    try:
        for info in zf.infolist():
            fh.seek(info.header_offset)
            header = fh.read(30)
            if len(header) < 30 or header[:4] != b"PK\x03\x04":
                continue
            name_len = int.from_bytes(header[26:28], "little")
            if b"\x00" in fh.read(name_len):
                return True
        start_dir = getattr(zf, "start_dir", None)
        if start_dir is None:
            return False
        fh.seek(start_dir)
        for _ in zf.infolist():
            header = fh.read(46)
            if len(header) < 46 or header[:4] != b"PK\x01\x02":
                break
            name_len = int.from_bytes(header[28:30], "little")
            extra_len = int.from_bytes(header[30:32], "little")
            comment_len = int.from_bytes(header[32:34], "little")
            if b"\x00" in fh.read(name_len):
                return True
            fh.seek(extra_len + comment_len, os.SEEK_CUR)
    except OSError:
        return False
    return False


def _zip_member_special_kind(info: zipfile.ZipInfo):
    """Kind label if a ZIP member is a Unix special file, else None.

    Only creator system 3 (Unix) defines the high half of
    external_attr as a Unix mode; the same bits from another
    creator system are not a mode and must not be read as one.
    This tool never extracts, but an extractor that restores a
    symbolic link could then write through it to outside the
    destination, and one that restores a FIFO, device, or socket
    creates a special file where a plain file was expected.
    """
    if info.create_system != 3:
        return None
    mode = info.external_attr >> 16
    if stat.S_ISLNK(mode):
        return "symbolic link"
    if stat.S_ISFIFO(mode):
        return "FIFO"
    if stat.S_ISCHR(mode):
        return "character device"
    if stat.S_ISBLK(mode):
        return "block device"
    if stat.S_ISSOCK(mode):
        return "socket"
    return None


def _zip_bomb_size(zf: zipfile.ZipFile, archive_size: int) -> int:
    """Total expanded size if the archive looks like a bomb, else 0.

    zipfile never reads a member past its declared size, so the
    declared sizes bound the work a CRC check would do.
    """
    expanded = sum(info.file_size for info in zf.infolist())
    if expanded > MAX_ZIP_EXPANDED_BYTES and \
            expanded > archive_size * MAX_ZIP_EXPANSION_RATIO:
        return expanded
    return 0


def _pdf_has_eof(fh, size: int) -> bool:
    """Search backwards for %%EOF, at most PDF_EOF_SEARCH_BYTES.

    Trailing data after %%EOF is common enough that a fixed small
    tail window false-positives; searching chunk by chunk backwards
    finds the trailer without loading the whole file, and the byte
    cap keeps the search bounded on huge files.
    """
    marker = b"%%EOF"
    floor = max(0, size - PDF_EOF_SEARCH_BYTES)
    end = size
    carry = b""  # first bytes of the chunk after the current one
    while end > floor:
        start = max(floor, end - CHUNK_SIZE)
        fh.seek(start)
        data = fh.read(end - start)
        if marker in data + carry:
            return True
        carry = data[:len(marker) - 1]
        end = start
    return False


def scan(root: Path, exclude: set | None = None,
         exclude_patterns=()) -> ScanResult:
    exclude = exclude or set()
    root_str = str(root)
    if _has_surrogate(root_str):
        raw = root_str.encode("utf-8", "surrogateescape")
        root_str = "".join("%25" if b == 37 else chr(b) if b < 128 else f"%{b:02X}" for b in raw)
    result = ScanResult(root=root_str)
    seen_hash: dict = {}
    seen_folded: dict = {}
    seen_exact: set = set()

    def check_collision(finding_path: str, candidate: str,
                        subject: str) -> None:
        # Every entry kind occupies a path, so files, folders,
        # symlinks, and special files all take part: moving the
        # folder to a case-insensitive or NFC-normalizing
        # filesystem collides a symlink or FIFO with a same-folded
        # file or folder just as surely as two regular files.
        if candidate in seen_exact:
            return  # this exact path is already registered
        folded = unicodedata.normalize("NFC", candidate).casefold()
        if folded in seen_folded and seen_folded[folded] != candidate:
            result.findings.append(Finding(
                "NED005", "error", finding_path,
                f"{subject} collides with {seen_folded[folded]} on "
                "case-insensitive or NFC-normalizing filesystems"))
        else:
            seen_folded.setdefault(folded, candidate)
            seen_exact.add(candidate)

    walk_errors: list = []
    for path_str, rel_entry, name, entry_is_dir, entry_is_link in \
            iter_files(root, exclude, walk_errors, exclude_patterns):
        if entry_is_dir and not entry_is_link:
            rel_dir = rel_entry
            if not _has_surrogate(rel_dir):
                rel_dir = rel_dir.replace("%", "%25")
            if _has_surrogate(rel_dir):
                raw = rel_dir.encode("utf-8", "surrogateescape")
                rel_dir = "".join("%25" if b == 37 else chr(b) if b < 128
                                  else f"%{b:02X}" for b in raw)
                result.findings.append(Finding(
                    "NED013", "warning", rel_dir,
                    "folder name is not valid UTF-8"))
            check_collision(rel_dir, rel_dir, "folder name")
            problem = _windows_name_problem(name)
            if problem:
                result.findings.append(Finding(
                    "NED017", "warning", rel_dir, problem))
            continue
        rel = rel_entry
        # Keep the on-disk spelling for length checks: the escaped
        # form below expands "%" to "%25" (and non-UTF-8 bytes to
        # "%XX"), which must not inflate the NED012 path length.
        raw_rel = rel
        if not _has_surrogate(rel):
            rel = rel.replace("%", "%25")
        if _has_surrogate(rel):
            result.findings.append(Finding(
                "NED013", "warning",
                "".join("%25" if b == 37 else chr(b) if b < 128
                        else f"%{b:02X}"
                        for b in rel.encode("utf-8", "surrogateescape")),
                "filename is not valid UTF-8"))
            raw = rel.encode("utf-8", "surrogateescape")
            rel = "".join("%25" if b == 37 else chr(b) if b < 128 else f"%{b:02X}" for b in raw)
        problem = _windows_name_problem(name)
        if problem:
            result.findings.append(Finding(
                "NED017", "warning", rel, problem))
        is_link = entry_is_link
        mode = None
        lstat_exc = None
        if not is_link:
            try:
                mode = os.lstat(path_str).st_mode
            except OSError as exc:
                lstat_exc = exc
        # Register the path for collision checking before the
        # symlink/special/unreadable branches below continue, so
        # those entries collide (NED005) with a same-folded file,
        # folder, symlink, or special file instead of passing.
        subject = "path" if is_link or (
            mode is not None and not stat.S_ISREG(mode)) else "filename"
        check_collision(rel, rel, subject)
        if is_link:
            result.findings.append(Finding(
                "NED009", "warning", rel,
                "symbolic link; target content was not checked"))
            try:
                target = _encode_surrogates(os.readlink(path_str))
            except OSError:
                target = None
            result.links.append(LinkEntry(rel, "symlink", target))
            continue
        if lstat_exc is not None:
            result.findings.append(Finding(
                "NED009", "error", rel,
                f"unreadable file: {lstat_exc.strerror or lstat_exc}"))
            continue
        if not stat.S_ISREG(mode):
            result.findings.append(Finding(
                "NED009", "warning", rel,
                "special file (FIFO/device/socket); content was not checked"))
            result.links.append(LinkEntry(rel, "special", None))
            continue
        p = Path(path_str)
        try:
            size = p.stat().st_size
            digest = _sha256(p)
        except OSError as exc:
            result.findings.append(Finding(
                "NED009", "error", rel, f"unreadable file: {exc.strerror or exc}"))
            continue
        result.files.append(FileEntry(rel, size, digest))

        suffix = _effective_suffix(name)
        if size == 0:
            result.findings.append(Finding(
                "NED001", "warning", rel, "empty file (0 bytes)"))
        elif _is_bom_only_text_file(p, size, suffix):
            result.findings.append(Finding(
                "NED001", "warning", rel,
                "empty file (byte-order mark only, no content)"))
        elif digest in seen_hash:
            result.findings.append(Finding(
                "NED002", "warning", rel,
                f"duplicate content of {seen_hash[digest]}"))
        else:
            seen_hash[digest] = rel

        prefix = ""
        for seg in rel.split("/")[:-1]:
            prefix = seg if not prefix else prefix + "/" + seg
            check_collision(rel, prefix, "folder name")

        if rel.rstrip(" .").lower().endswith(TEMP_SUFFIXES):
            result.findings.append(Finding(
                "NED011", "warning", rel,
                "looks like an unfinished download or temporary file"))
        if len(raw_rel) > 240:
            result.findings.append(Finding(
                "NED012", "warning", rel,
                f"relative path is {len(raw_rel)} characters; "
                "may break on Windows"))

        if suffix == ".json":
            # An empty .json is not valid JSON, so it is an error
            # (NED003), not only the generic empty-file warning.
            # Over-cap JSON is likewise NED003: it was not checked,
            # and loading it whole could exhaust memory.
            try:
                if size > MAX_JSON_BYTES:
                    raise JsonTooLargeError(
                        f"JSON file is {size} bytes, larger than the "
                        f"{MAX_JSON_BYTES} byte limit; "
                        "content was not checked")
                _load_json_file(p, max_bytes=MAX_JSON_BYTES)
            except (ValueError, UnicodeDecodeError, RecursionError) as exc:
                result.findings.append(Finding(
                    "NED003", "error", rel, f"broken JSON: {exc}"))
            except OSError as exc:
                result.findings.append(Finding(
                    "NED009", "error", rel,
                    f"unreadable file: {exc.strerror or exc}"))
        elif suffix in ZIP_REQUIRED_MEMBERS:
            # Likewise an empty .zip/.docx/... cannot be a valid
            # container, so it is NED004 error, not just NED001.
            try:
                escaping_members = []
                special_members = []
                with zipfile.ZipFile(p) as zf:
                    member_names = zf.namelist()
                    names = set(member_names)
                    # An empty member name has no path an extractor
                    # can write to; tools disagree on skipping,
                    # renaming, or failing, so the container is
                    # broken either way.
                    has_empty_member = "" in names
                    # zipfile truncates names at a NUL byte, so
                    # this needs the raw headers (see helper).
                    has_nul_member = _zip_member_name_has_nul(zf)
                    has_control_member = any(
                        _zip_member_name_has_control(m)
                        for m in member_names)
                    escaping_members = [m for m in member_names
                                        if _zip_member_escapes(m)]
                    special_members = [
                        (info.filename, kind)
                        for info in zf.infolist()
                        if (kind := _zip_member_special_kind(info))]
                    missing = [m for m in ZIP_REQUIRED_MEMBERS[suffix]
                               if m not in names]
                    # A duplicated required member makes which copy a
                    # reader uses ambiguous (the EPUB mimetype case
                    # below keeps its own message).
                    duplicated_required = [
                        m for m in ZIP_REQUIRED_MEMBERS[suffix]
                        if member_names.count(m) > 1
                        and not (suffix == ".epub" and m == "mimetype")]
                    # Any duplicated member name is ambiguous: an
                    # extractor may keep either copy, so the result
                    # can differ by tool even when the member is not
                    # one this format requires.
                    member_counts = {}
                    for m in member_names:
                        member_counts[m] = member_counts.get(m, 0) + 1
                    duplicated_members = [
                        m for m, count in member_counts.items()
                        if count > 1]
                    # Distinct names can still land on one extracted
                    # path once ./, //, and a/../ segments resolve,
                    # once Windows strips trailing spaces/dots from
                    # each segment, or on case-insensitive /
                    # NFC-normalizing filesystems; extraction then
                    # keeps only one copy, like an exact duplicate.
                    collision_groups = {}
                    for m in member_names:
                        if m:
                            collision_groups.setdefault(
                                _zip_member_collision_key(m),
                                set()).add(m)
                    colliding_members = [
                        m for group in collision_groups.values()
                        if len(group) > 1 for m in sorted(group)]
                    epub_bad_mimetype = False
                    epub_mimetype_compressed = False
                    epub_mimetype_not_first = False
                    epub_mimetype_duplicated = False
                    if suffix == ".epub" and "mimetype" in names:
                        # A second mimetype member makes which one a
                        # reader sniffs ambiguous; the spec allows
                        # exactly one.
                        epub_mimetype_duplicated = \
                            zf.namelist().count("mimetype") > 1
                        # The EPUB spec also requires mimetype to be
                        # the first member, at a fixed offset.
                        epub_mimetype_not_first = \
                            zf.namelist()[0] != "mimetype"
                        epub_bad_mimetype = not _epub_mimetype_ok(zf)
                        # The EPUB spec requires the mimetype member
                        # to be stored uncompressed so readers can
                        # sniff the format at a fixed offset.
                        epub_mimetype_compressed = \
                            zf.getinfo("mimetype").compress_type != \
                            zipfile.ZIP_STORED
                    bomb_size = _zip_bomb_size(zf, size)
                    bad = None if missing or bomb_size \
                        else zf.testzip()
                if has_empty_member:
                    result.findings.append(Finding(
                        "NED004", "error", rel,
                        f"broken {suffix[1:].upper()}: empty "
                        "member name"))
                elif has_nul_member:
                    result.findings.append(Finding(
                        "NED004", "error", rel,
                        f"broken {suffix[1:].upper()}: member "
                        "name contains a NUL byte"))
                elif has_control_member:
                    result.findings.append(Finding(
                        "NED004", "error", rel,
                        f"broken {suffix[1:].upper()}: member "
                        "name contains a control character"))
                elif missing:
                    result.findings.append(Finding(
                        "NED004", "error", rel,
                        f"broken {suffix[1:].upper()}: missing required "
                        f"member(s): {', '.join(missing)}"))
                elif epub_mimetype_duplicated:
                    result.findings.append(Finding(
                        "NED004", "error", rel,
                        "broken EPUB: duplicate mimetype members"))
                elif epub_mimetype_not_first:
                    result.findings.append(Finding(
                        "NED004", "error", rel,
                        "broken EPUB: mimetype member is not the "
                        "first member"))
                elif epub_bad_mimetype:
                    result.findings.append(Finding(
                        "NED004", "error", rel,
                        "broken EPUB: mimetype member is not "
                        "application/epub+zip"))
                elif epub_mimetype_compressed:
                    result.findings.append(Finding(
                        "NED004", "error", rel,
                        "broken EPUB: mimetype member is compressed; "
                        "it must be stored uncompressed"))
                elif duplicated_required:
                    result.findings.append(Finding(
                        "NED004", "error", rel,
                        f"broken {suffix[1:].upper()}: duplicate "
                        f"required member(s): "
                        f"{', '.join(duplicated_required)}"))
                elif duplicated_members:
                    result.findings.append(Finding(
                        "NED004", "error", rel,
                        f"broken {suffix[1:].upper()}: duplicate "
                        f"member(s): {', '.join(duplicated_members)}"))
                elif colliding_members:
                    result.findings.append(Finding(
                        "NED004", "error", rel,
                        f"broken {suffix[1:].upper()}: member "
                        "path(s) collide after normalization, "
                        "trailing space/dot stripping, or differ "
                        "only in case or Unicode "
                        f"normalization: "
                        f"{', '.join(colliding_members)}"))
                elif bad is not None:
                    result.findings.append(Finding(
                        "NED004", "error", rel, f"corrupt ZIP member: {bad}"))
                if bomb_size:
                    result.findings.append(Finding(
                        "NED004", "warning", rel,
                        f"ZIP expands to {bomb_size} bytes, over "
                        f"{MAX_ZIP_EXPANSION_RATIO} times its own size; "
                        "possible decompression bomb, so member CRCs "
                        "were not checked"))
                for member in escaping_members:
                    result.findings.append(Finding(
                        "NED018", "warning", rel,
                        "ZIP member path escapes the extraction "
                        f"folder: {member.replace('%', '%25')}"))
                for member, kind in special_members:
                    if kind == "symbolic link":
                        detail = ("extraction could follow it "
                                  "outside the extraction folder")
                    else:
                        detail = ("extraction could create a "
                                  "special file in the extraction "
                                  "folder")
                    result.findings.append(Finding(
                        "NED018", "warning", rel,
                        f"ZIP member is a {kind}; {detail}: "
                        f"{member.replace('%', '%25')}"))
            except (zipfile.BadZipFile, OSError, RuntimeError,
                    zlib.error, lzma.LZMAError, NotImplementedError) as exc:
                result.findings.append(Finding(
                    "NED004", "error", rel, f"broken ZIP: {exc}"))
        elif suffix == ".pdf":
            try:
                with p.open("rb") as fh:
                    head = fh.read(1024)
                    has_eof = _pdf_has_eof(fh, size)
            except OSError as exc:
                result.findings.append(Finding(
                    "NED009", "error", rel,
                    f"unreadable file: {exc.strerror or exc}"))
            else:
                if b"%PDF-" not in head:
                    result.findings.append(Finding(
                        "NED015", "error", rel,
                        "broken PDF: missing %PDF- header"))
                elif not PDF_HEADER_RE.search(head):
                    result.findings.append(Finding(
                        "NED015", "error", rel,
                        "broken PDF: %PDF- header has no "
                        "numeric version (expected %PDF-<major>.<minor>)"))
                elif not has_eof:
                    result.findings.append(Finding(
                        "NED015", "error", rel,
                        "broken PDF: missing %%EOF trailer "
                        "(truncated?)"))
        elif suffix in TEXT_SUFFIXES and size > 0:
            try:
                _validate_text_file(p)
            except UnicodeDecodeError:
                result.findings.append(Finding(
                    "NED013", "warning", rel,
                    "text file is not valid UTF-8 or BOM-marked "
                    "UTF-16/UTF-32"))
            except OSError as exc:
                result.findings.append(Finding(
                    "NED009", "error", rel,
                    f"unreadable file: {exc.strerror or exc}"))

    for exc in walk_errors:
        bad = getattr(exc, "filename", None) or str(root)
        try:
            rel_bad = Path(bad).relative_to(root).as_posix()
        except ValueError:
            rel_bad = str(bad)
        if _has_surrogate(rel_bad):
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
    result.links.sort(key=lambda f: f.path)
    result.findings.sort(key=lambda f: (f.path, f.code))
    return result


def make_manifest(result: ScanResult) -> dict:
    return {
        "tool": "notebooklm-export-doctor",
        "version": __version__,
        "file_count": len(result.files),
        "total_bytes": sum(f.size for f in result.files),
        "files": [f.to_dict() for f in result.files],
        "link_count": len(result.links),
        "links": [f.to_dict() for f in result.links],
    }


def compare_manifest(result: ScanResult, manifest: dict,
                     exclude_patterns=()) -> list:
    findings = []
    # Entries matching --exclude are ignored entirely (including for
    # duplicate detection), so excluding a file that an older
    # manifest still lists never reports it missing or changed, and
    # an excluded file on disk is never reported as added.
    # Keys are NFC-normalized so a manifest written with NFD paths
    # (e.g. from macOS) still matches NFC paths on disk, and a
    # manifest listing both forms of one path is a duplicate.
    expected = {}
    for entry in manifest["files"]:
        path = entry["path"]
        if _manifest_path_excluded(path, exclude_patterns):
            continue
        path = _normalize_rel_path(path)
        key = _path_key(path)
        if key in expected:
            findings.append(Finding(
                "NED014", "error", path,
                "duplicate path entry in the manifest"))
            continue
        expected[key] = (path, entry)
    actual = {}
    for f in result.files:
        actual.setdefault(_path_key(f.path), f)
    for key in sorted(expected):
        path, exp = expected[key]
        if key not in actual:
            findings.append(Finding(
                "NED006", "error", path,
                "file listed in the manifest is missing"))
        else:
            act = actual[key]
            if exp.get("sha256") != act.sha256 or exp.get("size") != act.size:
                findings.append(Finding(
                    "NED007", "error", path,
                    "file changed since the snapshot (size or hash differs)"))
    for key in sorted(actual):
        if key not in expected and not _manifest_path_excluded(
                actual[key].path, exclude_patterns):
            findings.append(Finding(
                "NED008", "warning", actual[key].path,
                "file is not listed in the manifest (added since snapshot)"))
    if "links" in manifest:
        expected_links = {}
        for entry in manifest["links"]:
            path = entry["path"]
            if _manifest_path_excluded(path, exclude_patterns):
                continue
            path = _normalize_rel_path(path)
            key = _path_key(path)
            if key in expected_links or key in expected:
                findings.append(Finding(
                    "NED014", "error", path,
                    "duplicate path entry in the manifest"))
                continue
            expected_links[key] = (path, entry)
        actual_links = {}
        for f in result.links:
            actual_links.setdefault(_path_key(f.path), f)
        for key in sorted(expected_links):
            path, exp = expected_links[key]
            if key not in actual_links:
                findings.append(Finding(
                    "NED006", "error", path,
                    "symlink or special file listed in the manifest "
                    "is missing"))
            else:
                act = actual_links[key]
                if exp.get("kind") != act.kind or \
                        exp.get("target") != act.target:
                    findings.append(Finding(
                        "NED007", "error", path,
                        "symlink or special file changed since the "
                        "snapshot (kind or target differs)"))
        for key in sorted(actual_links):
            if key not in expected_links and not _manifest_path_excluded(
                    actual_links[key].path, exclude_patterns):
                findings.append(Finding(
                    "NED008", "warning", actual_links[key].path,
                    "symlink or special file is not listed in the "
                    "manifest (added since snapshot)"))
    return findings


class BaselineError(ValueError):
    """A baseline file is missing, unreadable, or malformed."""


def load_baseline(path: Path) -> list:
    """Load and validate a baseline file. Returns [(code, path), ...].

    The format is the one ``--write-baseline`` writes: a JSON object
    with a ``findings`` list of ``{"code": ..., "path": ...}``
    entries. Anything else -- a missing or non-regular file,
    invalid or non-standard JSON, a baseline written by another
    tool or another version of this tool (or with no ``tool`` or
    ``version`` at all), a JSON check report or manifest passed
    as a baseline (its ``root``/``files`` key marks it as a
    different kind of tool output, even though a report's
    findings otherwise load as baseline entries), a malformed
    entry, or an entry whose
    ``code`` is not one of NED001--NED018 -- raises BaselineError,
    which the CLI reports as a usage error (exit 2) instead of
    guessing.
    A baseline from an older compatible version is accepted.
    """
    if _is_symlink(path) or not path.exists() or \
            not stat.S_ISREG(path.lstat().st_mode):
        raise BaselineError(
            f"cannot read baseline {path}: not a regular file")
    try:
        data = _load_json_file(path, max_bytes=MAX_BASELINE_BYTES)
    except (OSError, ValueError, UnicodeDecodeError,
            RecursionError) as exc:
        raise BaselineError(f"cannot read baseline {path}: {exc}")
    return _baseline_entries(data, path)


def _baseline_entries(data, path: Path) -> list:
    """Validate a parsed baseline document; see load_baseline."""
    if not isinstance(data, dict):
        raise BaselineError(
            f"baseline {path} must be a JSON object with a "
            "'findings' list")
    if "root" in data or "files" in data:
        # A JSON check report carries "root" and a manifest
        # carries "files"; both name this tool, and a report's
        # findings entries otherwise load as baseline entries,
        # so without this a report passed to --baseline would
        # silently suppress the findings it lists.
        raise BaselineError(
            f"baseline {path} is not a baseline: it has a "
            "'root'/'files' key, like a JSON check report or "
            "manifest; generate one with --write-baseline")
    if data.get("tool") != "notebooklm-export-doctor":
        raise BaselineError(
            f"baseline {path} was written by {data.get('tool')!r}, "
            "not notebooklm-export-doctor")
    problem = _version_problem(data.get("version"))
    if problem:
        raise BaselineError(f"baseline {path}: {problem}")
    entries = data.get("findings")
    if not isinstance(entries, list):
        raise BaselineError(
            f"baseline {path}: 'findings' must be a list")
    pairs = []
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict) \
                or not isinstance(entry.get("code"), str) \
                or not entry.get("code") \
                or not isinstance(entry.get("path"), str) \
                or not entry.get("path"):
            raise BaselineError(
                f"baseline {path}: findings[{i}] must be an object "
                "with string 'code' and 'path'")
        if not BASELINE_CODE_RE.fullmatch(entry["code"]):
            raise BaselineError(
                f"baseline {path}: findings[{i}] code "
                f"{entry['code']!r} is not a check code "
                "(NED001-NED018)")
        pairs.append((entry["code"],
                      _normalize_rel_path(entry["path"])))
    return pairs


def apply_baseline(findings: list, entries: list):
    """Split findings into (kept, suppressed) using baseline entries.

    An entry matches a finding by check code and path (compared
    NFC-normalized and spelling-canonicalized (``./`` prefixes and
    duplicate slashes collapsed, in-folder ``..`` resolved), like
    manifest paths, so a baseline
    written on one OS still matches on another), and each entry
    suppresses at
    most one finding: two identical findings need two entries.
    Entries that match nothing are stale; they are reported once,
    aggregated, as a NED016 info finding so the baseline cannot
    silently rot. The stale notice itself is never suppressed.
    """
    remaining = {}
    for code, path in entries:
        key = (code, _path_key(path))
        remaining[key] = remaining.get(key, 0) + 1
    kept, suppressed = [], []
    for finding in findings:
        key = (finding.code, _path_key(finding.path))
        if finding.code != BASELINE_STALE_CODE and remaining.get(key):
            remaining[key] -= 1
            suppressed.append(finding)
        else:
            kept.append(finding)
    stale = sum(remaining.values())
    if stale:
        kept.append(Finding(
            BASELINE_STALE_CODE, "info", ".",
            f"{stale} baseline "
            f"{'entry' if stale == 1 else 'entries'} no longer "
            "match any finding; remove stale entries from the "
            "baseline file or regenerate it with --write-baseline"))
    return kept, suppressed


def make_baseline(findings: list) -> dict:
    """The baseline document recording these findings.

    Only code and path are recorded, sorted for a stable diff. The
    NED016 stale-baseline notice is never recorded, so it cannot
    perpetuate itself into the next baseline.
    """
    recorded = sorted(
        (f for f in findings if f.code != BASELINE_STALE_CODE),
        key=lambda f: (f.code, f.path))
    return {
        "tool": "notebooklm-export-doctor",
        "version": __version__,
        "findings": [{"code": f.code, "path": f.path}
                     for f in recorded],
    }


def write_baseline(path: Path, findings: list):
    """Write findings as a baseline file, atomically.

    Returns (count, overwrote_existing). Raises BaselineError if
    the target is a symlink or non-regular file, or cannot be
    written; a failed write keeps any previous baseline.
    """
    if _is_symlink(path):
        raise BaselineError(
            f"cannot write baseline {path}: symbolic link")
    overwrote = path.exists()
    if overwrote and not stat.S_ISREG(path.lstat().st_mode):
        raise BaselineError(
            f"cannot write baseline {path}: not a regular file")
    payload = make_baseline(findings)
    try:
        # ensure_ascii keeps the file valid UTF-8 even when a path
        # contains surrogateescape characters (invalid UTF-8
        # filename bytes); the strict JSON reader restores the
        # exact strings, so baseline matching still works.
        _atomic_write(path, lambda fh: fh.write(
            json.dumps(payload, ensure_ascii=True, indent=2) + "\n"))
    except OSError as exc:
        raise BaselineError(f"cannot write baseline {path}: {exc}")
    return len(payload["findings"]), overwrote


def _looks_like_baseline(path: Path) -> bool:
    """True if an existing file is empty or a readable baseline.

    Used by the --write-baseline guard inside the checked folder,
    mirroring the --output report guard: replacing an earlier
    baseline (or an empty placeholder) is fine, silently
    destroying a data file that happens to sit at the target path
    is not. A JSON check report also carries this tool's name and
    a findings list whose entries load as baseline entries, and a
    manifest carries a files list, so either of those keys marks
    the file as a different kind of tool output, not a baseline
    to regenerate.
    """
    try:
        if path.stat().st_size == 0:
            return True
        data = _load_json_file(path, max_bytes=MAX_BASELINE_BYTES)
    except (OSError, ValueError, UnicodeDecodeError,
            RecursionError):
        return False
    if not isinstance(data, dict):
        return False
    try:
        # _baseline_entries rejects a report/manifest by its
        # root/files key, so only a real baseline passes here.
        _baseline_entries(data, path)
    except BaselineError:
        return False
    return True


def render_text(result: ScanResult, findings: list,
                suppressed_count: int | None = None) -> str:
    lines = [f"checked {len(result.files)} file(s), "
             f"{sum(f.size for f in result.files)} byte(s) in {result.root}"]
    for f in findings:
        lines.append(f"{f.severity.upper()} {f.code} {f.path}: {f.message}")
    counts = {s: sum(1 for f in findings if f.severity == s)
              for s in ("error", "warning", "info")}
    summary = (f"result: {counts['error']} error(s), "
               f"{counts['warning']} warning(s), {counts['info']} info")
    if suppressed_count is not None:
        # A baseline was applied: always show how much it hid, even
        # when that is nothing, so suppression is never silent.
        summary += f", {suppressed_count} suppressed (baseline)"
    lines.append(summary)
    return "\n".join(lines)


# SARIF rule metadata for every check code. The default level is the
# usual severity; each result carries its own level, which matters
# for NED009 (warning for a symlink, error for an unreadable file).
SARIF_RULES = [
    ("NED001", "warning", "Empty file"),
    ("NED002", "warning", "Duplicate content (same SHA-256)"),
    ("NED003", "error", "Broken or non-standard JSON"),
    ("NED004", "error", "Broken or corrupt ZIP-family container"),
    ("NED005", "error", "Filename collision (case / NFC normalization)"),
    ("NED006", "error", "File in manifest is missing"),
    ("NED007", "error", "File changed since snapshot"),
    ("NED008", "warning", "File added since snapshot"),
    ("NED009", "warning",
     "Symlink not followed, special file not opened, or unreadable file"),
    ("NED010", "warning", "No files found"),
    ("NED011", "warning", "Unfinished download or temporary file"),
    ("NED012", "warning", "Very long relative path (Windows risk)"),
    ("NED013", "warning", "Text file or filename is not valid UTF-8"),
    ("NED014", "error", "Duplicate path entry in the manifest"),
    ("NED015", "error", "Broken PDF (missing header or trailer)"),
    ("NED016", "note", "Stale baseline entries"),
    ("NED017", "warning",
     "Windows reserved name, forbidden character, or trailing "
     "space/dot in filename"),
    ("NED018", "warning",
     "ZIP member path escapes the extraction folder or member "
     "is a symbolic link or other special file"),
]
SARIF_LEVELS = {"error": "error", "warning": "warning", "info": "note"}
# pchar characters that may stay literal in a URI path segment. ":"
# is deliberately encoded so a first segment like "a:b.md" cannot be
# misread as a URI scheme.
_SARIF_URI_SAFE = "-._~!$&'()*+,;=@"


def _sarif_uri(path: str) -> str:
    """Percent-encode a finding path into a valid uri-reference.

    Finding paths already escape "%" as "%25" and raw non-UTF-8
    bytes as "%XX"; those triplets are kept as-is so they are not
    double-encoded. Everything else outside the pchar set (spaces,
    "#", "?", backslashes, non-ASCII names, ...) is encoded per
    path segment, keeping "/" separators literal.
    """
    if not path:
        return "."
    segments = []
    for segment in path.split("/"):
        parts = re.split(r"(%[0-9A-Fa-f]{2})", segment)
        segments.append("".join(
            part if re.fullmatch(r"%[0-9A-Fa-f]{2}", part)
            else quote(part, safe=_SARIF_URI_SAFE)
            for part in parts))
    return "/".join(segments)


def render_sarif(findings: list,
                 suppressed_findings: list | None = None) -> str:
    """SARIF 2.1.0 log with one run, for code-scanning consumers.

    Baseline-suppressed findings stay in the log as results with an
    external ``suppressions`` entry (accepted), and the run carries
    the suppressed count in its properties, so a consumer can tell
    "clean" from "known findings were suppressed". Without a
    baseline neither is emitted and the log is unchanged.
    """
    def result(finding, suppressed=False):
        entry = {
            "ruleId": finding.code,
            "level": SARIF_LEVELS[finding.severity],
            "message": {"text": finding.message},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": _sarif_uri(finding.path)}}}],
        }
        if suppressed:
            entry["suppressions"] = [{
                "kind": "external", "status": "accepted",
                "justification": "suppressed by baseline"}]
        return entry

    run = {
        "tool": {"driver": {
            "name": "notebooklm-export-doctor",
            "version": __version__,
            "semanticVersion": __version__,
            "rules": [
                {"id": code,
                 "shortDescription": {"text": description},
                 "defaultConfiguration": {"level": level}}
                for code, level, description in SARIF_RULES
            ],
        }},
        "results": [result(f) for f in findings] + [
            result(f, suppressed=True)
            for f in (suppressed_findings or [])],
    }
    if suppressed_findings is not None:
        run["properties"] = {
            "suppressed": len(suppressed_findings),
            "summary": {"suppressed": len(suppressed_findings)},
        }
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }, ensure_ascii=False, indent=2)


def render_github(findings: list) -> str:
    lines = []
    for f in findings:
        level = {"error": "error", "warning": "warning"}.get(
            f.severity, "notice")
        def esc(v, attr=False):
            # Finding paths (and messages embedding them) already
            # escape "%" as "%25" and raw non-UTF-8 bytes as "%XX";
            # keep those triplets so they are not double-encoded
            # (GitHub decodes once, back to the real name), and
            # encode only stray "%" characters.
            parts = re.split(r"(%[0-9A-Fa-f]{2})", v)
            v = "".join(
                part if re.fullmatch(r"%[0-9A-Fa-f]{2}", part)
                else re.sub(r"[\x00-\x1f\x7f]",
                            lambda m: f"%{ord(m.group()):02X}",
                            part.replace("%", "%25"))
                for part in parts)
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


def _default_file_mode() -> int:
    """0o666 & ~umask, the mode a newly created file would get."""
    try:
        mask = os.umask(0)
        os.umask(mask)
    except (AttributeError, OSError):
        return 0o644
    return 0o666 & ~mask


def _atomic_write(path: Path, write_fn) -> None:
    """Write via a temp file in the same folder, then os.replace.

    A failed or interrupted write never truncates the existing file:
    the old content stays until the new one is complete and fsynced.
    An existing file keeps its permissions; a new one gets the usual
    0o666 masked by the process umask, like a file created by any
    other tool, instead of a fixed 0o644 that would ignore a
    restrictive umask. Raises OSError on failure, leaving no temp
    file behind.
    """
    prev_mode = stat.S_IMODE(path.lstat().st_mode) if path.exists() \
        else _default_file_mode()
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", errors="backslashreplace",
                dir=str(path.parent), prefix=f".{path.name}.",
                suffix=".tmp", delete=False) as fh:
            tmp_path = Path(fh.name)
            write_fn(fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, prev_mode)
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass


def render_report(result: ScanResult, findings: list, fmt: str,
                  suppressed_findings: list | None = None) -> str:
    """The full check report in one format, without a trailing newline.

    This is exactly what check prints to stdout when --output is not
    given, so writing it to a file loses nothing. When a baseline
    was applied (``suppressed_findings`` is a list, possibly empty)
    every format shows the suppressed count; without a baseline
    the output is exactly as before.
    """
    suppressed_count = None if suppressed_findings is None \
        else len(suppressed_findings)
    if fmt == "json":
        payload = {
            "tool": "notebooklm-export-doctor", "version": __version__,
            "root": result.root, "file_count": len(result.files),
            "total_bytes": sum(f.size for f in result.files),
            "findings": [f.to_dict() for f in findings],
        }
        if suppressed_findings is not None:
            payload["suppressed"] = suppressed_count
            payload["suppressed_findings"] = [
                f.to_dict() for f in suppressed_findings]
        return json.dumps(payload, ensure_ascii=False, indent=2)
    if fmt == "sarif":
        return render_sarif(findings, suppressed_findings)
    if fmt == "github":
        text = render_github(findings)
        summary = render_text(
            result, findings, suppressed_count).splitlines()[-1]
        return f"{text}\n{summary}" if text else summary
    return render_text(result, findings, suppressed_count)


def _looks_like_report(path: Path) -> bool:
    """True if an existing file is recognizably a previous check report.

    ``check --output`` inside the checked folder may replace a report
    from an earlier run (in any format), and an empty placeholder
    file, but must not silently destroy a data file that happens to
    sit at the output path. Only the head is read, so a huge report
    is not loaded whole; the markers checked are the ones every
    format writes first (the text header, a GitHub annotation or the
    clean-run summary line, the SARIF schema, and for JSON the tool
    name together with the report-only root and findings keys --
    a manifest or baseline also names this tool, but neither has
    both of those keys, so neither counts as a report here).
    This is a heuristic, like the snapshot guard's manifest sniff:
    a data file deliberately mimicking a report header is treated
    as a report. Unreadable or non-UTF-8 content is not a report.
    """
    try:
        with path.open("rb") as fh:
            head = fh.read(65536)
    except OSError:
        return False
    if not head:
        return True  # empty placeholder, nothing to lose
    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError:
        # A multi-byte character may straddle the head boundary.
        text = head.decode("utf-8", errors="ignore")
        if "\ufffd" in head.decode("utf-8", errors="replace")[:-1]:
            return False
    first = text.splitlines()[0] if text.splitlines() else ""
    if re.match(r"checked \d+ file\(s\), \d+ byte\(s\) in ", first):
        return True
    if re.match(r"::(error|warning) file=.*,title=NED\d{3}::", first):
        return True
    if re.fullmatch(r"result: \d+ error\(s\), \d+ warning\(s\), "
                    r"\d+ info(, \d+ suppressed \(baseline\))?", first):
        return True
    stripped = text.lstrip()
    if stripped.startswith("{") and (
            ('"tool": "notebooklm-export-doctor"' in text
             and '"root":' in text and '"findings":' in text)
            or '"$schema": "https://json.schemastore.org/'
               'sarif-2.1.0.json"' in text):
        return True
    return False


def _same_path(a: Path, b: Path) -> bool:
    """True if two paths name the same file (aliases included)."""
    try:
        return a.resolve() == b.resolve() or (
            a.exists() and b.exists() and os.path.samefile(a, b))
    except (OSError, RuntimeError):
        return False


def _exclude_named_path(root: Path, path: Path, exclude: set,
                        exclude_patterns: list) -> None:
    """Leave a named file (report/baseline) out of the check.

    A report or baseline inside the checked folder must not check
    itself: it is left out of the scan, and a manifest entry for it
    is ignored instead of reported missing/changed. The relative
    path is escaped so glob characters in its name match literally.
    """
    try:
        exclude.add(path.resolve())
        rel = path.resolve().relative_to(root.resolve()).as_posix()
    except (OSError, RuntimeError, ValueError):
        return
    if rel:
        exclude_patterns.append(
            rel.replace("[", "[[]").replace("*", "[*]")
               .replace("?", "[?]"))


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
        for existing, _rel, _name, _is_dir, _is_link in iter_files(
                root, {out.resolve()}, scan_errors):
            if not _is_dir and not _is_link:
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
            prev = _load_json_file(out, max_bytes=MAX_MANIFEST_BYTES)
            # A baseline or JSON report also names this tool; only
            # a manifest has a files list and no findings/root, so
            # require that shape instead of the tool name alone
            # (a data file holding just {"tool": ...} is not a
            # manifest to regenerate either).
            is_manifest = isinstance(prev, dict) and prev.get("tool") == \
                "notebooklm-export-doctor" \
                and isinstance(prev.get("files"), list) \
                and "findings" not in prev and "root" not in prev
        except (OSError, ValueError, UnicodeDecodeError, RecursionError):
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
    result = scan(root, exclude, args.exclude)
    # A folder with errors is refused by default: recording it as
    # the reference state would bless broken files. --fail-on never
    # is the explicit opt-out (it promises exit 0 barring usage/I/O
    # errors), so it records the manifest anyway and exits 0.
    if args.fail_on != "never" and any(
            f.severity == "error" for f in result.findings):
        for f in result.findings:
            print(f"{f.severity.upper()} {f.code} {f.path}: {f.message}")
        print("error: snapshot refused; the folder has errors and the "
              "manifest would be incomplete", file=sys.stderr)
        return 1
    manifest = make_manifest(result)
    try:
        def _write_manifest(fh):
            json.dump(manifest, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        _atomic_write(out, _write_manifest)
    except OSError as exc:
        print(f"error: cannot write manifest: {exc}", file=sys.stderr)
        return 2
    try:
        written = out.stat().st_size
    except OSError:
        written = 0
    if written > MAX_MANIFEST_BYTES:
        print(f"warning: manifest is {written} bytes, over the "
              f"{MAX_MANIFEST_BYTES}-byte read cap; check will refuse "
              "to read it (split the folder or use --exclude)",
              file=sys.stderr)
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
    out = Path(args.output) \
        if getattr(args, "output", None) is not None else None
    baseline_path = Path(args.baseline) \
        if getattr(args, "baseline", None) is not None else None
    write_baseline_path = Path(args.write_baseline) \
        if getattr(args, "write_baseline", None) is not None else None
    manifest_path = Path(args.manifest) \
        if getattr(args, "manifest", None) is not None else None
    # The report, manifest, and baseline files must not be the same
    # file: one write would destroy another input. Reading and
    # rewriting the same baseline in one run is the one exception,
    # so a baseline can be regenerated in place.
    for first, second, label in (
            (out, manifest_path,
             "output is the same file as the manifest"),
            (out, baseline_path,
             "output is the same file as the baseline"),
            (out, write_baseline_path,
             "output is the same file as the baseline to write"),
            (manifest_path, baseline_path,
             "manifest is the same file as the baseline"),
            (manifest_path, write_baseline_path,
             "manifest is the same file as the baseline to write")):
        if first is not None and second is not None \
                and _same_path(first, second):
            print(f"error: {label}: {first}", file=sys.stderr)
            return 2
    baseline_entries = None
    if baseline_path is not None:
        # Load before scanning or writing anything, so a malformed
        # baseline is a usage error without side effects.
        try:
            baseline_entries = load_baseline(baseline_path)
        except BaselineError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    if write_baseline_path is not None:
        # Refuse targets an atomic replace must not touch, before
        # scanning, so a bad --write-baseline fails cleanly.
        if _is_symlink(write_baseline_path):
            print("error: cannot write baseline "
                  f"{write_baseline_path}: symbolic link",
                  file=sys.stderr)
            return 2
        if write_baseline_path.exists() and not stat.S_ISREG(
                write_baseline_path.lstat().st_mode):
            print("error: cannot write baseline "
                  f"{write_baseline_path}: not a regular file",
                  file=sys.stderr)
            return 2
        if write_baseline_path.exists():
            # Same guard as --output: a baseline inside the checked
            # folder is excluded from the scan, so replacing an
            # existing data file there would destroy it silently.
            # Only a new file, an empty placeholder, or a readable
            # earlier baseline may be replaced inside the folder;
            # a manifest or report there is refused, not converted.
            try:
                inside = write_baseline_path.resolve().is_relative_to(
                    root.resolve())
            except (OSError, RuntimeError, AttributeError):
                inside = False
            if inside and not _looks_like_baseline(write_baseline_path):
                print("error: baseline would overwrite a file inside "
                      f"the checked folder: {write_baseline_path}",
                      file=sys.stderr)
                return 2
    if out is not None:
        # Refuse targets an atomic replace must not touch, before
        # scanning, so a bad --output fails without side effects.
        if _is_symlink(out):
            print(f"error: output is a symbolic link: {out}",
                  file=sys.stderr)
            return 2
        if out.exists() and not stat.S_ISREG(out.lstat().st_mode):
            print(f"error: output is not a regular file: {out}",
                  file=sys.stderr)
            return 2
        if manifest_path is not None:
            mpath = manifest_path
            try:
                same = out.resolve() == mpath.resolve() or (
                    out.exists() and mpath.exists()
                    and os.path.samefile(out, mpath))
            except (OSError, RuntimeError):
                same = False
            if same:
                print("error: output is the same file as the manifest: "
                      f"{out}", file=sys.stderr)
                return 2
        if out.exists():
            # A report inside the checked folder is excluded from the
            # scan, so pointing --output at an existing data file
            # there would destroy it without a finding. Allow only a
            # new file, an empty placeholder, or a recognisable
            # report from an earlier run; refuse anything else
            # (a manifest or baseline included), whether or not a
            # manifest lists it. Outputs outside
            # the folder keep the usual overwrite behaviour.
            try:
                inside = out.resolve().is_relative_to(root.resolve())
            except (OSError, RuntimeError, AttributeError):
                inside = False
            if inside and not _looks_like_report(out):
                print("error: output would overwrite a file inside "
                      f"the checked folder: {out}", file=sys.stderr)
                return 2
    exclude = set()
    exclude_patterns = list(args.exclude)
    for named in (out, baseline_path, write_baseline_path):
        if named is not None:
            _exclude_named_path(root, named, exclude, exclude_patterns)
    manifest = None
    if manifest_path is not None:
        mpath = manifest_path
        if _is_symlink(mpath) or (mpath.exists() and
                not stat.S_ISREG(mpath.lstat().st_mode)):
            print("error: manifest is not a regular file", file=sys.stderr)
            return 2
        try:
            manifest = _load_json_file(mpath,
                                       max_bytes=MAX_MANIFEST_BYTES)
        except (OSError, ValueError, UnicodeDecodeError, RecursionError) as exc:
            print(f"error: cannot read manifest: {exc}", file=sys.stderr)
            return 2
        if not isinstance(manifest, dict):
            print("error: manifest schema is invalid", file=sys.stderr)
            return 2
        # Like a baseline written by another tool, a manifest that
        # does not name this tool and a compatible version is
        # refused instead of guessed at: silently comparing against
        # a foreign or unknown-format file list could report a
        # clean folder that was never actually verified.
        if manifest.get("tool") != "notebooklm-export-doctor":
            print("error: manifest was written by "
                  f"{manifest.get('tool')!r}, not "
                  "notebooklm-export-doctor", file=sys.stderr)
            return 2
        problem = _version_problem(manifest.get("version"))
        if problem:
            print(f"error: manifest {problem}", file=sys.stderr)
            return 2
        # generated_at is informational (snapshot does not write
        # one), but if present it must be the ISO 8601 date-time
        # string it claims to be, not an arbitrary JSON value, a
        # blank string, or free text such as "not-a-date".
        if "generated_at" in manifest and (
                not isinstance(manifest["generated_at"], str)
                or not _is_iso8601_datetime(manifest["generated_at"])):
            print("error: manifest schema is invalid", file=sys.stderr)
            return 2
        # An empty entry path, or one naming the folder itself
        # ("." and spellings that canonicalize to it), names no
        # file: refuse it as a schema error instead of reporting
        # a missing "" or "." plus the real file as added, like
        # the negative-size validation below.
        if not isinstance(manifest.get("files"), list) or any(
                    not isinstance(e, dict)
                    or not isinstance(e.get("path"), str)
                    or not e.get("path")
                    or _normalize_rel_path(e["path"]) == "."
                    or any(0xD800 <= ord(c) <= 0xDFFF
                           for c in e.get("path", ""))
                    or not isinstance(e.get("size"), int)
                    or isinstance(e.get("size"), bool)
                    or e.get("size") < 0
                    # snapshot records lowercase hex digests; any
                    # other shape (wrong length, uppercase, non-hex)
                    # can never match a real file, so refuse it as
                    # a schema error instead of reporting NED007.
                    or not isinstance(e.get("sha256"), str)
                    or re.fullmatch(r"[0-9a-f]{64}",
                                    e["sha256"]) is None
                    for e in manifest["files"]):
            print("error: manifest schema is invalid", file=sys.stderr)
            return 2
        if "links" in manifest and (
                not isinstance(manifest["links"], list) or any(
                    not isinstance(e, dict)
                    or not isinstance(e.get("path"), str)
                    or not e.get("path")
                    or _normalize_rel_path(e["path"]) == "."
                    or any(0xD800 <= ord(c) <= 0xDFFF
                           for c in e.get("path", ""))
                    or e.get("kind") not in ("symlink", "special")
                    # snapshot always records a target: the link
                    # destination for a symlink, null for a special
                    # file. A missing key or an empty string names
                    # no destination, so refuse it as a schema error
                    # instead of reporting NED007 against the real
                    # link; a symlink with a null target likewise.
                    or "target" not in e
                    or e.get("target") == ""
                    or (e.get("kind") == "symlink"
                        and not isinstance(e.get("target"), str))
                    # A special file has no destination; snapshot
                    # records null. A string target on one is a
                    # hand-edit snapshot never produces.
                    or (e.get("kind") == "special"
                        and e.get("target") is not None)
                    or not (e.get("target") is None
                            or isinstance(e.get("target"), str))
                    or (isinstance(e.get("target"), str) and any(
                        0xD800 <= ord(c) <= 0xDFFF
                        for c in e["target"]))
                    for e in manifest["links"])):
            print("error: manifest schema is invalid", file=sys.stderr)
            return 2
        if any(k in manifest and (not isinstance(manifest[k], int)
                or isinstance(manifest[k], bool)
                or manifest[k] < 0)
               for k in ("file_count", "total_bytes", "link_count")):
            print("error: manifest counts are invalid", file=sys.stderr)
            return 2
        if ("file_count" in manifest and manifest["file_count"] !=
                len(manifest["files"])) or ("total_bytes" in manifest and
                manifest["total_bytes"] != sum(e["size"]
                                               for e in manifest["files"])) or \
                ("link_count" in manifest and manifest["link_count"] !=
                 len(manifest.get("links", []))):
            print("error: manifest counts do not match its file list",
                  file=sys.stderr)
            return 2
        _exclude_named_path(root, mpath, exclude, exclude_patterns)
    result = scan(root, exclude, exclude_patterns)
    findings = list(result.findings)
    if manifest is not None:
        findings += compare_manifest(result, manifest, exclude_patterns)
        findings.sort(key=lambda f: (f.path, f.code))
    suppressed_findings = None
    if baseline_entries is not None:
        findings, suppressed_findings = apply_baseline(
            findings, baseline_entries)
    if write_baseline_path is not None:
        # Record every current finding (active plus suppressed, so
        # regenerating in place keeps the known set; the NED016
        # stale notice is dropped by make_baseline). Writing the
        # baseline does not suppress anything by itself: without
        # --baseline this run still fails on the findings it just
        # recorded. Write it before the report so a baseline
        # failure exits 2 without a report side effect.
        recorded = findings + (suppressed_findings or [])
        try:
            count, overwrote = write_baseline(
                write_baseline_path, recorded)
        except BaselineError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        verb = "overwrote existing baseline" if overwrote \
            else "wrote baseline"
        print(f"{verb} {write_baseline_path} "
              f"({count} finding(s))", file=sys.stderr)
        try:
            written = write_baseline_path.stat().st_size
        except OSError:
            written = 0
        if written > MAX_BASELINE_BYTES:
            print(f"warning: baseline {write_baseline_path} is "
                  f"{written} bytes, over the "
                  f"{MAX_BASELINE_BYTES}-byte read cap; --baseline "
                  "will refuse it; fix some findings or split the "
                  "folder with --exclude", file=sys.stderr)
    report = render_report(result, findings, args.format,
                           suppressed_findings)
    if out is None:
        print(report)
    else:
        try:
            _atomic_write(out, lambda fh: fh.write(report + "\n"))
        except OSError as exc:
            print(f"error: cannot write report: {exc}", file=sys.stderr)
            return 2
        counts = {s: sum(1 for f in findings if f.severity == s)
                  for s in ("error", "warning", "info")}
        summary = (f"check: {counts['error']} error(s), "
                   f"{counts['warning']} warning(s), "
                   f"{counts['info']} info")
        if suppressed_findings is not None:
            summary += (f", {len(suppressed_findings)} suppressed "
                        "(baseline)")
        print(f"{summary}; report written to {out}")
    return 1 if _fail(findings, args.fail_on) else 0


def _folder_arg(value: str) -> str:
    # Path("") is ".", so an empty folder argument would silently
    # scan the current working directory tree. Refuse it instead;
    # "." stays available for callers who really mean the cwd.
    if not value:
        raise argparse.ArgumentTypeError(
            "folder argument must not be empty")
    return value


def _exclude_pattern(value: str) -> str:
    if not _normalize_pattern(value) or value in (".", "./"):
        raise argparse.ArgumentTypeError(
            "--exclude pattern must not be empty")
    return value


def _path_arg(option: str):
    # An empty path value (a failed shell variable expansion, say)
    # must not be silently treated as "option not given": that
    # would skip the manifest comparison, report, or baseline the
    # caller asked for and still exit 0 on a clean-looking result.
    def validate(value: str) -> str:
        if not value:
            raise argparse.ArgumentTypeError(
                f"{option} path must not be empty")
        return value
    return validate


class _Parser(argparse.ArgumentParser):
    def _print_message(self, message, file=None):
        # argparse ignores a failed write. With buffered output the
        # failure still surfaces in _flush_output, but unbuffered
        # (PYTHONUNBUFFERED=1, common in containers and CI) it was
        # lost and --help/--version exited 0 without printing. Let
        # main() turn it into exit code 2 instead.
        if message:
            (file or sys.stderr).write(message)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="notebooklm-export-doctor",
        description="Offline integrity checker for exported NotebookLM folders. "
                    "No login, no network.")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_snap = sub.add_parser("snapshot", help="write a manifest of a folder")
    p_snap.add_argument("folder", type=_folder_arg)
    p_snap.add_argument("--output", "-o", required=True,
                        type=_path_arg("--output"),
                        help="manifest JSON path to write")
    p_snap.add_argument("--force", action="store_true",
                        help="overwrite an existing manifest")
    p_snap.add_argument("--fail-on", choices=["error", "warning", "never"],
                        default="error")
    p_snap.set_defaults(func=cmd_snapshot)

    p_check = sub.add_parser("check", help="check a folder, optionally "
                                           "against a manifest")
    p_check.add_argument("folder", type=_folder_arg)
    p_check.add_argument("--manifest", "-m",
                         type=_path_arg("--manifest"),
                         help="manifest JSON from the snapshot command")
    p_check.add_argument("--format",
                         choices=["text", "json", "github", "sarif"],
                         default="text")
    p_check.add_argument("--fail-on", choices=["error", "warning", "never"],
                         default="error")
    p_check.add_argument("--output", "-o", metavar="PATH",
                         type=_path_arg("--output"),
                         help="write the report to this file instead of "
                              "stdout (atomically, via a temp file in "
                              "the same folder; an existing file is "
                              "replaced only once the new report is "
                              "complete, and keeps its permissions). "
                              "Stdout then shows one summary line. The "
                              "exit code is unchanged; a write failure "
                              "is exit 2. A report inside the checked "
                              "folder is excluded from the check.")
    p_check.add_argument("--baseline", metavar="PATH",
                         type=_path_arg("--baseline"),
                         help="suppress known findings recorded in "
                              "this baseline JSON file (written by "
                              "--write-baseline): an entry suppresses "
                              "one finding with the same check code "
                              "and path. The suppressed count is "
                              "shown in every format, entries that "
                              "no longer match are reported once as "
                              "NED016 info, and a malformed baseline "
                              "is a usage error (exit 2).")
    p_check.add_argument("--write-baseline", metavar="PATH",
                         type=_path_arg("--write-baseline"),
                         help="record the current findings as a "
                              "baseline JSON file at this path "
                              "(atomically; an existing baseline is "
                              "replaced and the overwrite is "
                              "announced on stderr). This run still "
                              "fails on those findings unless "
                              "--baseline also suppresses them; pass "
                              "the same path to both to regenerate a "
                              "baseline in place.")
    p_check.set_defaults(func=cmd_check)

    for sub_parser in (p_snap, p_check):
        sub_parser.add_argument(
            "--exclude", action="append", default=[],
            type=_exclude_pattern, metavar="PATTERN",
            help="exclude paths matching this glob pattern against the "
                 "relative POSIX path (fnmatch; '*' crosses '/'; a "
                 "folder pattern excludes its whole subtree). "
                 "Repeatable. Excluded files are left out of the scan "
                 "and the manifest, and manifest entries matching a "
                 "pattern are ignored instead of reported missing.")
    return parser


def _make_output_safe() -> None:
    # A narrow console encoding (e.g. PYTHONIOENCODING=ascii, or a
    # legacy Windows code page) must not crash the report when a path
    # contains characters it cannot encode: escape them as \uXXXX
    # instead of raising UnicodeEncodeError and losing the exit code.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError, OSError):
            pass  # replaced/captured stream without reconfigure


def _flush_output() -> OSError | None:
    # A small report can sit in the stdout buffer until interpreter
    # shutdown; if that final flush fails (e.g. stdout redirected
    # to a full disk), Python reports "Exception ignored" and exits
    # 120, outside the documented 0/1/2 codes. Flush explicitly so
    # the failure is an ordinary I/O error (exit 2), and point a
    # failed stream at /dev/null so the shutdown flush cannot retry
    # it and override the exit code.
    first = None
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except OSError as exc:
            if first is None:
                first = exc
            try:
                devnull = os.open(os.devnull, os.O_WRONLY)
                try:
                    os.dup2(devnull, stream.fileno())
                finally:
                    os.close(devnull)
            except (OSError, ValueError, AttributeError):
                pass  # captured/replaced stream without a real fd
        except (ValueError, AttributeError):
            pass  # closed or replaced stream; nothing to flush
    return first


def _report_error(exc: BaseException) -> None:
    try:
        print(f"error: {exc}", file=sys.stderr)
    except OSError:
        pass  # stderr itself is unwritable; the exit code still says 2


def main(argv=None) -> int:
    _make_output_safe()
    try:
        args = build_parser().parse_args(argv)
        code = args.func(args)
    except SystemExit:
        # argparse --help/--version/usage error: keep its exit code,
        # unless flushing what it printed fails (exit 2 instead).
        exc = _flush_output()
        if exc is not None:
            _report_error(exc)
            _flush_output()
            return 2
        raise
    except (OSError, RuntimeError) as exc:
        _report_error(exc)
        _flush_output()
        return 2
    exc = _flush_output()
    if exc is not None:
        _report_error(exc)
        _flush_output()
        return 2
    return code


if __name__ == "__main__":
    raise SystemExit(main())
