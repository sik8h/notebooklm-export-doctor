# Changelog

## Unreleased

- Manifests and baselines written by an older version (0.1.0 or
  later) are accepted. Previously every upgrade refused them, and
  recording them again would have accepted whatever had been damaged
  since. A missing, malformed, or newer version is still refused
  (exit 2).
- A ZIP-family file that would expand to over 1 GiB and over 100
  times its own size is reported as a NED004 warning (possible
  decompression bomb) without checking its CRCs, instead of keeping
  the check busy for hours. Other archives are checked in full as
  before, whatever their size.
- `--help` and `--version` exit 2 when their output cannot be
  written and Python runs unbuffered (`PYTHONUNBUFFERED=1`);
  previously they exited 0 without printing anything.
- The tests run in CI on Linux and Windows with Python 3.9 and 3.13.

## 0.2.0 - 2026-12-21

- Scanning a deeply nested tree is no longer cubic in its
  depth: relative paths are carried through the walk and
  entries are classified from the directory listing, instead
  of recomputing each entry's relative path with
  `Path.relative_to`, re-testing every parent folder against
  `--exclude` patterns, and stat-ing each full path again.
  Previously a single file 100 folders down took about a
  second, 400 about 6 seconds, 800 about 30 seconds, and
  1,200 did not finish within 20 seconds; the same trees now
  scan in well under a second. Findings, manifest contents,
  and exit codes are unchanged.
- A JSON check report (or manifest) passed to `--baseline` is
  now refused as a usage error (exit 2): baseline reading
  rejects a document carrying a `root`/`files` key, which marks
  it as a different kind of tool output. Previously a report
  named this tool and its findings entries loaded as baseline
  entries, so `--baseline report.json` silently suppressed the
  findings the report listed. Compatibility: generate a real
  baseline with `--write-baseline` instead.
- An existing manifest, baseline, or report inside the checked
  folder is now only replaced by the same kind of output:
  pointing `check --output` at a manifest or baseline there,
  `check --write-baseline` at a JSON report, or
  `snapshot --force` at a baseline or JSON report is refused
  (exit 2, file untouched), as is `snapshot --force` over a
  data file holding only `{"tool": "notebooklm-export-doctor"}`.
  Previously each overwrite guard recognised the other kinds
  (all three name this tool, and a JSON report's findings load
  as baseline entries), so the cross-kind write silently
  destroyed the earlier file. Same-kind regeneration (report,
  baseline, and manifest alike) is unchanged. Compatibility:
  delete or move the file first if you really mean to convert
  it.
- Failing to write the report or help text to stdout/stderr
  (for example stdout redirected to a full disk) is now an I/O
  error (exit 2); previously a small report sat in the stdout
  buffer and the failed flush at interpreter shutdown exited
  120, outside the documented 0/1/2 codes. Compatibility:
  scripts that check for exit 120 from this tool should check
  for 2 instead.
- NED017 now also warns on a filename containing a control
  character (0x01–0x1F), which Windows forbids like
  `< > : " / \ | ? *`; previously such a name passed with no
  finding (ZIP member names with control characters were
  already NED004). Compatibility: `check --fail-on warning`
  on such a folder now exits 1.
- An empty value for a path option (`check --manifest=`,
  `--output=`, `--baseline=`, `--write-baseline=`, and
  `snapshot --output=`) is now a usage error (exit 2);
  previously `check` silently treated it as the option not
  being given, skipping the manifest comparison, report, or
  baseline and still exiting 0. Compatibility: scripts that
  pass an empty path (for example from a failed shell variable
  expansion) now fail loudly instead of checking less than
  asked.
- NED005 path-collision checking now includes symlinks and
  special files (FIFO/device/socket) as well as regular files
  and folders, so a symlink or FIFO whose name differs from a
  file, folder, symlink, or FIFO only in case or NFC/NFD
  normalization is an error; previously it passed with only
  the NED009 not-checked warning, even though moving the
  folder to a case-insensitive or NFC-normalizing filesystem
  would collide the two paths. Compatibility: `check` on such
  a folder now exits 1 and `snapshot` refuses it by default.
- NED012 now measures the actual relative path instead of the
  escaped finding/manifest spelling, so a name of 80 `%`
  characters plus `.md` (83 characters on disk, 243 escaped
  as `%25`) no longer warns; a path genuinely over 240
  characters still warns, with its actual length.
- Baseline validation now refuses an entry whose `code` is not
  one of NED001–NED018 as a usage error (exit 2); previously a
  hand-edited `NED999`, lowercase `ned001`, or padded `NED001 `
  was accepted and only reported as a stale NED016 entry.
  Compatibility: fix the code or regenerate with
  `--write-baseline`.
- ZIP-family member paths that collide once trailing spaces
  or dots are stripped from each path segment (as Windows
  does on extraction, so `a.txt` and `a.txt ` or `a.txt.`
  land on one file) are now NED004, like the other member
  path collisions; previously they passed even though
  extraction keeps only one copy. A member name containing
  a control character (other than NUL, already NED004) is
  now NED004 too, since extractors disagree on rejecting,
  stripping, or keeping it; a control character in member
  data or the archive comment does not count.
- A ZIP-family member name containing a NUL byte is now
  NED004; previously it passed silently because readers
  truncate the name at the NUL (so `a\0b.txt` surfaces as
  plain `a`) and extractors disagree on the rest of the
  name. The raw local and central-directory headers are
  checked, so a NUL in member data or a comment does not
  count.
- ZIP-family member paths that collide once `./`, `//`, or
  `a/../` spellings resolve to the same extracted path, or
  that differ only in case or NFC/NFD normalization, are now
  NED004, like an exactly duplicated member name; previously
  they passed even though extraction keeps only one copy.
- A filename ending in a space or dot is now content-checked
  under the extension before them (Windows strips the trailing
  characters), so broken JSON in `bad.json ` (trailing space)
  or `bad2.json.` is NED003 in addition to the NED017 name
  warning; previously the content check was skipped. A
  ZIP-family member with an empty name is now NED004;
  previously it passed silently even though extractors
  disagree on how to handle it.
- A JSON number whose exponent overflows to infinity (`1e400`,
  `-1e400`) is now NED003, like the `Infinity` literal, and is
  likewise refused when parsing a manifest or baseline (exit 2);
  previously it silently became infinity and passed. Manifest
  schema validation now also rejects a file entry whose `sha256`
  is not a 64-character lowercase hex digest and a special-file
  link entry carrying a string `target` (snapshot records
  `null`) as usage errors (exit 2), instead of reporting NED007
  or NED006 against a hand-edited manifest.
- A duplicated member name anywhere in a ZIP-family container
  (not only a required member) is now NED004, and a PDF header
  must carry a numeric version (`%PDF-<major>.<minor>`);
  `%PDF-X.Y` is NED015.

- Manifest and baseline path canonicalization now also resolves
  a `..` segment that stays inside the folder, so a hand-edited
  `a/../b.md` matches `b.md` on disk (and a baseline
  `a/../empty.md` entry suppresses the `empty.md` finding);
  previously it was reported as NED006 plus NED008, or left
  unsuppressed with a stale-entry NED016. A `..` that would
  escape the folder (`../b.md`, `a/../../b.md`) is preserved
  and still never matches a file inside the folder.
- Manifest schema validation now also rejects a link entry
  whose `target` is an empty string or missing (and a symlink
  entry with a null `target`) as a usage error (exit 2);
  previously it surfaced as NED007/NED006 against the real
  link. A special-file entry with a null `target`, as
  `snapshot` writes, is still accepted.
- Manifest schema validation now also rejects a `generated_at`
  that is not an ISO 8601 date-time string (for example
  `not-a-date`, a date alone, or an out-of-range field) as a
  usage error (exit 2); previously any non-blank string passed
  unchecked.
- Baseline validation now also refuses a baseline whose `tool`
  key is missing as a usage error (exit 2), like a manifest;
  previously only a mismatched `tool` was refused and a baseline
  with no `tool` at all still suppressed findings.
  Compatibility: regenerate with `--write-baseline`.
- Manifest schema validation now also rejects a whitespace-only
  `generated_at` and a manifest entry whose `path` is `.` (the
  folder itself, including spellings that canonicalize to it) as
  usage errors (exit 2); previously `"   "` passed unchecked and
  a `.` entry was reported as NED006 plus NED008.
- NED018 now also reports a ZIP-family member recorded as a
  Unix FIFO, character/block device, or socket (creator system
  3 with a special-file mode in `external_attr`); previously
  only symbolic-link members were reported.
- NED018 now also reports a ZIP-family member recorded as a
  Unix symbolic link (creator system 3 with a symlink mode in
  `external_attr`); previously such a member passed silently,
  even though an extractor restoring the link could then write
  through it to outside the destination.
- Manifest schema validation now also rejects an empty-string
  `generated_at` as a usage error (exit 2); previously only a
  non-string value was refused and `""` passed unchecked.
- `snapshot --fail-on never` now records the manifest and exits
  0 even when the folder has error findings, as `--fail-on never`
  promises; previously it refused with exit 1 and wrote nothing,
  contradicting the README. The default (and `--fail-on warning`)
  refusal of an error folder is unchanged and now documented.
- NED017 now also covers characters Windows forbids in filenames
  (`< > : " / \ | ? *`, with `:` also splitting an NTFS alternate
  data stream, e.g. `note.md:stream`) and the superscript
  reserved names COM¹-COM³ / LPT¹-LPT³; previously `a:b.md`,
  `a*b.md`, `LPT¹.txt`, and friends passed silently.
- DOCX/XLSX/PPTX checking now rejects a duplicated required
  member (NED004), like the EPUB `mimetype` duplicate check, and
  the EPUB `mimetype` content must now match
  `application/epub+zip` exactly; previously a trailing newline
  (or other surrounding whitespace) passed.
- New check NED018 (warning, also a SARIF rule): a ZIP-family
  member whose name would escape the extraction folder (`../`
  segments or an absolute path, either separator) is reported.
  This tool never extracts, but another tool unpacking the
  archive naively could write outside the destination.
- Manifest and baseline path comparison now canonicalizes the
  spelling (`./` prefixes and duplicate slashes collapsed, like
  the existing NFC normalization): a hand-edited manifest entry
  `sub//b.md` matches `sub/b.md` on disk instead of reporting
  NED006 plus NED008, and a baseline entry `./empty.md` now
  suppresses the `empty.md` finding instead of going stale
  (NED016). Absolute and `..` paths still never match.
- EPUB checking now also rejects duplicate `mimetype` members
  (NED004); previously an EPUB with two `mimetype` members
  passed, leaving which one a reader sniffs ambiguous.
- Manifest schema validation now rejects a `generated_at` that
  is present but not a string as a usage error (exit 2);
  previously an integer `generated_at` passed unchecked.
- Baseline validation now refuses a baseline whose `version` is
  missing or does not match this tool as a usage error (exit 2),
  like a manifest; previously a `9.9.9` baseline still suppressed
  findings. Compatibility: regenerate with `--write-baseline`.
- The `github` format now percent-encodes control characters in
  filenames and messages (e.g. a raw 0x01 byte annotates as
  `%01`); previously only CR/LF were escaped and other control
  bytes were emitted raw.
- New check NED017 (warning, also a SARIF rule): a Windows
  reserved name (`CON`/`PRN`/`AUX`/`NUL`/`COM1`-`COM9`/
  `LPT1`-`LPT9`, with any extension) or a filename ending in a
  space or dot (including before the extension, e.g. `note .md`)
  may break when the folder moves to Windows.
- EPUB checking now also requires the `mimetype` member to be
  the first member (NED004 otherwise), as the EPUB spec
  requires; previously a later `mimetype` passed.
- Manifest schema validation now rejects a file or link entry
  whose `path` is empty as a usage error (exit 2); such an entry
  previously passed validation and was reported as a missing ""
  (NED006) plus the real file as added (NED008), exit 1.
- A text file (`.md`/`.txt`/`.csv`/`.tsv`/`.html`/`.htm`/`.xml`)
  holding only a byte-order mark (UTF-8, UTF-16, or UTF-32) is
  now reported as an empty file (NED001): it decodes to no
  content even though it is 2-4 bytes rather than 0. A BOM
  followed by real content is unchanged.
- The `github` format no longer double-encodes a `%` in a
  filename: an empty `pct%c.md` now annotates as
  `file=pct%25c.md` (previously `pct%2525c.md`, which GitHub's
  one decode resolved to the wrong file). Existing `%25`/`%XX`
  escapes in finding paths are kept, stray `%` characters are
  still encoded, and the `:`/`,` attribute escapes are unchanged.
- Manifest validation now refuses a manifest whose `tool` is
  missing or names another tool, or whose `version` does not
  match this tool, as a usage error (exit 2), like a baseline
  written by another tool; previously such a manifest was
  compared against silently. Compatibility: a manifest recorded
  by a different version must be re-recorded with `snapshot`.
- Docs: the README introduction now notes that NotebookLM is
  also known as Gemini Notebook; the tool works the same for
  folders exported from either name and keeps its original name
  for compatibility.
- Docs: the README now also shows the long form
  `check --manifest PATH` alongside the `-m` short form used in
  the usage examples.
- Manifest schema validation now rejects negative file `size`
  values and negative manifest counts (`file_count`,
  `total_bytes`, `link_count`) as a usage error (exit 2); a
  consistent negative `size`/`total_bytes` pair previously passed
  validation and was reported as a NED007 change (exit 1) instead.
- Docs: the README now documents `--help` (including
  `snapshot --help` and `check --help`), `--version`, and the
  `--fail-on {error,warning,never}` choices shared by both
  commands (default `error`).
- Docs: Japanese (`README.ja.md`) and Spanish (`README.es.md`)
  READMEs are added, with language links from the English README.
- Packaging: a new `MANIFEST.in` makes the sdist include
  `CHANGELOG.md`, `README.ja.md`, `README.es.md`, and `example/`,
  while keeping local-only files (`STATE.md`, `drafts/`, and
  `.github/`) out of it.
- The baseline read cap is lowered from 256 MiB to 64 MiB, the
  same cap and rationale as the manifest below: a baseline is
  parsed whole, so the same ~5.5x RSS peak applies. A baseline
  over 64 MiB is refused with exit 2, and `--write-baseline`
  warns on stderr when the baseline it wrote exceeds the read
  cap, since `--baseline` would then refuse it.
- The manifest read cap is lowered from 256 MiB to 64 MiB (same as
  the JSON check cap); a larger manifest is refused with exit 2.
  Measured on a 2 GiB-class machine, parsing a manifest peaks at
  about 5.5x its size in RSS, and about 6.0x including comparison
  and report rendering (a 240 MiB manifest peaked at 1,445 MiB;
  60 MiB peaked at 376 MiB), so the old cap could exhaust small
  machines. `snapshot` writing has no size limit, but it now warns
  on stderr when the manifest it wrote exceeds the 64 MiB read cap,
  since `check` would refuse it. Compatibility: a manifest between
  64 MiB and 256 MiB that `check` previously accepted is now
  refused; split the folder or `--exclude` parts of it.
- New baseline suppression for `check`: `--write-baseline PATH`
  records the current findings as baseline JSON (atomically;
  overwriting an existing baseline is announced on stderr, and
  the recording run still fails on those findings), and
  `--baseline PATH` suppresses one finding per entry whose check
  code and path match, so only new problems fail. The suppressed
  count is shown in every format (text/github summary, JSON
  `suppressed`/`suppressed_findings`, SARIF run properties plus
  suppressed results with an external `suppressions` entry).
  Entries that no longer match are reported once, aggregated, as
  new NED016 info and are dropped when a baseline is regenerated
  in place (same path to both options); the stale notice itself
  is never recorded. A missing or malformed baseline is a usage
  error (exit 2). A baseline inside the checked folder is
  excluded from the check, `--write-baseline` there only replaces
  an empty file or a readable earlier baseline, and the report,
  manifest, and baseline must not be the same file. SARIF driver
  rules now cover NED001-NED016, and GitHub format maps info
  findings to `::notice`.
- `check --output` inside the checked folder no longer silently
  overwrites an existing data file there (it was excluded from the
  scan, so the loss produced no finding): an existing inside file
  is replaced only when it is empty or recognisably a report from
  an earlier run in any format, and is otherwise refused with
  exit 2, whether or not a manifest lists it. A new report file
  inside the folder and overwriting outside it are unchanged.
- An empty folder argument (`check ''` / `snapshot ''`) is now a
  usage error (exit 2) instead of silently scanning the current
  working directory tree (`Path("")` is `"."`); pass `.` explicitly
  to check the current folder.
- New `check --output PATH` (`-o`): the report (any `--format`) is
  written to the file atomically — a temp file in the same folder,
  fsynced and `os.replace`d, so a failed write keeps the previous
  report and exits 2; an existing report keeps its permissions.
  Stdout then shows one summary line instead of the report, and the
  exit code is unchanged. A symlink or non-regular output target,
  and using the manifest itself as the output, are refused. A
  report inside the checked folder is excluded from the scan and
  from manifest comparison, so it does not check itself.
- New repeatable `--exclude PATTERN` for both `snapshot` and
  `check`: glob patterns (fnmatch against the relative POSIX path,
  `*` crosses `/`; a folder pattern excludes its whole subtree)
  leave matching files, symlinks, and special files out of the scan
  and the manifest. Manifest entries matching a pattern are ignored
  during `check` (including duplicate detection) instead of being
  reported missing/changed, and excluded files on disk are not
  reported as added, so excluding a file an older manifest lists
  produces no false positives. Empty patterns are a usage error.
- New `--format sarif` output: a SARIF 2.1.0 log (one run, driver
  rules for NED001-NED015, one result per finding) for code-scanning
  consumers. Error findings map to level `error`, warnings to
  `warning`, info to `note`. Result `artifactLocation.uri` values
  are percent-encoded per path segment (spaces, `#`, `?`,
  backslashes, and non-ASCII names included) so they are valid
  uri-references; existing `%25`/`%XX` escapes are not
  double-encoded. Existing `text`/`json`/`github` output
  is unchanged.
- PDF trailer check now searches backwards up to 1 MiB for `%%EOF`,
  so trailing data after the trailer no longer false-positives as
  NED015; the search stays capped and chunked on huge files.
- Symlink targets in the manifest now always escape `%` as `%25`,
  so a literal `%FF` target cannot collide with a raw `0xFF` byte
  target. Compatibility: manifests written before this stored
  `%`-containing targets unescaped, so such a link reports NED007
  once after upgrading; re-snapshot to fix.
- `.docx`/`.xlsx`/`.pptx` structure checks now also require
  `[Content_Types].xml`, and an EPUB whose `mimetype` member is
  compressed (the spec requires it stored uncompressed) is NED004.
- A newly created manifest now respects the process umask
  (`0o666 & ~umask`) instead of a fixed `0o644`; overwriting an
  existing manifest still preserves its permissions.
- Output on a narrow console encoding (e.g. `PYTHONIOENCODING=ascii`
  or a legacy Windows code page) no longer crashes with
  `UnicodeEncodeError` on non-encodable paths; they are escaped as
  `\uXXXX` and the exit code is preserved.
- Packaging metadata now uses the SPDX license expression
  (`license = "MIT"`, PEP 639) instead of the legacy license table;
  the build backend requirement is raised to `setuptools>=77`.
- Large files are no longer loaded whole into memory: text files
  are validated streaming in 256 KiB chunks with an incremental
  decoder (no size limit), JSON is read in chunks under a 64 MiB
  cap (over-cap JSON is a NED003 error saying it was not checked),
  manifests have a 64 MiB cap, the EPUB mimetype member is
  stream-checked, and the manifest is written streaming.
- JSON is now checked strictly: `NaN`/`Infinity` constants and
  duplicate keys (including nested) are NED003 errors, and an empty
  `.json` is an error instead of only the empty-file warning. The
  same strict parsing applies to reading a manifest.
- UTF-8 BOM and BOM-marked UTF-16/UTF-32 JSON and text files are
  accepted instead of being flagged as broken/invalid; genuinely
  undecodable bytes are still NED003/NED013.
- Manifest comparison normalizes paths to NFC, so an NFD manifest
  path matches the NFC file on disk (and listing both forms is
  NED014).
- New check NED015: a `.pdf` without a `%PDF-` header or `%%EOF`
  trailer is an error. `.docx`/`.xlsx`/`.pptx`/`.epub` containers
  are structure-checked under NED004 (required members, EPUB
  mimetype), and an empty ZIP-family file is an error.
- Corrupt ZIP members raising `zlib.error`, `lzma.LZMAError`, or
  `NotImplementedError` are now reported as NED004 instead of crashing.
- Symlinks and special files are recorded in a separate manifest
  `links` array (snapshot still succeeds as before, and older
  manifests without `links` skip link comparison), so deleting or
  retargeting one is now detected as NED006/NED007.
- Snapshot writes the manifest to a temporary file in the same folder
  and `os.replace`s it, so a failed overwrite keeps the old manifest.

## 0.1.0

- Initial release: `snapshot` and `check` commands, text/json/github
  output, checks NED001-NED014, standard library only.
