# notebooklm-export-doctor

[English](README.md) · [한국어](README.md#한국어) · [日本語](README.ja.md) · [Español](README.es.md)

Offline integrity checker for exported NotebookLM folders.

NotebookLM is now also known as Gemini Notebook; this tool works
the same for folders exported from either name, and keeps its
original name for compatibility.

NotebookLM has no official full backup. People export or sync notebook
sources and notes into local folders, but nothing tells them whether a
file went missing, changed, duplicated, or broke along the way. This
tool checks that local folder — no login, no network, no Google account
access, standard library only. Requires Python 3.9 or newer.

## Usage

```bash
# 1. Record what the folder contains
python3 notebooklm_export_doctor.py snapshot ./my-notebook-export -o manifest.json

# 2. Later, verify nothing was lost or changed
python3 notebooklm_export_doctor.py check ./my-notebook-export -m manifest.json

# 3. Or check a folder without a manifest
python3 notebooklm_export_doctor.py check ./my-notebook-export --format json

# 4. Exclude paths with repeatable glob patterns (both commands)
python3 notebooklm_export_doctor.py snapshot ./my-notebook-export -o manifest.json --exclude '*.tmp' --exclude cache
python3 notebooklm_export_doctor.py check ./my-notebook-export -m manifest.json --exclude '*.tmp' --exclude cache

# 5. Write the check report to a file instead of stdout
python3 notebooklm_export_doctor.py check ./my-notebook-export -m manifest.json --format sarif --output report.sarif

# 6. Record known findings as a baseline, then suppress them later
python3 notebooklm_export_doctor.py check ./my-notebook-export --write-baseline baseline.json
python3 notebooklm_export_doctor.py check ./my-notebook-export --baseline baseline.json
```

`check --manifest PATH` (`-m`) verifies the folder against a
manifest recorded by `snapshot`. A manifest whose `tool` is
missing or names another tool, or whose `version` is missing or
newer than this tool, is refused with exit `2` instead
of being compared against (manifests from older versions keep
working, so there is no need to re-run `snapshot` after an
upgrade), and so is a manifest with an entry
whose `path` is empty or `.` (the folder itself), whose file
entry `sha256` is not a 64-character lowercase hex digest, whose
link entry has an empty or missing `target` (or a special-file
entry with a string `target`; snapshot records `null` there), or
whose `generated_at` is present but not an ISO 8601 date-time
string (such as `2026-12-20T00:00:00+09:00`). Entry paths are compared after
canonicalizing the spelling (`./` prefixes and duplicate slashes
collapsed, and a `..` segment that resolves inside the folder
cancelled, so `a/../b.md` matches `b.md`; a `..` that would
escape the folder is preserved and never matches) and
NFC-normalizing, so a hand-edited `sub//b.md` still matches
`sub/b.md` on disk.

`--exclude PATTERN` (repeatable, both `snapshot` and `check`) skips
paths matching a glob pattern against the relative POSIX path
(case-sensitive fnmatch; `*` also crosses `/`, so `*.tmp` matches
at any depth, and
a folder pattern such as `cache` or `cache/` excludes its whole
subtree). Excluded files, symlinks, and special files are left out
of the scan and the manifest. Manifest entries matching a pattern
are ignored during `check` instead of being reported missing or
changed, so adding an `--exclude` for a file an older manifest
still lists does not produce false positives; use the same patterns
for `snapshot` and `check` for a consistent view.

Run with `--help` (or `snapshot --help` / `check --help`) for the
full option list, and `--version` to print the version. Exit codes:
`0` clean, `1` findings at or above `--fail-on`, `2` usage or I/O
error (an empty folder argument is a usage error; pass `.` to check
the current folder; an empty value for a path option —
`--manifest`, `--output`, `--baseline`, or `--write-baseline` — is
likewise a usage error instead of being silently treated as the
option not being given, so a failed shell variable expansion
cannot skip the manifest comparison, report, or baseline and
still exit `0`; failing to write the report or help text to
stdout/stderr — a full disk or a broken pipe — is likewise an
I/O error, exit `2`). `--fail-on {error,warning,never}` is accepted
by both `snapshot` and `check` (default `error`): `warning` also
fails on warnings, `never` always exits `0` unless there is a usage
or I/O error. `snapshot` refuses a folder with error findings
(exit `1`, no manifest written) so broken files are not blessed as
the reference state; `--fail-on never` is the explicit opt-out and
records the manifest anyway, exiting `0`. Formats: `text`, `json`,
`github` (GitHub Actions annotations; a `%` in a filename is
encoded once, as `%25`, and control characters are
percent-encoded, so the annotation points at the real
file), `sarif` (SARIF 2.1.0 for
code-scanning tools; error findings map to level `error`, warnings
to `warning`).

`check --output PATH` (`-o`) writes the report — in whichever
`--format` — to that file instead of stdout, which then shows one
summary line. The write is atomic (temp file in the same folder,
fsync, `os.replace`): a failed write keeps the previous report and
exits `2`, an existing report keeps its permissions, and the exit
code still reflects the findings. A symlink or non-regular target,
and the manifest itself as the output, are refused. A report placed
inside the checked folder is excluded from the check, so it does
not report on itself; to keep that exclusion from destroying data,
an existing file inside the folder is only replaced when it is
empty or recognisably a report from an earlier run (any format) —
pointing `--output` at an existing data file inside the folder is
refused with exit `2`, whether or not a manifest lists it, and so
is pointing it at an existing manifest or baseline there (the
tool's own files are only ever replaced by the same kind of
output). A new
report file inside the folder, and overwriting a report outside
the folder, work as usual.

`check --write-baseline PATH` records the current findings as a
baseline JSON file (written atomically; overwriting an existing
baseline is announced on stderr), and `check --baseline PATH`
suppresses findings whose check code and path (compared
NFC-normalized with the spelling canonicalized, like manifest
paths, so `./empty.md` and `a/../empty.md` match `empty.md`)
match a baseline
entry —
each entry suppresses at most one finding, so only new
problems fail the run. Recording a baseline does not suppress
that same run; pass the same path to both options to regenerate
a baseline in place. The suppressed count is always shown, in
every format (`text`/`github` summary line, `json` `suppressed`
and `suppressed_findings`, SARIF run properties plus suppressed
results carrying an external `suppressions` entry), so nothing
is hidden silently. Baseline entries that no longer match any
finding are reported once, aggregated, as NED016 info so stale
entries can be pruned; that notice is never recorded into a new
baseline. A missing or malformed baseline file is a usage error
(exit `2`), as is a baseline whose `tool` is missing or names
another tool, whose `version` is missing or newer than this tool
(baselines from older versions keep working), or
with an entry whose `code` is not one of NED001–NED018 (so
`NED999`, lowercase `ned001`, and padded spellings are refused
instead of being treated as stale entries), or a JSON check
report or manifest passed as `--baseline` (its `root`/`files`
key marks it as a different kind of tool output, even though a
report's findings otherwise load as baseline entries; generate
a real baseline with `--write-baseline` instead), and
so is a baseline over 64 MiB (the same read cap
as a manifest; `--write-baseline` warns on stderr if it writes
one that large, since `--baseline` would then refuse it). A
baseline inside the checked folder is excluded
from the check like a report, and `--write-baseline` there only
replaces an empty file or a readable earlier baseline, never an
existing data file, manifest, or report. The report, manifest,
and baseline must not be the same file.

## Checks

| Code | Severity | Meaning |
|---|---|---|
| NED001 | warning | empty file (including a text file holding only a byte-order mark) |
| NED002 | warning | duplicate content (same SHA-256) |
| NED003 | error | broken or non-standard JSON (NaN/Infinity, a number overflowing to infinity such as `1e400`, duplicate keys, empty, or over the 64 MiB check limit) |
| NED004 | error | broken or corrupt ZIP/DOCX/XLSX/PPTX/EPUB container (incl. missing required members, duplicated, colliding, empty, or NUL/control-character-containing member names, empty; see scope note below) |
| NED005 | error | path collision (case / NFC normalization; files, folders, symlinks, and special files all count) |
| NED006 | error | file, symlink, or special file in manifest is missing |
| NED007 | error | file changed since snapshot (size/hash), or symlink/special file changed (kind/target) |
| NED008 | warning | file, symlink, or special file added since snapshot |
| NED009 | warning/error | symlink not followed / special file not opened / unreadable file |
| NED010 | warning | no files found |
| NED011 | warning | unfinished download / temporary file |
| NED012 | warning | very long relative path (over 240 characters, measured on the actual path; Windows risk) |
| NED013 | warning | text file or filename is not valid UTF-8 (BOM-marked UTF-16/UTF-32 is accepted) |
| NED014 | error | duplicate path entry in the manifest |
| NED015 | error | broken PDF (missing %PDF-<major>.<minor> header or %%EOF trailer) |
| NED016 | info | stale baseline entries (no longer match any finding) |
| NED017 | warning | Windows reserved name (CON/PRN/AUX/NUL/COM1-9/LPT1-9 incl. superscript COM¹-³/LPT¹-³, any extension), a character Windows forbids (`< > : " / \ \| ? *` and the control characters 0x01–0x1F; `:` also splits an NTFS alternate data stream), or filename ending in a space/dot (incl. before the extension) |
| NED018 | warning | ZIP-family member path escapes the extraction folder (`../` or absolute member name), or member is a symbolic link or other special file (FIFO/device/socket) |

A filename ending in a space or dot is still content-checked
under the extension before them (Windows strips the trailing
characters, so `bad.json ` with broken JSON is NED003) in
addition to the NED017 name warning. NED012 measures the actual
relative path, so the `%25` escaping used for `%` in finding and
manifest paths does not inflate the length (a name of 80 `%`
characters plus `.md` is 83 characters, not 243).

Symlinks are never followed and special files (FIFO/device/socket)
are never opened: their content is not checked (NED009), but
their paths still take part in the NED005 collision check against
files, folders, symlinks, and special files. `snapshot`
still records them in the manifest — a symlink by kind and target
path, a special file by kind only — so `check` can report a recorded
link/special file that went missing (NED006), changed kind or target
(NED007), or an unrecorded one that appeared (NED008). A manifest
without a `links` section (from an older version) skips this
comparison entirely.

DOCX/XLSX/PPTX/EPUB checking is container-level only: the file must
open as a ZIP, pass CRC checks, and contain both of its required
members (`[Content_Types].xml` plus `word/document.xml` for DOCX,
`[Content_Types].xml` plus `xl/workbook.xml` for XLSX, or
`[Content_Types].xml` plus `ppt/presentation.xml` for PPTX; for
EPUB `mimetype` plus `META-INF/container.xml`, with the
`mimetype` content verified to be exactly
`application/epub+zip` (no trailing newline) and required to be
exactly one member, the first member, stored uncompressed; a
duplicated member name, member paths that collide once `./`,
`//`, or `a/../` spellings resolve, once trailing spaces/dots
are stripped from each path segment (as Windows does), or
that differ only in case or NFC/NFD normalization, a member
with an empty name, or a member name containing a NUL byte
(which readers truncate at, so the rest of the name is lost)
or another control character, in any
ZIP-family format (including plain `.zip`) is NED004).
An archive that would expand to over 1 GiB and over 100 times its
own size looks like a decompression bomb: its CRCs are not checked
and it gets a NED004 warning instead.
Member names that would escape the extraction folder (`../` or
absolute paths), members recorded as Unix symbolic links
(which an extractor restoring the link could then write
through), and members recorded as other Unix special files
(FIFO, character/block device, socket), are reported as NED018 warnings for every ZIP-family
file, including plain `.zip`. The XML inside is not parsed, so
a document that is structurally invalid beyond that — bad XML, broken
relationships, missing parts other than the two required members —
can still pass. This catches truncated, corrupted, or misnamed files
(e.g. a plain ZIP renamed to `.docx`), not full format validity.

The tool never modifies the checked folder, except for a manifest,
report, or baseline path you explicitly name inside it. `snapshot`
only writes the manifest you name, and refuses to overwrite it
without `--force`; inside the folder `--force` only replaces an
earlier manifest, never an existing baseline, report, or data
file (exit `2`).
Large text files are checked streaming in chunks with no size limit,
and deeply nested trees scan without recomputing every entry's
relative path (which once made scanning time cubic in the depth:
a single file 800 folders down took about 30 seconds);
JSON over 64 MiB is reported as NED003 (not checked) instead of being
loaded into memory, and a manifest or baseline over 64 MiB is
refused (exit 2).
The manifest and baseline caps were lowered from 256 MiB after
measurement showed parsing peaks at about 5.5x the manifest size
in memory (about 6.0x including comparison and report rendering;
a 240 MiB manifest peaked at 1,445 MiB), which could exhaust
small machines; a baseline is parsed whole the same way, so it
gets the same cap. `snapshot` itself has no size limit, but it
warns on stderr if the manifest it wrote exceeds 64 MiB, because
`check` would then refuse to read it; split the folder or
`--exclude` parts of it in that case.
The source distribution (sdist) includes this README, the Japanese
and Spanish READMEs, `CHANGELOG.md`, and the `example/` folder.

## 한국어

NotebookLM에서 내보내거나 동기화한 폴더가 온전한지 오프라인으로
검사합니다. 로그인·네트워크·구글 계정 접근이 없습니다. Python
3.9 이상이 필요합니다. 먼저
`snapshot`으로 목록을 기록하고, 나중에 `check -m manifest.json`으로
누락·변경·추가·깨진 파일을 확인하세요. 매니페스트의 `tool`이
없거나 다른 도구를 가리키거나 `version`이 없거나 이 도구보다 새로우면
비교하지 않고 종료 코드 2로 거부합니다. 이전 버전이 만든 매니페스트는
그대로 쓸 수 있어, 업그레이드했다고 `snapshot`을 다시 실행할 필요가 없습니다.
항목의 `path`가 비어 있거나 `.`(폴더 자체)이거나, 파일 항목의
`sha256`이 64자 소문자 16진수 다이제스트가 아니거나, 링크 항목의
`target`이 비어 있거나 없거나(특수 파일 항목에 문자열 `target`이
있는 경우 포함. snapshot은 거기에 `null`을 기록합니다),
`generated_at`이 ISO 8601 날짜시간 문자열(예:
`2026-12-20T00:00:00+09:00`)이 아닌 매니페스트도 종료 코드 2로
거부합니다. `1e400`처럼 무한대로 넘치는 숫자가 든 JSON도
NED003으로 알려주며, 매니페스트·기준선 파싱에서도 거부합니다. 매니페스트·기준선 경로는
`./` 접두사와 중복 슬래시를 정리하고, 폴더 안에서 해소되는
`..` 구간은 상쇄하며(`a/../b.md`는 `b.md`와 맞습니다. 폴더를
벗어나는 `..`는 그대로 둬 절대 맞지 않습니다), NFC로 정규화해
비교하므로 손으로 고친 `sub//b.md`나 `./empty.md` 표기도 실제
파일과 맞습니다.
경로 옵션(`--manifest`·`--output`·`--baseline`·
`--write-baseline`)에 빈 값을 주면 옵션을 주지 않은 것으로
조용히 무시하지 않고 사용법 오류로 종료 코드 2를 냅니다. 셸
변수 확장이 실패해 빈 값이 들어가도 매니페스트 비교·보고서·
기준선이 생략된 채 종료 코드 0으로 끝나지 않습니다.
대소문자나 NFC/NFD 정규화만 다른 경로가 충돌하면 NED005
오류로 알려주며, 일반 파일과 폴더뿐 아니라 심볼릭 링크와
특수 파일(FIFO·장치·소켓)도 충돌 검사에 포함됩니다.
실제 상대 경로가 240자를 넘으면 NED012 경고로 알려주며,
발견·매니페스트 경로에서 `%`를 `%25`로 이스케이프한 길이는
세지 않습니다(`%` 80개와 `.md`로 된 이름은 243자가 아니라
83자입니다).
바이트 순서 표시(BOM)만 있고 내용이 없는 텍스트 파일은 빈 파일
(NED001)로 알려줍니다.
`github` 형식에서는 파일명의 `%`를 `%25`로 한 번만 인코딩하고
제어문자도 percent-encoding해 주석이 실제 파일을 가리킵니다.
Windows 예약 이름(CON·PRN·AUX·NUL·COM1-9·LPT1-9와 위첨자
COM¹-³·LPT¹-³, 확장자 무관), Windows가 금지하는 문자
(`< > : " / \ | ? *`와 제어문자 0x01–0x1F, `:`는 NTFS 대체 데이터
스트림 구분자이기도 합니다), 끝이 공백·마침표인 파일명은 NED017
경고로 알려줍니다.
끝 공백·마침표 앞의 확장자로 내용도 검사하므로(Windows가 끝
문자를 떼어 냅니다), 깨진 JSON이 든 `bad.json `(끝 공백)도
NED003으로 알려줍니다.
심볼릭 링크와 특수 파일
(FIFO·장치·소켓)은 따라가거나 열지 않아 내용은 검사하지 않지만,
종류와 링크 대상을 기록해 누락·변경·추가는 알려줍니다.
DOCX/XLSX/PPTX/EPUB는 ZIP 컨테이너와 필수 멤버 2개
(DOCX/XLSX/PPTX는 `[Content_Types].xml`과 각 형식의 본문 멤버,
EPUB는 `mimetype`과 `META-INF/container.xml`) 존재까지만
검사하며(EPUB `mimetype`은 내용이 정확히
`application/epub+zip`이고 정확히 1개가 첫 멤버로 비압축
저장돼야 하며, 멤버 이름이 중복되거나, `./`·`//`·`a/../`
표기를 정리하거나 각 경로 구간의 끝 공백·마침표를 떼어 내면
(Windows가 그렇게 합니다) 같은 경로가 되거나 대소문자·NFC/NFD만
다른 멤버 경로가 충돌하거나, 빈 멤버 이름이 있거나, 멤버
이름에 NUL 바이트(읽는 쪽이 거기서 이름을 잘라 뒷부분이
사라집니다)나 그 밖의 제어문자가 들어 있어도 NED004입니다).
풀었을 때 1 GiB를 넘고 자기 크기의 100배도 넘는 파일은 압축 폭탄으로
보고 CRC를 검사하지 않는 대신 NED004 경고를 냅니다.
ZIP 계열
파일(일반 `.zip` 포함)에서 추출 폴더를 벗어나는 멤버 경로
(`../`·절대 경로), Unix 심볼릭 링크로 기록된 멤버(링크를
복원하는 추출 도구가 그 링크를 통해 밖으로 쓸 수 있습니다)와
그 밖의 Unix 특수 파일(FIFO·문자/블록 장치·소켓)로 기록된
멤버는 NED018 경고로 알려줍니다.
내부 XML의 유효성까지 보장하지는 않습니다. 검사 대상
폴더는 수정하지 않습니다. 출력 형식은 `text`·`json`·`github`·
`sarif`(SARIF 2.1.0)를 지원합니다. `--exclude 패턴`을 반복 지정하면
상대 경로 글로브(fnmatch, `*`는 `/`도 넘음)에 맞는 파일·폴더를
스캔과 매니페스트에서 제외하고, 매니페스트에 있던 항목이 제외돼도
누락으로 오탐하지 않습니다. `check --output 경로`를 주면 보고서를
표준 출력 대신 파일에 원자적으로 쓰고(실패하면 기존 보고서 보존,
종료 코드 2), 표준 출력에는 요약 한 줄만 나옵니다. 검사 폴더 안에
둔 보고서는 검사에서 제외되며, 폴더 안 기존 파일은 비어 있거나
이전 보고서로 알아볼 수 있을 때만 교체하고, 기존 데이터 파일을
지정하면 매니페스트 등재 여부와 관계없이 종료 코드 2로 거부합니다.
검사 폴더 안 기존 매니페스트·기준선·보고서는 같은 종류의 출력으로만
교체할 수 있으며, 다른 종류의 출력(`--output`·`--write-baseline`·
`snapshot --force`)으로 덮어쓰려 하면 종료 코드 2로 거부하고 원본을
그대로 둡니다.
`check --write-baseline 경로`로 현재 발견 사항을 기준선 JSON에
기록하고, `check --baseline 경로`를 주면 검사 코드와 경로가 맞는
발견을 항목당 1개씩 억제해 새 문제만 실패하게 할 수 있습니다.
억제 개수는 모든 형식에 표시되고, 더 이상 맞지 않는 낡은 항목은
NED016 정보로 한 번에 알려주며, 잘못된 기준선 파일과 `tool`이
없거나 다른 도구를 가리키거나 `version`이 없거나 이 도구보다
새로운 기준선(이전 버전의 기준선은 그대로 쓸 수 있습니다), 항목 `code`가 NED001–NED018 중 하나가 아닌
기준선(`NED999`, 소문자 `ned001`, 공백이 붙은 표기 포함)은
낡은 항목으로 처리하지 않고 종료 코드 2로 거부하니
`--write-baseline`으로 다시 기록하세요. JSON 검사 보고서나
매니페스트를 `--baseline`으로 넘겨도(`root`·`files` 키로
구분하며, 보고서의 발견 항목이 기준선 항목처럼 읽히더라도)
종료 코드 2로 거부합니다. 깊이 중첩된 폴더도 항목마다 상대 경로를
다시 계산하지 않아 빠르게 스캔합니다(예전에는 깊이에 세제곱으로
느려져 폴더 800단계 아래 파일 1개에 약 30초가 걸렸습니다).
64 MiB를 넘는 매니페스트와 기준선은 메모리 사용량이
크기 대비 약 5.5~6.0배까지 늘어날 수 있어 읽기를 거부하며
(종료 코드 2), `snapshot`이 그보다 큰 매니페스트를 쓰거나
`--write-baseline`이 그보다 큰 기준선을 쓰면 경고를 냅니다.
소스 배포판(sdist)에는 이 README와 일본어·스페인어 README,
`CHANGELOG.md`, `example/` 폴더가 들어갑니다. 전체 옵션은
`--help`(또는 `snapshot --help`·`check --help`)로, 버전은
`--version`으로 확인할 수 있습니다. `--fail-on`은 `snapshot`과
`check` 모두에서 `error`(기본값)·`warning`·`never` 중 하나를
받습니다. `warning`이면 경고만 있어도 종료 코드 1이고, `never`이면
사용법·입출력 오류가 없는 한 항상 종료 코드 0입니다. 보고서나
도움말을 표준 출력·표준 오류에 쓰지 못하면(디스크 가득 참·깨진
파이프) 입출력 오류로 종료 코드 2입니다. `snapshot`은
error 발견이 있는 폴더를 기본적으로 거부해(종료 코드 1, 매니페스트
미기록) 깨진 파일을 기준 상태로 굳히지 않으며, `--fail-on never`를
주면 명시적 예외로 매니페스트를 기록하고 종료 코드 0으로 끝납니다.

## License

MIT. Not affiliated with Google or NotebookLM.
