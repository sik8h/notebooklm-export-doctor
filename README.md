# notebooklm-export-doctor

Offline integrity checker for exported NotebookLM folders.

NotebookLM has no official full backup. People export or sync notebook
sources and notes into local folders, but nothing tells them whether a
file went missing, changed, duplicated, or broke along the way. This
tool checks that local folder — no login, no network, no Google account
access, standard library only.

## Usage

```bash
# 1. Record what the folder contains
python3 notebooklm_export_doctor.py snapshot ./my-notebook-export -o manifest.json

# 2. Later, verify nothing was lost or changed
python3 notebooklm_export_doctor.py check ./my-notebook-export -m manifest.json

# 3. Or check a folder without a manifest
python3 notebooklm_export_doctor.py check ./my-notebook-export --format json
```

Exit codes: `0` clean, `1` findings at or above `--fail-on`
(default `error`), `2` usage or I/O error. Formats: `text`, `json`,
`github` (GitHub Actions annotations).

## Checks

| Code | Severity | Meaning |
|---|---|---|
| NED001 | warning | empty file |
| NED002 | warning | duplicate content (same SHA-256) |
| NED003 | error | broken JSON |
| NED004 | error | broken or corrupt ZIP |
| NED005 | error | filename collision (case / NFC normalization) |
| NED006 | error | file in manifest is missing |
| NED007 | error | file changed since snapshot |
| NED008 | warning | file added since snapshot |
| NED009 | warning/error | symlink not followed / unreadable file |
| NED010 | warning | no files found |
| NED011 | warning | unfinished download / temporary file |
| NED012 | warning | very long relative path (Windows risk) |
| NED013 | warning | text file or filename is not valid UTF-8 |
| NED014 | error | duplicate path entry in the manifest |

The tool never modifies the checked folder. `snapshot` only writes the
manifest you name, and refuses to overwrite it without `--force`.

## 한국어

NotebookLM에서 내보내거나 동기화한 폴더가 온전한지 오프라인으로
검사합니다. 로그인·네트워크·구글 계정 접근이 없습니다. 먼저
`snapshot`으로 목록을 기록하고, 나중에 `check -m manifest.json`으로
누락·변경·추가·깨진 파일을 확인하세요. 검사 대상 폴더는 수정하지
않습니다.

## License

MIT. Not affiliated with Google or NotebookLM.
