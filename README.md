# fs-cleanup-auditor

Read-only Windows filesystem cleanup analyzer for AI-agent workflows. It scans file metadata, ranks cleanup candidates, and writes JSON by default.

## Build

```powershell
cargo build --release
```

Native Windows executable:

```text
target\release\sysclean.exe
```

Install it so `sysclean` works from any PowerShell location:

```powershell
cargo install --path . --bin sysclean --force
```

## Usage

Scan the system drive and write `fs-cleanup-audit.json` in the current directory. In an interactive terminal, `sysclean` shows scan progress on stderr and prints only the report path when it finishes:

```powershell
sysclean
```

Scan a specific root and write both JSON and Markdown reports:

```powershell
sysclean `
  --root C:\Users\Gvent `
  --format both `
  --out C:\Users\Gvent\Desktop\cleanup-report
```

Run quietly for automation:

```powershell
sysclean --progress never --format json --out C:\Users\Gvent\Desktop\cleanup-report
```

Useful flags:

```text
--root <path>              Defaults to %SystemDrive%\
--format json|markdown|both
--out <directory-or-file>  Directory writes fs-cleanup-audit.json/.md
--max-depth <n>
--min-size-mb <n>          Defaults to 10
--include-hidden
--hash-duplicates          Reads file contents only for duplicate hashing
--no-default-excludes
--exclude <path-or-glob>   Can be repeated
--progress auto|always|never
```

## Safety Model

- Does not delete, move, quarantine, or modify scanned files.
- Does not inspect file contents by default.
- Does not follow symlinks or reparse points.
- Prunes protected Windows locations by default, including `C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`, `C:\System Volume Information`, and `C:\Recovery`.
- `--hash-duplicates` is the only mode that reads file contents, and only to compute duplicate hashes.

## Candidate Tiers

- `low_risk_cleanup`: temp/cache/log/dump style candidates.
- `review_recommended`: installers, archives, and duplicate candidates that need human review.
- `informational`: large files worth reviewing where size alone is not enough evidence.
