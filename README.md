# SysClean

## Quickstart

### Install to PATH (recommended)

```powershell
.\install.ps1
```

- Installs via `cargo install --path . --bin sysclean --force`
- Checks Rust and verifies PATH (`-SkipVerify` skips the check, e.g. in CI)
- Re-run after `git pull` or local edits—PATH otherwise keeps the old `.cargo\bin\sysclean.exe`

### Release BIN

Builds `sysclean.exe` under `target\release` without installing to PATH:

```powershell
cargo build --release
```

- **Executable:** `target\release\sysclean.exe`

### Manual PATH install

```powershell
cargo install --path . --bin sysclean --force
```

## Usage

### Default scan

- Scans the system drive and writes `sys-clean-audit.json` under `logs/` next to this crate (override with `--out`)
- In an interactive terminal, opens a small Ratatui dashboard on stderr (header / stats / activity log) while scanning
- Restores the alternate screen when the scan finishes; only the report path is printed to **stdout**
- Pipe stdout or pass `--progress never` to skip the TUI entirely (useful for CI and scripts)

```powershell
sysclean
```

### JSON and Markdown reports

```powershell
sysclean `
  --root C:\Users\Gvent `
  --format both `
  --out C:\Users\Gvent\Desktop\cleanup-report
```

### CLI flags

- `--root <path>` — Scan root; defaults to `%SystemDrive%\`
- `--format` — One of: `json`, `markdown`, `both`
- `--out <path>` — Directory or file; a directory writes `sys-clean-audit.json` and `.md` as configured
- `--max-depth <n>` — Limit directory depth
- `--min-size-mb <n>` — Minimum file size in MB (default: **10**)
- `--include-hidden` — Include hidden items
- `--hash-duplicates` — Read file contents **only** for duplicate detection hashing
- `--no-default-excludes` — Disable built-in path exclusions
- `--exclude <path>` — Extra exclude (path or glob); repeatable
- `--progress` — One of: `auto`, `always`, `never`
- `--scan-network` — Add a network optimization scan to the report (passive by default)
- `--network-active` — Run active probes (gateway/DNS latency, MTU); requires `--scan-network`
- `--no-scan-files` — Skip the filesystem scan (useful with `--scan-network` for a network-only run)

### Network scan

`--scan-network` inspects local network state without sending packets:

- Saved Wi-Fi profiles (`netsh wlan show profiles`)
- Network adapters and idle VPN/tunnel interfaces (`Get-NetAdapter`)
- Hosts file size, malformed lines, duplicate hostnames
- DNS cache record count (`ipconfig /displaydns`)
- Mapped drives, especially disconnected ones (`net use`)

Add `--network-active` to also probe latency, DNS, and MTU. The active probe set is intentionally narrow:

- Pings the default gateway and a fixed allowlist (`1.1.1.1`, `8.8.8.8`)
- DNS lookups for `cloudflare.com`, `google.com`, `microsoft.com`
- MTU bisection via `ping -f -l <size>` against the gateway

Findings are emitted under a new `network` field on the JSON report and a `## Network` section in the markdown report. The tool stays read-only — nothing is changed on the system.

## Safety model

- **No writes to scanned data** — Does not delete, move, quarantine, or modify files
- **Metadata-first** — Does not read file contents by default
- **Links** — Does not follow symlinks or reparse points
- **Default exclusions** — Prunes protected areas: `C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`, `C:\System Volume Information`, `C:\Recovery`
- **Content reads** — Only `--hash-duplicates` reads bytes, and only to hash duplicates

## Candidate tiers

- **`low_risk_cleanup`** — Temp, cache, log, dump-style candidates
- **`review_recommended`** — Installers, archives, duplicates — needs human review
- **`informational`** — Large files worth a look; size alone is not enough to classify risk

## Testing

### Layout

- `tests/core_rules.rs` — fixture-driven scan/classification smoke tests
- `tests/cli_output.rs` — end-to-end CLI assertions via `assert_cmd` + `predicates`
- `tests/property.rs` — `proptest` invariants for `analyze_path` and `Exclusions`
- `tests/snapshot.rs` — `insta` snapshots for `format_markdown` and the JSON report shape
- `tests/scan_fixtures.rs` — deeper filesystem scenarios (hidden, max-depth, exclude glob, hash-duplicates)
- `src/tui/format.rs` and `src/tui/render.rs` — inline `proptest` and `insta` cases for TUI helpers
- Snapshots live under `tests/snapshots/` and `src/tui/snapshots/` and are tracked in git

### Running tests

```powershell
cargo test
```

### Updating snapshots

After intentional changes to markdown/JSON/TUI output, install `cargo-insta` once and review the diffs:

```powershell
cargo install cargo-insta
cargo insta test --review
```

For ad-hoc regen without the helper binary, set `INSTA_UPDATE=always` for a single run:

```powershell
$env:INSTA_UPDATE = "always"; cargo test; Remove-Item Env:INSTA_UPDATE
```
