# `wbak` — Cross-Platform Backup & Reproducible Environment Tool

`wbak` is a fast, single-binary backup and reproducible environment tool written in Rust for **Windows, Linux, and macOS**. It works in both **CLI mode** (for quick directory backups, scripting, and enterprise automation) and **native GUI mode** (for interactive selection, live `.wbakignore` testing, Registry browsing on Windows, and system drift analysis).

It can be used at **any scale**:
- **Single-Directory Backup**: Back up a single folder (such as `C:\Users\john\Documents`, `~/Documents`, or `.` in your current working directory) with zero configuration files required.
- **Workstation Reinstall Backup**: Back up multiple user folders, app configs (`%APPDATA%` / `$XDG_CONFIG_HOME` / `~/Library/Application Support`), `.ssh` keys, and (on Windows) Registry settings into a single deduplicated `.wbak` archive.
- **Enterprise Reproducible Environments**: Stamp out identical developer or corporate workstations across machines and usernames using declarative `wbak.toml` profiles, portable path tokens (`${USERPROFILE}`, `${APPDATA}`, `${LOCALAPPDATA}` — also accepting `${HOME}`/`~`), and on Windows, Registry snapshots and `winget` package manifests.

---

## Key Features

- **Flexible Scope**: Back up a single folder, multiple directories, specific files and symlinks, plus (on Windows) Registry keys (`HKCU`, `HKLM`, `HKCR`, `HKU`, `HKCC`) and `winget` package lists.
- **`.wbakignore` with `!` Exemptions**: Uses `.gitignore` syntax to exclude heavy build/cache directories (`/node_modules/`, `/target/`) while allowing `!` negation rules (e.g. `!/target/release/my-tool.exe`) to rescue specific files.
- **Content-Addressed Deduplication & Zstd Compression**: Splits files into content-addressed chunks hashed with **BLAKE3** and compressed with **Zstandard (`zstd`)**. Identical files or chunks are stored only once.
- **`.ssh` Keys & Secrets Encrypted by Default**: Automatically detects sensitive files (`.ssh/**`, `.gnupg/**`, `*.pem`, `*.key`, `*.pfx`, `.aws/credentials`, `.kube/config`) and encrypts their chunks with **`ChaCha20-Poly1305` + `Argon2id`** by default—even when the rest of the archive is unencrypted. On restore, `.ssh` private keys automatically receive strict owner-only permissions (`icacls` NTFS ACLs on Windows; `0600` files / `0700` `.ssh` directory on Linux/macOS) so OpenSSH accepts them immediately. POSIX permission modes (`unix_mode`) are also preserved across Unix backup/restore.
- **Safe Registry Restore (Windows)**: Automatically exports a standard Windows `.reg` rollback file of existing Registry values before applying any Registry changes (no-op on Linux/macOS, while archived Registry trees remain inspectable).
- **Instant Random-Access Inspection & System Diff**: Reads the archive index from the file footer in milliseconds without decompressing file chunks, and compares archives against the live machine (`wbak diff`).

---

## Building

```bash
cargo build --release
```

The standalone CLI executable is produced at `target/release/wbak` (`target\release\wbak.exe` on Windows).
The native GUI executable is produced at `target/release/wbak-gui` (`target\release\wbak-gui.exe` on Windows).
(In-memory video and extended audio playback uses Windows Media Foundation on Windows and FFmpeg (`ffmpeg`/`ffprobe` over anonymous `memfd` in RAM) on Linux/Unix alongside pure-Rust Rodio audio; image viewing and text/hex inspection work cross-platform.)

---

## Sample Usage

### 1. Backing Up a Single Directory (e.g. `C:\Users\john\Documents`)

You do **not** have to back up the whole system or write a profile file to back up a single folder. When you pass `--path` (or `-d` / `--dir`), `wbak` backs up **only** the path(s) you specify (no Registry keys or `winget` packages are included unless requested).

**Example A — You are currently inside `C:\Users\john\Documents`:**
```powershell
cd C:\Users\john\Documents

# Back up the current directory into my-docs.wbak
wbak backup --path . -o my-docs.wbak
```

**Example B — Backing up `C:\Users\john\Documents` from anywhere, with inline exclusions & `!` exemptions:**
```powershell
wbak backup `
  --path "C:\Users\john\Documents" `
  --exclude "/node_modules/" `
  --exclude "/target/" `
  --exclude "*.tmp" `
  --exclude "!/target/release/important-tool.exe" `
  -o C:\Backups\john-docs.wbak
```

**Example C — Using a local `.wbakignore` file inside `C:\Users\john\Documents`:**
If `C:\Users\john\Documents\.wbakignore` exists, `wbak` automatically respects it during traversal (or you can pass `--ignore-file path\to\.wbakignore` explicitly).

---

### 2. Restoring a Single Directory Backup

**Restore back to its original location (or equivalent `${USERPROFILE}\Documents` on a new Windows install):**
```powershell
wbak restore C:\Backups\john-docs.wbak
```

**Restore into a separate folder (sandbox / extraction mode):**
```powershell
wbak restore C:\Backups\john-docs.wbak --target-dir "C:\Users\john\Desktop\RestoredDocs"
```

**Preview what would be restored without touching disk (`--dry-run`):**
```powershell
wbak restore C:\Backups\john-docs.wbak --dry-run
```

**Restore only specific files matching a filter:**
```powershell
wbak restore C:\Backups\john-docs.wbak --filter "invoices/2026" --conflict skip
```

---

### 3. Backing Up Files + `.ssh` Keys + Registry + `winget` (CLI Ad-Hoc)

```powershell
wbak backup `
  --path "${USERPROFILE}/.ssh" `
  --path "${USERPROFILE}/Documents" `
  --path "${APPDATA}/Code/User" `
  --reg "HKCU\Environment" `
  --reg "HKCU\Console" `
  --winget `
  -o workstation.wbak
```
> **Note on `.ssh` keys**: Because `${USERPROFILE}/.ssh` contains private keys, `wbak` automatically flags those files as `[SECRET 🔒]` and prompts you for an encryption passphrase (or you can pass `--password <pass>`). Public files in the same archive remain inspectable without a password, while `.ssh` chunks are encrypted with `ChaCha20-Poly1305`.
>
> To encrypt the **entire** archive (all files, Registry keys, and file list index), add `--encrypt`.

---

### 4. Reproducible Enterprise Profiles (`wbak.toml`)

For repeatable workstation backups or provisioning an enterprise developer environment across multiple machines:

**Step 1: Generate starter `wbak.toml` and `.wbakignore` files**
```powershell
wbak init
```

**Step 2: Customize `wbak.toml`**
```toml
[profile]
name = "enterprise-dev-workstation"
description = "Standard corporate dev environment & settings"
compression_level = 3

[security]
encrypt_full_archive = false
encrypt_sensitive_by_default = true

[files]
include = [
    "${USERPROFILE}/.ssh",
    "${USERPROFILE}/.gitconfig",
    "${USERPROFILE}/Documents/Projects",
    "${APPDATA}/Code/User",
]
ignore_file = ".wbakignore"
ignore_patterns = [
    "**/node_modules/",
    "**/target/",
    "*.log",
    "!/target/release/company-cli.exe",
    "!important.log",
]

[registry]
include_keys = [
    "HKCU\\Environment",
    "HKCU\\Console",
]
exclude_patterns = [
    "*\\BagMRU*",
]

[environment]
capture_winget = true
capture_env_vars = true
```

**Step 3: Preview `.wbakignore` rules before backing up**
```powershell
wbak preview -p wbak.toml
```
Outputs every discovered path marked as `[INCLUDE]`, `[EXEMPT!] (by '!/target/release/company-cli.exe')`, `[IGNORED] (by '**/node_modules/')`, and `[SECRET 🔒]`.

**Step 4: Run the profile backup**
```powershell
wbak backup -p wbak.toml -o enterprise-env.wbak
```

### 5. Incremental Updates, Deleted Files & Compaction

When you run `wbak backup` (or its alias `wbak update`) pointing `-o` at an **existing** `.wbak` archive, `wbak` automatically performs an **in-place incremental tail-append**:
- **Unchanged files are skipped in $O(1)$**: Files whose `(size, modified_at)` match the existing archive manifest are not re-read, re-hashed, or re-compressed—their existing chunk references are reused directly.
- **Modified & new files append to the tail**: Only new or changed chunks are compressed and appended at the end of the `.wbak` file, replacing the old manifest and 36-byte footer in seconds (even on a 30+ GB archive).
- **Deleted files are removed from the manifest by default**: Any file that was deleted on disk is removed from the archive's active file index so it won't come back on restore. Pass `--keep-deleted` for additive/additive-only backups.
- **Dead-chunk compaction (`wbak compact`)**: When files are deleted or modified, their old chunk bytes remain unreferenced inside the archive (reported as `Reclaimable space` in `wbak backup` and `wbak inspect`). Run `wbak compact` (or pass `--compact` during `wbak backup`) to stream live compressed chunks raw into a compacted archive without re-compressing or re-encrypting:

```powershell
# Incrementally update an existing 30 GB archive (only reads new/modified files; removes deleted files)
wbak backup -d MyDocuments\ -o E:\Archive.wbak

# Incrementally update AND keep files in the archive even if deleted locally
wbak backup -d MyDocuments\ -o E:\Archive.wbak --keep-deleted

# Incrementally update and immediately compact dead chunks
wbak backup -d MyDocuments\ -o E:\Archive.wbak --compact

# Force a full from-scratch rebuild instead of incremental append
wbak backup -d MyDocuments\ -o E:\Archive.wbak --full

# Reclaim space from deleted/modified files at any time (fast raw chunk copy)
wbak compact E:\Archive.wbak
```

---

### 6. Inspecting, Auditing Drift (`diff`), and Verifying Archives

```powershell
# Instantly list archive summary, deduplication savings, reclaimable dead space, files, registry & winget
wbak inspect enterprise-env.wbak

# Export the archive manifest as JSON for scripts/CI
wbak inspect enterprise-env.wbak --json

# Read any file from the archive directly into memory and stream to stdout (aliases: `view`, `read`)
wbak cat enterprise-env.wbak .gitconfig

# Compare the archive against the live Windows machine (files, Registry values & winget packages)
wbak diff enterprise-env.wbak

# Cryptographically verify BLAKE3 hashes and AEAD tags of every chunk in the archive
wbak verify enterprise-env.wbak
```

---

### 7. Native Windows GUI Mode & In-Memory Media Viewer

Launch the desktop GUI either by double-clicking `wbak-gui.exe` in Explorer, or by running `wbak-gui` in the terminal:

```powershell
wbak-gui
```

The GUI provides six workspace tabs:
1. **📦 Backup Composer**: Add folders/files via native Windows dialogs, toggle quick presets (`.ssh`, VS Code, Documents), configure compression & encryption, and run backups.
2. **🚫 Ignore Rules (`.wbakignore`)**: Edit ignore and `!` exemption patterns on the left with a live color-coded preview tree on the right.
3. **🗂 Windows Registry**: Browse live `HKCU`, `HKLM`, `HKCR`, and `HKU` keys interactively and add keys or exclusion globs to your backup.
4. **♻ Restore & System Diff**: Open any `.wbak` archive, browse its files/Registry/`winget` packages, run a live System Drift (`Diff`) check, and restore selectively.
5. **👁 Content & Media Viewer (In-Memory + Drag & Drop)**:
   - **Keep Contents in Memory**: Decrypts and decompresses selected files—or the entire archive via **⚡ Keep All Contents in Memory**—into RAM (`Arc<[u8]>`) without writing temporary files to disk.
   - **Read Files, Photos, Videos & Music in RAM**:
     - **📄 Text / Code**: Line numbers, live search filter, word wrap, and copy-to-clipboard.
     - **🖼 Photos & Animated GIFs**: Zoom, pan, fit-to-window, and animated frame playback.
     - **🎵 Music & Audio**: In-memory playback (`MP3`, `FLAC`, `WAV`, `OGG`, `AAC`/`M4A`) with a 32-band interactive waveform seek bar, volume, and mute controls.
     - **🎬 Videos**: In-memory video + audio stream playback (`MP4`, `MKV`, `MOV`, `AVI`, `WMV`, `WebM`) powered by pluggable platform decoder traits.
     - **🔢 Hex Inspector**: Virtual-scrolled hexadecimal & ASCII viewer for binary files.
   - **Drag & Drop into Any Folder**: Navigate into any virtual folder in the archive (e.g. `Files/MyImages`), create new subfolders (`+ Create Folder`), and drag-and-drop files or folders from Explorer directly into that directory. Dropped files are appended in-place and automatically encrypted when archive encryption or **🔒 Encrypt newly added/dropped files** is active.
6. **🏢 Enterprise Profile (TOML)**: Load, edit, and save `wbak.toml` profiles.

> **Optional Feature & Cross-Platform Extensibility**: The rich media decoders (`image`, `rodio`, and platform video backend) are gated behind the optional `media-viewer` Cargo feature on `wbak-gui` and `wbak-gui-bin` (enabled by default; disable with `--no-default-features`) and abstracted behind platform-generic traits (`ImageDecoderBackend`, `AudioPlayerBackend`, `VideoDecoderBackend`).

---

## Workspace Architecture

`wbak` is organized as a Clean / Hexagonal Architecture Cargo workspace:

| Crate | Layer | Responsibility |
| :--- | :--- | :--- |
| `crates/wbak-domain` | **Domain** | Pure entities, portable path tokenizer, sensitivity rules, diff calculator, and Port traits |
| `crates/wbak-app` | **Application** | Use-case orchestration (`create_backup`, `restore_backup`, `diff_system`, `preview_scan`, `verify_archive`) |
| `crates/wbak-filter` | **Driven Adapter** | `.wbakignore` engine (`globset` / `ignore`), `!` exemptions, O(1) directory pruning, secret classifier |
| `crates/wbak-crypto` | **Driven Adapter** | `BLAKE3` hashing, `Argon2id` key derivation, and `ChaCha20-Poly1305` AEAD encryption |
| `crates/wbak-storage` | **Driven Adapter** | `.wbak` binary container writer & random-access reader, chunk deduplication, `zstd` compression |
| `crates/wbak-win` | **Driven Adapter** | Windows NTFS scanner/restorer, `.ssh` ACL hardening (`icacls`), Registry engine (`winreg`), `winget` integration |
| `crates/wbak-cli` | **Driving Adapter** | Command-line interface (`clap`, `indicatif`, `rpassword`) |
| `crates/wbak-gui` | **Driving Adapter** | Native Windows GUI (`eframe` / `egui`, `rfd`) |
| `bins/wbak-gui` | **GUI Binary** | Windows-subsystem executable (`wbak-gui.exe`) |
| `bins/wbak` | **Launcher Bundle** | Console-subsystem executable (`wbak.exe`) |

## License

This project is licensed under the [MIT License](LICENSE).
