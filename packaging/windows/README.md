# Windows Installer & Reproducibility

Decred Koban ships two Windows x86_64 artifacts per release:

1. `dcr-koban-vX.Y.Z-x86_64.exe` — standalone self-contained binary with static CRT linkage (`-C target-feature=+crt-static`), embedded multi-size icon (`pw.dcr.Koban.ico`), and `windows_subsystem = "windows"`.
2. `dcr-koban-vX.Y.Z-x86_64-setup.exe` — per-user Inno Setup 7.1.0 installer (`packaging/windows/dcr-koban.iss`) that requires no administrator rights, creates a Start Menu entry and `App Paths\dcr-koban.exe`, and never deletes wallet data in `%APPDATA%\dcr-koban` on uninstall.

## Building & Verifying Locally

```powershell
$env:RUSTFLAGS = "-C target-feature=+crt-static"
cargo build --release --locked -p koban-app
pwsh packaging/windows-imports.ps1 target\release\dcr-koban.exe
ISCC.exe --define=AppVersion=0.1.0 --define=SourceExe="$PWD\target\release\dcr-koban.exe" --output-dir=dist packaging\windows\dcr-koban.iss
```
