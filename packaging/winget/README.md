# winget Manifests

The three YAML files under `packaging/winget/manifest/` follow the winget 1.12.0
schema for per-user Inno Setup installations (`Scope: user`, `ProductCode: DecredKoban.DecredKoban_is1`).

When publishing a release:
1. Verify `SHA256SUMS.asc` against the release PGP key.
2. Copy the SHA-256 of `dcr-koban-vX.Y.Z-x86_64-setup.exe` from `SHA256SUMS` into `DecredKoban.DecredKoban.installer.yaml` (uppercase hex).
3. Update `PackageVersion`, `ReleaseDate`, `InstallerUrl`, `LicenseUrl`, and `ReleaseNotesUrl` to match `vX.Y.Z`.
4. Submit to `microsoft/winget-pkgs` under `manifests/d/DecredKoban/DecredKoban/X.Y.Z/`.
