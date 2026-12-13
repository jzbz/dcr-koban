# Homebrew Cask

After publishing a release (with the signed/notarized macOS universal zip and
PGP-signed `SHA256SUMS.asc` uploaded), update the tap cask with:

```sh
./packaging/homebrew/update-cask.sh v0.1.0 ../homebrew-tap/Casks/dcr-koban.rb
```

`update-cask.sh` verifies `SHA256SUMS.asc` against the release signing key
before writing the version and SHA-256 into the cask file.
