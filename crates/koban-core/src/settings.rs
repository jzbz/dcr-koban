// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Persistent application-level preferences stored in `<data-dir>/settings.toml`.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};

use koban_services::dcrtime::encode_hex_lower;
use purse_seed::walletseed::{RECOMMENDED_SEED_LEN, generate_random_seed};
use zeroize::Zeroizing;

use crate::types::{BlockExplorer, FiatCurrency, SyncBackendMode, ThemeMode, TorMode};

/// Atomically writes `data` to `path` via an unpredictable `create_new` temp file
/// (`0o600` on Unix) followed by `sync_all()` and `rename()`, rejecting symlinked targets.
///
/// # Errors
/// Returns an error if the parent directory cannot be secured, the target is a
/// symlink, or atomic creation/sync/rename fails.
pub fn write_private_file(path: &Path, data: &[u8]) -> Result<(), String> {
    atomic_write_private(path, data)
}

/// Generates a 64-character lowercase hexadecimal CSPRNG token (256 bits of
/// OS entropy) wrapped in [`Zeroizing`].
///
/// # Errors
/// Returns an error if the OS cryptographic RNG is unavailable.
pub fn random_token_hex_64() -> Result<Zeroizing<String>, String> {
    let raw = generate_random_seed(RECOMMENDED_SEED_LEN)
        .map_err(|err| format!("OS RNG unavailable: {err}"))?;
    let hex = Zeroizing::new(encode_hex_lower(raw.as_bytes()));
    drop(raw);
    Ok(hex)
}

/// Ensures `dir` exists as a non-symlink directory with owner-only (`0o700`) permissions on Unix.
pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing to use symlinked directory {}",
                dir.display()
            ));
        }
        if !meta.is_dir() {
            return Err(format!(
                "Path exists and is not a directory: {}",
                dir.display()
            ));
        }
    } else {
        fs::create_dir_all(dir)
            .map_err(|err| format!("Failed to create directory {}: {err}", dir.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(dir)
            .map_err(|err| format!("Failed to inspect directory {}: {err}", dir.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "Refusing to tighten non-directory or symlink {}",
                dir.display()
            ));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|err| format!("Failed to tighten directory {}: {err}", dir.display()))?;
        }
    }
    Ok(())
}

/// Atomically writes `data` to `path` via an unpredictable `create_new` temp file
/// (`0o600` on Unix) followed by `sync_all()` and `rename()`, rejecting symlinked targets.
pub(crate) fn atomic_write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("Target path has no parent directory: {}", path.display()))?;
    ensure_private_dir(parent)?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!("Refusing to overwrite symlink {}", path.display()));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("koban-file");
    let nonce = generate_random_seed(RECOMMENDED_SEED_LEN)
        .map(|s| encode_hex_lower(&s.as_bytes()[..8]))
        .unwrap_or_else(|_| format!("{:x}", std::process::id()));
    let tmp = parent.join(format!(".{file_name}.{nonce}.tmp"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|err| format!("Failed to create temp file {}: {err}", tmp.display()))?;
    if let Err(err) = file.write_all(data).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(format!("Failed to write {}: {err}", path.display()));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Failed to commit {}: {err}", path.display()));
    }
    Ok(())
}

/// Persisted global desktop preferences restored across application restarts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSettings {
    /// Active UI theme (`ObsidianGold` dark default, `WashiInk` light, `DecredBlue`, `DecredModern`, or `Stealth`).
    pub theme: ThemeMode,
    /// Preferred chain sync backend (`Spv`, `ManagedDcroxide`, or `ExternalRpc`).
    pub sync_mode: SyncBackendMode,
    /// Network privacy routing mode (`Direct`, `BuiltInArti`, or `ExternalSocks5`).
    pub tor_mode: TorMode,
    /// External block explorer provider (`DataDcrPw` default or `DcrdataOrg`).
    pub block_explorer: BlockExplorer,
    /// Display fiat / unit currency (`Usd` default, or `Eur`, `Gbp`, `Cad`, `Jpy`, `Btc`, `Off`).
    pub fiat_currency: FiatCurrency,
    /// Idle auto-lock timeout in minutes (`0` = manual/disabled, `5`, `15`, or `30`).
    pub auto_lock_minutes: u32,
    /// Automatically mask visible balances whenever the application window loses focus.
    pub hide_balances_on_unfocus: bool,
    /// Whether the user dismissed the empty-wallet onboarding checklist on Overview.
    pub onboarding_dismissed: bool,
    /// External SOCKS5 proxy `host:port` (default `127.0.0.1:9050`).
    pub socks5_addr: String,
    /// Per-stream Tor circuit isolation (default `true`).
    pub tor_isolation: bool,
    /// Strict Privacy Mode (disables fiat rate fetches, Politeia, and explorer links).
    pub strict_privacy: bool,
    /// External `dcroxide`/`dcrd` RPC `host:port` (used when `sync_mode == ExternalRpc`).
    pub external_rpc_addr: String,
    /// External RPC username.
    pub external_rpc_user: String,
    /// Optional path to external `rpc.cert` PEM file.
    pub external_rpc_cert_path: String,
    /// Last active real wallet `<network>/<slug>` identifier to reopen on launch.
    pub last_wallet: String,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: ThemeMode::ObsidianGold,
            sync_mode: SyncBackendMode::Spv,
            tor_mode: TorMode::Direct,
            block_explorer: BlockExplorer::DataDcrPw,
            fiat_currency: FiatCurrency::Usd,
            auto_lock_minutes: 0,
            hide_balances_on_unfocus: false,
            onboarding_dismissed: false,
            socks5_addr: "127.0.0.1:9050".to_string(),
            tor_isolation: true,
            strict_privacy: false,
            external_rpc_addr: "127.0.0.1:9109".to_string(),
            external_rpc_user: String::new(),
            external_rpc_cert_path: String::new(),
            last_wallet: String::new(),
        }
    }
}

impl AppSettings {
    /// Path to `settings.toml` inside `data_dir`.
    #[must_use]
    pub fn file_path(data_dir: &Path) -> PathBuf {
        data_dir.join("settings.toml")
    }

    /// Loads saved preferences from `<data-dir>/settings.toml`, returning
    /// `(settings, optional_warning)`.
    ///
    /// A missing file (`ErrorKind::NotFound`) returns [`Self::default()`] with no
    /// warning. Any other read error or unrecognized privacy setting fails closed
    /// (`TorMode::BuiltInArti`, `strict_privacy = true`, `tor_isolation = true`)
    /// and returns a warning message so the UI never silently dials clearnet.
    #[must_use]
    pub fn load_checked(data_dir: &Path) -> (Self, Option<String>) {
        let path = Self::file_path(data_dir);
        match fs::read_to_string(&path) {
            Ok(raw) => Self::parse_checked(&raw),
            Err(err) if err.kind() == ErrorKind::NotFound => (Self::default(), None),
            Err(err) => (
                Self {
                    tor_mode: TorMode::BuiltInArti,
                    strict_privacy: true,
                    tor_isolation: true,
                    ..Self::default()
                },
                Some(format!(
                    "Could not read settings.toml ({err}) — enabled Tor + Strict Privacy fail-closed defaults"
                )),
            ),
        }
    }

    /// Loads saved preferences from `<data-dir>/settings.toml`, failing closed
    /// on read/parse errors and returning defaults only if the file does not exist.
    #[must_use]
    pub fn load(data_dir: &Path) -> Self {
        Self::load_checked(data_dir).0
    }

    /// Saves preferences atomically to `<data-dir>/settings.toml` with private
    /// permissions (`0o700` dir / `0o600` file on Unix) and `sync_all`.
    ///
    /// # Errors
    /// Returns an error if the directory or settings file cannot be written.
    pub fn save(&self, data_dir: &Path) -> Result<(), String> {
        ensure_private_dir(data_dir)?;
        let path = Self::file_path(data_dir);
        atomic_write_private(&path, self.serialize().as_bytes())
    }

    #[cfg(test)]
    fn parse(raw: &str) -> Self {
        Self::parse_checked(raw).0
    }

    fn parse_checked(raw: &str) -> (Self, Option<String>) {
        let mut s = Self::default();
        let mut warnings: Vec<String> = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            match key {
                "theme" => {
                    s.theme = match val {
                        "light" | "washi_ink" => ThemeMode::WashiInk,
                        "decred_blue" | "blue" => ThemeMode::DecredBlue,
                        "decred_modern" | "modern" => ThemeMode::DecredModern,
                        "stealth" | "jet_black" => ThemeMode::Stealth,
                        _ => ThemeMode::ObsidianGold,
                    };
                }
                "sync_mode" => {
                    s.sync_mode = match val {
                        "managed_dcroxide" => SyncBackendMode::ManagedDcroxide,
                        "external_rpc" => SyncBackendMode::ExternalRpc,
                        _ => SyncBackendMode::Spv,
                    };
                }
                "tor_mode" => {
                    s.tor_mode = match val {
                        "direct" => TorMode::Direct,
                        "arti" => TorMode::BuiltInArti,
                        "socks5" => TorMode::ExternalSocks5,
                        other => {
                            warnings.push(format!(
                                "unrecognized tor_mode '{other}' in settings.toml (defaulted to Built-in Tor)"
                            ));
                            TorMode::BuiltInArti
                        }
                    };
                }
                "block_explorer" => {
                    s.block_explorer = match val {
                        "dcrdata.org" => BlockExplorer::DcrdataOrg,
                        _ => BlockExplorer::DataDcrPw,
                    };
                }
                "fiat_currency" => {
                    s.fiat_currency = FiatCurrency::from_settings_key(val);
                }
                "auto_lock_minutes" => {
                    if let Ok(mins) = val.parse::<u32>() {
                        s.auto_lock_minutes = match mins {
                            5 | 15 | 30 => mins,
                            _ => 0,
                        };
                    }
                }
                "hide_balances_on_unfocus" => {
                    s.hide_balances_on_unfocus = val == "true";
                }
                "onboarding_dismissed" => {
                    s.onboarding_dismissed = val == "true";
                }
                "socks5_addr" if !val.is_empty() => s.socks5_addr = val.to_string(),
                "tor_isolation" => match val {
                    "true" => s.tor_isolation = true,
                    "false" => s.tor_isolation = false,
                    other => {
                        warnings.push(format!(
                            "unrecognized tor_isolation '{other}' (defaulted to enabled)"
                        ));
                        s.tor_isolation = true;
                    }
                },
                "strict_privacy" => match val {
                    "true" => s.strict_privacy = true,
                    "false" => s.strict_privacy = false,
                    other => {
                        warnings.push(format!(
                            "unrecognized strict_privacy '{other}' (defaulted to enabled)"
                        ));
                        s.strict_privacy = true;
                    }
                },
                "external_rpc_addr" if !val.is_empty() => s.external_rpc_addr = val.to_string(),
                "external_rpc_user" => s.external_rpc_user = val.to_string(),
                "external_rpc_cert_path" => s.external_rpc_cert_path = val.to_string(),
                "last_wallet" => s.last_wallet = val.to_string(),
                _ => {}
            }
        }
        let warn = (!warnings.is_empty()).then(|| warnings.join("; "));
        (s, warn)
    }

    fn serialize(&self) -> String {
        let theme = match self.theme {
            ThemeMode::ObsidianGold => "dark",
            ThemeMode::WashiInk => "light",
            ThemeMode::DecredBlue => "decred_blue",
            ThemeMode::DecredModern => "decred_modern",
            ThemeMode::Stealth => "stealth",
        };
        let sync_mode = match self.sync_mode {
            SyncBackendMode::Spv => "spv",
            SyncBackendMode::ManagedDcroxide => "managed_dcroxide",
            SyncBackendMode::ExternalRpc => "external_rpc",
        };
        let tor_mode = match self.tor_mode {
            TorMode::Direct => "direct",
            TorMode::BuiltInArti => "arti",
            TorMode::ExternalSocks5 => "socks5",
        };
        let explorer = match self.block_explorer {
            BlockExplorer::DataDcrPw => "data.dcr.pw",
            BlockExplorer::DcrdataOrg => "dcrdata.org",
        };
        let fiat_currency = self.fiat_currency.settings_key();
        format!(
            "# Decred Koban preferences\n\
             theme={theme}\n\
             sync_mode={sync_mode}\n\
             tor_mode={tor_mode}\n\
             block_explorer={explorer}\n\
             fiat_currency={fiat_currency}\n\
             auto_lock_minutes={}\n\
             hide_balances_on_unfocus={}\n\
             onboarding_dismissed={}\n\
             socks5_addr={}\n\
             tor_isolation={}\n\
             strict_privacy={}\n\
             external_rpc_addr={}\n\
             external_rpc_user={}\n\
             external_rpc_cert_path={}\n\
             last_wallet={}\n",
            self.auto_lock_minutes,
            self.hide_balances_on_unfocus,
            self.onboarding_dismissed,
            self.socks5_addr.replace(['\r', '\n'], ""),
            self.tor_isolation,
            self.strict_privacy,
            self.external_rpc_addr.replace(['\r', '\n'], ""),
            self.external_rpc_user.replace(['\r', '\n'], ""),
            self.external_rpc_cert_path.replace(['\r', '\n'], ""),
            self.last_wallet.replace(['\r', '\n'], ""),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_roundtrip() {
        let orig = AppSettings {
            theme: ThemeMode::WashiInk,
            sync_mode: SyncBackendMode::ManagedDcroxide,
            tor_mode: TorMode::BuiltInArti,
            block_explorer: BlockExplorer::DcrdataOrg,
            fiat_currency: FiatCurrency::Eur,
            auto_lock_minutes: 15,
            hide_balances_on_unfocus: true,
            onboarding_dismissed: true,
            socks5_addr: "127.0.0.1:9150".to_string(),
            tor_isolation: false,
            strict_privacy: true,
            external_rpc_addr: "127.0.0.1:19109".to_string(),
            external_rpc_user: "dcr".to_string(),
            external_rpc_cert_path: "/tmp/rpc.cert".to_string(),
            last_wallet: "mainnet/main-wallet".to_string(),
        };
        let encoded = orig.serialize();
        let parsed = AppSettings::parse(&encoded);
        assert_eq!(parsed, orig);

        let mut blue = orig.clone();
        blue.theme = ThemeMode::DecredBlue;
        let blue_encoded = blue.serialize();
        assert!(blue_encoded.contains("theme=decred_blue"));
        assert_eq!(AppSettings::parse(&blue_encoded), blue);

        let mut modern = orig.clone();
        modern.theme = ThemeMode::DecredModern;
        let modern_encoded = modern.serialize();
        assert!(modern_encoded.contains("theme=decred_modern"));
        assert_eq!(AppSettings::parse(&modern_encoded), modern);

        let mut stealth = orig;
        stealth.theme = ThemeMode::Stealth;
        let stealth_encoded = stealth.serialize();
        assert!(stealth_encoded.contains("theme=stealth"));
        assert_eq!(AppSettings::parse(&stealth_encoded), stealth);

        // Corrupt privacy values must fail closed instead of silently dialing clearnet.
        let (corrupt, warn) = AppSettings::parse_checked("tor_mode=Arti\nstrict_privacy=yes\n");
        assert_eq!(corrupt.tor_mode, TorMode::BuiltInArti);
        assert!(corrupt.strict_privacy);
        assert!(warn.is_some());
    }
}
