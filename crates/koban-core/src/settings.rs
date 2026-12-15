// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Persistent application-level preferences stored in `<data-dir>/settings.toml`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::types::{BlockExplorer, SyncBackendMode, ThemeMode, TorMode};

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

    /// Loads saved preferences from `<data-dir>/settings.toml`, falling back to
    /// sensible defaults if the file does not yet exist.
    #[must_use]
    pub fn load(data_dir: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(Self::file_path(data_dir)) else {
            return Self::default();
        };
        Self::parse(&raw)
    }

    /// Saves preferences atomically to `<data-dir>/settings.toml`.
    ///
    /// # Errors
    /// Returns an error if the directory or settings file cannot be written.
    pub fn save(&self, data_dir: &Path) -> Result<(), String> {
        fs::create_dir_all(data_dir)
            .map_err(|err| format!("Failed to create settings dir: {err}"))?;
        let path = Self::file_path(data_dir);
        let tmp = data_dir.join("settings.toml.tmp");
        fs::write(&tmp, self.serialize())
            .map_err(|err| format!("Failed to write settings: {err}"))?;
        fs::rename(&tmp, &path).map_err(|err| format!("Failed to commit settings: {err}"))
    }

    fn parse(raw: &str) -> Self {
        let mut s = Self::default();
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
                        "arti" => TorMode::BuiltInArti,
                        "socks5" => TorMode::ExternalSocks5,
                        _ => TorMode::Direct,
                    };
                }
                "block_explorer" => {
                    s.block_explorer = match val {
                        "dcrdata.org" => BlockExplorer::DcrdataOrg,
                        _ => BlockExplorer::DataDcrPw,
                    };
                }
                "socks5_addr" if !val.is_empty() => s.socks5_addr = val.to_string(),
                "tor_isolation" => s.tor_isolation = val != "false",
                "strict_privacy" => s.strict_privacy = val == "true",
                "external_rpc_addr" if !val.is_empty() => s.external_rpc_addr = val.to_string(),
                "external_rpc_user" => s.external_rpc_user = val.to_string(),
                "external_rpc_cert_path" => s.external_rpc_cert_path = val.to_string(),
                "last_wallet" => s.last_wallet = val.to_string(),
                _ => {}
            }
        }
        s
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
        format!(
            "# Decred Koban preferences\n\
             theme={theme}\n\
             sync_mode={sync_mode}\n\
             tor_mode={tor_mode}\n\
             block_explorer={explorer}\n\
             socks5_addr={}\n\
             tor_isolation={}\n\
             strict_privacy={}\n\
             external_rpc_addr={}\n\
             external_rpc_user={}\n\
             external_rpc_cert_path={}\n\
             last_wallet={}\n",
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
    }
}
