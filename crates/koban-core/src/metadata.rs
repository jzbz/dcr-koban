// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Local per-wallet private metadata persisted in `<wallet-dir>/koban-metadata.json`.
//!
//! Stores user-defined address book contacts, private transaction notes, and
//! frozen UTXO outpoint keys atomically with owner-only (`0o600`) permissions.
//! Never transmitted over the network.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::settings::atomic_write_private;
use crate::types::ContactEntry;

/// Maximum UTF-8 character length allowed for a saved contact label.
pub const MAX_CONTACT_LABEL_CHARS: usize = 64;

/// Maximum UTF-8 character length allowed for a contact or transaction note.
pub const MAX_PRIVATE_NOTE_CHARS: usize = 240;

/// On-disk per-wallet metadata bundle (`koban-metadata.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletMetadataStore {
    /// Saved local address book entries, sorted alphabetically by label.
    #[serde(default)]
    pub contacts: Vec<ContactEntry>,
    /// Private local notes keyed by lowercase 64-hex transaction ID.
    #[serde(default)]
    pub tx_notes: BTreeMap<String, String>,
    /// Frozen UTXO outpoint keys (`"<txid>:<vout>"`) excluded from automatic spending.
    #[serde(default)]
    pub frozen_outpoints: BTreeSet<String>,
}

impl WalletMetadataStore {
    /// Canonical path to `koban-metadata.json` inside a wallet directory.
    #[must_use]
    pub fn file_path(wallet_dir: &Path) -> PathBuf {
        wallet_dir.join("koban-metadata.json")
    }

    /// Loads local metadata from `<wallet-dir>/koban-metadata.json`.
    /// Missing files return an empty store; corrupt files are backed up cleanly.
    #[must_use]
    pub fn load(wallet_dir: &Path) -> Self {
        let path = Self::file_path(wallet_dir);
        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) if err.kind() == ErrorKind::NotFound => return Self::default(),
            Err(_) => return Self::default(),
        };
        match serde_json::from_str::<Self>(&raw) {
            Ok(mut store) => {
                store.normalize();
                store
            }
            Err(_) => {
                let ts = unix_now_secs();
                let backup = wallet_dir.join(format!("koban-metadata.corrupt-{ts}.json"));
                let _ = fs::rename(&path, backup);
                Self::default()
            }
        }
    }

    /// Atomically persists metadata to `<wallet-dir>/koban-metadata.json` (`0o600`).
    ///
    /// # Errors
    /// Returns an error if serialization or atomic persistence fails.
    pub fn save(&self, wallet_dir: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|err| format!("Failed to serialize wallet metadata: {err}"))?;
        let path = Self::file_path(wallet_dir);
        atomic_write_private(&path, &bytes)
    }

    /// Creates or updates a contact entry keyed by address (case-sensitive Base58).
    ///
    /// # Errors
    /// Returns an error if `label` or `address` is empty after trimming.
    pub fn upsert_contact(
        &mut self,
        label: &str,
        address: &str,
        note: &str,
    ) -> Result<ContactEntry, String> {
        let clean_label: String = label.trim().chars().take(MAX_CONTACT_LABEL_CHARS).collect();
        if clean_label.is_empty() {
            return Err("Contact label cannot be empty".to_string());
        }
        let clean_addr = address.trim().to_string();
        if clean_addr.is_empty() {
            return Err("Contact address cannot be empty".to_string());
        }
        let clean_note: String = note.trim().chars().take(MAX_PRIVATE_NOTE_CHARS).collect();
        let now = unix_now_secs();
        if let Some(existing) = self.contacts.iter_mut().find(|c| c.address == clean_addr) {
            existing.label = clean_label;
            existing.note = clean_note;
            let updated = existing.clone();
            self.sort_contacts();
            return Ok(updated);
        }
        let entry = ContactEntry {
            label: clean_label,
            address: clean_addr,
            note: clean_note,
            created_at: now,
        };
        self.contacts.push(entry.clone());
        self.sort_contacts();
        Ok(entry)
    }

    /// Removes a contact by exact address, returning `true` if one was removed.
    pub fn remove_contact(&mut self, address: &str) -> bool {
        let target = address.trim();
        let before = self.contacts.len();
        self.contacts.retain(|c| c.address != target);
        self.contacts.len() != before
    }

    /// Looks up a contact label for `address`.
    #[must_use]
    pub fn contact_for_address(&self, address: &str) -> Option<&ContactEntry> {
        let trimmed = address.trim();
        if trimmed.is_empty() {
            return None;
        }
        self.contacts.iter().find(|c| c.address == trimmed)
    }

    /// Returns contacts whose label, address, or note matches `query` (case-insensitive).
    #[must_use]
    pub fn search_contacts(&self, query: &str) -> Vec<&ContactEntry> {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.contacts.iter().collect();
        }
        self.contacts
            .iter()
            .filter(|c| {
                c.label.to_ascii_lowercase().contains(&q)
                    || c.address.to_ascii_lowercase().contains(&q)
                    || c.note.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    /// Sets or clears (when blank) the local private note for `txid`.
    pub fn set_tx_note(&mut self, txid: &str, note: &str) -> String {
        let key = txid.trim().to_ascii_lowercase();
        if key.is_empty() {
            return String::new();
        }
        let clean: String = note.trim().chars().take(MAX_PRIVATE_NOTE_CHARS).collect();
        if clean.is_empty() {
            self.tx_notes.remove(&key);
        } else {
            self.tx_notes.insert(key, clean.clone());
        }
        clean
    }

    /// Returns the saved local private note for `txid`, if any.
    #[must_use]
    pub fn tx_note(&self, txid: &str) -> Option<&str> {
        let key = txid.trim().to_ascii_lowercase();
        self.tx_notes.get(&key).map(String::as_str)
    }

    /// Toggles freeze state for a UTXO outpoint key (`"<txid>:<vout>"`), returning
    /// the new frozen state (`true` = frozen, `false` = thawed).
    pub fn toggle_freeze_outpoint(&mut self, outpoint_key: &str) -> bool {
        let key = outpoint_key.trim().to_ascii_lowercase();
        if key.is_empty() {
            return false;
        }
        if self.frozen_outpoints.remove(&key) {
            false
        } else {
            self.frozen_outpoints.insert(key);
            true
        }
    }

    /// Returns `true` if `outpoint_key` is currently frozen.
    #[must_use]
    pub fn is_outpoint_frozen(&self, outpoint_key: &str) -> bool {
        let key = outpoint_key.trim().to_ascii_lowercase();
        self.frozen_outpoints.contains(&key)
    }

    fn normalize(&mut self) {
        for c in &mut self.contacts {
            c.label = c
                .label
                .trim()
                .chars()
                .take(MAX_CONTACT_LABEL_CHARS)
                .collect();
            c.address = c.address.trim().to_string();
            c.note = c.note.trim().chars().take(MAX_PRIVATE_NOTE_CHARS).collect();
        }
        self.contacts
            .retain(|c| !c.label.is_empty() && !c.address.is_empty());
        self.sort_contacts();
        let normalized_notes: BTreeMap<String, String> = self
            .tx_notes
            .iter()
            .filter_map(|(k, v)| {
                let nk = k.trim().to_ascii_lowercase();
                let nv: String = v.trim().chars().take(MAX_PRIVATE_NOTE_CHARS).collect();
                (!nk.is_empty() && !nv.is_empty()).then_some((nk, nv))
            })
            .collect();
        self.tx_notes = normalized_notes;
        self.frozen_outpoints = self
            .frozen_outpoints
            .iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .filter(|k| !k.is_empty())
            .collect();
    }

    fn sort_contacts(&mut self) {
        self.contacts.sort_by(|a, b| {
            a.label
                .to_ascii_lowercase()
                .cmp(&b.label.to_ascii_lowercase())
                .then_with(|| a.address.cmp(&b.address))
        });
    }
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_store_persists_contacts_notes_and_frozen_utxos() {
        let dir = std::env::temp_dir().join(format!("koban-meta-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut store = WalletMetadataStore::default();
        store
            .upsert_contact(
                "Cold Vault",
                "Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx",
                "Hardware storage",
            )
            .unwrap();
        store
            .upsert_contact("Alice", "Dsk9v4M2pT8wL5nR3cX7fJ6bQ1yH4mK3aQ8z", "")
            .unwrap();
        store.set_tx_note("AABBCC", "Monthly hosting renewal");
        assert!(store.toggle_freeze_outpoint("deadbeef:0"));
        store.save(&dir).unwrap();

        let reloaded = WalletMetadataStore::load(&dir);
        assert_eq!(reloaded.contacts.len(), 2);
        assert_eq!(reloaded.contacts[0].label, "Alice");
        assert_eq!(reloaded.contacts[1].label, "Cold Vault");
        assert_eq!(reloaded.tx_note("aabbcc"), Some("Monthly hosting renewal"));
        assert!(reloaded.is_outpoint_frozen("DEADBEEF:0"));
        assert_eq!(reloaded.search_contacts("vault").len(), 1);

        let mut updated = reloaded;
        assert!(!updated.toggle_freeze_outpoint("deadbeef:0"));
        assert!(!updated.is_outpoint_frozen("deadbeef:0"));
        assert!(updated.remove_contact("Dsk9v4M2pT8wL5nR3cX7fJ6bQ1yH4mK3aQ8z"));
        assert_eq!(updated.set_tx_note("aabbcc", "   "), "");
        assert_eq!(updated.tx_note("aabbcc"), None);

        let _ = fs::remove_dir_all(&dir);
    }
}
