// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust HTTPS clients for external Decred ecosystem services:
//! - Decred VSP Registry (`https://api.decred.org/?c=vsp`) + direct `/api/v3/vspinfo`
//! - Politeia governance API (`https://proposals.decred.org`, Phase M5)
//! - `dcrtime` decentralized file timestamping (`https://time.decred.org:49152`)
//! - Optional fiat exchange rate ticker (disabled in Strict Privacy mode)
//!
//! All outbound connections honor Decred Koban's network privacy policy
//! (Direct, Built-in Arti Tor, or External SOCKS5 proxy via `DialFn`).

pub mod dcrtime;
pub mod http;
pub mod politeia;
pub mod rates;

use std::collections::BTreeMap;

use purse_wsrpc::DialFn;
use serde::Deserialize;

/// Public Decred VSP directory endpoint.
pub const DECRED_VSP_API_URL: &str = "https://api.decred.org/?c=vsp";

/// Candidate Voting Service Provider returned by the Decred VSP registry or
/// queried directly via `/api/v3/vspinfo`.
#[derive(Debug, Clone, PartialEq)]
pub struct VspListing {
    /// Base URL (e.g. `https://dcrvsp.com`).
    pub url: String,
    /// Hostname (e.g. `dcrvsp.com`).
    pub host: String,
    /// Standard Base64-encoded 32-byte Ed25519 VSP public key.
    pub pub_key: String,
    /// Fee percentage (e.g. `1.5`).
    pub fee_percent: f64,
    /// Estimated share of network live tickets (`0.0..=1.0`).
    pub network_share: f64,
    /// Recent voting uptime (`0.0..=1.0`).
    pub uptime: f64,
    /// Whether the VSP is currently accepting new tickets.
    pub accepting_tickets: bool,
    /// Live voting ticket count reported by this VSP.
    pub voting_tickets: u64,
}

#[derive(Debug, Deserialize)]
struct ApiVspEntry {
    #[serde(default)]
    network: String,
    #[serde(default)]
    pubkey: String,
    #[serde(default)]
    feepercentage: f64,
    #[serde(default)]
    voting: u64,
    #[serde(default)]
    voted: u64,
    #[serde(default)]
    missed: u64,
    #[serde(default)]
    closed: bool,
}

#[derive(Debug, Deserialize)]
struct DirectVspInfo {
    #[serde(default)]
    pubkey: String,
    #[serde(default)]
    feepercentage: f64,
    #[serde(default)]
    vspclosed: bool,
    #[serde(default)]
    voting: u64,
    #[serde(default)]
    voted: u64,
    #[serde(default)]
    missed: u64,
}

/// Parses the JSON object returned by `https://api.decred.org/?c=vsp` for
/// `network_filter` (`"mainnet"` or `"testnet"`).
///
/// # Errors
/// Returns an error string if the JSON cannot be parsed.
pub fn parse_vsp_registry_json(
    bytes: &[u8],
    network_filter: &str,
) -> Result<Vec<VspListing>, String> {
    let raw: BTreeMap<String, ApiVspEntry> = serde_json::from_slice(bytes)
        .map_err(|err| format!("failed to parse VSP registry JSON: {err}"))?;

    let expected_net = if network_filter.starts_with("test") {
        "testnet"
    } else {
        "mainnet"
    };

    let matching: Vec<(&String, &ApiVspEntry)> = raw
        .iter()
        .filter(|(_, e)| e.network.eq_ignore_ascii_case(expected_net) && !e.pubkey.is_empty())
        .collect();

    let total_voting: u64 = matching.iter().map(|(_, e)| e.voting).sum::<u64>().max(1);

    let mut out = Vec::with_capacity(matching.len());
    for (host, entry) in matching {
        let total_resolved = entry.voted.saturating_add(entry.missed);
        let uptime = if total_resolved == 0 {
            1.0
        } else {
            (entry.voted as f64) / (total_resolved as f64)
        };
        let clean_host = host
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_string();
        out.push(VspListing {
            url: format!("https://{clean_host}"),
            host: clean_host,
            pub_key: entry.pubkey.clone(),
            fee_percent: entry.feepercentage,
            network_share: (entry.voting as f64) / (total_voting as f64),
            uptime,
            accepting_tickets: !entry.closed,
            voting_tickets: entry.voting,
        });
    }
    Ok(out)
}

/// Fetches the live Decred VSP registry for `network_name` (`"mainnet"` or `"testnet3"`).
///
/// # Errors
/// Returns an error if the network request or JSON parse fails.
pub fn fetch_vsp_registry(
    network_name: &str,
    dial: Option<&DialFn>,
) -> Result<Vec<VspListing>, String> {
    let body = http::http_get(DECRED_VSP_API_URL, dial)?;
    parse_vsp_registry_json(&body, network_name)
}

/// Queries a custom VSP directly at `<vsp_url>/api/v3/vspinfo` to discover its
/// Ed25519 public key and fee percentage.
///
/// # Errors
/// Returns an error if the VSP cannot be reached or returns invalid JSON.
pub fn fetch_vsp_info(vsp_url: &str, dial: Option<&DialFn>) -> Result<VspListing, String> {
    let trimmed = vsp_url.trim().trim_end_matches('/');
    let full_url = if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let info_url = format!("{full_url}/api/v3/vspinfo");
    let body = http::http_get(&info_url, dial)?;
    let info: DirectVspInfo = serde_json::from_slice(&body)
        .map_err(|err| format!("invalid /api/v3/vspinfo response: {err}"))?;
    if info.pubkey.trim().is_empty() {
        return Err("VSP response did not include a public key".to_string());
    }
    let total_resolved = info.voted.saturating_add(info.missed);
    let uptime = if total_resolved == 0 {
        1.0
    } else {
        (info.voted as f64) / (total_resolved as f64)
    };
    let host = full_url
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .to_string();
    Ok(VspListing {
        url: full_url,
        host,
        pub_key: info.pubkey,
        fee_percent: info.feepercentage,
        network_share: 0.05,
        uptime,
        accepting_tickets: !info.vspclosed,
        voting_tickets: info.voting,
    })
}

/// Scores and selects the healthiest, low-fee, non-dominant VSP for Koban's
/// zero-config Auto-Staking default.
///
/// Rejects closed VSPs, VSPs with excessive fees (`> 5%`), poor uptime
/// (`< 98%`), or excessive network share (`> 20%`) to promote stake
/// decentralization. Falls back to the lowest-fee accepting VSP if all active
/// VSPs exceed the strict 20% share cap (e.g. on small testnets).
#[must_use]
pub fn select_best_vsp(candidates: &[VspListing]) -> Option<&VspListing> {
    let strict = candidates
        .iter()
        .filter(|v| {
            v.accepting_tickets
                && v.fee_percent <= 5.0
                && v.uptime >= 0.98
                && v.network_share <= 0.20
        })
        .min_by(|a, b| {
            let score_a = a.fee_percent * 2.0 + a.network_share * 10.0 + (1.0 - a.uptime) * 100.0;
            let score_b = b.fee_percent * 2.0 + b.network_share * 10.0 + (1.0 - b.uptime) * 100.0;
            score_a.total_cmp(&score_b)
        });
    if strict.is_some() {
        return strict;
    }
    candidates
        .iter()
        .filter(|v| v.accepting_tickets && v.fee_percent <= 5.0)
        .min_by(|a, b| a.fee_percent.total_cmp(&b.fee_percent))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_vsp_avoids_dominant_or_unhealthy_providers() {
        let list = vec![
            VspListing {
                url: "https://dominant.example".to_string(),
                host: "dominant.example".to_string(),
                pub_key: "AAAA".to_string(),
                fee_percent: 0.5,
                network_share: 0.35,
                uptime: 0.999,
                accepting_tickets: true,
                voting_tickets: 3500,
            },
            VspListing {
                url: "https://healthy.example".to_string(),
                host: "healthy.example".to_string(),
                pub_key: "BBBB".to_string(),
                fee_percent: 1.5,
                network_share: 0.04,
                uptime: 0.9998,
                accepting_tickets: true,
                voting_tickets: 400,
            },
            VspListing {
                url: "https://flaky.example".to_string(),
                host: "flaky.example".to_string(),
                pub_key: "CCCC".to_string(),
                fee_percent: 1.0,
                network_share: 0.02,
                uptime: 0.92,
                accepting_tickets: true,
                voting_tickets: 200,
            },
        ];
        assert_eq!(select_best_vsp(&list).unwrap().host, "healthy.example");
    }

    #[test]
    fn parses_api_decred_vsp_registry_payload() {
        let sample = br#"{
            "vsp1.example.org": {
                "network": "mainnet",
                "pubkey": "TESTPUBKEY1",
                "feepercentage": 1.5,
                "voting": 120,
                "voted": 998,
                "missed": 2,
                "closed": false
            },
            "testvsp.example.org": {
                "network": "testnet",
                "pubkey": "TESTPUBKEY2",
                "feepercentage": 1.0,
                "voting": 50,
                "voted": 200,
                "missed": 0,
                "closed": false
            }
        }"#;
        let main = parse_vsp_registry_json(sample, "mainnet").unwrap();
        assert_eq!(main.len(), 1);
        assert_eq!(main[0].host, "vsp1.example.org");
        assert!((main[0].uptime - 0.998).abs() < 0.001);

        let test = parse_vsp_registry_json(sample, "testnet3").unwrap();
        assert_eq!(test.len(), 1);
        assert_eq!(test[0].host, "testvsp.example.org");
    }
}
