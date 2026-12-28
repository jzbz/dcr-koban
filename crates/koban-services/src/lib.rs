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
    network: Option<String>,
    #[serde(default)]
    pubkey: Option<String>,
    #[serde(default)]
    apiversions: Option<Vec<u32>>,
    #[serde(default)]
    feepercentage: Option<f64>,
    #[serde(default)]
    voting: Option<u64>,
    #[serde(default)]
    voted: Option<u64>,
    #[serde(default)]
    missed: Option<u64>,
    #[serde(default)]
    closed: Option<bool>,
    #[serde(default)]
    estimatednetworkproportion: Option<f64>,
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

    // `https://api.decred.org/?c=vsp` provides directory metadata and omits
    // `pubkey` (each VSP's authoritative Ed25519 pubkey is fetched from its
    // `/api/v3/vspinfo` endpoint upon selection). Keep all API v3 entries for
    // the requested network (Go serializes empty slices as `null`, so treat
    // `None` or empty `apiversions` as unspecified rather than rejecting).
    let matching: Vec<(&String, &ApiVspEntry)> = raw
        .iter()
        .filter(|(_, e)| {
            e.network
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(expected_net))
                && e.apiversions
                    .as_deref()
                    .is_none_or(|vers| vers.is_empty() || vers.contains(&3))
        })
        .collect();

    let total_voting: u64 = matching
        .iter()
        .fold(0u64, |acc, (_, e)| {
            acc.saturating_add(e.voting.unwrap_or(0))
        })
        .max(1);

    let mut out = Vec::with_capacity(matching.len());
    for (host, entry) in matching {
        let voted = entry.voted.unwrap_or(0);
        let missed = entry.missed.unwrap_or(0);
        let voting = entry.voting.unwrap_or(0);
        let total_resolved = voted.saturating_add(missed);
        // Zero-history VSPs in the public directory (voted == 0 && missed == 0)
        // are unproven and should not outrank established 99%+ uptime VSPs.
        let uptime = if total_resolved == 0 {
            0.0
        } else {
            (voted as f64) / (total_resolved as f64)
        };
        let Ok(clean_host) = normalize_registry_host(host) else {
            continue;
        };
        let est_share = entry.estimatednetworkproportion.unwrap_or(0.0);
        let network_share = if est_share.is_finite() && est_share > 0.0 && est_share <= 1.0 {
            est_share
        } else {
            (voting as f64) / (total_voting as f64)
        };
        out.push(VspListing {
            url: format!("https://{clean_host}"),
            host: clean_host,
            pub_key: entry.pubkey.as_deref().unwrap_or("").trim().to_string(),
            fee_percent: entry.feepercentage.unwrap_or(0.0),
            network_share,
            uptime,
            accepting_tickets: !entry.closed.unwrap_or(false),
            voting_tickets: voting,
        });
    }
    Ok(out)
}

fn strip_ascii_scheme<'a>(s: &'a str, scheme: &str) -> Option<&'a str> {
    if s.len() >= scheme.len() && s[..scheme.len()].eq_ignore_ascii_case(scheme) {
        Some(&s[scheme.len()..])
    } else {
        None
    }
}

fn normalize_registry_host(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = strip_ascii_scheme(trimmed, "https://")
        .or_else(|| strip_ascii_scheme(trimmed, "http://"))
        .unwrap_or(trimmed);
    if rest.is_empty()
        || rest.contains("://")
        || rest.contains(['?', '#', '@', '\\'])
        || rest.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err(format!("invalid VSP registry host: {raw}"));
    }
    let full = format!("https://{rest}");
    let (is_https, _, _, _) = http::parse_url(&full)?;
    if !is_https {
        return Err(format!("invalid VSP registry host: {raw}"));
    }
    Ok(rest.to_string())
}

fn normalize_custom_vsp_url(vsp_url: &str) -> Result<(String, String), String> {
    let trimmed = vsp_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("Custom VSP URL cannot be empty".to_string());
    }
    if strip_ascii_scheme(trimmed, "http://").is_some() {
        return Err("Custom VSP URL must use https:// (plaintext http:// is rejected)".to_string());
    }
    let rest = if let Some(after_https) = strip_ascii_scheme(trimmed, "https://") {
        after_https
    } else if trimmed.contains("://") {
        return Err("Custom VSP URL must use https://".to_string());
    } else {
        trimmed
    };
    if rest.is_empty()
        || rest.contains("://")
        || rest.contains(['?', '#', '@', '\\'])
        || rest.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err(format!("invalid custom VSP URL: {vsp_url}"));
    }
    let full_url = format!("https://{rest}");
    let (is_https, host, _, _) = http::parse_url(&full_url)?;
    if !is_https || host.is_empty() {
        return Err(format!("invalid custom VSP URL: {vsp_url}"));
    }
    Ok((full_url, rest.to_string()))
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
    let (full_url, host) = normalize_custom_vsp_url(vsp_url)?;
    let info_url = format!("{full_url}/api/v3/vspinfo");
    let body = http::http_get(&info_url, dial)?;
    let info: DirectVspInfo = serde_json::from_slice(&body)
        .map_err(|err| format!("invalid /api/v3/vspinfo response: {err}"))?;
    if info.pubkey.trim().is_empty() {
        return Err("VSP response did not include a public key".to_string());
    }
    if !info.feepercentage.is_finite() || info.feepercentage < 0.0 || info.feepercentage > 100.0 {
        return Err("VSP response contained an invalid fee percentage".to_string());
    }
    let total_resolved = info.voted.saturating_add(info.missed);
    // Note: /api/v3/vspinfo does not always include historical voted/missed counters;
    // when omitted (both 0), treat direct custom VSP uptime as unreported (1.0).
    let uptime = if total_resolved == 0 {
        1.0
    } else {
        (info.voted as f64) / (total_resolved as f64)
    };
    Ok(VspListing {
        url: full_url,
        host,
        pub_key: info.pubkey.trim().to_string(),
        fee_percent: info.feepercentage,
        network_share: 0.05,
        uptime,
        accepting_tickets: !info.vspclosed,
        voting_tickets: info.voting,
    })
}

/// Resolves a directory [`VspListing`]'s authoritative Ed25519 `pub_key` and live
/// status by querying `<url>/api/v3/vspinfo` when the registry omitted `pubkey`,
/// preserving the directory's historical uptime and network-share metrics.
///
/// # Errors
/// Returns an error if `/api/v3/vspinfo` cannot be reached, returns an invalid
/// response, or reports that the VSP is closed to new tickets.
pub fn resolve_vsp_listing_pubkey(
    listing: &VspListing,
    dial: Option<&DialFn>,
) -> Result<VspListing, String> {
    if !listing.pub_key.trim().is_empty() {
        return Ok(listing.clone());
    }
    let live = fetch_vsp_info(&listing.url, dial)?;
    if !live.accepting_tickets {
        return Err(format!(
            "VSP {} is currently closed to new tickets",
            listing.host
        ));
    }
    Ok(VspListing {
        url: live.url,
        host: live.host,
        pub_key: live.pub_key,
        fee_percent: live.fee_percent,
        network_share: if listing.network_share > 0.0 {
            listing.network_share
        } else {
            live.network_share
        },
        uptime: if listing.uptime > 0.0 {
            listing.uptime
        } else {
            live.uptime
        },
        accepting_tickets: live.accepting_tickets,
        voting_tickets: if live.voting_tickets > 0 {
            live.voting_tickets
        } else {
            listing.voting_tickets
        },
    })
}

fn has_valid_vsp_metrics(v: &VspListing) -> bool {
    v.accepting_tickets
        && v.fee_percent.is_finite()
        && (0.0..=5.0).contains(&v.fee_percent)
        && v.uptime.is_finite()
        && (0.0..=1.0).contains(&v.uptime)
        && v.network_share.is_finite()
        && (0.0..=1.0).contains(&v.network_share)
}

fn score_vsp(v: &VspListing) -> f64 {
    v.fee_percent * 2.0 + v.network_share * 10.0 + (1.0 - v.uptime) * 100.0
}

/// Ranks healthy open VSP candidates from best to worst across Koban's 3-tier
/// decentralization and uptime preference tiers (strict `>=98%` uptime & `<=20%`
/// share, then relaxed share `>=98%` uptime, then `>=90%` uptime fallback).
#[must_use]
pub fn rank_vsp_candidates(candidates: &[VspListing]) -> Vec<&VspListing> {
    let mut ranked: Vec<(u8, f64, &VspListing)> = candidates
        .iter()
        .filter_map(|v| {
            if !has_valid_vsp_metrics(v) || v.uptime < 0.90 {
                return None;
            }
            let tier = if v.uptime >= 0.98 && v.network_share <= 0.20 {
                0
            } else if v.uptime >= 0.98 {
                1
            } else {
                2
            };
            Some((tier, score_vsp(v), v))
        })
        .collect();
    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.total_cmp(&b.1)));
    ranked.into_iter().map(|(_, _, v)| v).collect()
}

/// Scores and selects the healthiest, low-fee, non-dominant VSP for Koban's
/// zero-config Auto-Staking default.
///
/// Rejects closed VSPs, VSPs with invalid or excessive fees (`< 0%` or `> 5%`),
/// poor uptime (`< 98%`), or excessive network share (`> 20%`) to promote stake
/// decentralization. Falls back to the highest-scoring healthy (`>= 98%` uptime)
/// VSP if all active VSPs exceed the strict 20% share cap (e.g. on small
/// testnets), and finally to `>= 90%` uptime VSPs before returning `None`.
#[must_use]
pub fn select_best_vsp(candidates: &[VspListing]) -> Option<&VspListing> {
    rank_vsp_candidates(candidates).into_iter().next()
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

    #[test]
    fn custom_vsp_url_requires_https_and_rejects_query_or_fragment() {
        assert!(fetch_vsp_info("http://vsp.example.org", None).is_err());
        assert!(fetch_vsp_info("HTTP://vsp.example.org", None).is_err());
        assert!(normalize_custom_vsp_url("https://vsp.example.org?foo=1").is_err());
        assert!(normalize_custom_vsp_url("https://vsp.example.org#frag").is_err());
        assert!(normalize_custom_vsp_url("https://user@vsp.example.org").is_err());
        let (url, host) = normalize_custom_vsp_url("HTTPS://vsp.example.org/").unwrap();
        assert_eq!(url, "https://vsp.example.org");
        assert_eq!(host, "vsp.example.org");
    }

    #[test]
    fn select_best_vsp_rejects_negative_or_non_finite_fees_and_dead_vsps() {
        let list = vec![
            VspListing {
                url: "https://neg.example".to_string(),
                host: "neg.example".to_string(),
                pub_key: "AAAA".to_string(),
                fee_percent: -1.0,
                network_share: 0.05,
                uptime: 0.999,
                accepting_tickets: true,
                voting_tickets: 100,
            },
            VspListing {
                url: "https://nan.example".to_string(),
                host: "nan.example".to_string(),
                pub_key: "BBBB".to_string(),
                fee_percent: f64::NAN,
                network_share: 0.05,
                uptime: 0.999,
                accepting_tickets: true,
                voting_tickets: 100,
            },
            VspListing {
                url: "https://broken.example".to_string(),
                host: "broken.example".to_string(),
                pub_key: "CCCC".to_string(),
                fee_percent: 0.5,
                network_share: 0.05,
                uptime: 0.10,
                accepting_tickets: true,
                voting_tickets: 100,
            },
        ];
        assert!(select_best_vsp(&list).is_none());
    }

    #[test]
    fn parses_live_shape_api_decred_vsp_registry_without_pubkey() {
        // Real `https://api.decred.org/?c=vsp` entries omit `pubkey` and carry
        // `apiversions` + `estimatednetworkproportion`.
        let sample = br#"{
            "big.decred.energy": {
                "network": "mainnet",
                "apiversions": [3],
                "feepercentage": 0.32,
                "closed": false,
                "voting": 992,
                "voted": 37830,
                "missed": 9,
                "estimatednetworkproportion": 0.0243
            },
            "legacy.vsp.example": {
                "network": "mainnet",
                "apiversions": [2],
                "feepercentage": 0.5,
                "closed": false,
                "voting": 100,
                "voted": 1000,
                "missed": 0
            },
            "null-apiversions.vsp.example": {
                "network": "mainnet",
                "apiversions": null,
                "feepercentage": 1.0,
                "closed": false,
                "voting": 50,
                "voted": 500,
                "missed": 0
            },
            "testnet-vsp.jholdstock.uk": {
                "network": "testnet",
                "apiversions": [3],
                "feepercentage": 0.69,
                "closed": false,
                "voting": 50,
                "voted": 200,
                "missed": 1
            }
        }"#;
        let main = parse_vsp_registry_json(sample, "mainnet").unwrap();
        assert_eq!(main.len(), 2);
        let big = main
            .iter()
            .find(|v| v.host == "big.decred.energy")
            .expect("big.decred.energy");
        assert!(big.pub_key.is_empty());
        assert!((big.network_share - 0.0243).abs() < 1e-6);
        assert!(big.uptime > 0.999);
        assert_eq!(select_best_vsp(&main).unwrap().host, "big.decred.energy");

        let test = parse_vsp_registry_json(sample, "testnet3").unwrap();
        assert_eq!(test.len(), 1);
        assert_eq!(test[0].host, "testnet-vsp.jholdstock.uk");
    }

    #[test]
    #[ignore = "queries live Mainnet https://api.decred.org/?c=vsp and resolves a live VSP /api/v3/vspinfo pubkey"]
    fn fetches_live_mainnet_vsp_directory_and_resolves_pubkey() {
        let listings = fetch_vsp_registry("mainnet", None).expect("fetch live mainnet VSPs");
        assert!(
            !listings.is_empty(),
            "live mainnet VSP directory must return at least one VSP"
        );
        let candidates = rank_vsp_candidates(&listings);
        assert!(!candidates.is_empty(), "must rank at least one healthy VSP");
        let resolved = candidates
            .into_iter()
            .take(5)
            .find_map(|c| resolve_vsp_listing_pubkey(c, None).ok())
            .expect("at least one ranked mainnet VSP must answer /api/v3/vspinfo");
        assert!(
            !resolved.pub_key.is_empty(),
            "resolved VSP must have non-empty pub_key"
        );
    }

    #[test]
    fn parse_vsp_registry_saturates_voting_sum_and_rejects_zero_history_perfect_uptime() {
        let sample = format!(
            r#"{{
                "vsp1.example.org": {{"network":"mainnet","pubkey":"K1","feepercentage":1.0,"voting":{},"voted":0,"missed":0,"closed":false}},
                "vsp2.example.org": {{"network":"mainnet","pubkey":"K2","feepercentage":1.0,"voting":100,"voted":100,"missed":0,"closed":false}},
                "http://https://bad.example": {{"network":"mainnet","pubkey":"K3","feepercentage":1.0,"voting":1,"voted":10,"missed":0,"closed":false}}
            }}"#,
            u64::MAX
        );
        let parsed = parse_vsp_registry_json(sample.as_bytes(), "mainnet").unwrap();
        assert_eq!(parsed.len(), 2);
        let zero_hist = parsed
            .iter()
            .find(|v| v.host == "vsp1.example.org")
            .unwrap();
        assert_eq!(zero_hist.uptime, 0.0);
    }
}
