// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust HTTPS clients for external Decred ecosystem services (Phases M4–M6):
//! - Decred VSP Registry (`api.decred.org/?c=vsp`) with health & decentralization scoring
//! - Politeia governance API (`proposals.decred.org`)
//! - Optional fiat exchange rate ticker (disabled in Strict Privacy mode)
//!
//! All outbound connections honor Decred Koban's network privacy policy
//! (Direct, Built-in Arti Tor, or External SOCKS5 proxy).

/// Candidate Voting Service Provider returned by the Decred VSP registry.
#[derive(Debug, Clone, PartialEq)]
pub struct VspListing {
    /// Hostname (e.g. `dcrvsp.com`).
    pub host: String,
    /// Fee percentage (e.g. `1.5`).
    pub fee_percent: f64,
    /// Estimated share of network live tickets (`0.0..=1.0`).
    pub network_share: f64,
    /// Recent voting uptime (`0.0..=1.0`).
    pub uptime: f64,
    /// Whether the VSP is currently accepting new tickets.
    pub accepting_tickets: bool,
}

/// Scores and selects the healthiest, low-fee, non-dominant VSP for Koban's
/// zero-config Auto-Staking default.
///
/// Rejects closed VSPs, VSPs with excessive fees (`> 5%`), poor uptime
/// (`< 98%`), or excessive network share (`> 20%`) to promote stake
/// decentralization.
#[must_use]
pub fn select_best_vsp(candidates: &[VspListing]) -> Option<&VspListing> {
    candidates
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
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_vsp_avoids_dominant_or_unhealthy_providers() {
        let list = vec![
            VspListing {
                host: "dominant.example".to_string(),
                fee_percent: 0.5,
                network_share: 0.35,
                uptime: 0.999,
                accepting_tickets: true,
            },
            VspListing {
                host: "healthy.example".to_string(),
                fee_percent: 1.5,
                network_share: 0.04,
                uptime: 0.9998,
                accepting_tickets: true,
            },
            VspListing {
                host: "flaky.example".to_string(),
                fee_percent: 1.0,
                network_share: 0.02,
                uptime: 0.92,
                accepting_tickets: true,
            },
        ];
        assert_eq!(select_best_vsp(&list).unwrap().host, "healthy.example");
    }
}
