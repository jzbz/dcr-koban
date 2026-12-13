// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Optional DCR/USD spot exchange rate ticker over `koban_services::http`.
//!
//! Strictly disabled whenever the user enables Strict Privacy Mode, and routes
//! through Decred Koban's active Tor / SOCKS5 [`DialFn`] when enabled.

use purse_wsrpc::DialFn;
use serde::Deserialize;

use crate::http::http_get;

/// Primary DCR/USD spot rate endpoint.
pub const COINBASE_DCR_USD_URL: &str = "https://api.coinbase.com/v2/prices/DCR-USD/spot";

/// Fallback DCR/USD spot rate endpoint.
pub const COINGECKO_DCR_USD_URL: &str =
    "https://api.coingecko.com/api/v3/simple/price?ids=decred&vs_currencies=usd";

/// Fetches the current DCR/USD spot price in whole USD cents (e.g. `1542` = `$15.42`).
///
/// # Errors
/// Returns an error if both public price endpoints fail or return invalid JSON.
pub fn fetch_dcr_usd_cents(dial: Option<&DialFn>) -> Result<u64, String> {
    if let Ok(bytes) = http_get(COINBASE_DCR_USD_URL, dial)
        && let Ok(cents) = parse_coinbase_spot_cents(&bytes)
    {
        return Ok(cents);
    }
    let bytes = http_get(COINGECKO_DCR_USD_URL, dial)?;
    parse_coingecko_spot_cents(&bytes)
}

#[derive(Debug, Deserialize)]
struct CoinbaseEnvelope {
    data: CoinbaseData,
}

#[derive(Debug, Deserialize)]
struct CoinbaseData {
    amount: String,
}

#[derive(Debug, Deserialize)]
struct CoinGeckoReply {
    decred: CoinGeckoUsd,
}

#[derive(Debug, Deserialize)]
struct CoinGeckoUsd {
    usd: f64,
}

/// Parses Coinbase's `{"data":{"amount":"15.42"}}` JSON into USD cents.
///
/// # Errors
/// Returns an error if JSON or price decimal is invalid.
pub fn parse_coinbase_spot_cents(bytes: &[u8]) -> Result<u64, String> {
    let env: CoinbaseEnvelope = serde_json::from_slice(bytes)
        .map_err(|err| format!("failed to parse Coinbase spot JSON: {err}"))?;
    let val: f64 = env
        .data
        .amount
        .trim()
        .parse()
        .map_err(|_| "invalid Coinbase price number".to_string())?;
    if !val.is_finite() || val <= 0.0 {
        return Err("non-positive Coinbase price".to_string());
    }
    Ok((val * 100.0).round() as u64)
}

/// Parses CoinGecko's `{"decred":{"usd":15.42}}` JSON into USD cents.
///
/// # Errors
/// Returns an error if JSON or price value is invalid.
pub fn parse_coingecko_spot_cents(bytes: &[u8]) -> Result<u64, String> {
    let reply: CoinGeckoReply = serde_json::from_slice(bytes)
        .map_err(|err| format!("failed to parse CoinGecko spot JSON: {err}"))?;
    if !reply.decred.usd.is_finite() || reply.decred.usd <= 0.0 {
        return Err("non-positive CoinGecko price".to_string());
    }
    Ok((reply.decred.usd * 100.0).round() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_coinbase_and_coingecko_dcr_rates() {
        let cb = br#"{"data":{"base":"DCR","currency":"USD","amount":"18.74"}}"#;
        assert_eq!(parse_coinbase_spot_cents(cb).unwrap(), 1874);

        let cg = br#"{"decred":{"usd":19.05}}"#;
        assert_eq!(parse_coingecko_spot_cents(cg).unwrap(), 1905);
    }
}
