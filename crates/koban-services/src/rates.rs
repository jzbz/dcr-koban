// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Optional DCR/USD spot exchange rate ticker over `koban_services::http`.
//!
//! Uses `dcrdata-rs` (`https://data.dcr.pw/api/v1/price`) as the primary
//! multi-exchange source with CoinGecko as fallback. Strictly disabled whenever
//! the user enables Strict Privacy Mode, and routes through Decred Koban's
//! active Tor / SOCKS5 [`DialFn`] when enabled.

use purse_wsrpc::DialFn;
use serde::Deserialize;

use crate::http::http_get;

/// Primary DCR/USD spot rate endpoint (`dcrdata-rs` multi-exchange aggregate).
pub const DCRDATA_PRICE_URL: &str = "https://data.dcr.pw/api/v1/price";

/// Fallback DCR/USD spot rate endpoint.
pub const COINGECKO_DCR_USD_URL: &str =
    "https://api.coingecko.com/api/v3/simple/price?ids=decred&vs_currencies=usd";

/// Fetches the current DCR/USD spot price in whole USD cents (e.g. `1542` = `$15.42`).
///
/// Queries `dcrdata-rs` (`https://data.dcr.pw/api/v1/price`) first and falls
/// back to CoinGecko if the primary endpoint is unreachable, invalid, or
/// reports a stale `dcr_usd` quote (falling back to a valid stale `dcrdata-rs`
/// quote only if CoinGecko also fails).
///
/// # Errors
/// Returns an error if both public price endpoints fail or return invalid JSON.
pub fn fetch_dcr_usd_cents(dial: Option<&DialFn>) -> Result<u64, String> {
    let mut stale_primary_cents: Option<u64> = None;
    if let Ok(bytes) = http_get(DCRDATA_PRICE_URL, dial)
        && let Ok((cents, stale)) = parse_dcrdata_price_quote(&bytes)
    {
        if !stale {
            return Ok(cents);
        }
        stale_primary_cents = Some(cents);
    }
    match http_get(COINGECKO_DCR_USD_URL, dial).and_then(|bytes| parse_coingecko_spot_cents(&bytes))
    {
        Ok(cents) => Ok(cents),
        Err(err) => stale_primary_cents.ok_or(err),
    }
}

#[derive(Debug, Deserialize)]
struct DcrdataPriceReply {
    #[serde(default)]
    dcr_usd: Option<f64>,
    #[serde(default)]
    pairs: Option<DcrdataPricePairs>,
    #[serde(default)]
    stale: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct DcrdataPricePairs {
    #[serde(default)]
    dcr_usd: Option<DcrdataPairQuote>,
}

#[derive(Debug, Deserialize)]
struct DcrdataPairQuote {
    #[serde(default)]
    price: Option<f64>,
    #[serde(default)]
    stale: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct CoinGeckoReply {
    decred: CoinGeckoUsd,
}

#[derive(Debug, Deserialize)]
struct CoinGeckoUsd {
    usd: f64,
}

/// Maximum sane DCR/USD spot price accepted ($1,000,000,000 per DCR = 1e11 cents).
const MAX_USD_CENTS: u64 = 100_000_000_000;

fn parse_usd_cents_f64(usd: f64, source: &str) -> Result<u64, String> {
    if !usd.is_finite() || usd <= 0.0 || usd > (MAX_USD_CENTS as f64 / 100.0) {
        return Err(format!("{source} price out of valid range"));
    }
    let cents = (usd * 100.0).round() as u64;
    if cents == 0 || cents > MAX_USD_CENTS {
        return Err(format!("{source} price out of valid range"));
    }
    Ok(cents)
}

fn parse_dcrdata_price_quote(bytes: &[u8]) -> Result<(u64, bool), String> {
    let reply: DcrdataPriceReply = serde_json::from_slice(bytes)
        .map_err(|err| format!("failed to parse dcrdata-rs price JSON: {err}"))?;
    let pair_quote = reply.pairs.as_ref().and_then(|p| p.dcr_usd.as_ref());
    let usd = reply
        .dcr_usd
        .or_else(|| pair_quote.and_then(|q| q.price))
        .ok_or_else(|| "dcrdata-rs price response missing dcr_usd".to_string())?;
    let cents = parse_usd_cents_f64(usd, "dcrdata-rs")?;
    let stale = pair_quote
        .and_then(|q| q.stale)
        .or(reply.stale)
        .unwrap_or(false);
    Ok((cents, stale))
}

/// Parses `dcrdata-rs`'s `/api/v1/price` JSON into USD cents.
///
/// # Errors
/// Returns an error if JSON or `dcr_usd` is missing, invalid, or out of range.
pub fn parse_dcrdata_price_cents(bytes: &[u8]) -> Result<u64, String> {
    parse_dcrdata_price_quote(bytes).map(|(cents, _)| cents)
}

/// Parses CoinGecko's `{"decred":{"usd":15.42}}` JSON into USD cents.
///
/// # Errors
/// Returns an error if JSON or price value is invalid or out of range.
pub fn parse_coingecko_spot_cents(bytes: &[u8]) -> Result<u64, String> {
    let reply: CoinGeckoReply = serde_json::from_slice(bytes)
        .map_err(|err| format!("failed to parse CoinGecko spot JSON: {err}"))?;
    parse_usd_cents_f64(reply.decred.usd, "CoinGecko")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dcrdata_and_coingecko_dcr_rates() {
        let dcrdata_live = br#"{
            "dcr_usd": 7.568,
            "dcr_btc": 0.0001555,
            "btc_usd": 48620.6,
            "sources": ["binance", "dcrdex", "gate", "kraken", "mexc", "pionex"],
            "pairs": {
                "dcr_usd": {
                    "price": 7.568,
                    "sources": ["binance", "gate", "kraken", "mexc", "pionex"],
                    "updated_at": 1798495175,
                    "stale": false
                },
                "dcr_btc": {
                    "price": 0.0001555,
                    "sources": ["dcrdex"],
                    "derived": false,
                    "updated_at": 1798495175,
                    "stale": true
                }
            },
            "updated_at": 1798495175,
            "stale": true
        }"#;
        // Top-level `stale` is true because `dcr_btc` is stale, while `pairs.dcr_usd.stale` is false.
        assert_eq!(
            parse_dcrdata_price_quote(dcrdata_live).unwrap(),
            (757, false)
        );
        assert_eq!(parse_dcrdata_price_cents(dcrdata_live).unwrap(), 757);

        let dcrdata_pair_only =
            br#"{"dcr_usd":null,"pairs":{"dcr_usd":{"price":18.74,"stale":true}},"stale":true}"#;
        assert_eq!(
            parse_dcrdata_price_quote(dcrdata_pair_only).unwrap(),
            (1874, true)
        );

        let dcrdata_round_up = br#"{"dcr_usd":1.006,"stale":false}"#;
        assert_eq!(
            parse_dcrdata_price_quote(dcrdata_round_up).unwrap(),
            (101, false)
        );
        let dcrdata_round_down = br#"{"dcr_usd":1.004,"stale":false}"#;
        assert_eq!(
            parse_dcrdata_price_quote(dcrdata_round_down).unwrap(),
            (100, false)
        );

        let cg = br#"{"decred":{"usd":19.05}}"#;
        assert_eq!(parse_coingecko_spot_cents(cg).unwrap(), 1905);

        assert!(
            parse_dcrdata_price_cents(br#"{"dcr_usd":null,"stale":false}"#).is_err(),
            "missing dcr_usd must be rejected"
        );
        assert!(
            parse_dcrdata_price_cents(br#"{"dcr_usd":0.004}"#).is_err(),
            "sub-cent dcrdata-rs price rounding to 0 must be rejected"
        );
        assert!(
            parse_dcrdata_price_cents(br#"{"dcr_usd":-5.0}"#).is_err(),
            "negative dcrdata-rs price must be rejected"
        );
        assert!(
            parse_dcrdata_price_cents(br#"{"dcr_usd":1e307}"#).is_err(),
            "overflowing dcrdata-rs price must be rejected"
        );
        assert!(
            parse_coingecko_spot_cents(br#"{"decred":{"usd":1e307}}"#).is_err(),
            "huge float price must not saturate to u64::MAX"
        );
        assert!(
            parse_coingecko_spot_cents(br#"{"decred":{"usd":0.004}}"#).is_err(),
            "sub-cent CoinGecko price must be rejected"
        );
    }

    #[test]
    #[ignore = "queries live https://data.dcr.pw/api/v1/price over HTTPS"]
    fn fetches_live_dcrdata_price() {
        let bytes = http_get(DCRDATA_PRICE_URL, None).expect("fetch live dcrdata-rs price");
        let cents = parse_dcrdata_price_cents(&bytes).expect("parse live dcrdata-rs price");
        assert!(cents > 0, "expected positive DCR/USD cents, got {cents}");
    }
}
