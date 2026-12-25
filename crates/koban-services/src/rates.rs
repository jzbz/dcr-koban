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

/// Maximum sane DCR/USD spot price accepted ($1,000,000,000 per DCR = 1e11 cents).
const MAX_USD_CENTS: u64 = 100_000_000_000;

fn parse_usd_cents_str(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') {
        return Err("non-positive price".to_string());
    }
    let s = s.strip_prefix('+').unwrap_or(s);
    let (whole_str, frac_str) = match s.split_once('.') {
        Some((w, f)) => {
            if f.contains('.') {
                return Err("invalid decimal price".to_string());
            }
            (w, f)
        }
        None => (s, ""),
    };
    if whole_str.is_empty() && frac_str.is_empty() {
        return Err("empty price".to_string());
    }
    if !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("invalid numeric price".to_string());
    }
    let whole: u64 = if whole_str.is_empty() {
        0
    } else {
        whole_str
            .parse::<u64>()
            .map_err(|_| "price exceeds supported range".to_string())?
    };
    let frac_bytes = frac_str.as_bytes();
    let tenths = u64::from(frac_bytes.first().copied().unwrap_or(b'0') - b'0');
    let hundredths = u64::from(frac_bytes.get(1).copied().unwrap_or(b'0') - b'0');
    let round_up = u64::from(frac_bytes.get(2).copied().unwrap_or(b'0') >= b'5');

    let cents = whole
        .checked_mul(100)
        .and_then(|c| c.checked_add(tenths * 10 + hundredths + round_up))
        .ok_or_else(|| "price exceeds supported range".to_string())?;
    if cents == 0 || cents > MAX_USD_CENTS {
        return Err("price out of valid range".to_string());
    }
    Ok(cents)
}

/// Parses Coinbase's `{"data":{"amount":"15.42"}}` JSON into USD cents.
///
/// # Errors
/// Returns an error if JSON or price decimal is invalid or out of range.
pub fn parse_coinbase_spot_cents(bytes: &[u8]) -> Result<u64, String> {
    let env: CoinbaseEnvelope = serde_json::from_slice(bytes)
        .map_err(|err| format!("failed to parse Coinbase spot JSON: {err}"))?;
    parse_usd_cents_str(&env.data.amount).map_err(|err| format!("invalid Coinbase price: {err}"))
}

/// Parses CoinGecko's `{"decred":{"usd":15.42}}` JSON into USD cents.
///
/// # Errors
/// Returns an error if JSON or price value is invalid or out of range.
pub fn parse_coingecko_spot_cents(bytes: &[u8]) -> Result<u64, String> {
    let reply: CoinGeckoReply = serde_json::from_slice(bytes)
        .map_err(|err| format!("failed to parse CoinGecko spot JSON: {err}"))?;
    let usd = reply.decred.usd;
    if !usd.is_finite() || usd <= 0.0 || usd > (MAX_USD_CENTS as f64 / 100.0) {
        return Err("CoinGecko price out of valid range".to_string());
    }
    let cents = (usd * 100.0).round() as u64;
    if cents == 0 || cents > MAX_USD_CENTS {
        return Err("CoinGecko price out of valid range".to_string());
    }
    Ok(cents)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_coinbase_and_coingecko_dcr_rates() {
        let cb = br#"{"data":{"base":"DCR","currency":"USD","amount":"18.74"}}"#;
        assert_eq!(parse_coinbase_spot_cents(cb).unwrap(), 1874);

        let cb_half = br#"{"data":{"base":"DCR","currency":"USD","amount":"1.005"}}"#;
        assert_eq!(parse_coinbase_spot_cents(cb_half).unwrap(), 101);

        let cg = br#"{"decred":{"usd":19.05}}"#;
        assert_eq!(parse_coingecko_spot_cents(cg).unwrap(), 1905);

        assert!(
            parse_coinbase_spot_cents(br#"{"data":{"amount":"0.004"}}"#).is_err(),
            "sub-cent price rounding to 0 must be rejected"
        );
        assert!(
            parse_coinbase_spot_cents(br#"{"data":{"amount":"99999999999999"}}"#).is_err(),
            "overflowing price must be rejected"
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
}
