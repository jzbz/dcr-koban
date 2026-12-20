// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Politeia v1 governance proposal normalization and local WASM ticket-holder
//! ballot signing (`ticketvote/v1/castballot`).

use serde::{Deserialize, Serialize};

use crate::dcrtime::encode_hex_lower;
use crate::wallet::WasmWallet;

/// Normalized Politeia proposal displayed in the Governance view.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceProposal {
    /// 16-char Politeia censorship token.
    pub token: String,
    /// Proposal title.
    pub title: String,
    /// Author username.
    pub author: String,
    /// Requested budget label.
    pub budget: String,
    /// Status string (`voting`, `approved`, `rejected`, `pre_vote`).
    pub status: String,
    /// Human-readable timing / deadline label.
    pub time_label: String,
    /// Short markdown summary excerpt.
    pub summary: String,
    /// Yes ticket votes cast.
    pub yes_votes: u64,
    /// No ticket votes cast.
    pub no_votes: u64,
    /// Eligible ticket count.
    pub eligible_tickets: u32,
    /// Quorum percentage (`0..=100`).
    pub quorum_percentage: u32,
    /// Pass approval percentage (`0..=100`).
    pub pass_percentage: u32,
    /// Vote bit for `yes` (default `2`).
    pub yes_bit: u64,
    /// Vote bit for `no` (default `1`).
    pub no_bit: u64,
}

/// Single signed Politeia `ticketvote/v1` ballot entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedPoliteiaVote {
    /// Proposal token.
    pub token: String,
    /// 64-char hex ticket hash.
    pub ticket: String,
    /// Hex-encoded vote bit string (e.g. `"2"` for yes, `"1"` for no).
    pub votebit: String,
    /// Lowercase hex compact ECDSA signature over `token + ticket + votebit`.
    pub signature: String,
}

/// Ready-to-POST `ticketvote/v1/castballot` request payload built 100% locally in WASM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreparedCastBallot {
    /// Proposal token.
    pub token: String,
    /// Number of eligible wallet tickets signed.
    pub signed_count: usize,
    /// JSON body to POST to `ticketvote/v1/castballot`.
    pub castballot_json: String,
}

/// Signs Politeia `ticketvote/v1/castballot` votes locally in WASM for all eligible
/// tickets owned by the unlocked wallet.
///
/// Each vote signs the exact Politeia v1 message `"{token}{ticket}{votebit_hex}"` using
/// the ticket's commitment private key derived from `purse-udb` (keys never leave WASM).
///
/// # Errors
/// Returns an error if the wallet is locked, the token/choice is invalid, or no eligible
/// wallet tickets match `eligible_tickets`.
pub fn sign_politeia_ballot(
    wallet: &WasmWallet,
    token: &str,
    eligible_tickets: &[String],
    vote_bit: u64,
) -> Result<PreparedCastBallot, String> {
    let clean_token = token.trim();
    if clean_token.is_empty() || clean_token.len() > 64 {
        return Err("Invalid Politeia proposal token".to_string());
    }
    if vote_bit == 0 {
        return Err("Vote bit must be non-zero".to_string());
    }
    if wallet.is_locked() {
        return Err("Unlock the wallet before signing Politeia ticket votes".to_string());
    }

    let votebit_hex = format!("{vote_bit:x}");
    let signed_votes =
        wallet.sign_eligible_politeia_tickets(clean_token, eligible_tickets, &votebit_hex)?;
    if signed_votes.is_empty() {
        return Err(
            "This wallet has no live tickets eligible to vote on this Politeia proposal"
                .to_string(),
        );
    }

    let castballot_json = serde_json::to_string(&serde_json::json!({
        "votes": signed_votes,
    }))
    .map_err(|e| format!("failed encoding castballot payload: {e}"))?;

    Ok(PreparedCastBallot {
        token: clean_token.to_string(),
        signed_count: signed_votes.len(),
        castballot_json,
    })
}

/// Encodes a 65-byte compact ECDSA signature as lowercase hex (matching Politeia's
/// `ticketvote/v1` `CastVote.Signature` wire format).
#[must_use]
pub fn encode_ballot_signature_hex(compact_sig: &[u8]) -> String {
    encode_hex_lower(compact_sig)
}
