// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust Politeia v1 REST client (`records/v1` and `ticketvote/v1`) for
//! fetching governance proposals, vote summaries, eligible ticket lists, and
//! submitting signed ticket ballots (`castballot`).

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use purse_wsrpc::DialFn;
use serde::{Deserialize, Serialize};

use crate::http::HttpKeepAliveClient;

/// Mainnet Politeia API root (`proposals.decred.org`).
pub const POLITEIA_MAINNET_API: &str = "https://proposals.decred.org/api";

/// Testnet3 Politeia API root (`test-proposals.decred.org`).
pub const POLITEIA_TESTNET_API: &str = "https://test-proposals.decred.org/api";

/// Politeia `records/v1/records` and `ticketvote/v1/summaries` batch size limit.
const POLITEIA_BATCH_SIZE: usize = 5;

/// Politeia ticket-vote status mapped from `ticketvote/v1.VoteStatusT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoliteiaVoteStatus {
    /// Open for stakeholder ticket voting (`VoteStatusStarted = 3`).
    VotingActive,
    /// Voting window finished (`VoteStatusFinished = 4`), awaiting tally finalization.
    Finished,
    /// Approved by stakeholders (`VoteStatusApproved = 5`).
    Approved,
    /// Rejected by stakeholders (`VoteStatusRejected = 6`).
    Rejected,
    /// Public discussion / authorized pre-vote (`1` or `2`).
    PreVote,
    /// Unrecognized or ineligible server status code (`0`, `7`, or future values).
    Unknown,
}

/// Proposal record combined with its live ticket-vote summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoliteiaProposal {
    /// Short 16-character Politeia censorship token.
    pub token: String,
    /// Human-readable proposal title.
    pub title: String,
    /// Author username.
    pub author: String,
    /// Formatted requested budget (e.g. `"$45,000"` or `"Unfunded"`).
    pub budget: String,
    /// Current voting status.
    pub status: PoliteiaVoteStatus,
    /// Human-readable remaining time or closed label.
    pub time_label: String,
    /// Plain-text summary excerpt extracted from `index.md`.
    pub summary: String,
    /// Total `yes` ticket votes cast.
    pub yes_votes: u64,
    /// Total `no` ticket votes cast.
    pub no_votes: u64,
    /// Total tickets eligible to vote on this proposal.
    pub eligible_tickets: u32,
    /// Required quorum percentage (`0..=100`).
    pub quorum_percentage: u32,
    /// Required approval percentage (`0..=100`).
    pub pass_percentage: u32,
    /// Vote bit for `yes` (defaults to `2`).
    pub yes_bit: u64,
    /// Vote bit for `no` (defaults to `1`).
    pub no_bit: u64,
}

/// Ticket vote eligibility details returned by `/ticketvote/v1/details`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoliteiaVoteDetails {
    /// Proposal token.
    pub token: String,
    /// Eligible ticket hashes (64-char hex strings).
    pub eligible_tickets: Vec<String>,
    /// Vote bit for `yes` (typically `2`).
    pub yes_bit: u64,
    /// Vote bit for `no` (typically `1`).
    pub no_bit: u64,
}

/// Single signed ticket vote submitted inside `/ticketvote/v1/castballot`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PoliteiaCastVote {
    /// Proposal token.
    pub token: String,
    /// Ticket transaction hash (64-char hex).
    pub ticket: String,
    /// Hex-encoded vote bit (e.g. `"2"` for yes, `"1"` for no).
    pub votebit: String,
    /// Lowercase hex-encoded compact secp256k1 signature of `token + ticket + votebit`.
    pub signature: String,
}

/// Aggregated outcome of a `/ticketvote/v1/castballot` submission.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CastBallotOutcome {
    /// Newly accepted votes.
    pub accepted: usize,
    /// Tickets that had already voted on this proposal.
    pub already_voted: usize,
    /// Rejected tickets with server error descriptions.
    pub errors: Vec<String>,
}

/// Returns the Politeia API base URL for `network` (`"mainnet"` or `"testnet3"`),
/// or `None` for networks without a public Politeia instance (e.g. `"simnet"`).
#[must_use]
pub fn politeia_api_url(network: &str) -> Option<&'static str> {
    if network.eq_ignore_ascii_case("mainnet") {
        Some(POLITEIA_MAINNET_API)
    } else if network.starts_with("test") {
        Some(POLITEIA_TESTNET_API)
    } else {
        None
    }
}

/// Persistent Politeia v1 REST client reusing a single HTTP/1.1 Keep-Alive
/// TLS session across `/inventory`, `/records`, `/summaries`, `/details`, and
/// `/castballot` calls so batch syncs and voting never trip per-IP connection
/// rate limits on `proposals.decred.org`.
pub struct PoliteiaClient {
    api_base: &'static str,
    block_secs: u64,
    http: HttpKeepAliveClient,
}

impl PoliteiaClient {
    /// Creates a new Politeia client targeting the configured server for
    /// `network` (`"mainnet"` or `"testnet3"`).
    ///
    /// # Errors
    /// Returns an error if `network` has no configured public Politeia server.
    pub fn new(network: &str) -> Result<Self, String> {
        let api_base = politeia_api_url(network)
            .ok_or_else(|| format!("No public Politeia server configured for {network}"))?;
        let block_secs = if network.starts_with("test") {
            120
        } else {
            300
        };
        Ok(Self {
            api_base,
            block_secs,
            http: HttpKeepAliveClient::new(),
        })
    }

    /// Fetches active, pre-vote, and recent completed Politeia proposals over
    /// this client's persistent HTTP/1.1 Keep-Alive connection.
    ///
    /// # Errors
    /// Returns an error on network/TLS failure, HTTP error, or invalid JSON.
    pub fn fetch_proposals(
        &mut self,
        max_count: usize,
        dial: Option<&DialFn>,
    ) -> Result<Vec<PoliteiaProposal>, String> {
        let inv_bytes = self.http.post_json(
            &format!("{}/ticketvote/v1/inventory", self.api_base),
            b"{}",
            dial,
        )?;
        let inv: InventoryReply = serde_json::from_slice(&inv_bytes)
            .map_err(|err| format!("failed to parse Politeia inventory: {err}"))?;

        let tokens = select_inventory_tokens(&inv, max_count.max(1));
        if tokens.is_empty() {
            return Ok(Vec::new());
        }

        let mut proposals = Vec::with_capacity(tokens.len());

        for chunk in tokens.chunks(POLITEIA_BATCH_SIZE) {
            let rec_req = RecordsRequest {
                requests: chunk
                    .iter()
                    .map(|t| RecordItemRequest {
                        token: t.clone(),
                        filenames: vec![
                            "proposalmetadata.json".to_string(),
                            "index.md".to_string(),
                        ],
                    })
                    .collect(),
            };
            let rec_body = serde_json::to_vec(&rec_req)
                .map_err(|err| format!("failed to encode records request: {err}"))?;
            let rec_bytes = self.http.post_json(
                &format!("{}/records/v1/records", self.api_base),
                &rec_body,
                dial,
            )?;
            let rec_reply: RecordsReply = serde_json::from_slice(&rec_bytes)
                .map_err(|err| format!("failed to parse Politeia records: {err}"))?;

            let sum_req = SummariesRequest {
                tokens: chunk.to_vec(),
            };
            let sum_body = serde_json::to_vec(&sum_req)
                .map_err(|err| format!("failed to encode summaries request: {err}"))?;
            let sum_bytes = self.http.post_json(
                &format!("{}/ticketvote/v1/summaries", self.api_base),
                &sum_body,
                dial,
            )?;
            let sum_reply: SummariesReply = serde_json::from_slice(&sum_bytes)
                .map_err(|err| format!("failed to parse Politeia vote summaries: {err}"))?;

            proposals.extend(assemble_proposals(
                chunk,
                &rec_reply.records,
                &sum_reply.summaries,
                inv.bestblock,
                self.block_secs,
            ));
        }

        Ok(proposals)
    }

    /// Fetches eligible ticket hashes and vote option bits for `token` over
    /// this client's persistent HTTP/1.1 Keep-Alive connection.
    ///
    /// # Errors
    /// Returns an error on network/TLS failure, HTTP error, or invalid JSON.
    pub fn fetch_vote_details(
        &mut self,
        token: &str,
        dial: Option<&DialFn>,
    ) -> Result<PoliteiaVoteDetails, String> {
        let body = serde_json::to_vec(&DetailsRequest {
            token: token.to_string(),
        })
        .map_err(|err| format!("failed to encode details request: {err}"))?;
        let resp_bytes = self.http.post_json(
            &format!("{}/ticketvote/v1/details", self.api_base),
            &body,
            dial,
        )?;
        parse_vote_details_json(token, &resp_bytes)
    }

    /// Submits a batch of signed ticket votes via `/ticketvote/v1/castballot`
    /// over this client's persistent HTTP/1.1 Keep-Alive connection.
    ///
    /// # Errors
    /// Returns an error on network/TLS failure, HTTP error, or invalid JSON.
    pub fn cast_ballot(
        &mut self,
        votes: &[PoliteiaCastVote],
        dial: Option<&DialFn>,
    ) -> Result<CastBallotOutcome, String> {
        if votes.is_empty() {
            return Ok(CastBallotOutcome::default());
        }
        let body = serde_json::to_vec(&CastBallotRequest { votes })
            .map_err(|err| format!("failed to encode castballot request: {err}"))?;
        let resp_bytes = self.http.post_json_non_idempotent(
            &format!("{}/ticketvote/v1/castballot", self.api_base),
            &body,
            dial,
        )?;
        let submitted: BTreeSet<&str> = votes.iter().map(|v| v.ticket.as_str()).collect();
        parse_cast_ballot_reply_checked(&resp_bytes, Some(&submitted))
    }
}

/// Fetches active, pre-vote, and recent completed Politeia proposals for `network`.
///
/// # Errors
/// Returns an error on unsupported network, network/TLS failure, or invalid JSON.
pub fn fetch_proposals(
    network: &str,
    max_count: usize,
    dial: Option<&DialFn>,
) -> Result<Vec<PoliteiaProposal>, String> {
    let mut client = PoliteiaClient::new(network)?;
    client.fetch_proposals(max_count, dial)
}

/// Fetches eligible ticket hashes and vote option bits for a proposal token.
///
/// # Errors
/// Returns an error if the network has no Politeia server or the request fails.
pub fn fetch_vote_details(
    network: &str,
    token: &str,
    dial: Option<&DialFn>,
) -> Result<PoliteiaVoteDetails, String> {
    let mut client = PoliteiaClient::new(network)?;
    client.fetch_vote_details(token, dial)
}

/// Submits a batch of signed ticket votes via `/ticketvote/v1/castballot`.
///
/// # Errors
/// Returns an error if the request fails or the server returns an HTTP error.
pub fn cast_ballot(
    network: &str,
    votes: &[PoliteiaCastVote],
    dial: Option<&DialFn>,
) -> Result<CastBallotOutcome, String> {
    if votes.is_empty() {
        return Ok(CastBallotOutcome::default());
    }
    let mut client = PoliteiaClient::new(network)?;
    client.cast_ballot(votes, dial)
}

#[derive(Debug, Deserialize)]
struct InventoryReply {
    #[serde(default)]
    vetted: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    bestblock: u32,
}

#[derive(Debug, Serialize)]
struct RecordItemRequest {
    token: String,
    filenames: Vec<String>,
}

#[derive(Debug, Serialize)]
struct RecordsRequest {
    requests: Vec<RecordItemRequest>,
}

#[derive(Debug, Deserialize)]
struct RecordsReply {
    #[serde(default)]
    records: BTreeMap<String, RecordEntry>,
}

#[derive(Debug, Deserialize)]
struct RecordEntry {
    #[serde(default)]
    username: String,
    #[serde(default)]
    files: Vec<RecordFile>,
    #[serde(default)]
    metadata: Vec<RecordMetadataStream>,
}

#[derive(Debug, Deserialize)]
struct RecordFile {
    #[serde(default)]
    name: String,
    #[serde(default)]
    payload: String,
}

#[derive(Debug, Deserialize)]
struct RecordMetadataStream {
    #[serde(default)]
    pluginid: String,
    #[serde(default)]
    payload: String,
}

#[derive(Debug, Deserialize)]
struct ProposalMetadataJson {
    #[serde(default)]
    name: String,
    #[serde(default)]
    amount: u64,
}

#[derive(Debug, Deserialize)]
struct UserMetadataJson {
    #[serde(default)]
    username: String,
}

#[derive(Debug, Serialize)]
struct SummariesRequest {
    tokens: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct SummariesReply {
    #[serde(default)]
    summaries: BTreeMap<String, VoteSummaryEntry>,
}

#[derive(Debug, Deserialize)]
struct VoteSummaryEntry {
    #[serde(default)]
    status: u32,
    #[serde(default)]
    endblockheight: u32,
    #[serde(default)]
    eligibletickets: u32,
    #[serde(default)]
    quorumpercentage: u32,
    #[serde(default)]
    passpercentage: u32,
    #[serde(default)]
    results: Vec<VoteResultEntry>,
    #[serde(default)]
    bestblock: u32,
}

#[derive(Debug, Deserialize)]
struct VoteResultEntry {
    #[serde(default)]
    id: String,
    #[serde(default)]
    votebit: u64,
    #[serde(default)]
    votes: u64,
}

#[derive(Debug, Serialize)]
struct DetailsRequest {
    token: String,
}

#[derive(Debug, Deserialize)]
struct DetailsReply {
    #[serde(default)]
    vote: Option<VoteDetailsEntry>,
}

#[derive(Debug, Deserialize)]
struct VoteDetailsEntry {
    #[serde(default)]
    params: VoteParamsEntry,
    #[serde(default)]
    eligibletickets: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct VoteParamsEntry {
    #[serde(default)]
    options: Vec<VoteOptionEntry>,
}

#[derive(Debug, Deserialize)]
struct VoteOptionEntry {
    #[serde(default)]
    id: String,
    #[serde(default)]
    bit: u64,
}

#[derive(Debug, Serialize)]
struct CastBallotRequest<'a> {
    votes: &'a [PoliteiaCastVote],
}

#[derive(Debug, Deserialize)]
struct CastBallotReply {
    #[serde(default)]
    receipts: Vec<CastVoteReceipt>,
}

#[derive(Debug, Deserialize)]
struct CastVoteReceipt {
    #[serde(default)]
    ticket: String,
    #[serde(default)]
    receipt: String,
    #[serde(default)]
    errorcode: Option<i32>,
    #[serde(default)]
    errorcontext: String,
}

fn select_inventory_tokens(inv: &InventoryReply, max_count: usize) -> Vec<String> {
    let mut out = Vec::new();
    let order = [
        ("started", max_count),
        ("authorized", 3),
        ("unauthorized", 2),
        ("approved", 4),
        ("rejected", 3),
    ];
    for (bucket, bucket_cap) in order {
        if let Some(list) = inv.vetted.get(bucket) {
            for token in list.iter().take(bucket_cap) {
                if out.len() >= max_count {
                    return out;
                }
                if !out.contains(token) {
                    out.push(token.clone());
                }
            }
        }
    }
    out
}

fn assemble_proposals(
    tokens: &[String],
    records: &BTreeMap<String, RecordEntry>,
    summaries: &BTreeMap<String, VoteSummaryEntry>,
    inv_best_block: u32,
    block_secs: u64,
) -> Vec<PoliteiaProposal> {
    let mut proposals = Vec::with_capacity(tokens.len());
    for token in tokens {
        let Some(rec) = records.get(token) else {
            continue;
        };
        let sum = summaries.get(token);

        let mut title = format!("Proposal {token}");
        let mut budget = "Unfunded".to_string();
        let mut summary = "Open proposal on Politeia for full markdown specification.".to_string();

        for file in &rec.files {
            if file.name == "proposalmetadata.json"
                && let Ok(raw) = B64.decode(file.payload.as_bytes())
                && let Ok(meta) = serde_json::from_slice::<ProposalMetadataJson>(&raw)
            {
                if !meta.name.trim().is_empty() {
                    title = meta.name.trim().to_string();
                }
                if meta.amount > 0 {
                    budget = format_usd_cents(meta.amount);
                }
            } else if file.name == "index.md"
                && let Some(md) = decode_markdown_prefix(&file.payload)
            {
                let excerpt = extract_summary_excerpt(&md);
                if !excerpt.is_empty() {
                    summary = excerpt;
                }
            }
        }

        let author = if !rec.username.trim().is_empty() {
            rec.username.trim().to_string()
        } else {
            rec.metadata
                .iter()
                .filter(|m| m.pluginid == "usermd")
                .find_map(|m| {
                    serde_json::from_str::<UserMetadataJson>(&m.payload)
                        .ok()
                        .filter(|u| !u.username.trim().is_empty())
                        .map(|u| u.username)
                })
                .unwrap_or_else(|| "decred-contributor".to_string())
        };

        let status = match sum.map(|s| s.status).unwrap_or(1) {
            1 | 2 => PoliteiaVoteStatus::PreVote,
            3 => PoliteiaVoteStatus::VotingActive,
            4 => PoliteiaVoteStatus::Finished,
            5 => PoliteiaVoteStatus::Approved,
            6 => PoliteiaVoteStatus::Rejected,
            _ => PoliteiaVoteStatus::Unknown,
        };

        let mut yes_votes = 0u64;
        let mut no_votes = 0u64;
        let mut yes_bit = 2u64;
        let mut no_bit = 1u64;
        if let Some(s) = sum {
            let mut candidate_yes = None;
            let mut candidate_no = None;
            for r in &s.results {
                if r.id.eq_ignore_ascii_case("yes") {
                    yes_votes = r.votes;
                    if r.votebit.is_power_of_two() {
                        candidate_yes = Some(r.votebit);
                    }
                } else if r.id.eq_ignore_ascii_case("no") {
                    no_votes = r.votes;
                    if r.votebit.is_power_of_two() {
                        candidate_no = Some(r.votebit);
                    }
                }
            }
            if let (Some(y), Some(n)) = (candidate_yes, candidate_no)
                && y != n
            {
                yes_bit = y;
                no_bit = n;
            }
        }

        let best = sum
            .map(|s| s.bestblock)
            .filter(|&b| b > 0)
            .unwrap_or(inv_best_block);
        let time_label = match status {
            PoliteiaVoteStatus::VotingActive => {
                let end = sum.map(|s| s.endblockheight).unwrap_or(0);
                format_blocks_remaining(end.saturating_sub(best), block_secs)
            }
            PoliteiaVoteStatus::Finished => "Finished".to_string(),
            PoliteiaVoteStatus::Approved => "Approved".to_string(),
            PoliteiaVoteStatus::Rejected => "Rejected".to_string(),
            PoliteiaVoteStatus::PreVote => "Pre-Vote".to_string(),
            PoliteiaVoteStatus::Unknown => "Unknown".to_string(),
        };

        proposals.push(PoliteiaProposal {
            token: token.clone(),
            title,
            author,
            budget,
            status,
            time_label,
            summary,
            yes_votes,
            no_votes,
            eligible_tickets: sum.map(|s| s.eligibletickets).unwrap_or(0),
            quorum_percentage: sum
                .map(|s| s.quorumpercentage)
                .filter(|&q| q > 0 && q <= 100)
                .unwrap_or(20),
            pass_percentage: sum
                .map(|s| s.passpercentage)
                .filter(|&p| p > 0 && p <= 100)
                .unwrap_or(60),
            yes_bit,
            no_bit,
        });
    }
    proposals
}

/// Validates that Politeia `yes` and `no` vote option bits are distinct single-bit powers of two.
///
/// # Errors
/// Returns an error if either bit is zero, not a power of two, or equal to the other.
pub fn validate_vote_bits(yes_bit: u64, no_bit: u64) -> Result<(), String> {
    if !yes_bit.is_power_of_two() || !no_bit.is_power_of_two() || yes_bit == no_bit {
        return Err(format!(
            "Politeia returned invalid vote option bits (yes={yes_bit}, no={no_bit})"
        ));
    }
    Ok(())
}

fn parse_vote_details_json(token: &str, bytes: &[u8]) -> Result<PoliteiaVoteDetails, String> {
    let reply: DetailsReply = serde_json::from_slice(bytes)
        .map_err(|err| format!("failed to parse Politeia vote details: {err}"))?;
    let Some(vote) = reply.vote else {
        return Err(format!("Politeia returned no vote details for {token}"));
    };
    let mut yes_bit: Option<u64> = None;
    let mut no_bit: Option<u64> = None;
    for opt in &vote.params.options {
        if opt.id.eq_ignore_ascii_case("yes") {
            if !opt.bit.is_power_of_two() {
                return Err(format!(
                    "Politeia returned non-power-of-two yes vote bit ({})",
                    opt.bit
                ));
            }
            if let Some(prev) = yes_bit
                && prev != opt.bit
            {
                return Err("Politeia returned conflicting duplicate yes vote options".to_string());
            }
            yes_bit = Some(opt.bit);
        } else if opt.id.eq_ignore_ascii_case("no") {
            if !opt.bit.is_power_of_two() {
                return Err(format!(
                    "Politeia returned non-power-of-two no vote bit ({})",
                    opt.bit
                ));
            }
            if let Some(prev) = no_bit
                && prev != opt.bit
            {
                return Err("Politeia returned conflicting duplicate no vote options".to_string());
            }
            no_bit = Some(opt.bit);
        }
    }
    let yes_bit = yes_bit.unwrap_or(2);
    let no_bit = no_bit.unwrap_or(1);
    validate_vote_bits(yes_bit, no_bit)?;
    Ok(PoliteiaVoteDetails {
        token: token.to_string(),
        eligible_tickets: vote.eligibletickets,
        yes_bit,
        no_bit,
    })
}

#[cfg(test)]
fn parse_cast_ballot_reply(bytes: &[u8]) -> Result<CastBallotOutcome, String> {
    parse_cast_ballot_reply_checked(bytes, None)
}

fn parse_cast_ballot_reply_checked(
    bytes: &[u8],
    submitted_tickets: Option<&BTreeSet<&str>>,
) -> Result<CastBallotOutcome, String> {
    let reply: CastBallotReply = serde_json::from_slice(bytes)
        .map_err(|err| format!("failed to parse Politeia castballot reply: {err}"))?;
    let mut out = CastBallotOutcome::default();
    let mut seen_tickets = BTreeSet::new();
    for receipt in reply.receipts {
        let ticket = receipt.ticket.trim();
        if ticket.is_empty() {
            out.errors
                .push("Politeia returned a ballot receipt with an empty ticket hash".to_string());
            continue;
        }
        if let Some(submitted) = submitted_tickets
            && !submitted.contains(ticket)
        {
            out.errors.push(format!(
                "{ticket}: unexpected ballot receipt for unsubmitted ticket"
            ));
            continue;
        }
        if !seen_tickets.insert(ticket.to_string()) {
            continue;
        }
        match receipt.errorcode {
            None | Some(0) => {
                if receipt.receipt.trim().is_empty() {
                    out.errors.push(format!(
                        "{ticket}: server returned accepted status without receipt signature"
                    ));
                } else {
                    out.accepted += 1;
                }
            }
            Some(9) => out.already_voted += 1,
            Some(code) => {
                let ctx = if receipt.errorcontext.is_empty() {
                    format!("code {code}")
                } else {
                    receipt.errorcontext
                };
                out.errors.push(format!("{ticket}: {ctx}"));
            }
        }
    }
    Ok(out)
}

fn format_usd_cents(cents: u64) -> String {
    let digits = (cents / 100).to_string();
    let len = digits.len();
    let mut out = String::with_capacity(1 + len + len / 3);
    out.push('$');
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn format_blocks_remaining(blocks: u32, block_secs: u64) -> String {
    if blocks == 0 {
        return "Ending soon".to_string();
    }
    let total_secs = u64::from(blocks).saturating_mul(block_secs);
    let days = total_secs / 86_400;
    let hours = (total_secs % 86_400) / 3_600;
    if days > 0 {
        format!("{days}d {hours}h left")
    } else {
        format!("{}h left", hours.max(1))
    }
}

/// Maximum Base64 prefix of `index.md` decoded when extracting a 420-char summary
/// excerpt (16 KiB Base64 -> ~12 KiB UTF-8, multiple of 4 for clean Base64 framing).
const MAX_MARKDOWN_B64_PREFIX: usize = 16 * 1024;

fn decode_markdown_prefix(b64_payload: &str) -> Option<String> {
    let raw_bytes = b64_payload.as_bytes();
    let truncated = raw_bytes.len() > MAX_MARKDOWN_B64_PREFIX;
    let slice = if truncated {
        &raw_bytes[..(MAX_MARKDOWN_B64_PREFIX & !3)]
    } else {
        raw_bytes
    };
    let decoded = B64.decode(slice).ok()?;
    match String::from_utf8(decoded) {
        Ok(s) => Some(s),
        Err(err) if truncated => {
            let valid_up_to = err.utf8_error().valid_up_to();
            let mut bytes = err.into_bytes();
            bytes.truncate(valid_up_to);
            String::from_utf8(bytes).ok()
        }
        Err(_) => None,
    }
}

fn strip_markdown_emphasis_into(src: &str, out: &mut String) {
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut start = 0;
    while i + 1 < bytes.len() {
        if (bytes[i] == b'*' && bytes[i + 1] == b'*') || (bytes[i] == b'_' && bytes[i + 1] == b'_')
        {
            out.push_str(&src[start..i]);
            i += 2;
            start = i;
        } else {
            i += 1;
        }
    }
    out.push_str(&src[start..]);
}

fn extract_summary_excerpt(markdown: &str) -> String {
    let mut paragraphs: Vec<String> = Vec::with_capacity(2);
    let mut current = String::new();
    let mut total_chars = 0usize;
    for raw_line in markdown.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            if !current.is_empty() {
                total_chars += current.chars().count();
                paragraphs.push(std::mem::take(&mut current));
                if paragraphs.len() >= 2 || total_chars >= 420 {
                    break;
                }
            }
            continue;
        }
        if line.starts_with('#')
            || line.starts_with("![")
            || line.starts_with("---")
            || line.starts_with("```")
        {
            continue;
        }
        let trimmed = line.trim_start_matches(['-', '*', '>']).trim();
        if !trimmed.is_empty() {
            let before_len = current.len();
            if !current.is_empty() {
                current.push(' ');
            }
            strip_markdown_emphasis_into(trimmed, &mut current);
            if current.len() == before_len + usize::from(before_len > 0) {
                current.truncate(before_len);
            }
        }
    }
    if !current.is_empty() && paragraphs.len() < 2 {
        paragraphs.push(current);
    }
    let joined = paragraphs.join("\n\n");
    if let Some((byte_idx, _)) = joined.char_indices().nth(417)
        && joined.char_indices().nth(420).is_some()
    {
        format!("{}...", joined[..byte_idx].trim_end())
    } else {
        joined
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_politeia_proposal_and_summary() {
        let meta_b64 = B64.encode(br#"{"name":"Decred Rust Infrastructure","amount":8500000}"#);
        let md_b64 = B64.encode(
            b"# Overview\n\nThis proposal funds pure-Rust Decred infrastructure.\n\nIncludes SPV and StakeShuffle hardening.",
        );
        let inv = InventoryReply {
            vetted: BTreeMap::from([("started".to_string(), vec!["a1b2c3d4e5f67890".to_string()])]),
            bestblock: 1000,
        };
        let tokens = select_inventory_tokens(&inv, 10);
        assert_eq!(tokens, vec!["a1b2c3d4e5f67890"]);

        let records = BTreeMap::from([(
            "a1b2c3d4e5f67890".to_string(),
            RecordEntry {
                username: "builder".to_string(),
                files: vec![
                    RecordFile {
                        name: "proposalmetadata.json".to_string(),
                        payload: meta_b64,
                    },
                    RecordFile {
                        name: "index.md".to_string(),
                        payload: md_b64,
                    },
                ],
                metadata: Vec::new(),
            },
        )]);
        let summaries = BTreeMap::from([(
            "a1b2c3d4e5f67890".to_string(),
            VoteSummaryEntry {
                status: 3,
                endblockheight: 1576,
                eligibletickets: 40_000,
                quorumpercentage: 20,
                passpercentage: 60,
                results: vec![
                    VoteResultEntry {
                        id: "yes".to_string(),
                        votebit: 2,
                        votes: 8_000,
                    },
                    VoteResultEntry {
                        id: "no".to_string(),
                        votebit: 1,
                        votes: 2_000,
                    },
                ],
                bestblock: 1000,
            },
        )]);

        let out = assemble_proposals(&tokens, &records, &summaries, 1000, 300);
        assert_eq!(out.len(), 1);
        let p = &out[0];
        assert_eq!(p.title, "Decred Rust Infrastructure");
        assert_eq!(p.budget, "$85,000");
        assert_eq!(p.author, "builder");
        assert_eq!(p.status, PoliteiaVoteStatus::VotingActive);
        assert_eq!(p.time_label, "2d 0h left");
        assert_eq!(p.yes_votes, 8_000);
        assert_eq!(p.no_votes, 2_000);
        assert!(p.summary.contains("pure-Rust Decred infrastructure"));
    }

    #[test]
    fn parses_cast_ballot_receipts() {
        let json = br#"{
            "receipts": [
                {"ticket": "aa", "receipt": "deadbeef"},
                {"ticket": "aa", "receipt": "deadbeef"},
                {"ticket": "bb", "errorcode": 9, "errorcontext": "already voted"},
                {"ticket": "cc", "errorcode": 8, "errorcontext": "not eligible"},
                {"ticket": "dd"}
            ]
        }"#;
        let out = parse_cast_ballot_reply(json).expect("parse castballot reply");
        assert_eq!(
            out.accepted, 1,
            "duplicate ticket receipt must not double-count"
        );
        assert_eq!(out.already_voted, 1);
        assert_eq!(
            out.errors.len(),
            2,
            "missing receipt signature on accepted vote must be reported as an error"
        );
    }

    #[test]
    fn parse_vote_details_rejects_non_power_of_two_or_equal_bits() {
        let bad_equal = br#"{"vote":{"params":{"options":[{"id":"yes","bit":2},{"id":"no","bit":2}]},"eligibletickets":[]}}"#;
        assert!(parse_vote_details_json("tok", bad_equal).is_err());

        let bad_multi_bit = br#"{"vote":{"params":{"options":[{"id":"yes","bit":3},{"id":"no","bit":1}]},"eligibletickets":[]}}"#;
        assert!(parse_vote_details_json("tok", bad_multi_bit).is_err());

        let good = br#"{"vote":{"params":{"options":[{"id":"yes","bit":2},{"id":"no","bit":1}]},"eligibletickets":["aa"]}}"#;
        let parsed = parse_vote_details_json("tok", good).unwrap();
        assert_eq!(parsed.yes_bit, 2);
        assert_eq!(parsed.no_bit, 1);
    }

    #[test]
    fn format_usd_cents_groups_thousands_accurately() {
        assert_eq!(format_usd_cents(0), "$0");
        assert_eq!(format_usd_cents(99), "$0");
        assert_eq!(format_usd_cents(100), "$1");
        assert_eq!(format_usd_cents(99_900), "$999");
        assert_eq!(format_usd_cents(100_000), "$1,000");
        assert_eq!(format_usd_cents(12_345_600), "$123,456");
        assert_eq!(format_usd_cents(u64::MAX), "$184,467,440,737,095,516");
    }

    #[test]
    #[ignore = "queries live Mainnet https://proposals.decred.org/api over a single HTTP/1.1 Keep-Alive TLS session"]
    fn fetches_live_mainnet_politeia_proposals_over_keep_alive() {
        let proposals =
            fetch_proposals("mainnet", 12, None).expect("live Mainnet Politeia fetch_proposals");
        assert!(
            !proposals.is_empty(),
            "Mainnet Politeia must return at least one proposal"
        );
        for p in &proposals {
            assert!(!p.token.is_empty(), "proposal token must be non-empty");
            assert!(!p.title.is_empty(), "proposal title must be non-empty");
            assert!(!p.author.is_empty(), "proposal author must be non-empty");
            assert!(!p.summary.is_empty(), "proposal summary must be non-empty");
            assert!(
                !p.time_label.is_empty(),
                "proposal time_label must be non-empty"
            );
        }
    }
}
