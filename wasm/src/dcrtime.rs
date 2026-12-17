// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Streaming SHA-256 file hashing, `dcrtime` v2 request/response helpers,
//! `.dcrtime.json` proof serialization, and local cryptographic Merkle
//! inclusion proof verification.

use std::fmt::Write as _;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum leaf count accepted when verifying an untrusted Merkle branch.
const MAX_MERKLE_LEAVES: u32 = 1_048_576;

/// Client identifier echoed in `dcrtime` v2 payloads.
pub const DCRTIME_CLIENT_ID: &str = "dcr-koban-web";

/// `dcrtime` v2 result codes.
pub const RESULT_OK: i32 = 1;
/// Digest already exists on server.
pub const RESULT_EXISTS: i32 = 2;
/// Digest does not exist on server.
pub const RESULT_DOESNT_EXIST: i32 = 3;

/// Streaming chunked SHA-256 hasher so multi-GB browser files hash locally
/// in 64 KiB slices without loading the file into RAM.
#[derive(Clone, Default)]
pub struct Sha256StreamHasher {
    hasher: Sha256,
    total_bytes: u64,
}

impl Sha256StreamHasher {
    /// Creates a new incremental SHA-256 hasher.
    #[must_use]
    pub fn new() -> Self {
        Self {
            hasher: Sha256::new(),
            total_bytes: 0,
        }
    }

    /// Feeds the next file chunk into the running SHA-256 digest.
    pub fn update(&mut self, chunk: &[u8]) {
        self.hasher.update(chunk);
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);
    }

    /// Finalizes and returns `(lowercase_64_hex_digest, total_bytes)`.
    #[must_use]
    pub fn finalize(self) -> (String, u64) {
        let out = self.hasher.finalize();
        (encode_hex_lower(&out), self.total_bytes)
    }
}

/// Wire representation of `v2.MerkleBranch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DcrtimeMerkleBranch {
    /// Total number of leaves in the hourly `dcrtime` Merkle tree.
    #[serde(rename = "NumLeaves", default)]
    pub num_leaves: u32,
    /// Ordered 32-byte SHA-256 leaf and sibling hashes along the authentication path.
    #[serde(rename = "Hashes", default)]
    pub hashes: Option<Vec<[u8; 32]>>,
    /// Base64-encoded LSB-first depth-first traversal bitmap.
    #[serde(rename = "Flags", default)]
    pub flags: Option<String>,
}

/// Wire representation of `v2.ChainInformation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DcrtimeChainInfo {
    /// Block timestamp (UNIX seconds) once finalized.
    #[serde(rename = "chaintimestamp", default)]
    pub chain_timestamp: i64,
    /// Confirmations prior to finalization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmations: Option<i32>,
    /// Minimum confirmations required by `dcrtimed`.
    #[serde(rename = "minconfirmations", default)]
    pub min_confirmations: i32,
    /// Decred blockchain anchor transaction hash (64-char hex).
    #[serde(default)]
    pub transaction: String,
    /// 64-char hex SHA-256 Merkle root committed in anchor `OP_RETURN`.
    #[serde(rename = "merkleroot", default)]
    pub merkle_root: String,
    /// Partial Merkle tree authentication path.
    #[serde(rename = "merklepath", default)]
    pub merkle_path: DcrtimeMerkleBranch,
}

/// Wire representation of `v2.VerifyDigest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DcrtimeVerifyDigest {
    /// Lowercase 64-char SHA-256 digest.
    #[serde(default)]
    pub digest: String,
    /// Hourly server collection timestamp.
    #[serde(rename = "servertimestamp", default)]
    pub server_timestamp: i64,
    /// Flush timestamp.
    #[serde(rename = "flushtimestamp", default)]
    pub flush_timestamp: i64,
    /// `dcrtime` v2 result code.
    #[serde(default)]
    pub result: i32,
    /// On-chain anchor metadata and Merkle authentication branch.
    #[serde(rename = "chaininformation", default)]
    pub chain_information: DcrtimeChainInfo,
}

/// High-level cryptographic verification verdict for a digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DcrtimeAnchorState {
    /// Confirmed on chain with locally verified Merkle inclusion proof.
    Anchored,
    /// Broadcast on chain (valid Merkle proof) awaiting confirmations.
    Confirming {
        /// Current confirmations.
        confirmations: u32,
        /// Target confirmations.
        min_confirmations: u32,
    },
    /// Accepted by `dcrtime` and queued for the next hourly flush.
    PendingServerFlush,
    /// Digest not found on the `dcrtime` server.
    NotFound,
    /// Cryptographic Merkle proof failed local verification.
    InvalidProof {
        /// Reason verification failed.
        reason: String,
    },
}

/// Evaluated report returned to the UI and persisted in the wallet ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcrtimeDigestReport {
    /// Lowercase 64-char SHA-256 digest.
    pub digest: String,
    /// Classified verification verdict.
    pub state: DcrtimeAnchorState,
    /// Server receipt timestamp.
    pub server_timestamp: i64,
    /// Flush timestamp.
    pub flush_timestamp: i64,
    /// Anchored block timestamp.
    pub chain_timestamp: i64,
    /// Anchor transaction hash.
    pub transaction: String,
    /// Anchored Merkle root hex.
    pub merkle_root: String,
    /// Whether the Merkle inclusion proof passed local cryptographic verification.
    pub merkle_verified: bool,
    /// Total leaves in the hourly Merkle batch.
    pub num_leaves: u32,
    /// Exportable `.dcrtime.json` proof JSON.
    pub proof_json: String,
}

/// Encodes raw bytes as lowercase hex.
#[must_use]
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Normalizes a 64-character SHA-256 hex string to lowercase, returning `None` if invalid.
#[must_use]
pub fn normalize_sha256_hex(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(t.to_ascii_lowercase())
}

/// Returns `true` if `raw` is 64 ASCII `'0'` characters.
#[must_use]
pub fn is_zero_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| b == b'0')
}

/// Decodes a 64-character hex string into `[u8; 32]`.
///
/// # Errors
/// Returns an error if the string is not valid 64-char hex.
pub fn decode_sha256_hex(raw: &str) -> Result<[u8; 32], String> {
    let norm = normalize_sha256_hex(raw)
        .ok_or_else(|| "expected a 64-character hexadecimal SHA-256 digest".to_string())?;
    let mut out = [0u8; 32];
    for (i, chunk) in norm.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|_| "invalid hex".to_string())?;
        out[i] = u8::from_str_radix(s, 16).map_err(|_| "invalid hex".to_string())?;
    }
    Ok(out)
}

/// Builds a valid single-leaf [`DcrtimeMerkleBranch`] (for tests and demo proofs).
#[must_use]
pub fn build_single_leaf_branch(digest: [u8; 32]) -> DcrtimeMerkleBranch {
    DcrtimeMerkleBranch {
        num_leaves: 1,
        hashes: Some(vec![digest]),
        flags: Some("AQ==".to_string()),
    }
}

/// Builds a valid two-leaf [`DcrtimeMerkleBranch`] proving `left` alongside sibling `right`.
#[must_use]
pub fn build_two_leaf_branch(left: [u8; 32], right: [u8; 32]) -> (DcrtimeMerkleBranch, [u8; 32]) {
    let root = sha256_pair(&left, &right);
    // Traversal: root(1) -> left(1, matched leaf) -> right(0, sibling hash). Bits LSB: 0b011 = 3.
    let flags = base64::engine::general_purpose::STANDARD.encode([0b0000_0011u8]);
    (
        DcrtimeMerkleBranch {
            num_leaves: 2,
            hashes: Some(vec![left, right]),
            flags: Some(flags),
        },
        root,
    )
}

fn calc_tree_width(num_leaves: u32, height: u32) -> u32 {
    if height >= 32 {
        return u32::from(num_leaves > 0);
    }
    let width = (u64::from(num_leaves) + (1u64 << height) - 1) >> height;
    u32::try_from(width).unwrap_or(u32::MAX)
}

fn tree_height(num_leaves: u32) -> u32 {
    let mut height = 0u32;
    while calc_tree_width(num_leaves, height) > 1 {
        height += 1;
    }
    height
}

fn sha256_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(left);
    h.update(right);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

struct BranchVerifier<'a> {
    num_leaves: u32,
    bits: Vec<u8>,
    in_hashes: &'a [[u8; 32]],
    bits_used: usize,
    hash_used: usize,
    matched_leaves: Vec<[u8; 32]>,
}

impl BranchVerifier<'_> {
    fn extract(&mut self, height: u32, pos: u32) -> Result<[u8; 32], String> {
        let Some(&parent_of_match) = self.bits.get(self.bits_used) else {
            return Err("merkle branch truncated: ran out of flag bits".to_string());
        };
        self.bits_used += 1;

        if height == 0 || parent_of_match == 0 {
            let Some(&hash) = self.in_hashes.get(self.hash_used) else {
                return Err("merkle branch truncated: ran out of sibling hashes".to_string());
            };
            self.hash_used += 1;
            if height == 0 && parent_of_match == 1 {
                self.matched_leaves.push(hash);
            }
            return Ok(hash);
        }

        let left_pos = pos
            .checked_mul(2)
            .ok_or_else(|| "merkle branch node index overflow".to_string())?;
        let left = self.extract(height - 1, left_pos)?;
        let width_below = calc_tree_width(self.num_leaves, height - 1);
        if left_pos.saturating_add(1) < width_below {
            let right = self.extract(height - 1, left_pos + 1)?;
            if left == right {
                return Err("invalid merkle branch: duplicate sibling hashes".to_string());
            }
            Ok(sha256_pair(&left, &right))
        } else {
            Ok(sha256_pair(&left, &left))
        }
    }
}

/// Cryptographically verifies a `dcrtime` partial Merkle tree authentication branch
/// against both the queried leaf `expected_digest` and the anchored `expected_root_hex`.
///
/// # Errors
/// Returns an error if the branch is malformed, omits `expected_digest`, or computes
/// a root differing from `expected_root_hex`.
pub fn verify_merkle_branch(
    expected_digest: &[u8; 32],
    expected_root_hex: &str,
    branch: &DcrtimeMerkleBranch,
) -> Result<[u8; 32], String> {
    if branch.num_leaves == 0 {
        return Err("empty merkle branch (NumLeaves == 0)".to_string());
    }
    if branch.num_leaves > MAX_MERKLE_LEAVES {
        return Err(format!(
            "merkle branch exceeds safety limit ({} > {MAX_MERKLE_LEAVES} leaves)",
            branch.num_leaves
        ));
    }
    let hashes = branch
        .hashes
        .as_deref()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "empty merkle branch (missing hashes)".to_string())?;
    let flags_b64 = branch
        .flags
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "empty merkle branch (missing flag bitmap)".to_string())?;

    let flag_bytes = base64::engine::general_purpose::STANDARD
        .decode(flags_b64)
        .map_err(|err| format!("invalid base64 merkle flags: {err}"))?;
    if flag_bytes.is_empty() {
        return Err("empty merkle flag bitmap".to_string());
    }

    let mut bits = Vec::with_capacity(flag_bytes.len().saturating_mul(8));
    for &byte in &flag_bytes {
        for bit in 0..8u8 {
            bits.push((byte >> bit) & 0x01);
        }
    }

    let mut verifier = BranchVerifier {
        num_leaves: branch.num_leaves,
        bits,
        in_hashes: hashes,
        bits_used: 0,
        hash_used: 0,
        matched_leaves: Vec::new(),
    };

    let height = tree_height(branch.num_leaves);
    let computed_root = verifier.extract(height, 0)?;

    let expected_flag_bytes = verifier.bits_used.div_ceil(8);
    if flag_bytes.len() != expected_flag_bytes {
        return Err("did not consume all merkle flag bytes".to_string());
    }
    if verifier.bits[verifier.bits_used..]
        .iter()
        .any(|&bit| bit != 0)
    {
        return Err("unconsumed non-zero trailing merkle flag bits".to_string());
    }
    if verifier.hash_used != hashes.len() {
        return Err("did not consume all merkle branch hashes".to_string());
    }
    if !verifier.matched_leaves.contains(expected_digest) {
        return Err("merkle branch does not prove inclusion of the requested digest".to_string());
    }

    let expected_root = decode_sha256_hex(expected_root_hex)
        .map_err(|_| "invalid merkle root hex in chain information".to_string())?;
    if computed_root != expected_root {
        return Err("computed merkle root does not match anchored merkle root".to_string());
    }

    Ok(computed_root)
}

/// Evaluates a `dcrtime` `VerifyDigest` payload and runs local Merkle inclusion verification.
///
/// # Errors
/// Returns an error if `vd.digest` is not a valid 64-character hex digest.
pub fn evaluate_verify_digest(vd: &DcrtimeVerifyDigest) -> Result<DcrtimeDigestReport, String> {
    let digest = normalize_sha256_hex(&vd.digest)
        .ok_or_else(|| "dcrtime payload contained an invalid SHA-256 digest".to_string())?;
    let digest_bytes = decode_sha256_hex(&digest)?;
    let ci = &vd.chain_information;

    let raw_txid = ci.transaction.trim();
    let txid = if raw_txid.is_empty() || is_zero_sha256_hex(raw_txid) {
        String::new()
    } else if let Some(valid) = normalize_sha256_hex(raw_txid) {
        valid
    } else {
        return Ok(DcrtimeDigestReport {
            digest,
            state: DcrtimeAnchorState::InvalidProof {
                reason: "invalid anchor transaction hash".to_string(),
            },
            server_timestamp: vd.server_timestamp,
            flush_timestamp: vd.flush_timestamp,
            chain_timestamp: ci.chain_timestamp,
            transaction: String::new(),
            merkle_root: String::new(),
            merkle_verified: false,
            num_leaves: ci.merkle_path.num_leaves,
            proof_json: String::new(),
        });
    };

    let raw_root = ci.merkle_root.trim();
    let merkle_root = if raw_root.is_empty() || is_zero_sha256_hex(raw_root) {
        String::new()
    } else if let Some(valid) = normalize_sha256_hex(raw_root) {
        valid
    } else {
        return Ok(DcrtimeDigestReport {
            digest,
            state: DcrtimeAnchorState::InvalidProof {
                reason: "invalid merkle root hex".to_string(),
            },
            server_timestamp: vd.server_timestamp,
            flush_timestamp: vd.flush_timestamp,
            chain_timestamp: ci.chain_timestamp,
            transaction: txid,
            merkle_root: String::new(),
            merkle_verified: false,
            num_leaves: ci.merkle_path.num_leaves,
            proof_json: String::new(),
        });
    };

    let proof_json = serde_json::to_string_pretty(vd).unwrap_or_default();

    if vd.result == RESULT_DOESNT_EXIST && txid.is_empty() && merkle_root.is_empty() {
        return Ok(DcrtimeDigestReport {
            digest,
            state: DcrtimeAnchorState::NotFound,
            server_timestamp: vd.server_timestamp,
            flush_timestamp: vd.flush_timestamp,
            chain_timestamp: ci.chain_timestamp,
            transaction: String::new(),
            merkle_root: String::new(),
            merkle_verified: false,
            num_leaves: 0,
            proof_json,
        });
    }

    if txid.is_empty() && merkle_root.is_empty() {
        return Ok(DcrtimeDigestReport {
            digest,
            state: DcrtimeAnchorState::PendingServerFlush,
            server_timestamp: vd.server_timestamp,
            flush_timestamp: vd.flush_timestamp,
            chain_timestamp: ci.chain_timestamp,
            transaction: String::new(),
            merkle_root: String::new(),
            merkle_verified: false,
            num_leaves: 0,
            proof_json,
        });
    }

    if let Err(reason) = verify_merkle_branch(&digest_bytes, &merkle_root, &ci.merkle_path) {
        return Ok(DcrtimeDigestReport {
            digest,
            state: DcrtimeAnchorState::InvalidProof { reason },
            server_timestamp: vd.server_timestamp,
            flush_timestamp: vd.flush_timestamp,
            chain_timestamp: ci.chain_timestamp,
            transaction: txid,
            merkle_root,
            merkle_verified: false,
            num_leaves: ci.merkle_path.num_leaves,
            proof_json,
        });
    }

    let state = if ci.chain_timestamp > 0 {
        DcrtimeAnchorState::Anchored
    } else {
        let confirmations = ci.confirmations.unwrap_or(0).max(0) as u32;
        let min_confirmations = ci.min_confirmations.max(1) as u32;
        DcrtimeAnchorState::Confirming {
            confirmations,
            min_confirmations,
        }
    };

    Ok(DcrtimeDigestReport {
        digest,
        state,
        server_timestamp: vd.server_timestamp,
        flush_timestamp: vd.flush_timestamp,
        chain_timestamp: ci.chain_timestamp,
        transaction: txid,
        merkle_root,
        merkle_verified: true,
        num_leaves: ci.merkle_path.num_leaves,
        proof_json,
    })
}

/// Parses and cryptographically verifies an exported `.dcrtime.json` proof (either a single
/// `VerifyDigest` object or a `VerifyBatchReply` containing `digests: [...]`).
///
/// # Errors
/// Returns an error if the JSON does not parse as a `dcrtime` proof.
pub fn parse_and_verify_proof_json(raw_json: &str) -> Result<DcrtimeDigestReport, String> {
    #[derive(Deserialize)]
    struct BatchWrapper {
        digests: Vec<DcrtimeVerifyDigest>,
    }

    if let Ok(wrapper) = serde_json::from_str::<BatchWrapper>(raw_json)
        && let Some(first) = wrapper.digests.first()
    {
        return evaluate_verify_digest(first);
    }

    let single: DcrtimeVerifyDigest = serde_json::from_str(raw_json)
        .map_err(|e| format!("invalid .dcrtime.json proof: {e}"))?;
    evaluate_verify_digest(&single)
}

/// Builds a `dcrtime` v2 `/v2/timestamp/batch` or `/v2/verify/batch` JSON request body.
///
/// # Errors
/// Returns an error if any digest is not valid 64-char hex.
pub fn build_batch_request(digests: &[String]) -> Result<String, String> {
    let mut normalized = Vec::with_capacity(digests.len());
    for d in digests {
        normalized.push(
            normalize_sha256_hex(d)
                .ok_or_else(|| "invalid SHA-256 digest in batch request".to_string())?,
        );
    }
    serde_json::to_string(&serde_json::json!({
        "id": DCRTIME_CLIENT_ID,
        "digests": normalized,
    }))
    .map_err(|e| format!("failed encoding dcrtime request: {e}"))
}
