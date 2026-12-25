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

/// Maximum serialized `.dcrtime.json` proof document size accepted (4 MiB).
pub const MAX_PROOF_JSON_BYTES: usize = 4 * 1024 * 1024;

/// Client identifier echoed in `dcrtime` v2 payloads.
pub const DCRTIME_CLIENT_ID: &str = "dcr-koban-web";

/// `dcrtime` v2 result codes.
pub const RESULT_OK: i32 = 1;
/// Digest already exists on server.
pub const RESULT_EXISTS: i32 = 2;
/// Digest does not exist on server.
pub const RESULT_DOESNT_EXIST: i32 = 3;
/// Server rejected query because timestamping/verification is disabled.
pub const RESULT_DISABLED: i32 = 4;

/// Streaming chunked SHA-256 hasher so multi-GB browser files hash locally
/// in 1–4 MiB slices without loading the file into RAM.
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

#[derive(Serialize)]
struct VerifyBatchProofExport<'a> {
    id: &'static str,
    digests: [&'a DcrtimeVerifyDigest; 1],
    timestamps: [&'a str; 0],
}

#[derive(Deserialize)]
struct VerifyBatchReply {
    digests: Vec<DcrtimeVerifyDigest>,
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
    /// Whether the anchor transaction's on-chain `OP_RETURN` commitment was independently
    /// verified against consensus headers/chain data (`false` for offline proof evaluation).
    #[serde(default)]
    pub anchor_verified: bool,
    /// Total leaves in the hourly Merkle batch.
    pub num_leaves: u32,
    /// Exportable `.dcrtime.json` proof JSON (empty unless Merkle proof verified).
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

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes a 64-character hex string into `[u8; 32]`.
///
/// # Errors
/// Returns an error if the string is not valid 64-char hex.
pub fn decode_sha256_hex(raw: &str) -> Result<[u8; 32], String> {
    let t = raw.trim();
    let bytes = t.as_bytes();
    if bytes.len() != 64 {
        return Err("expected a 64-character hexadecimal SHA-256 digest".to_string());
    }
    let mut out = [0u8; 32];
    for (i, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| "invalid hex".to_string())?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| "invalid hex".to_string())?;
        out[i] = (hi << 4) | lo;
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

fn total_tree_nodes(num_leaves: u32, height: u32) -> usize {
    let mut total = 0usize;
    for level in 0..=height {
        total = total.saturating_add(calc_tree_width(num_leaves, level) as usize);
    }
    total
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
    flag_bytes: &'a [u8],
    in_hashes: &'a [[u8; 32]],
    expected_digest: &'a [u8; 32],
    bits_used: usize,
    hash_used: usize,
    matched_expected: bool,
}

impl BranchVerifier<'_> {
    #[inline]
    fn next_bit(&mut self) -> Option<u8> {
        let byte_idx = self.bits_used >> 3;
        let bit_idx = self.bits_used & 7;
        let &byte = self.flag_bytes.get(byte_idx)?;
        self.bits_used += 1;
        Some((byte >> bit_idx) & 0x01)
    }

    fn extract(&mut self, height: u32, pos: u32) -> Result<[u8; 32], String> {
        let Some(parent_of_match) = self.next_bit() else {
            return Err("merkle branch truncated: ran out of flag bits".to_string());
        };

        if height == 0 || parent_of_match == 0 {
            let Some(&hash) = self.in_hashes.get(self.hash_used) else {
                return Err("merkle branch truncated: ran out of sibling hashes".to_string());
            };
            self.hash_used += 1;
            if height == 0 && parent_of_match == 1 && &hash == self.expected_digest {
                self.matched_expected = true;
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
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "empty merkle branch (missing flag bitmap)".to_string())?;

    let height = tree_height(branch.num_leaves);
    let max_nodes = total_tree_nodes(branch.num_leaves, height);
    if hashes.len() > max_nodes {
        return Err(format!(
            "merkle branch has too many hashes ({} > max {max_nodes} for {} leaves)",
            hashes.len(),
            branch.num_leaves
        ));
    }
    let max_flag_bytes = max_nodes.div_ceil(8);
    let max_flag_b64_len = max_flag_bytes.div_ceil(3).saturating_mul(4);
    if flags_b64.len() > max_flag_b64_len {
        return Err(format!(
            "merkle flag bitmap exceeds maximum length for {} leaves",
            branch.num_leaves
        ));
    }

    let flag_bytes = base64::engine::general_purpose::STANDARD
        .decode(flags_b64)
        .map_err(|err| format!("invalid base64 merkle flags: {err}"))?;
    if flag_bytes.is_empty() {
        return Err("empty merkle flag bitmap".to_string());
    }
    if flag_bytes.len() > max_flag_bytes {
        return Err("decoded merkle flag bitmap exceeds tree size bound".to_string());
    }

    let mut verifier = BranchVerifier {
        num_leaves: branch.num_leaves,
        flag_bytes: &flag_bytes,
        in_hashes: hashes,
        expected_digest,
        bits_used: 0,
        hash_used: 0,
        matched_expected: false,
    };

    let computed_root = verifier.extract(height, 0)?;

    let expected_flag_bytes = verifier.bits_used.div_ceil(8);
    if flag_bytes.len() != expected_flag_bytes {
        return Err("did not consume all merkle flag bytes".to_string());
    }
    let rem_bits = verifier.bits_used & 7;
    if rem_bits != 0 && (flag_bytes[expected_flag_bytes - 1] >> rem_bits) != 0 {
        return Err("unconsumed non-zero trailing merkle flag bits".to_string());
    }
    if verifier.hash_used != hashes.len() {
        return Err("did not consume all merkle branch hashes".to_string());
    }
    if !verifier.matched_expected {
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
/// Offline evaluation always sets `anchor_verified = false` until the anchor transaction's
/// on-chain `OP_RETURN` commitment is verified against consensus chain data.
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
            anchor_verified: false,
            num_leaves: ci.merkle_path.num_leaves,
            proof_json: String::new(),
        });
    };

    let raw_root = ci.merkle_root.trim();
    let merkle_root = if raw_root.is_empty()
        || (txid.is_empty()
            && ci.chain_timestamp <= 0
            && vd.flush_timestamp <= 0
            && is_zero_sha256_hex(raw_root))
    {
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
            anchor_verified: false,
            num_leaves: ci.merkle_path.num_leaves,
            proof_json: String::new(),
        });
    };
    let num_leaves = ci.merkle_path.num_leaves;

    if vd.result == RESULT_DOESNT_EXIST {
        return Ok(DcrtimeDigestReport {
            digest,
            state: DcrtimeAnchorState::NotFound,
            server_timestamp: vd.server_timestamp,
            flush_timestamp: vd.flush_timestamp,
            chain_timestamp: 0,
            transaction: String::new(),
            merkle_root: String::new(),
            merkle_verified: false,
            anchor_verified: false,
            num_leaves: 0,
            proof_json: String::new(),
        });
    }

    if vd.result == RESULT_DISABLED {
        return Ok(DcrtimeDigestReport {
            digest,
            state: DcrtimeAnchorState::InvalidProof {
                reason: "dcrtime server rejected query (RESULT_DISABLED)".to_string(),
            },
            server_timestamp: vd.server_timestamp,
            flush_timestamp: vd.flush_timestamp,
            chain_timestamp: ci.chain_timestamp,
            transaction: txid,
            merkle_root,
            merkle_verified: false,
            anchor_verified: false,
            num_leaves,
            proof_json: String::new(),
        });
    }

    if !matches!(vd.result, 0 | RESULT_OK | RESULT_EXISTS) {
        return Ok(DcrtimeDigestReport {
            digest,
            state: DcrtimeAnchorState::InvalidProof {
                reason: format!("unrecognized dcrtime result code ({})", vd.result),
            },
            server_timestamp: vd.server_timestamp,
            flush_timestamp: vd.flush_timestamp,
            chain_timestamp: ci.chain_timestamp,
            transaction: txid,
            merkle_root,
            merkle_verified: false,
            anchor_verified: false,
            num_leaves,
            proof_json: String::new(),
        });
    }

    let has_chain_claim = ci.chain_timestamp > 0
        || !txid.is_empty()
        || !merkle_root.is_empty()
        || vd.flush_timestamp > 0;

    if !has_chain_claim {
        let state = if vd.result == RESULT_OK || vd.result == RESULT_EXISTS {
            DcrtimeAnchorState::PendingServerFlush
        } else {
            DcrtimeAnchorState::NotFound
        };
        return Ok(DcrtimeDigestReport {
            digest,
            state,
            server_timestamp: vd.server_timestamp,
            flush_timestamp: vd.flush_timestamp,
            chain_timestamp: 0,
            transaction: String::new(),
            merkle_root: String::new(),
            merkle_verified: false,
            anchor_verified: false,
            num_leaves: 0,
            proof_json: String::new(),
        });
    }

    if ci.chain_timestamp > 0 && txid.is_empty() {
        return Ok(DcrtimeDigestReport {
            digest,
            state: DcrtimeAnchorState::InvalidProof {
                reason: "missing anchor transaction hash for confirmed timestamp".to_string(),
            },
            server_timestamp: vd.server_timestamp,
            flush_timestamp: vd.flush_timestamp,
            chain_timestamp: ci.chain_timestamp,
            transaction: String::new(),
            merkle_root,
            merkle_verified: false,
            anchor_verified: false,
            num_leaves,
            proof_json: String::new(),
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
            anchor_verified: false,
            num_leaves,
            proof_json: String::new(),
        });
    }

    let state = if ci.chain_timestamp > 0 && !txid.is_empty() {
        DcrtimeAnchorState::Anchored
    } else if !txid.is_empty() {
        let confirmations = ci
            .confirmations
            .and_then(|c| u32::try_from(c).ok())
            .unwrap_or(0);
        let min_confirmations = u32::try_from(ci.min_confirmations).unwrap_or(6).max(1);
        DcrtimeAnchorState::Confirming {
            confirmations,
            min_confirmations,
        }
    } else {
        DcrtimeAnchorState::PendingServerFlush
    };

    let canonical_vd = DcrtimeVerifyDigest {
        digest: digest.clone(),
        server_timestamp: vd.server_timestamp,
        flush_timestamp: vd.flush_timestamp,
        result: vd.result,
        chain_information: DcrtimeChainInfo {
            chain_timestamp: ci.chain_timestamp,
            confirmations: ci.confirmations,
            min_confirmations: ci.min_confirmations,
            transaction: txid.clone(),
            merkle_root: merkle_root.clone(),
            merkle_path: ci.merkle_path.clone(),
        },
    };
    let proof_json = serde_json::to_string(&VerifyBatchProofExport {
        id: DCRTIME_CLIENT_ID,
        digests: [&canonical_vd],
        timestamps: [],
    })
    .unwrap_or_default();

    Ok(DcrtimeDigestReport {
        digest,
        state,
        server_timestamp: vd.server_timestamp,
        flush_timestamp: vd.flush_timestamp,
        chain_timestamp: ci.chain_timestamp,
        transaction: txid,
        merkle_root,
        merkle_verified: true,
        anchor_verified: false,
        num_leaves,
        proof_json,
    })
}

fn value_is_verify_digest_obj(val: &serde_json::Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    let has_valid_digest = obj
        .get("digest")
        .and_then(serde_json::Value::as_str)
        .and_then(normalize_sha256_hex)
        .is_some();
    has_valid_digest
        && obj
            .get("chaininformation")
            .is_some_and(serde_json::Value::is_object)
}

/// Parses and cryptographically verifies an exported `.dcrtime.json` proof (either a single
/// `VerifyDigest` object or a `VerifyBatchReply` containing `digests: [...]`).
///
/// For batch proofs, every entry in `digests` is verified; if any entry fails local
/// cryptographic verification, that `InvalidProof` report is returned.
///
/// # Errors
/// Returns an error if the JSON exceeds [`MAX_PROOF_JSON_BYTES`] or does not parse as a
/// `dcrtime` proof document.
pub fn parse_and_verify_proof_json(raw_json: &str) -> Result<DcrtimeDigestReport, String> {
    if raw_json.len() > MAX_PROOF_JSON_BYTES {
        return Err(format!(
            "dcrtime proof JSON exceeds {} MiB safety limit",
            MAX_PROOF_JSON_BYTES / (1024 * 1024)
        ));
    }
    let trimmed = raw_json.trim();
    let val: serde_json::Value = serde_json::from_str(trimmed).map_err(|_| {
        "Invalid .dcrtime.json proof — expected a VerifyDigest or VerifyBatchReply object"
            .to_string()
    })?;

    if value_is_verify_digest_obj(&val)
        && let Ok(single) = serde_json::from_value::<DcrtimeVerifyDigest>(val.clone())
    {
        return evaluate_verify_digest(&single);
    }

    if let Some(arr) = val.get("digests").and_then(serde_json::Value::as_array)
        && !arr.is_empty()
        && arr.iter().all(value_is_verify_digest_obj)
        && let Ok(batch) = serde_json::from_value::<VerifyBatchReply>(val)
    {
        let mut first_report: Option<DcrtimeDigestReport> = None;
        for item in &batch.digests {
            let report = evaluate_verify_digest(item)?;
            if matches!(report.state, DcrtimeAnchorState::InvalidProof { .. }) {
                return Ok(report);
            }
            if first_report.is_none() {
                first_report = Some(report);
            }
        }
        if let Some(report) = first_report {
            return Ok(report);
        }
    }

    Err(
        "Invalid .dcrtime.json proof — expected a VerifyDigest or VerifyBatchReply object"
            .to_string(),
    )
}

/// Builds a `dcrtime` v2 `/v2/timestamp/batch` or `/v2/verify/batch` JSON request body.
///
/// # Errors
/// Returns an error if any digest is not valid 64-char hex.
pub fn build_batch_request(digests: &[String]) -> Result<String, String> {
    #[derive(Serialize)]
    struct BatchReq<'a> {
        id: &'static str,
        digests: &'a [String],
    }

    let mut normalized = Vec::with_capacity(digests.len());
    for d in digests {
        normalized.push(
            normalize_sha256_hex(d)
                .ok_or_else(|| "invalid SHA-256 digest in batch request".to_string())?,
        );
    }
    serde_json::to_string(&BatchReq {
        id: DCRTIME_CLIENT_ID,
        digests: &normalized,
    })
    .map_err(|e| format!("failed encoding dcrtime request: {e}"))
}
