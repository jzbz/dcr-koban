// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust `dcrtime` v2 API client, streaming SHA-256 file hasher, and local
//! cryptographic Merkle inclusion proof verifier.
//!
//! Matches upstream `github.com/decred/dcrtime` (`/v2/timestamp/batch`,
//! `/v2/verify/batch`, and `merkle.VerifyAuthPath`) while adding strict bounds
//! checks and explicit leaf-membership verification so untrusted server
//! responses or tampered `.dcrtime.json` proofs can never forge inclusion.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use base64::Engine as _;
use purse_wsrpc::DialFn;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::http::{HttpKeepAliveClient, parse_url};

/// Default public `dcrtime` v2 server URL for Decred Mainnet.
pub const DCRTIME_MAINNET_URL: &str = "https://time.decred.org:49152";

/// Default public `dcrtime` v2 server host:port label for Decred Mainnet.
pub const DCRTIME_MAINNET_HOST: &str = "time.decred.org:49152";

/// Default public `dcrtime` v2 server URL for Decred Testnet3.
pub const DCRTIME_TESTNET_URL: &str = "https://time-testnet.decred.org:59152";

/// Default public `dcrtime` v2 server host:port label for Decred Testnet3.
pub const DCRTIME_TESTNET_HOST: &str = "time-testnet.decred.org:59152";

/// Client identifier echoed in `dcrtime` v2 request payloads.
pub const DCRTIME_CLIENT_ID: &str = "dcr-koban";

/// `dcrtime` v2 result code: invalid operation on backend.
pub const RESULT_INVALID: i32 = 0;
/// `dcrtime` v2 result code: operation succeeded.
pub const RESULT_OK: i32 = 1;
/// `dcrtime` v2 result code: digest already exists on server.
pub const RESULT_EXISTS: i32 = 2;
/// `dcrtime` v2 result code: digest does not exist on server.
pub const RESULT_DOESNT_EXIST: i32 = 3;
/// `dcrtime` v2 result code: querying is disabled.
pub const RESULT_DISABLED: i32 = 4;

/// Maximum leaf count accepted when verifying an untrusted Merkle branch.
const MAX_MERKLE_LEAVES: u32 = 1_048_576;

/// Maximum offline `.dcrtime.json` or inline JSON proof size accepted (4 MiB).
const MAX_PROOF_JSON_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of digests permitted in a single `dcrtime` batch request.
const MAX_DCRTIME_BATCH_SIZE: usize = 64;

/// Returns the default `dcrtime` HTTPS base URL for the active Decred network.
#[must_use]
pub const fn default_server_url(is_testnet: bool) -> &'static str {
    if is_testnet {
        DCRTIME_TESTNET_URL
    } else {
        DCRTIME_MAINNET_URL
    }
}

/// Returns the default `dcrtime` host:port display label for the active Decred network.
#[must_use]
pub const fn default_server_host(is_testnet: bool) -> &'static str {
    if is_testnet {
        DCRTIME_TESTNET_HOST
    } else {
        DCRTIME_MAINNET_HOST
    }
}

/// Normalized target resolved from either a local file path or a raw 64-char SHA-256 hex digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashedTarget {
    /// Lowercase 64-character SHA-256 hex digest.
    pub digest: String,
    /// Human-friendly file basename or shortened SHA-256 label.
    pub label: String,
    /// File size in bytes when hashed from a local file, or `None` for pre-hashed digests.
    pub file_size: Option<u64>,
}

/// Wire representation of `v2.MerkleBranch` returned inside `chaininformation.merklepath`.
///
/// Go's `dcrtime/api/v2` marshals `Hashes` and `Flags` as JSON `null` before a
/// digest is flushed/anchored, so both fields use `Option` to accept `null` or missing keys.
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

/// Wire representation of `v2.ChainInformation` returned by `/v2/verify/batch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DcrtimeChainInfo {
    /// Block timestamp (UNIX seconds) once the anchor transaction reaches required confirmations.
    #[serde(rename = "chaintimestamp", default)]
    pub chain_timestamp: i64,
    /// Current confirmations of a broadcast anchor transaction prior to finalization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmations: Option<i32>,
    /// Minimum confirmations required by `dcrtimed` before populating `chaintimestamp`.
    #[serde(rename = "minconfirmations", default)]
    pub min_confirmations: i32,
    /// Decred blockchain anchor transaction hash (64-char hex), empty while queued.
    #[serde(default)]
    pub transaction: String,
    /// 64-char hex SHA-256 Merkle root committed in the anchor transaction's `OP_RETURN`.
    #[serde(rename = "merkleroot", default)]
    pub merkle_root: String,
    /// Partial Merkle tree authentication path proving leaf inclusion in `merkle_root`.
    #[serde(rename = "merklepath", default)]
    pub merkle_path: DcrtimeMerkleBranch,
}

/// Wire representation of `v2.VerifyDigest` returned by `/v2/verify/batch` and exported proofs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DcrtimeVerifyDigest {
    /// Lowercase 64-char SHA-256 digest being verified.
    #[serde(default)]
    pub digest: String,
    /// Hourly server collection bucket timestamp (UNIX seconds).
    #[serde(rename = "servertimestamp", default)]
    pub server_timestamp: i64,
    /// Timestamp when the server flushed the hourly batch to chain (UNIX seconds).
    #[serde(rename = "flushtimestamp", default)]
    pub flush_timestamp: i64,
    /// `dcrtime` v2 result code (`1 = OK`, `2 = Exists`, `3 = Doesn't exist`, `4 = Disabled`).
    #[serde(default)]
    pub result: i32,
    /// On-chain anchor metadata and Merkle authentication branch.
    #[serde(rename = "chaininformation", default)]
    pub chain_information: DcrtimeChainInfo,
}

/// High-level verification state derived after inspecting `dcrtime` metadata and
/// cryptographically validating the Merkle inclusion path locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DcrtimeAnchorState {
    /// Confirmed on the Decred blockchain with a locally verified Merkle inclusion proof.
    Anchored,
    /// Broadcast on the Decred blockchain (valid Merkle proof) and awaiting confirmations.
    Confirming {
        /// Current anchor transaction confirmations.
        confirmations: u32,
        /// Target confirmations before `dcrtimed` finalizes `chaintimestamp`.
        min_confirmations: u32,
    },
    /// Accepted by the `dcrtime` server and queued for the next hourly anchor transaction.
    PendingServerFlush,
    /// Digest has not been submitted to this `dcrtime` server.
    NotFound,
    /// Server response or exported proof JSON failed cryptographic Merkle verification.
    InvalidProof(String),
}

/// Evaluated verification report for a single SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DcrtimeDigestReport {
    /// Lowercase 64-char SHA-256 digest.
    pub digest: String,
    /// Classified anchor and cryptographic verification verdict.
    pub state: DcrtimeAnchorState,
    /// Hourly collection bucket timestamp reported by `dcrtime` (UNIX seconds, `0` if absent).
    pub server_timestamp: i64,
    /// Batch flush timestamp reported by `dcrtime` (UNIX seconds, `0` if absent).
    pub flush_timestamp: i64,
    /// Anchored Decred block timestamp (UNIX seconds, `0` until confirmed).
    pub chain_timestamp: i64,
    /// Decred anchor transaction hash (`""` while pending server flush).
    pub transaction: String,
    /// 64-char hex Merkle root (`""` while pending server flush).
    pub merkle_root: String,
    /// `true` strictly when [`verify_merkle_branch`] cryptographically proved inclusion.
    pub merkle_verified: bool,
    /// `true` only when the on-chain anchor metadata was returned directly by a live
    /// `dcrtime` verification query rather than an unverified offline JSON document.
    pub anchor_verified: bool,
    /// Number of leaves in the anchored hourly Merkle tree (`0` if unanchored).
    pub num_leaves: u32,
    /// Pretty-printed canonical `VerifyDigest` JSON proof.
    pub proof_json: String,
}

#[derive(Debug, Serialize)]
struct TimestampBatchRequest<'a> {
    id: &'a str,
    digests: &'a [String],
}

#[derive(Debug, Deserialize)]
struct TimestampBatchReply {
    #[serde(rename = "servertimestamp", default)]
    server_timestamp: i64,
    #[serde(default)]
    digests: Vec<String>,
    #[serde(default)]
    results: Vec<i32>,
}

#[derive(Debug, Serialize)]
struct VerifyBatchRequest<'a> {
    id: &'a str,
    digests: &'a [String],
    timestamps: &'a [i64],
}

#[derive(Debug, Deserialize)]
struct VerifyBatchReply {
    #[serde(default)]
    digests: Vec<DcrtimeVerifyDigest>,
}

#[derive(Debug, Serialize)]
struct VerifyBatchProofExport<'a> {
    id: &'a str,
    digests: [&'a DcrtimeVerifyDigest; 1],
    timestamps: [&'a (); 0],
}

/// Returns `true` when `raw` is a 64-character all-zero hexadecimal sentinel
/// (`"0000...0000"`), which Go's `dcrtimed` (`chainhash.Hash{}.String()` and
/// `hex.EncodeToString([32]byte{}[:])`) emits for unanchored/unflushed digests.
#[must_use]
pub fn is_zero_sha256_hex(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b == b'0')
}

/// Validates and lowercases a 64-character hexadecimal SHA-256 digest string.
#[must_use]
pub fn normalize_sha256_hex(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

/// Decodes a 64-character hexadecimal SHA-256 digest into 32 raw bytes.
///
/// # Errors
/// Returns an error if `raw` is not valid 64-character hex.
pub fn decode_sha256_hex(raw: &str) -> Result<[u8; 32], String> {
    let norm = normalize_sha256_hex(raw)
        .ok_or_else(|| "expected a 64-character hexadecimal SHA-256 digest".to_string())?;
    let bytes = norm.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte: 0x{b:02x}")),
    }
}

/// Encodes arbitrary bytes as lowercase hexadecimal using a fixed nibble table.
#[must_use]
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Formats a long hex digest or TxID as `abcd1234…ef567890` for compact table rows.
#[must_use]
pub fn short_hex_id(hex_str: &str) -> String {
    let trimmed = hex_str.trim();
    let char_count = trimmed.chars().count();
    if char_count <= 18 {
        return trimmed.to_string();
    }
    let prefix: String = trimmed.chars().take(8).collect();
    let suffix: String = trimmed.chars().skip(char_count - 8).collect();
    format!("{prefix}…{suffix}")
}

/// Computes the SHA-256 digest of a local file by streaming it in 64 KiB chunks.
///
/// Rejects symlinks, directories, FIFOs, and device nodes via both pre-open
/// `symlink_metadata` and post-open descriptor `metadata` checks.
///
/// # Errors
/// Returns an error if the path is not a readable regular file.
pub fn sha256_file(path: &Path) -> Result<(String, u64), String> {
    let lmeta = std::fs::symlink_metadata(path)
        .map_err(|err| format!("Failed to inspect file {}: {err}", path.display()))?;
    if lmeta.file_type().is_symlink() {
        return Err(format!(
            "Refusing to hash symbolic link directly: {}",
            path.display()
        ));
    }
    if lmeta.is_dir() {
        return Err(
            "Selected path is a directory — choose a file or enter a 64-character SHA-256 digest"
                .to_string(),
        );
    }
    if !lmeta.is_file() {
        return Err(format!("Path is not a regular file: {}", path.display()));
    }
    let mut file =
        File::open(path).map_err(|err| format!("Failed to open file {}: {err}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|err| format!("Failed to inspect open file {}: {err}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("Path is not a regular file: {}", path.display()));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| format!("Failed to read file {}: {err}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    let digest = encode_hex_lower(&hasher.finalize());
    Ok((digest, total))
}

/// Normalizes a pasted file path or `file://` URI, percent-decoding UTF-8 escape
/// sequences and normalizing Windows `/C:/...` URI prefixes.
#[must_use]
pub fn unescape_file_uri(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    let Some(stripped) = trimmed
        .strip_prefix("file://localhost")
        .or_else(|| trimmed.strip_prefix("file://"))
    else {
        return trimmed.to_string();
    };
    let bytes = stripped.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Ok(hi), Ok(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            decoded.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    let out = String::from_utf8(decoded).unwrap_or_else(|_| stripped.to_string());
    let out_bytes = out.as_bytes();
    if out_bytes.len() >= 3
        && out_bytes[0] == b'/'
        && out_bytes[1].is_ascii_alphabetic()
        && out_bytes[2] == b':'
    {
        return out[1..].to_string();
    }
    out
}

/// Resolves user input as either an existing local file (hashed locally with
/// streaming SHA-256) or a pre-computed 64-character SHA-256 hex digest.
///
/// # Errors
/// Returns a user-facing error if the input is empty, points to a directory, or
/// is neither an existing file nor a valid 64-character SHA-256 hex string.
pub fn resolve_target_digest(input: &str) -> Result<HashedTarget, String> {
    let candidate = unescape_file_uri(input);
    if candidate.is_empty() {
        return Err("Choose a file or enter a 64-character SHA-256 hex digest".to_string());
    }

    let path = Path::new(&candidate);
    if path.exists() {
        if path.is_dir() {
            return Err(
                "Selected path is a directory — choose a file or enter a 64-character SHA-256 digest"
                    .to_string(),
            );
        }
        let (digest, size) = sha256_file(path)?;
        let label = path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("SHA-256 · {}", short_hex_id(&digest)));
        return Ok(HashedTarget {
            digest,
            label,
            file_size: Some(size),
        });
    }

    if let Some(digest) = normalize_sha256_hex(&candidate) {
        let label = format!("SHA-256 · {}", short_hex_id(&digest));
        return Ok(HashedTarget {
            digest,
            label,
            file_size: None,
        });
    }

    Err("Enter an existing file path or a valid 64-character SHA-256 hex digest".to_string())
}

/// Builds a valid single-leaf [`DcrtimeMerkleBranch`] for a single digest (used in
/// tests and deterministic demo proofs).
#[must_use]
pub fn build_single_leaf_branch(digest: [u8; 32]) -> DcrtimeMerkleBranch {
    DcrtimeMerkleBranch {
        num_leaves: 1,
        hashes: Some(vec![digest]),
        flags: Some("AQ==".to_string()),
    }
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
    flag_bytes: &'a [u8],
    total_bits: usize,
    in_hashes: &'a [[u8; 32]],
    bits_used: usize,
    hash_used: usize,
    matched_leaves: Vec<[u8; 32]>,
}

impl BranchVerifier<'_> {
    fn next_flag_bit(&mut self) -> Result<u8, String> {
        if self.bits_used >= self.total_bits {
            return Err("merkle branch truncated: ran out of flag bits".to_string());
        }
        let bit = (self.flag_bytes[self.bits_used >> 3] >> (self.bits_used & 7)) & 0x01;
        self.bits_used += 1;
        Ok(bit)
    }

    fn extract(&mut self, height: u32, pos: u32) -> Result<[u8; 32], String> {
        let parent_of_match = self.next_flag_bit()?;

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
/// Mirrors `decred/dcrtime/merkle.VerifyAuthPath` while also enforcing bounds safety,
/// strict trailing-bit checks, and explicit proof that `expected_digest` is among the
/// matched leaves of the branch.
///
/// # Errors
/// Returns a descriptive verification error if the branch is empty, malformed, fails
/// to bind `expected_digest`, or computes a root different from `expected_root_hex`.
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

    let height = tree_height(branch.num_leaves);
    let max_nodes: usize = (0..=height)
        .map(|h| calc_tree_width(branch.num_leaves, h) as usize)
        .sum();
    if hashes.len() > max_nodes {
        return Err("merkle branch hash count exceeds tree node bound".to_string());
    }
    let max_flag_bytes = max_nodes.div_ceil(8);
    let max_b64_len = max_flag_bytes.div_ceil(3).saturating_mul(4);
    if flags_b64.len() > max_b64_len {
        return Err("merkle branch flag bitmap exceeds tree node bound".to_string());
    }

    let flag_bytes = base64::engine::general_purpose::STANDARD
        .decode(flags_b64)
        .map_err(|err| format!("invalid base64 merkle flags: {err}"))?;
    if flag_bytes.is_empty() {
        return Err("empty merkle flag bitmap".to_string());
    }
    if flag_bytes.len() > max_flag_bytes {
        return Err("merkle branch flag bitmap exceeds tree node bound".to_string());
    }

    let total_bits = flag_bytes.len().saturating_mul(8);
    let mut verifier = BranchVerifier {
        num_leaves: branch.num_leaves,
        flag_bytes: &flag_bytes,
        total_bits,
        in_hashes: hashes,
        bits_used: 0,
        hash_used: 0,
        matched_leaves: Vec::new(),
    };

    let computed_root = verifier.extract(height, 0)?;

    let expected_flag_bytes = verifier.bits_used.div_ceil(8);
    if flag_bytes.len() != expected_flag_bytes {
        return Err("did not consume all merkle flag bytes".to_string());
    }
    let used_in_last = verifier.bits_used & 7;
    if used_in_last != 0 {
        let last_byte = flag_bytes[expected_flag_bytes - 1];
        if (last_byte >> used_in_last) != 0 {
            return Err("unconsumed non-zero trailing merkle flag bits".to_string());
        }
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

/// Evaluates a `dcrtime` `VerifyDigest` payload and runs local cryptographic Merkle
/// inclusion verification whenever chain anchor data is present.
///
/// # Errors
/// Returns an error only if the payload's own `digest` field is not valid 64-char hex.
pub fn evaluate_verify_digest(vd: &DcrtimeVerifyDigest) -> Result<DcrtimeDigestReport, String> {
    evaluate_verify_digest_with_trust(vd, false)
}

fn evaluate_verify_digest_with_trust(
    vd: &DcrtimeVerifyDigest,
    anchor_verified: bool,
) -> Result<DcrtimeDigestReport, String> {
    let digest = normalize_sha256_hex(&vd.digest)
        .ok_or_else(|| "dcrtime reply contained an invalid SHA-256 digest".to_string())?;
    let digest_bytes = decode_sha256_hex(&digest)?;
    let ci = &vd.chain_information;
    let raw_txid = ci.transaction.trim();
    let txid = if raw_txid.is_empty() || is_zero_sha256_hex(raw_txid) {
        String::new()
    } else if let Some(valid_txid) = normalize_sha256_hex(raw_txid) {
        valid_txid
    } else {
        return Ok(DcrtimeDigestReport {
            digest,
            state: DcrtimeAnchorState::InvalidProof(
                "invalid anchor transaction hash in chain information".to_string(),
            ),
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

    let raw_merkle_root = ci.merkle_root.trim();
    let merkle_root = if raw_merkle_root.is_empty()
        || (txid.is_empty()
            && ci.chain_timestamp <= 0
            && vd.flush_timestamp <= 0
            && is_zero_sha256_hex(raw_merkle_root))
    {
        String::new()
    } else {
        raw_merkle_root.to_ascii_lowercase()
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
            state: DcrtimeAnchorState::InvalidProof(
                "dcrtime server rejected query (RESULT_DISABLED)".to_string(),
            ),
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

    if vd.result != RESULT_OK && vd.result != RESULT_EXISTS {
        return Ok(DcrtimeDigestReport {
            digest,
            state: DcrtimeAnchorState::InvalidProof(format!(
                "dcrtime server returned invalid or unknown result code ({})",
                vd.result
            )),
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
        return Ok(DcrtimeDigestReport {
            digest,
            state: DcrtimeAnchorState::PendingServerFlush,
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
            state: DcrtimeAnchorState::InvalidProof(
                "missing anchor transaction hash for confirmed timestamp".to_string(),
            ),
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

    match verify_merkle_branch(&digest_bytes, &merkle_root, &ci.merkle_path) {
        Ok(_) => {
            let state = if ci.chain_timestamp > 0 && !txid.is_empty() {
                DcrtimeAnchorState::Anchored
            } else if !txid.is_empty() {
                let confs = ci
                    .confirmations
                    .and_then(|c| u32::try_from(c).ok())
                    .unwrap_or(0);
                let min_confs = u32::try_from(ci.min_confirmations).unwrap_or(6).max(1);
                DcrtimeAnchorState::Confirming {
                    confirmations: confs,
                    min_confirmations: min_confs,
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
            let proof_json = serde_json::to_string_pretty(&VerifyBatchProofExport {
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
                anchor_verified,
                num_leaves,
                proof_json,
            })
        }
        Err(reason) => Ok(DcrtimeDigestReport {
            digest,
            state: DcrtimeAnchorState::InvalidProof(reason),
            server_timestamp: vd.server_timestamp,
            flush_timestamp: vd.flush_timestamp,
            chain_timestamp: ci.chain_timestamp,
            transaction: txid,
            merkle_root,
            merkle_verified: false,
            anchor_verified: false,
            num_leaves,
            proof_json: String::new(),
        }),
    }
}

/// Strict single-digest proof schema requiring `digest` and `chaininformation`
/// to avoid mistaking unrelated user `.json` documents for `dcrtime` proofs.
#[derive(Debug, Deserialize)]
struct StrictVerifyDigest {
    digest: String,
    #[serde(rename = "servertimestamp", default)]
    server_timestamp: i64,
    #[serde(rename = "flushtimestamp", default)]
    flush_timestamp: i64,
    #[serde(default)]
    result: i32,
    #[serde(rename = "chaininformation")]
    chain_information: DcrtimeChainInfo,
}

impl From<StrictVerifyDigest> for DcrtimeVerifyDigest {
    fn from(s: StrictVerifyDigest) -> Self {
        Self {
            digest: s.digest,
            server_timestamp: s.server_timestamp,
            flush_timestamp: s.flush_timestamp,
            result: s.result,
            chain_information: s.chain_information,
        }
    }
}

#[derive(Debug, Deserialize)]
struct StrictVerifyBatch {
    digests: Vec<StrictVerifyDigest>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum StrictProofDocument {
    Batch(StrictVerifyBatch),
    Single(StrictVerifyDigest),
}

/// Parses and cryptographically verifies a standalone `dcrtime` JSON proof
/// (either a `VerifyBatchReply` exported by `dcrtime_checker` / `timestamp.decred.org` /
/// Decred Koban, or a single `VerifyDigest` object) completely offline.
///
/// # Errors
/// Returns an error if the JSON exceeds the 4 MiB safety cap or cannot be parsed
/// as a `dcrtime` proof document.
pub fn parse_and_verify_proof_json(raw_json: &str) -> Result<DcrtimeDigestReport, String> {
    let trimmed = raw_json.trim();
    if trimmed.len() > MAX_PROOF_JSON_BYTES {
        return Err("dcrtime proof JSON exceeds the 4 MiB safety limit".to_string());
    }
    let doc: StrictProofDocument = serde_json::from_str(trimmed).map_err(|_| {
        "Invalid dcrtime proof JSON — expected a VerifyDigest or VerifyBatchReply object"
            .to_string()
    })?;

    match doc {
        StrictProofDocument::Single(single) => {
            if normalize_sha256_hex(&single.digest).is_none() {
                return Err(
                    "Invalid dcrtime proof JSON — expected a VerifyDigest or VerifyBatchReply object"
                        .to_string(),
                );
            }
            let vd: DcrtimeVerifyDigest = single.into();
            evaluate_verify_digest(&vd)
        }
        StrictProofDocument::Batch(batch) => {
            if batch.digests.is_empty()
                || batch
                    .digests
                    .iter()
                    .any(|item| normalize_sha256_hex(&item.digest).is_none())
            {
                return Err(
                    "Invalid dcrtime proof JSON — expected a VerifyDigest or VerifyBatchReply object"
                        .to_string(),
                );
            }
            let mut first_report: Option<DcrtimeDigestReport> = None;
            for item in batch.digests {
                let vd: DcrtimeVerifyDigest = item.into();
                let report = evaluate_verify_digest(&vd)?;
                if matches!(report.state, DcrtimeAnchorState::InvalidProof(_)) {
                    return Ok(report);
                }
                if first_report.is_none() {
                    first_report = Some(report);
                }
            }
            first_report.ok_or_else(|| {
                "Invalid dcrtime proof JSON — expected a VerifyDigest or VerifyBatchReply object"
                    .to_string()
            })
        }
    }
}

/// Checks whether user verification input is either an inline JSON proof (`{...}`)
/// or a path to an exported `.dcrtime.json` / `timestamp.decred.org` `.json` proof
/// file, verifying it locally without network access when matched.
///
/// Regular non-proof `.json` user documents return `None` so callers hash the file
/// itself with SHA-256 and query `dcrtime` normally.
#[must_use]
pub fn try_read_proof_json_input(input: &str) -> Option<Result<DcrtimeDigestReport, String>> {
    let trimmed = input.trim();
    if trimmed.starts_with('{') {
        return Some(parse_and_verify_proof_json(trimmed));
    }

    let candidate = unescape_file_uri(trimmed);
    let lower = candidate.to_ascii_lowercase();
    if !lower.ends_with(".json") {
        return None;
    }
    let is_explicit_dcrtime_ext = lower.ends_with(".dcrtime.json");
    let path = Path::new(&candidate);
    let Ok(lmeta) = std::fs::symlink_metadata(path) else {
        return None;
    };
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return if is_explicit_dcrtime_ext {
            Some(Err(format!(
                "dcrtime proof path is not a regular file: {}",
                path.display()
            )))
        } else {
            None
        };
    }
    let Ok(file) = File::open(path) else {
        return if is_explicit_dcrtime_ext {
            Some(Err(format!(
                "Failed to open dcrtime proof file: {}",
                path.display()
            )))
        } else {
            None
        };
    };
    let Ok(meta) = file.metadata() else {
        return if is_explicit_dcrtime_ext {
            Some(Err(format!(
                "Failed to inspect dcrtime proof file: {}",
                path.display()
            )))
        } else {
            None
        };
    };
    if !meta.is_file() {
        return if is_explicit_dcrtime_ext {
            Some(Err(format!(
                "dcrtime proof path is not a regular file: {}",
                path.display()
            )))
        } else {
            None
        };
    }
    if meta.len() > MAX_PROOF_JSON_BYTES as u64 {
        return if is_explicit_dcrtime_ext {
            Some(Err(
                "dcrtime proof JSON file exceeds the 4 MiB safety limit".to_string(),
            ))
        } else {
            None
        };
    }
    let mut raw = Vec::new();
    if file
        .take((MAX_PROOF_JSON_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .is_err()
    {
        return if is_explicit_dcrtime_ext {
            Some(Err(format!(
                "Failed to read dcrtime proof file: {}",
                path.display()
            )))
        } else {
            None
        };
    }
    if raw.len() > MAX_PROOF_JSON_BYTES {
        return if is_explicit_dcrtime_ext {
            Some(Err(
                "dcrtime proof JSON file exceeds the 4 MiB safety limit".to_string(),
            ))
        } else {
            None
        };
    }
    let Ok(contents) = String::from_utf8(raw) else {
        return if is_explicit_dcrtime_ext {
            Some(Err("dcrtime proof file is not valid UTF-8".to_string()))
        } else {
            None
        };
    };

    match parse_and_verify_proof_json(&contents) {
        Ok(report) => Some(Ok(report)),
        Err(err) if is_explicit_dcrtime_ext => Some(Err(err)),
        Err(_) => None,
    }
}

fn normalize_https_dcrtime_base(server_url: &str) -> Result<String, String> {
    let trimmed = server_url.trim().trim_end_matches('/');
    if trimmed.len() < 8 || !trimmed[..8].eq_ignore_ascii_case("https://") {
        return Err("dcrtime server URL must use https://".to_string());
    }
    let normalized = format!("https://{}", &trimmed[8..]);
    if normalized.contains(['?', '#', '@', '\\']) {
        return Err(format!("invalid dcrtime server URL: {server_url}"));
    }
    let (is_https, _, _, _) = parse_url(&normalized)?;
    if !is_https {
        return Err("dcrtime server URL must use https://".to_string());
    }
    Ok(normalized)
}

/// Reusable HTTP/1.1 Keep-Alive `dcrtime` v2 client so back-to-back submit +
/// verify calls and multi-chunk status refreshes share one TLS/Tor connection.
pub struct DcrtimeClient {
    http: HttpKeepAliveClient,
}

impl Default for DcrtimeClient {
    fn default() -> Self {
        Self::new()
    }
}

impl DcrtimeClient {
    /// Creates an empty Keep-Alive `dcrtime` client.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            http: HttpKeepAliveClient::new(),
        }
    }

    /// Submits up to 64 SHA-256 digests to `POST {server_url}/v2/timestamp/batch`.
    ///
    /// # Errors
    /// Returns an error if the server URL is not `https://`, the batch is empty
    /// or exceeds 64 digests, any digest is invalid, the HTTPS request fails, or
    /// the server echoes unexpected or rejected digests.
    pub fn timestamp_digests(
        &mut self,
        server_url: &str,
        digests: &[String],
        dial: Option<&DialFn>,
    ) -> Result<Vec<(String, i64, bool)>, String> {
        if digests.is_empty() {
            return Err("No digests supplied for dcrtime submission".to_string());
        }
        if digests.len() > MAX_DCRTIME_BATCH_SIZE {
            return Err(format!(
                "dcrtime batch exceeds maximum of {MAX_DCRTIME_BATCH_SIZE} digests"
            ));
        }
        let base = normalize_https_dcrtime_base(server_url)?;
        let mut normalized = Vec::with_capacity(digests.len());
        let mut requested = BTreeSet::new();
        for d in digests {
            let norm = normalize_sha256_hex(d)
                .ok_or_else(|| format!("Invalid SHA-256 digest for timestamping: {d}"))?;
            requested.insert(norm.clone());
            normalized.push(norm);
        }

        let url = format!("{base}/v2/timestamp/batch");
        let req_body = serde_json::to_vec(&TimestampBatchRequest {
            id: DCRTIME_CLIENT_ID,
            digests: &normalized,
        })
        .map_err(|err| format!("Failed to encode dcrtime timestamp request: {err}"))?;

        let raw = self.http.post_json_non_idempotent(&url, &req_body, dial)?;
        let reply: TimestampBatchReply = serde_json::from_slice(&raw)
            .map_err(|err| format!("Failed to decode dcrtime timestamp reply: {err}"))?;

        if reply.digests.len() != reply.results.len() || reply.digests.is_empty() {
            return Err("dcrtime server returned a malformed timestamp batch response".to_string());
        }

        let mut seen = BTreeSet::new();
        let mut out = Vec::with_capacity(reply.digests.len());
        for (digest, result_code) in reply.digests.into_iter().zip(reply.results) {
            let norm = normalize_sha256_hex(&digest)
                .ok_or_else(|| "dcrtime server echoed an invalid digest".to_string())?;
            if !requested.contains(&norm) {
                return Err(format!(
                    "dcrtime server echoed an unrequested digest ({norm})"
                ));
            }
            if !seen.insert(norm.clone()) {
                return Err(format!("dcrtime server echoed duplicate digest ({norm})"));
            }
            match result_code {
                RESULT_OK => out.push((norm, reply.server_timestamp, false)),
                RESULT_EXISTS => out.push((norm, reply.server_timestamp, true)),
                RESULT_DISABLED => {
                    return Err("dcrtime server rejected timestamping (disabled)".to_string());
                }
                other => {
                    return Err(format!(
                        "dcrtime server rejected digest {norm} (code {other})"
                    ));
                }
            }
        }
        if seen.len() != requested.len() {
            return Err("dcrtime server omitted one or more submitted digests".to_string());
        }
        Ok(out)
    }

    /// Queries `POST {server_url}/v2/verify/batch` for up to 64 SHA-256 digests and
    /// runs local cryptographic Merkle inclusion verification on every returned record.
    ///
    /// # Errors
    /// Returns an error if the server URL is not `https://`, the batch is empty
    /// or exceeds 64 digests, any digest is invalid, the HTTPS request / JSON decode
    /// fails, or the server echoes unexpected or duplicate digests.
    pub fn verify_digests(
        &mut self,
        server_url: &str,
        digests: &[String],
        dial: Option<&DialFn>,
    ) -> Result<Vec<DcrtimeDigestReport>, String> {
        if digests.is_empty() {
            return Err("No digests supplied for dcrtime verification".to_string());
        }
        if digests.len() > MAX_DCRTIME_BATCH_SIZE {
            return Err(format!(
                "dcrtime batch exceeds maximum of {MAX_DCRTIME_BATCH_SIZE} digests"
            ));
        }
        let base = normalize_https_dcrtime_base(server_url)?;
        let mut normalized = Vec::with_capacity(digests.len());
        let mut requested = BTreeSet::new();
        for d in digests {
            let norm = normalize_sha256_hex(d)
                .ok_or_else(|| format!("Invalid SHA-256 digest for verification: {d}"))?;
            requested.insert(norm.clone());
            normalized.push(norm);
        }

        let url = format!("{base}/v2/verify/batch");
        let req_body = serde_json::to_vec(&VerifyBatchRequest {
            id: DCRTIME_CLIENT_ID,
            digests: &normalized,
            timestamps: &[],
        })
        .map_err(|err| format!("Failed to encode dcrtime verify request: {err}"))?;

        let raw = self.http.post_json(&url, &req_body, dial)?;
        let reply: VerifyBatchReply = serde_json::from_slice(&raw)
            .map_err(|err| format!("Failed to decode dcrtime verify reply: {err}"))?;

        let mut seen = BTreeSet::new();
        let mut reports = Vec::with_capacity(reply.digests.len());
        for item in &reply.digests {
            let norm = normalize_sha256_hex(&item.digest)
                .ok_or_else(|| "dcrtime reply contained an invalid SHA-256 digest".to_string())?;
            if !requested.contains(&norm) {
                return Err(format!(
                    "dcrtime server returned verification data for an unrequested digest ({norm})"
                ));
            }
            if !seen.insert(norm) {
                return Err("dcrtime server returned duplicate verification records".to_string());
            }
            reports.push(evaluate_verify_digest_with_trust(item, true)?);
        }
        Ok(reports)
    }
}

/// Submits one or more SHA-256 digests to `POST {server_url}/v2/timestamp/batch`.
///
/// Returns `(digest, server_timestamp, already_existed)` for each submitted digest.
///
/// # Errors
/// Returns an error if any digest is invalid, the server URL is not `https://`,
/// the HTTPS request fails, or the server returns a rejected result code.
pub fn timestamp_digests(
    server_url: &str,
    digests: &[String],
    dial: Option<&DialFn>,
) -> Result<Vec<(String, i64, bool)>, String> {
    let mut client = DcrtimeClient::new();
    client.timestamp_digests(server_url, digests, dial)
}

/// Queries `POST {server_url}/v2/verify/batch` for one or more SHA-256 digests and
/// runs local cryptographic Merkle inclusion verification on every returned record.
///
/// # Errors
/// Returns an error if any digest is invalid, the server URL is not `https://`,
/// or the HTTPS request / JSON decode fails.
pub fn verify_digests(
    server_url: &str,
    digests: &[String],
    dial: Option<&DialFn>,
) -> Result<Vec<DcrtimeDigestReport>, String> {
    let mut client = DcrtimeClient::new();
    client.verify_digests(server_url, digests, dial)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Authentic Mainnet `/v2/verify/batch` reply from `time.decred.org:49152` covering:
    /// 1. Single-leaf confirming anchor (`NumLeaves: 1`, `Flags: "AQ=="`, `confirmations: 0`)
    /// 2. 3-leaf anchored left child (`NumLeaves: 3`, `Flags: "Bw=="`)
    /// 3. 3-leaf anchored odd right child (`NumLeaves: 3`, `Flags: "DQ=="`)
    /// 4. 2020 Mainnet genesis zero-digest anchor (`0000...0000`, `NumLeaves: 3`, `Flags: "Bw=="`)
    const LIVE_MAINNET_VERIFY_BATCH_JSON: &str = r#"{
        "id":"koban",
        "digests":[
            {
                "digest":"d7ceb688ac8dcc8e130f038fe6c8968540454b8c933037343fb91a3b39acba46",
                "servertimestamp":1797141600,
                "flushtimestamp":1797145210,
                "result":1,
                "chaininformation":{
                    "chaintimestamp":0,
                    "confirmations":0,
                    "minconfirmations":6,
                    "transaction":"2a8cc24e74e865532be0a2a1e7398b297cfb4ea9c895d8faf0dd5d4c9fdda790",
                    "merkleroot":"d7ceb688ac8dcc8e130f038fe6c8968540454b8c933037343fb91a3b39acba46",
                    "merklepath":{
                        "NumLeaves":1,
                        "Hashes":[[215,206,182,136,172,141,204,142,19,15,3,143,230,200,150,133,64,69,75,140,147,48,55,52,63,185,26,59,57,172,186,70]],
                        "Flags":"AQ=="
                    }
                }
            },
            {
                "digest":"895add4eda41133087d7e302cbd1ccaaa4904e575193f1c0d70e20bb6a5dae0f",
                "servertimestamp":1797138000,
                "flushtimestamp":1797141610,
                "result":1,
                "chaininformation":{
                    "chaintimestamp":1797141783,
                    "transaction":"5e1d062156c7220e0f6021cbcc32cb82b5ef21a7fab58c69015cad9c0960d160",
                    "merkleroot":"9261ddc89de8da1ff920ce3759def02d4f3833729ec069aab1265fc55f5f3a5c",
                    "merklepath":{
                        "NumLeaves":3,
                        "Hashes":[
                            [137,90,221,78,218,65,19,48,135,215,227,2,203,209,204,170,164,144,78,87,81,147,241,192,215,14,32,187,106,93,174,15],
                            [211,69,58,196,73,200,160,198,231,125,249,107,158,143,0,136,160,205,95,171,1,142,234,253,160,221,172,26,211,65,22,155],
                            [151,22,25,120,201,217,205,20,123,145,137,98,11,1,134,121,6,23,130,255,127,22,39,198,154,20,143,136,103,203,221,83]
                        ],
                        "Flags":"Bw=="
                    }
                }
            },
            {
                "digest":"e436221d0d92e6794a3fa7419f014bdfb2c9a0d035bf36437e7592edf87c664d",
                "servertimestamp":1797138000,
                "flushtimestamp":1797141610,
                "result":1,
                "chaininformation":{
                    "chaintimestamp":1797141783,
                    "transaction":"5e1d062156c7220e0f6021cbcc32cb82b5ef21a7fab58c69015cad9c0960d160",
                    "merkleroot":"9261ddc89de8da1ff920ce3759def02d4f3833729ec069aab1265fc55f5f3a5c",
                    "merklepath":{
                        "NumLeaves":3,
                        "Hashes":[
                            [234,133,255,223,76,118,88,166,219,123,212,2,125,42,45,23,177,24,83,135,5,31,238,127,62,29,242,250,252,199,219,10],
                            [228,54,34,29,13,146,230,121,74,63,167,65,159,1,75,223,178,201,160,208,53,191,54,67,126,117,146,237,248,124,102,77]
                        ],
                        "Flags":"DQ=="
                    }
                }
            },
            {
                "digest":"0000000000000000000000000000000000000000000000000000000000000000",
                "servertimestamp":0,
                "flushtimestamp":1582246810,
                "result":1,
                "chaininformation":{
                    "chaintimestamp":1582247835,
                    "transaction":"32cae77b66a9b41a2aed26973be8b0ed1c67b072729ba48284f028226aa08f99",
                    "merkleroot":"813d559b2313a0970027c927144821cc11db68fd6895287b8daa46a0ef179d10",
                    "merklepath":{
                        "NumLeaves":3,
                        "Hashes":[
                            [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
                            [56,225,173,84,160,53,92,142,196,194,116,164,14,58,105,108,236,142,184,34,0,0,0,0,0,0,0,0,0,0,0,0],
                            [216,56,115,55,195,142,86,186,17,98,208,242,88,178,17,158,188,93,103,29,104,3,240,117,2,116,93,211,138,72,84,47]
                        ],
                        "Flags":"Bw=="
                    }
                }
            }
        ],
        "timestamps":[]
    }"#;

    #[test]
    fn verifies_all_four_mainnet_merkle_vectors_and_detects_tampering() {
        let reply: VerifyBatchReply =
            serde_json::from_str(LIVE_MAINNET_VERIFY_BATCH_JSON).expect("parse live batch reply");
        assert_eq!(reply.digests.len(), 4);

        let r0 = evaluate_verify_digest(&reply.digests[0]).expect("eval confirming");
        assert_eq!(
            r0.state,
            DcrtimeAnchorState::Confirming {
                confirmations: 0,
                min_confirmations: 6
            }
        );
        assert!(r0.merkle_verified);
        assert_eq!(r0.num_leaves, 1);

        for (idx, item) in reply.digests.iter().enumerate().skip(1) {
            let report = evaluate_verify_digest(item).expect("eval anchored");
            assert_eq!(
                report.state,
                DcrtimeAnchorState::Anchored,
                "vector {idx} should verify as Anchored"
            );
            assert!(report.merkle_verified);
            assert_eq!(report.num_leaves, 3);
        }

        // Tamper 1: mismatched digest (valid tree, wrong leaf claimed)
        let mut wrong_leaf = reply.digests[1].clone();
        wrong_leaf.digest = "f".repeat(64);
        let r_wrong_leaf = evaluate_verify_digest(&wrong_leaf).expect("eval wrong leaf");
        assert!(matches!(
            r_wrong_leaf.state,
            DcrtimeAnchorState::InvalidProof(_)
        ));
        assert!(!r_wrong_leaf.merkle_verified);

        // Tamper 2: flipped root nibble
        let mut wrong_root = reply.digests[2].clone();
        wrong_root.chain_information.merkle_root = "0".repeat(64);
        let r_wrong_root = evaluate_verify_digest(&wrong_root).expect("eval wrong root");
        assert!(matches!(
            r_wrong_root.state,
            DcrtimeAnchorState::InvalidProof(_)
        ));

        // Tamper 3: non-zero unconsumed trailing flag bit (0x07 | 0x80 = 0x87 -> "hw==")
        let mut bad_flags = reply.digests[1].clone();
        bad_flags.chain_information.merkle_path.flags = Some("hw==".to_string());
        let r_bad_flags = evaluate_verify_digest(&bad_flags).expect("eval bad flags");
        assert!(matches!(
            r_bad_flags.state,
            DcrtimeAnchorState::InvalidProof(_)
        ));

        // Tamper 4: truncated hashes must return Err, never panic
        let mut truncated = reply.digests[1].clone();
        truncated
            .chain_information
            .merkle_path
            .hashes
            .as_mut()
            .unwrap()
            .pop();
        let r_trunc = evaluate_verify_digest(&truncated).expect("eval truncated");
        assert!(matches!(r_trunc.state, DcrtimeAnchorState::InvalidProof(_)));

        // Tamper 5: duplicate sibling hashes rejected
        let mut dup_sib = reply.digests[1].clone();
        let h0 = dup_sib
            .chain_information
            .merkle_path
            .hashes
            .as_ref()
            .unwrap()[0];
        dup_sib
            .chain_information
            .merkle_path
            .hashes
            .as_mut()
            .unwrap()[1] = h0;
        let r_dup = evaluate_verify_digest(&dup_sib).expect("eval duplicate sibling");
        assert!(matches!(r_dup.state, DcrtimeAnchorState::InvalidProof(_)));
    }

    #[test]
    fn deserializes_pending_null_merkle_fields_and_not_found() {
        // Authentic Mainnet /v2/verify/batch payload for a newly submitted (unflushed) digest:
        // Go's dcrtimed serializes zero-value chainhash.Hash and [32]byte MerkleRoot as 64 zeros
        // alongside servertimestamp: 0, flushtimestamp: 0, and NumLeaves: 0.
        let mainnet_pending_json = r#"{
            "digest":"173aac3281c56ca3e9b904e00637efe7fa7c8c422ab3fb9cbf08165641773865",
            "servertimestamp":0,
            "flushtimestamp":0,
            "result":1,
            "chaininformation":{
                "chaintimestamp":0,
                "transaction":"0000000000000000000000000000000000000000000000000000000000000000",
                "merkleroot":"0000000000000000000000000000000000000000000000000000000000000000",
                "merklepath":{"NumLeaves":0,"Hashes":null,"Flags":null}
            }
        }"#;
        let mainnet_pending =
            parse_and_verify_proof_json(mainnet_pending_json).expect("parse mainnet pending json");
        assert_eq!(
            mainnet_pending.state,
            DcrtimeAnchorState::PendingServerFlush
        );
        assert!(!mainnet_pending.merkle_verified);
        assert!(mainnet_pending.transaction.is_empty());
        assert!(mainnet_pending.merkle_root.is_empty());
        assert!(mainnet_pending.proof_json.is_empty());
        assert_eq!(mainnet_pending.num_leaves, 0);

        // Authentic Mainnet /v2/last-digests payload for an unflushed hourly bucket where
        // dcrtimed populates a provisional merklepath alongside 64-zero transaction/merkleroot.
        let mainnet_unflushed_last_digests_json = r#"{
            "digest":"173aac3281c56ca3e9b904e00637efe7fa7c8c422ab3fb9cbf08165641773865",
            "servertimestamp":1797285600,
            "flushtimestamp":0,
            "result":1,
            "chaininformation":{
                "chaintimestamp":0,
                "transaction":"0000000000000000000000000000000000000000000000000000000000000000",
                "merkleroot":"0000000000000000000000000000000000000000000000000000000000000000",
                "merklepath":{
                    "NumLeaves":3,
                    "Hashes":[[32,104,101,181,191,52,206,85,117,127,203,89,10,209,96,191,26,219,131,161,115,163,202,147,60,11,80,30,129,23,199,93]],
                    "Flags":"AA=="
                }
            }
        }"#;
        let unflushed_bucket = parse_and_verify_proof_json(mainnet_unflushed_last_digests_json)
            .expect("parse unflushed last-digests json");
        assert_eq!(
            unflushed_bucket.state,
            DcrtimeAnchorState::PendingServerFlush
        );
        assert!(!unflushed_bucket.merkle_verified);
        assert!(unflushed_bucket.transaction.is_empty());
        assert!(unflushed_bucket.merkle_root.is_empty());

        let pending_json = r#"{
            "digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "servertimestamp":1797145200,
            "flushtimestamp":0,
            "result":1,
            "chaininformation":{
                "chaintimestamp":0,
                "transaction":"",
                "merkleroot":"",
                "merklepath":{"NumLeaves":0,"Hashes":null,"Flags":null}
            }
        }"#;
        let pending = parse_and_verify_proof_json(pending_json).expect("parse pending json");
        assert_eq!(pending.state, DcrtimeAnchorState::PendingServerFlush);
        assert!(!pending.merkle_verified);
        assert_eq!(pending.server_timestamp, 1_797_145_200);

        // Authentic Mainnet /v2/verify/batch payload for a non-existent digest (result: 3 with 64-zero hashes).
        let missing_json = r#"{
            "digest":"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            "servertimestamp":0,
            "flushtimestamp":0,
            "result":3,
            "chaininformation":{
                "chaintimestamp":0,
                "transaction":"0000000000000000000000000000000000000000000000000000000000000000",
                "merkleroot":"0000000000000000000000000000000000000000000000000000000000000000",
                "merklepath":{"NumLeaves":0,"Hashes":null,"Flags":null}
            }
        }"#;
        let missing = parse_and_verify_proof_json(missing_json).expect("parse missing json");
        assert_eq!(missing.state, DcrtimeAnchorState::NotFound);
        assert!(missing.transaction.is_empty());
        assert!(missing.merkle_root.is_empty());

        // Authentic Mainnet 2-leaf anchored proof from time.decred.org:49152 (Flags: "BQ==").
        let mainnet_two_leaf_json = r#"{
            "id":"test",
            "digests":[{
                "digest":"8f58ac902c7df7d89cd1676aea48510534114d36c1d0509b938dc3db14cbd793",
                "servertimestamp":1797256800,
                "flushtimestamp":1797260410,
                "result":1,
                "chaininformation":{
                    "chaintimestamp":1797260441,
                    "transaction":"4a34e0e2e4d0c047169f74138287c20a273306d3f19e0d24a37091d6f07554db",
                    "merkleroot":"0390bdfb6c11dc08b1a63dbd3a347f0ff87804000b1cf15fdf6dc2d2c6c08aa4",
                    "merklepath":{
                        "NumLeaves":2,
                        "Hashes":[
                            [75,109,132,152,171,188,164,12,244,124,183,2,95,57,32,119,201,55,250,164,175,94,19,63,246,21,32,138,204,141,189,10],
                            [143,88,172,144,44,125,247,216,156,209,103,106,234,72,81,5,52,17,77,54,193,208,80,155,147,141,195,219,20,203,215,147]
                        ],
                        "Flags":"BQ=="
                    }
                }
            }],
            "timestamps":[]
        }"#;
        let two_leaf =
            parse_and_verify_proof_json(mainnet_two_leaf_json).expect("verify 2-leaf mainnet");
        assert_eq!(two_leaf.state, DcrtimeAnchorState::Anchored);
        assert!(two_leaf.merkle_verified);
        assert_eq!(two_leaf.num_leaves, 2);
    }

    struct TempTestFile {
        path: std::path::PathBuf,
    }

    impl TempTestFile {
        fn new(prefix: &str, ext: &str, contents: &[u8]) -> Self {
            use std::io::Write as _;
            use std::sync::atomic::{AtomicU64, Ordering};
            static NEXT_ID: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir();
            for _ in 0..32 {
                let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let path = dir.join(format!(
                    "{prefix}-{}-{seq}-{nanos}.{ext}",
                    std::process::id()
                ));
                if let Ok(mut f) = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                {
                    f.write_all(contents).expect("write temp test file");
                    return Self { path };
                }
            }
            panic!("failed to create unique temp test file for {prefix}");
        }
    }

    impl Drop for TempTestFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[test]
    fn streaming_sha256_file_and_target_resolution_work_across_chunks() {
        let payload = vec![0x42u8; 150_000];
        let tmp = TempTestFile::new("koban-dcrtime-hash", "bin", &payload);

        let expected = encode_hex_lower(&Sha256::digest(&payload));
        let (actual, size) = sha256_file(&tmp.path).expect("hash fixture");
        assert_eq!(actual, expected);
        assert_eq!(size, 150_000);

        let via_uri = format!("file://{}", tmp.path.display());
        let target = resolve_target_digest(&via_uri).expect("resolve file:// target");
        assert_eq!(target.digest, expected);
        assert_eq!(target.file_size, Some(150_000));

        let raw_target =
            resolve_target_digest(&expected.to_ascii_uppercase()).expect("resolve raw hex");
        assert_eq!(raw_target.digest, expected);
        assert_eq!(raw_target.file_size, None);

        assert_eq!(
            unescape_file_uri("file:///C:/Users/Alice/My%20Doc.pdf"),
            "C:/Users/Alice/My Doc.pdf"
        );
    }

    #[test]
    fn offline_proof_json_roundtrips_cleanly() {
        let digest_hex = "c".repeat(64);
        let digest_bytes = decode_sha256_hex(&digest_hex).unwrap();
        let proof = DcrtimeVerifyDigest {
            digest: digest_hex.clone(),
            server_timestamp: 1_797_138_000,
            flush_timestamp: 1_797_141_610,
            result: RESULT_OK,
            chain_information: DcrtimeChainInfo {
                chain_timestamp: 1_797_141_783,
                confirmations: None,
                min_confirmations: 0,
                transaction: "1".repeat(64),
                merkle_root: digest_hex.clone(),
                merkle_path: build_single_leaf_branch(digest_bytes),
            },
        };
        let serialized = serde_json::to_string_pretty(&proof).unwrap();
        let report = parse_and_verify_proof_json(&serialized).expect("offline verify");
        assert_eq!(report.state, DcrtimeAnchorState::Anchored);
        assert!(report.merkle_verified);
        assert!(!report.anchor_verified);
        assert_eq!(report.num_leaves, 1);

        // Exported report.proof_json must wrap in canonical v2.VerifyBatchReply
        // ("digests": [...]) for dcrtime_checker / timestamp.decred.org compatibility
        // and verify cleanly both inline and from a .dcrtime.json or .json file path.
        assert!(report.proof_json.contains("\"digests\""));
        let re_verified =
            parse_and_verify_proof_json(&report.proof_json).expect("re-verify exported batch json");
        assert_eq!(re_verified.state, DcrtimeAnchorState::Anchored);
        assert!(re_verified.merkle_verified);
        assert!(!re_verified.anchor_verified);

        let proof_file =
            TempTestFile::new("koban-proof", "dcrtime.json", report.proof_json.as_bytes());
        let file_verdict = try_read_proof_json_input(&proof_file.path.display().to_string())
            .expect("recognize .dcrtime.json proof path")
            .expect("verify .dcrtime.json offline");
        assert_eq!(file_verdict.state, DcrtimeAnchorState::Anchored);
        assert!(!file_verdict.anchor_verified);

        // Regular non-proof .json user files must return None so they hash via SHA-256.
        let doc_file = TempTestFile::new(
            "koban-regular-doc",
            "json",
            br#"{"name":"example","version":"1.0.0"}"#,
        );
        assert!(try_read_proof_json_input(&doc_file.path.display().to_string()).is_none());
    }

    #[test]
    fn rejects_invalid_result_codes_oversized_flags_http_server_and_oversized_batches() {
        let digest_hex = "d".repeat(64);
        let digest_bytes = decode_sha256_hex(&digest_hex).unwrap();
        let invalid_res = DcrtimeVerifyDigest {
            digest: digest_hex.clone(),
            server_timestamp: 1_797_138_000,
            flush_timestamp: 1_797_141_610,
            result: RESULT_INVALID,
            chain_information: DcrtimeChainInfo {
                chain_timestamp: 1_797_141_783,
                confirmations: None,
                min_confirmations: 0,
                transaction: "1".repeat(64),
                merkle_root: digest_hex.clone(),
                merkle_path: build_single_leaf_branch(digest_bytes),
            },
        };
        let report = evaluate_verify_digest(&invalid_res).expect("eval invalid result");
        assert!(matches!(report.state, DcrtimeAnchorState::InvalidProof(_)));
        assert!(!report.merkle_verified);

        let bloated_flags = DcrtimeMerkleBranch {
            num_leaves: 1,
            hashes: Some(vec![digest_bytes]),
            flags: Some("A".repeat(1024)),
        };
        assert!(verify_merkle_branch(&digest_bytes, &digest_hex, &bloated_flags).is_err());

        assert!(
            timestamp_digests(
                "http://time.decred.org:49152",
                std::slice::from_ref(&digest_hex),
                None
            )
            .is_err()
        );
        assert!(
            verify_digests(
                "http://time.decred.org:49152",
                std::slice::from_ref(&digest_hex),
                None
            )
            .is_err()
        );
        let too_many = vec![digest_hex; MAX_DCRTIME_BATCH_SIZE + 1];
        assert!(verify_digests(DCRTIME_MAINNET_URL, &too_many, None).is_err());
    }

    #[test]
    fn short_hex_id_handles_multibyte_utf8_without_panicking() {
        assert_eq!(short_hex_id("短文字列"), "短文字列");
        assert_eq!(
            short_hex_id("日本語テスト文字列データ確認用サンプル12345"),
            "日本語テスト文字…ンプル12345"
        );
        let emoji = "🔐".repeat(25);
        let shortened = short_hex_id(&emoji);
        assert_eq!(shortened.chars().count(), 17);
        assert!(shortened.contains('…'));
    }

    #[test]
    #[ignore = "queries live Mainnet https://time.decred.org:49152 over TLS 1.2 fallback"]
    fn verifies_against_live_mainnet_dcrtime_endpoint() {
        let digests = vec![
            "8f58ac902c7df7d89cd1676aea48510534114d36c1d0509b938dc3db14cbd793".to_string(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
            "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string(),
        ];
        let reports =
            verify_digests(DCRTIME_MAINNET_URL, &digests, None).expect("live Mainnet verify_batch");
        assert_eq!(reports.len(), 3);
        assert_eq!(reports[0].state, DcrtimeAnchorState::Anchored);
        assert!(reports[0].merkle_verified);
        assert_eq!(reports[0].num_leaves, 2);
        assert_eq!(reports[1].state, DcrtimeAnchorState::Anchored);
        assert!(reports[1].merkle_verified);
        assert_eq!(reports[2].state, DcrtimeAnchorState::NotFound);
    }
}
