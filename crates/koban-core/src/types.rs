// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Strongly typed domain models shared across Decred Koban crates.

use std::fmt;

use koban_services::dcrtime::{DcrtimeAnchorState, DcrtimeDigestReport, short_hex_id};
use serde::{Deserialize, Serialize};

/// Number of atoms in one Decred (`1 DCR = 100_000_000 atoms`).
pub const ATOMS_PER_DCR: i64 = 100_000_000;

/// Maximum Decred consensus supply in atoms (`21,000,000 DCR`).
pub const MAX_DCR_ATOMS: i64 = 21_000_000 * ATOMS_PER_DCR;

/// Exact fixed-point Decred quantity represented in atoms (`10^-8 DCR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Atoms(pub i64);

impl Atoms {
    /// Zero atoms.
    pub const ZERO: Self = Self(0);

    /// Constructs an [`Atoms`] value from whole DCR and fractional hundredths
    /// (useful for deterministic fixtures and tests).
    #[must_use]
    pub const fn from_dcr_cents(whole_dcr: i64, cents: i64) -> Self {
        Self(whole_dcr * ATOMS_PER_DCR + cents * (ATOMS_PER_DCR / 100))
    }

    /// Parses a decimal DCR string (e.g. `"25"`, `"25.5"`, `"0.00012"`) into
    /// exact [`Atoms`] without floating-point rounding.
    ///
    /// # Errors
    /// Returns an error message if the string is empty, negative, malformed,
    /// has more than 8 decimal places, or overflows `i64`.
    pub fn parse_dcr(input: &str) -> Result<Self, &'static str> {
        let raw = input.trim();
        if raw.is_empty() {
            return Err("amount is empty");
        }
        if raw.starts_with('-') {
            return Err("amount must be non-negative");
        }
        let unsigned = raw.strip_prefix('+').unwrap_or(raw);
        let (raw_whole, frac_str) = match unsigned.split_once('.') {
            Some((w, f)) => (w, f),
            None => (unsigned, ""),
        };
        if frac_str.contains(',') {
            return Err("invalid numeric amount");
        }
        let whole_cow: std::borrow::Cow<'_, str> = if raw_whole.contains(',') {
            let mut groups = raw_whole.split(',');
            let Some(first) = groups.next() else {
                return Err("invalid numeric amount");
            };
            if first.is_empty() || first.len() > 3 || !first.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid numeric amount");
            }
            for g in groups {
                if g.len() != 3 || !g.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("invalid numeric amount");
                }
            }
            std::borrow::Cow::Owned(raw_whole.replace(',', ""))
        } else {
            std::borrow::Cow::Borrowed(raw_whole)
        };
        let whole_str = whole_cow.as_ref();
        if frac_str.len() > 8 {
            return Err("amount has more than 8 decimal places");
        }
        if (whole_str.is_empty() && frac_str.is_empty())
            || !whole_str.bytes().all(|b| b.is_ascii_digit())
            || !frac_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err("invalid numeric amount");
        }
        let whole: i64 = if whole_str.is_empty() {
            0
        } else {
            whole_str.parse().map_err(|_| "amount overflows range")?
        };
        let mut frac_padded = String::with_capacity(8);
        frac_padded.push_str(frac_str);
        while frac_padded.len() < 8 {
            frac_padded.push('0');
        }
        let frac: i64 = frac_padded.parse().map_err(|_| "invalid fractional part")?;
        let total = whole
            .checked_mul(ATOMS_PER_DCR)
            .and_then(|w| w.checked_add(frac))
            .ok_or("amount overflows range")?;
        Ok(Self(total))
    }

    /// Formats the quantity with thousands separators and two decimal places
    /// (e.g. `"4,285.40"`), matching hero balance and summary cards.
    #[must_use]
    pub fn format_short(self) -> String {
        let neg = self.0 < 0;
        let abs = self.0.unsigned_abs();
        let whole = abs / (ATOMS_PER_DCR as u64);
        let rem = (abs % (ATOMS_PER_DCR as u64)) / 1_000_000;
        let whole_sep = format_with_commas(whole);
        if neg {
            format!("-{whole_sep}.{rem:02}")
        } else {
            format!("{whole_sep}.{rem:02}")
        }
    }

    /// Formats the quantity with up to 4 decimal places for ledger precision.
    #[must_use]
    pub fn format_ledger(self) -> String {
        let neg = self.0 < 0;
        let abs = self.0.unsigned_abs();
        let whole = abs / (ATOMS_PER_DCR as u64);
        let rem = (abs % (ATOMS_PER_DCR as u64)) / 10_000;
        let whole_sep = format_with_commas(whole);
        if neg {
            format!("-{whole_sep}.{rem:04}")
        } else {
            format!("{whole_sep}.{rem:04}")
        }
    }

    /// Formats the exact 8-decimal DCR quantity without thousands separators
    /// (lossless round-trip with [`Atoms::parse_dcr`]).
    #[must_use]
    pub fn format_exact(self) -> String {
        let neg = self.0 < 0;
        let abs = self.0.unsigned_abs();
        let whole = abs / (ATOMS_PER_DCR as u64);
        let frac = abs % (ATOMS_PER_DCR as u64);
        if neg {
            format!("-{whole}.{frac:08}")
        } else {
            format!("{whole}.{frac:08}")
        }
    }

    /// Formats the exact DCR quantity for numeric input boxes without thousands
    /// separators, trimming trailing fractional zeros while keeping at least 2
    /// decimal places (lossless round-trip with [`Atoms::parse_dcr`]).
    #[must_use]
    pub fn format_input(self) -> String {
        let neg = self.0 < 0;
        let abs = self.0.unsigned_abs();
        let whole = abs / (ATOMS_PER_DCR as u64);
        let frac = abs % (ATOMS_PER_DCR as u64);
        let full_frac = format!("{frac:08}");
        let trimmed = full_frac.trim_end_matches('0');
        let frac_str = if trimmed.len() <= 2 {
            &full_frac[..2]
        } else {
            trimmed
        };
        if neg {
            format!("-{whole}.{frac_str}")
        } else {
            format!("{whole}.{frac_str}")
        }
    }

    /// Formats the quantity with thousands separators and at least 4 decimal
    /// places, preserving all non-zero digits down to the 8th decimal place.
    #[must_use]
    pub fn format_precise(self) -> String {
        let neg = self.0 < 0;
        let abs = self.0.unsigned_abs();
        let whole = abs / (ATOMS_PER_DCR as u64);
        let frac = abs % (ATOMS_PER_DCR as u64);
        let whole_sep = format_with_commas(whole);
        let full_frac = format!("{frac:08}");
        let trimmed = full_frac.trim_end_matches('0');
        let frac_str = if trimmed.len() <= 4 {
            &full_frac[..4]
        } else {
            trimmed
        };
        if neg {
            format!("-{whole_sep}.{frac_str}")
        } else {
            format!("{whole_sep}.{frac_str}")
        }
    }

    /// Formats the quantity with thousands separators and two decimal places,
    /// returning `(whole_with_commas, ".XX")` for split-decimal UI typography.
    #[must_use]
    pub fn format_split_short(self) -> (String, String) {
        let s = self.format_short();
        match s.split_once('.') {
            Some((w, f)) => (w.to_string(), format!(".{f}")),
            None => (s, String::new()),
        }
    }

    /// Formats the quantity with thousands separators and 4–8 decimal places,
    /// returning `(whole_with_commas, ".XXXX...")` for split-decimal UI typography.
    #[must_use]
    pub fn format_split_precise(self) -> (String, String) {
        let s = self.format_precise();
        match s.split_once('.') {
            Some((w, f)) => (w.to_string(), format!(".{f}")),
            None => (s, String::new()),
        }
    }

    /// Approximate fiat string given a USD-per-DCR rate in whole cents.
    #[must_use]
    pub fn format_usd_approx(self, usd_cents_per_dcr: i64) -> String {
        let total_cents = (i128::from(self.0.unsigned_abs())
            * i128::from(usd_cents_per_dcr.unsigned_abs()))
            / i128::from(ATOMS_PER_DCR as u64);
        let dollars = (total_cents / 100) as u64;
        let cents = (total_cents % 100) as u64;
        format!("${}.{cents:02} USD", format_with_commas(dollars))
    }
}

impl fmt::Display for Atoms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} DCR", self.format_short())
    }
}

/// Formats an unsigned integer with ASCII comma thousands separators
/// (e.g. `1_126_408` -> `"1,126,408"`).
#[must_use]
pub fn format_with_commas(value: u64) -> String {
    let digits = value.to_string();
    let len = digits.len();
    let mut out = String::with_capacity(len + len / 3);
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Active theme palette for Decred Koban.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeMode {
    /// Obsidian & Koban Gold dark theme (default, UI code `0`).
    ObsidianGold,
    /// Washi & Ink warm light theme (UI code `1`).
    WashiInk,
    /// Decred Modern pure-black stage with electric Key Blue & Teal (UI code `2`).
    DecredModern,
    /// Decred Blue royal navy & Key Blue glass theme (UI code `3`).
    DecredBlue,
    /// Stealth jet-black carbon & brushed-titanium monochrome theme (UI code `4`).
    Stealth,
}

impl ThemeMode {
    /// Numeric index bound to Slint `Theme.theme-mode`
    /// (`0 = ObsidianGold`, `1 = WashiInk`, `2 = DecredModern`, `3 = DecredBlue`, `4 = Stealth`).
    #[must_use]
    pub const fn ui_code(self) -> i32 {
        match self {
            Self::ObsidianGold => 0,
            Self::WashiInk => 1,
            Self::DecredModern => 2,
            Self::DecredBlue => 3,
            Self::Stealth => 4,
        }
    }

    /// Converts a Slint `Theme.theme-mode` index (`0`..=`4`) into a [`ThemeMode`].
    #[must_use]
    pub const fn from_ui_code(code: i32) -> Self {
        match code {
            1 => Self::WashiInk,
            2 => Self::DecredModern,
            3 => Self::DecredBlue,
            4 => Self::Stealth,
            _ => Self::ObsidianGold,
        }
    }

    /// Human-readable display label for the theme.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::ObsidianGold => "Obsidian & Gold",
            Self::WashiInk => "Washi & Ink",
            Self::DecredModern => "Decred Modern",
            Self::DecredBlue => "Decred Blue",
            Self::Stealth => "Stealth",
        }
    }
}

/// Synchronization backend mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncBackendMode {
    /// Embedded lightweight SPV peer sync (`purse-spv`, default).
    Spv,
    /// Managed local `dcroxide` full node over loopback TLS JSON-RPC (`koban-node`).
    ManagedDcroxide,
    /// External `dcroxide` or `dcrd` node over TLS WebSocket JSON-RPC.
    ExternalRpc,
}

/// Network privacy transport mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorMode {
    /// Direct network connections.
    Direct,
    /// Built-in pure-Rust Tor via Arti (`koban-tor`) with loopback SOCKS5 bridge.
    BuiltInArti,
    /// External SOCKS5 proxy (e.g. system `tor` on `127.0.0.1:9050`).
    ExternalSocks5,
}

/// Portfolio balance breakdown in exact atoms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BalanceSummary {
    /// Immediately spendable confirmed funds.
    pub spendable: Atoms,
    /// Funds locked in live or immature staking tickets.
    pub staked: Atoms,
    /// Funds currently immature or queued for StakeShuffle mixing.
    pub mixing_immature: Atoms,
    /// Portion of wallet funds residing in the mixed (private) account.
    pub mixed: Atoms,
    /// Portion of wallet funds residing in unmixed accounts.
    pub unmixed: Atoms,
}

impl BalanceSummary {
    /// Total wallet balance across spendable, staked, and immature buckets.
    #[must_use]
    pub const fn total(&self) -> Atoms {
        Atoms(self.spendable.0 + self.staked.0 + self.mixing_immature.0)
    }

    /// Integer percentage (`0..=100`) of wallet funds that are StakeShuffle-mixed.
    #[must_use]
    pub fn privacy_percent(&self) -> u8 {
        let denom = self.mixed.0.saturating_add(self.unmixed.0);
        if denom <= 0 {
            return 0;
        }
        let num = i128::from(self.mixed.0.max(0)) * 100 + i128::from(denom) / 2;
        let pct = num / i128::from(denom);
        pct.clamp(0, 100) as u8
    }
}

/// Classification of a wallet transaction row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxKind {
    /// Incoming regular transfer.
    Received,
    /// Outgoing regular transfer.
    Sent,
    /// Staking ticket purchase (`SSTx`).
    TicketPurchase,
    /// Staking ticket vote reward (`SSGen`).
    TicketVote,
    /// Staking ticket revocation (`SSRtx`).
    TicketRevocation,
    /// Voting Service Provider (VSP) ticket fee payment.
    VspFee,
    /// StakeShuffle CoinJoin privacy mix.
    CoinJoinMix,
    /// Internal account-to-account transfer.
    SelfTransfer,
}

/// Single transaction entry displayed in the dashboard and history ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxRecord {
    /// Transaction hash (display string).
    pub txid: String,
    /// Short truncated hash for compact rows.
    pub short_txid: String,
    /// Transaction category.
    pub kind: TxKind,
    /// Signed net amount change (`+` credit, `-` debit, `0` or mixed volume for CoinJoin).
    pub amount: Atoms,
    /// Transaction fee in atoms.
    pub fee: Atoms,
    /// Human-readable relative or display timestamp shown in the UI ledger.
    pub timestamp: String,
    /// Canonical UNIX timestamp in seconds (mined block timestamp, or local received time while unmined).
    pub timestamp_unix: i64,
    /// Associated account label (`Mixed`, `Unmixed`, `Staking`, `Default`).
    pub account: String,
    /// Confirmation count (`0` means unconfirmed/pending).
    pub confirmations: u32,
    /// Block height if mined.
    pub block_height: Option<u32>,
    /// Primary recipient (for Sent/VspFee) or receiving (for Received/Mixed/Staking) Decred address, or empty if none.
    pub address: String,
    /// Optional recipient or source summary.
    pub counterparty: String,
    /// True when `kind == TxKind::TicketPurchase` and the ticket is currently maturing (immature/unmined).
    pub ticket_immature: bool,
    /// Linked staking ticket hash when `kind == TxKind::VspFee`.
    pub vsp_ticket_hash: Option<String>,
}

/// Lifecycle status of a staking ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketStatus {
    /// Ticket is live in the staking pool awaiting vote selection.
    Live,
    /// Ticket is mined and maturing (256 blocks on mainnet).
    Immature,
    /// Ticket was broadcast and is awaiting confirmation in a block.
    Unmined,
    /// Unmined ticket was rejected by the network (VSP reported cannot broadcast).
    NotAccepted,
    /// Unmined ticket passed its consensus expiry height without being mined.
    Expired,
    /// Ticket was selected and voted.
    Voted,
    /// Ticket was called to vote on-chain but missed its vote (awaiting revocation).
    Missed,
    /// Ticket missed or expired on-chain and was revoked.
    Revoked,
}

/// Single ticket entry in the Staking Hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketRecord {
    /// Truncated ticket hash.
    pub short_hash: String,
    /// Full ticket hash.
    pub full_hash: String,
    /// Ticket lifecycle state.
    pub status: TicketStatus,
    /// Purchase price in atoms.
    pub purchase_price: Atoms,
    /// Assigned VSP hostname (or `"No VSP"` when unregistered on Mainnet/Testnet, or `"Solo"` on Simnet).
    pub vsp_host: String,
    /// Whether this ticket is registered with a VSP (or legitimately solo on Simnet).
    pub vsp_registered: bool,
    /// Whether VSP fee payment is confirmed.
    pub fee_paid: bool,
    /// Full transaction hash of the linked VSP fee payment, if recorded.
    pub fee_txid: Option<String>,
    /// Total debit paid by the linked VSP fee transaction (positive atoms), if known.
    pub fee_amount: Option<Atoms>,
    /// Whether this unmined ticket can be abandoned/released back to spendable funds
    /// (true for expired or network-rejected unmined tickets).
    pub can_release: bool,
    /// Optional short status explanation (e.g. `"Not accepted by network"` or `"Expired at #1,234,567"`).
    pub status_detail: Option<String>,
    /// Human-readable age (e.g. `"4d"`).
    pub age: String,
}

/// Single VSP ticket fee transaction record displayed in the Staking tab's VSP Fees ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VspFeeRecord {
    /// Full VSP fee transaction hash.
    pub fee_txid: String,
    /// Truncated VSP fee transaction hash.
    pub short_fee_txid: String,
    /// Full associated staking ticket hash.
    pub ticket_hash: String,
    /// Truncated associated staking ticket hash.
    pub short_ticket_hash: String,
    /// Clean VSP hostname (e.g. `"dcrvsp.com"`).
    pub vsp_host: String,
    /// Total debit paid by the fee transaction (positive atoms; VSP fee + mining fee).
    pub amount: Atoms,
    /// Mining fee portion of the VSP fee transaction in atoms.
    pub mining_fee: Atoms,
    /// Confirmation count (`0` means pending in mempool).
    pub confirmations: u32,
    /// Block height if mined.
    pub block_height: Option<u32>,
    /// Human-readable relative age/timestamp.
    pub age: String,
    /// Canonical UNIX timestamp in seconds.
    pub timestamp_unix: i64,
    /// VSP fee recipient address.
    pub fee_address: String,
    /// Source account label.
    pub account: String,
}

/// Active StakeShuffle epoch stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MixEpochStage {
    /// Waiting / collecting unmixed outputs into the queue.
    Queue,
    /// Pairing outputs with P2P peers in the mixpool.
    Pairings,
    /// Running the StakeShuffle cryptographic mix round (`sntrup` + `purse-mixsolver`).
    MixRound,
    /// Signing and broadcasting the CoinJoin transaction.
    Broadcast,
}

/// Live StakeShuffle privacy mixer telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MixStatus {
    /// Whether automatic continuous mixing is enabled.
    pub enabled: bool,
    /// Whether mixing is temporarily paused.
    pub paused: bool,
    /// Current epoch number.
    pub epoch_number: u64,
    /// Current stage within the active epoch.
    pub stage: MixEpochStage,
    /// Number of peers participating in the active round.
    pub active_peers: u32,
    /// Countdown string until next epoch (e.g. `"02:14"`).
    pub next_epoch_in: String,
    /// Name of the mixed output account.
    pub mixed_account: String,
    /// Name of the unmixed receive/change account.
    pub unmixed_account: String,
    /// Whether ticket/send change is automatically remixed.
    pub mix_change: bool,
}

/// Single hoverable sample point (`0..=12`) along a [`StakingRangeChart`] curve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StakingHoverSample {
    /// Short UTC date label at this sample point (e.g. `"Nov 28"` or `"Nov 28, 2026"`).
    pub date_label: String,
    /// Cumulative staking rewards earned up to this sample point within the timeframe.
    pub earned: Atoms,
    /// Vertical position in tenths of a `120`-unit viewbox (`120..=1080`).
    pub y_tenths: u16,
}

/// Pre-rendered cumulative staking reward summary and SVG curves for one chart timeframe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StakingRangeChart {
    /// Total staking rewards earned within this window.
    pub earned: Atoms,
    /// SVG `Path` commands (`300 × 120` viewbox) for the stroke curve.
    pub line_svg: String,
    /// SVG `Path` commands (`300 × 120` viewbox) for the closed gradient area fill.
    pub area_svg: String,
    /// Endpoint vertical position in tenths of a viewbox unit (`120..=1080`, i.e. `12.0..=108.0`).
    pub end_y_tenths: u16,
    /// Thirteen evenly spaced hover-scrubbing samples (`step = 0..=12`) matching the Bezier knots.
    pub hover_points: [StakingHoverSample; 13],
}

/// Real historical staking reward curves across `30D`, `90D`, `1Y`, and `ALL` windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StakingRewardSeries {
    /// Four precomputed timeframes in UI tab order: `[30D, 90D, 1Y, ALL]`.
    pub ranges: [StakingRangeChart; 4],
}

impl StakingRewardSeries {
    /// Returns a zero-reward flat-baseline series across all four timeframes.
    #[must_use]
    pub fn empty() -> Self {
        Self::from_events(&[], 0)
    }

    /// Builds cumulative reward totals and monotone cubic-Bezier SVG paths for
    /// `30D`, `90D`, `1Y`, and `ALL` from `(unix_secs, reward_atoms)` vote events.
    #[must_use]
    pub fn from_events(events: &[(i64, i64)], now_secs: i64) -> Self {
        const SECS_PER_DAY: i64 = 86_400;
        let now = now_secs.max(1_000_000);
        let mut positive: Vec<(i64, i64)> = events
            .iter()
            .filter_map(|&(ts, atoms)| (atoms > 0).then_some((ts.min(now), atoms)))
            .collect();
        positive.sort_unstable_by_key(|(ts, _)| *ts);

        let min_positive_ts = positive
            .iter()
            .find(|(ts, _)| *ts > 0)
            .map(|(ts, _)| *ts)
            .unwrap_or(now - 30 * SECS_PER_DAY);
        let all_start = (min_positive_ts.saturating_sub(SECS_PER_DAY)).min(now - 7 * SECS_PER_DAY);
        let starts = [
            now - 30 * SECS_PER_DAY,
            now - 90 * SECS_PER_DAY,
            now - 365 * SECS_PER_DAY,
            all_start,
        ];

        let ranges = std::array::from_fn(|idx| {
            let start_ts = starts[idx];
            let is_all = idx == 3;
            let slice = if is_all {
                positive.as_slice()
            } else {
                let first_in_window = positive.partition_point(|(ts, _)| *ts < start_ts);
                &positive[first_in_window..]
            };

            let span = (now - start_ts).max(1);
            let include_year = idx >= 2;
            let earned_atoms = slice
                .iter()
                .map(|(_, a)| *a)
                .fold(0i64, i64::saturating_add);
            if earned_atoms <= 0 {
                let hover_points = std::array::from_fn(|step| {
                    let cutoff = if step == 0 {
                        start_ts
                    } else if step == 12 {
                        now
                    } else {
                        start_ts + (span.saturating_mul(step as i64)) / 12
                    };
                    StakingHoverSample {
                        date_label: format_short_utc_date(cutoff, include_year),
                        earned: Atoms::ZERO,
                        y_tenths: 1080,
                    }
                });
                return StakingRangeChart {
                    earned: Atoms::ZERO,
                    line_svg: "M 0.0 108.0 L 294.0 108.0".to_string(),
                    area_svg: "M 0.0 108.0 L 294.0 108.0 L 294.0 120.0 L 0.0 120.0 Z".to_string(),
                    end_y_tenths: 1080,
                    hover_points,
                };
            }

            let mut line_svg = String::from("M 0.0 108.0");
            let mut prev_y = 108.0f64;
            let mut samples: Vec<StakingHoverSample> = Vec::with_capacity(13);
            samples.push(StakingHoverSample {
                date_label: format_short_utc_date(start_ts, include_year),
                earned: Atoms::ZERO,
                y_tenths: 1080,
            });
            let mut cursor = 0usize;
            let mut running_cum = 0i64;
            for step in 1..=12usize {
                let cutoff = if step == 12 {
                    now
                } else {
                    start_ts + (span.saturating_mul(step as i64)) / 12
                };
                let cum = if step == 12 {
                    earned_atoms
                } else {
                    while cursor < slice.len() {
                        let ev_ts = if is_all && slice[cursor].0 <= start_ts {
                            start_ts + 1
                        } else {
                            slice[cursor].0
                        };
                        if ev_ts > cutoff {
                            break;
                        }
                        running_cum = running_cum.saturating_add(slice[cursor].1);
                        cursor += 1;
                    }
                    running_cum
                };
                let ratio = (cum as f64 / earned_atoms as f64).clamp(0.0, 1.0);
                let curr_y = 108.0 - 96.0 * ratio;
                let prev_x = ((step - 1) as f64) * 24.5;
                let curr_x = (step as f64) * 24.5;
                let mid_x = (prev_x + curr_x) * 0.5;
                line_svg.push_str(&format!(
                    " C {mid_x:.1} {prev_y:.1}, {mid_x:.1} {curr_y:.1}, {curr_x:.1} {curr_y:.1}"
                ));
                prev_y = curr_y;
                samples.push(StakingHoverSample {
                    date_label: format_short_utc_date(cutoff, include_year),
                    earned: Atoms(cum),
                    y_tenths: (curr_y * 10.0).round().clamp(120.0, 1080.0) as u16,
                });
            }
            let hover_points: [StakingHoverSample; 13] = samples
                .try_into()
                .expect("exactly 13 staking chart hover points");
            let area_svg = format!("{line_svg} L 294.0 120.0 L 0.0 120.0 Z");
            StakingRangeChart {
                earned: Atoms(earned_atoms),
                line_svg,
                area_svg,
                end_y_tenths: 120,
                hover_points,
            }
        });

        Self { ranges }
    }
}

/// Voting Service Provider entry displayed in the Staking VSP selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VspOption {
    /// Base HTTPS URL (e.g. `"https://dcrvsp.com"`).
    pub url: String,
    /// Clean hostname (e.g. `"dcrvsp.com"`).
    pub host: String,
    /// Formatted fee percentage (e.g. `"1.5%"`).
    pub fee_label: String,
    /// Formatted voting uptime percentage (e.g. `"99.98%"`).
    pub uptime_label: String,
    /// Formatted live pool count and network share (e.g. `"1,420 voting · 4.2% share"`).
    pub stats_label: String,
    /// Whether this VSP is currently open and accepting new tickets.
    pub accepting_tickets: bool,
    /// Whether this VSP is the wallet's currently active provider.
    pub active: bool,
    /// Whether this VSP is Koban's recommended Auto-VSP pick.
    pub recommended: bool,
}

/// One bucket of the wallet's PoS vote-time distribution histogram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoteTimeBucket {
    /// Human-readable duration range label (e.g. `"0–7d"`, `"7–14d"`, `"14–28d"`).
    pub label: String,
    /// Number of voted tickets falling into this duration bucket.
    pub count: u32,
    /// Share of all timed voted tickets in tenths of a percent (`0..=1000`, e.g. `245` = `24.5%`).
    pub share_tenths: u16,
    /// Bar height normalized against the tallest bucket (`0..=1000`, where `1000` = `1.0`).
    pub height_ratio_thousandths: u16,
}

/// Inputs required to derive a complete [`StakingStatistics`] summary.
#[derive(Debug, Clone, Copy)]
pub struct StakingStatisticsInput<'a> {
    /// Live matured ticket count across the entire wallet.
    pub live_tickets: u32,
    /// Immature and unmined ticket count across the entire wallet.
    pub immature_tickets: u32,
    /// Voted ticket count across the entire wallet.
    pub voted_tickets: u32,
    /// Missed ticket count (revoked prior to expiry).
    pub missed_tickets: u32,
    /// Expired ticket count (revoked at or after ticket expiry).
    pub expired_tickets: u32,
    /// Remaining revoked or unknown historical ticket count.
    pub revoked_other_tickets: u32,
    /// Reconciled lifetime vote subsidy earned across all voted tickets.
    pub lifetime_rewards: Atoms,
    /// Cumulative VSP fee transaction debits paid across all recorded VSP tickets.
    pub total_vsp_fees_paid: Atoms,
    /// Vote rewards earned over the last 30 days.
    pub rewards_30d: Atoms,
    /// Vote rewards earned over the last 365 days.
    pub rewards_1y: Atoms,
    /// Sum of purchase prices (in atoms) across all wallet tickets with known prices.
    pub all_prices_sum_atoms: i128,
    /// Number of wallet tickets contributing to `all_prices_sum_atoms`.
    pub all_prices_count: u32,
    /// Sum of purchase prices (in atoms) across voted tickets with known price and reward.
    pub voted_prices_sum_atoms: i128,
    /// Sum of vote rewards (in atoms) across voted tickets with known price and reward.
    pub voted_rewards_sum_atoms: i128,
    /// Purchase-to-vote durations in seconds for every timed voted ticket.
    pub vote_durations_secs: &'a [u64],
    /// Currently staked balance (live + immature) used for forward income projection.
    pub active_staked: Atoms,
    /// Live estimated network staking APY percentage (e.g. `6.4` for `6.4%`).
    pub est_apy_pct: Option<f64>,
    /// Network theoretical expected purchase-to-vote duration in seconds.
    pub expected_vote_secs: u64,
    /// Network ticket expiry window in seconds.
    pub expiry_secs: u64,
}

/// Comprehensive wallet-wide PoS staking statistics across the full wallet history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StakingStatistics {
    /// Total tickets ever recorded across all statuses.
    pub total_tickets: u32,
    /// Currently live matured tickets.
    pub live_tickets: u32,
    /// Currently immature or unmined tickets.
    pub immature_tickets: u32,
    /// Total voted tickets.
    pub voted_tickets: u32,
    /// Total missed tickets (revoked before expiry).
    pub missed_tickets: u32,
    /// Total expired tickets (revoked at or after expiry).
    pub expired_tickets: u32,
    /// Other revoked / unknown-status historical tickets.
    pub revoked_other_tickets: u32,
    /// Lifetime staking rewards earned.
    pub lifetime_rewards: Atoms,
    /// Cumulative VSP fee transaction debits paid across all recorded VSP tickets.
    pub total_vsp_fees_paid: Atoms,
    /// Staking rewards earned in the last 30 days.
    pub rewards_30d: Atoms,
    /// Staking rewards earned in the last 365 days.
    pub rewards_1y: Atoms,
    /// Mean vote reward per voted ticket.
    pub avg_reward_per_vote: Atoms,
    /// Mean purchase price across all wallet tickets with a known price.
    pub avg_ticket_price: Atoms,
    /// Cumulative DCR volume cycled through all ticket purchases.
    pub total_staked_volume: Atoms,
    /// Realized average return per voted ticket in basis points (`100` = `1.00%`).
    pub avg_return_per_ticket_bps: Option<u32>,
    /// Realized annualized staking yield in tenths of a percent (`68` = `6.8%`).
    pub realized_apy_tenths: Option<u32>,
    /// Projected monthly rewards from currently staked balance at live network APY.
    pub projected_monthly_rewards: Atoms,
    /// Projected annual rewards from currently staked balance at live network APY.
    pub projected_annual_rewards: Atoms,
    /// Vote success rate across resolved tickets in tenths of a percent (`993` = `99.3%`).
    pub vote_success_rate_tenths: Option<u16>,
    /// Number of voted tickets with valid purchase-to-vote timestamps.
    pub timed_votes: u32,
    /// Mean purchase-to-vote duration in seconds.
    pub avg_vote_secs: Option<u64>,
    /// Median purchase-to-vote duration in seconds.
    pub median_vote_secs: Option<u64>,
    /// Fastest ticket vote duration in seconds.
    pub fastest_vote_secs: Option<u64>,
    /// Slowest ticket vote duration in seconds.
    pub slowest_vote_secs: Option<u64>,
    /// Network theoretical expected vote duration in seconds.
    pub expected_vote_secs: u64,
    /// Network ticket expiry window in seconds.
    pub expiry_secs: u64,
    /// Six-bucket vote-time distribution histogram.
    pub vote_time_buckets: [VoteTimeBucket; 6],
}

impl StakingStatistics {
    /// Returns zeroed statistics for an empty wallet using Mainnet benchmarks.
    #[must_use]
    pub fn empty() -> Self {
        Self::compute(StakingStatisticsInput {
            live_tickets: 0,
            immature_tickets: 0,
            voted_tickets: 0,
            missed_tickets: 0,
            expired_tickets: 0,
            revoked_other_tickets: 0,
            lifetime_rewards: Atoms::ZERO,
            total_vsp_fees_paid: Atoms::ZERO,
            rewards_30d: Atoms::ZERO,
            rewards_1y: Atoms::ZERO,
            all_prices_sum_atoms: 0,
            all_prices_count: 0,
            voted_prices_sum_atoms: 0,
            voted_rewards_sum_atoms: 0,
            vote_durations_secs: &[],
            active_staked: Atoms::ZERO,
            est_apy_pct: None,
            expected_vote_secs: (8_192 + 256) * 300,
            expiry_secs: 40_960 * 300,
        })
    }

    /// Computes full wallet-wide PoS statistics from raw uncapped ticket telemetry.
    #[must_use]
    pub fn compute(input: StakingStatisticsInput<'_>) -> Self {
        const HOUR: u64 = 3_600;
        const DAY: u64 = 86_400;

        let revoked_total = input
            .missed_tickets
            .saturating_add(input.expired_tickets)
            .saturating_add(input.revoked_other_tickets);
        let total_tickets = input
            .live_tickets
            .saturating_add(input.immature_tickets)
            .saturating_add(input.voted_tickets)
            .saturating_add(revoked_total);
        let resolved = input.voted_tickets.saturating_add(revoked_total);

        let vote_success_rate_tenths = if resolved > 0 {
            let tenths = (u64::from(input.voted_tickets)
                .saturating_mul(1_000)
                .saturating_add(u64::from(resolved) / 2))
                / u64::from(resolved);
            Some(tenths.min(1_000) as u16)
        } else {
            None
        };

        let avg_reward_per_vote = if input.voted_tickets > 0 && input.lifetime_rewards.0 > 0 {
            Atoms(input.lifetime_rewards.0 / i64::from(input.voted_tickets))
        } else {
            Atoms::ZERO
        };

        let avg_ticket_price = if input.all_prices_count > 0 && input.all_prices_sum_atoms > 0 {
            let avg = input.all_prices_sum_atoms / i128::from(input.all_prices_count);
            Atoms(avg.clamp(0, i128::from(i64::MAX)) as i64)
        } else {
            Atoms::ZERO
        };

        let total_staked_volume =
            Atoms(input.all_prices_sum_atoms.clamp(0, i128::from(i64::MAX)) as i64);

        let avg_return_per_ticket_bps = if input.voted_prices_sum_atoms > 0
            && input.voted_rewards_sum_atoms > 0
        {
            let bps = (input.voted_rewards_sum_atoms as f64 / input.voted_prices_sum_atoms as f64)
                * 10_000.0;
            if bps.is_finite() && bps > 0.0 {
                Some((bps.round() as u32).min(100_000))
            } else {
                None
            }
        } else {
            None
        };

        let mut sorted_durations = input.vote_durations_secs.to_vec();
        sorted_durations.sort_unstable();
        let timed_votes = u32::try_from(sorted_durations.len()).unwrap_or(u32::MAX);
        let (avg_vote_secs, median_vote_secs, fastest_vote_secs, slowest_vote_secs) =
            if sorted_durations.is_empty() {
                (None, None, None, None)
            } else {
                let n = sorted_durations.len();
                let sum: u128 = sorted_durations.iter().map(|&d| u128::from(d)).sum();
                let avg = (sum / n as u128) as u64;
                let median = if n % 2 == 1 {
                    sorted_durations[n / 2]
                } else {
                    let lo = sorted_durations[n / 2 - 1];
                    let hi = sorted_durations[n / 2];
                    (lo / 2)
                        .saturating_add(hi / 2)
                        .saturating_add((lo & 1) & (hi & 1))
                };
                (
                    Some(avg),
                    Some(median),
                    Some(sorted_durations[0]),
                    Some(sorted_durations[n - 1]),
                )
            };

        // Require at least 3 timed votes and a reasonable average hold window before
        // reporting an annualized realized yield so one lucky early vote does not
        // produce a misleading triple-digit spike.
        let min_avg_secs = (input.expected_vote_secs / 10).clamp(HOUR, 3 * DAY);
        let realized_apy_tenths = if timed_votes >= 3
            && let Some(avg_secs) = avg_vote_secs
            && avg_secs >= min_avg_secs
            && input.voted_prices_sum_atoms > 0
            && input.voted_rewards_sum_atoms > 0
        {
            let per_ticket =
                (input.voted_rewards_sum_atoms as f64) / (input.voted_prices_sum_atoms as f64);
            let cycles_per_year = (365.2425 * (DAY as f64)) / (avg_secs as f64);
            let compound_pct = ((1.0 + per_ticket).powf(cycles_per_year) - 1.0) * 100.0;
            let apy = if compound_pct.is_finite() && (0.0..=999.9).contains(&compound_pct) {
                compound_pct
            } else {
                let simple = per_ticket * cycles_per_year * 100.0;
                if simple.is_finite() && simple > 0.0 {
                    simple.min(999.9)
                } else {
                    0.0
                }
            };
            if apy > 0.0 {
                Some(((apy * 10.0).round() as u32).min(9_999))
            } else {
                None
            }
        } else {
            None
        };

        let (projected_monthly_rewards, projected_annual_rewards) = if input.active_staked.0 > 0
            && let Some(apy_pct) = input.est_apy_pct
            && apy_pct.is_finite()
            && apy_pct > 0.0
        {
            let annual = (input.active_staked.0 as f64) * (apy_pct / 100.0);
            let annual_atoms = annual.round().clamp(0.0, i64::MAX as f64) as i64;
            let monthly_atoms = (annual / 12.0).round().clamp(0.0, i64::MAX as f64) as i64;
            (Atoms(monthly_atoms), Atoms(annual_atoms))
        } else {
            (Atoms::ZERO, Atoms::ZERO)
        };

        let bucket_specs: [(&str, u64); 6] = if input.expected_vote_secs >= 5 * DAY {
            [
                ("0–7d", 7 * DAY),
                ("7–14d", 14 * DAY),
                ("14–28d", 28 * DAY),
                ("28–56d", 56 * DAY),
                ("56–90d", 90 * DAY),
                ("90–142d", u64::MAX),
            ]
        } else if input.expected_vote_secs >= HOUR {
            [
                ("0–12h", 12 * HOUR),
                ("12–24h", 24 * HOUR),
                ("1–2d", 2 * DAY),
                ("2–4d", 4 * DAY),
                ("4–6d", 6 * DAY),
                ("6d+", u64::MAX),
            ]
        } else {
            [
                ("0–30s", 30),
                ("30s–1m", 60),
                ("1–2m", 120),
                ("2–4m", 240),
                ("4–6m", 360),
                ("6m+", u64::MAX),
            ]
        };

        let mut bucket_counts = [0u32; 6];
        for &d in &sorted_durations {
            for (idx, &(_, upper)) in bucket_specs.iter().enumerate() {
                if d < upper || idx == 5 {
                    bucket_counts[idx] = bucket_counts[idx].saturating_add(1);
                    break;
                }
            }
        }
        let max_bucket = bucket_counts.iter().copied().max().unwrap_or(0);
        let vote_time_buckets = std::array::from_fn(|idx| {
            let count = bucket_counts[idx];
            let share_tenths = if timed_votes > 0 {
                let s = (u64::from(count)
                    .saturating_mul(1_000)
                    .saturating_add(u64::from(timed_votes) / 2))
                    / u64::from(timed_votes);
                s.min(1_000) as u16
            } else {
                0
            };
            let height_ratio_thousandths = if max_bucket > 0 {
                let h = (u64::from(count)
                    .saturating_mul(1_000)
                    .saturating_add(u64::from(max_bucket) / 2))
                    / u64::from(max_bucket);
                h.min(1_000) as u16
            } else {
                0
            };
            VoteTimeBucket {
                label: bucket_specs[idx].0.to_string(),
                count,
                share_tenths,
                height_ratio_thousandths,
            }
        });

        Self {
            total_tickets,
            live_tickets: input.live_tickets,
            immature_tickets: input.immature_tickets,
            voted_tickets: input.voted_tickets,
            missed_tickets: input.missed_tickets,
            expired_tickets: input.expired_tickets,
            revoked_other_tickets: input.revoked_other_tickets,
            lifetime_rewards: input.lifetime_rewards,
            total_vsp_fees_paid: input.total_vsp_fees_paid,
            rewards_30d: input.rewards_30d,
            rewards_1y: input.rewards_1y,
            avg_reward_per_vote,
            avg_ticket_price,
            total_staked_volume,
            avg_return_per_ticket_bps,
            realized_apy_tenths,
            projected_monthly_rewards,
            projected_annual_rewards,
            vote_success_rate_tenths,
            timed_votes,
            avg_vote_secs,
            median_vote_secs,
            fastest_vote_secs,
            slowest_vote_secs,
            expected_vote_secs: input.expected_vote_secs,
            expiry_secs: input.expiry_secs,
            vote_time_buckets,
        }
    }

    /// Total revoked tickets (`missed + expired + revoked_other`).
    #[must_use]
    pub const fn revoked_total(&self) -> u32 {
        self.missed_tickets
            .saturating_add(self.expired_tickets)
            .saturating_add(self.revoked_other_tickets)
    }
}

/// Formats a ticket vote duration compactly (`"42s"`, `"18.5m"`, `"14.2h"`, or `"26.4d"`).
#[must_use]
pub fn format_vote_duration_compact(secs: u64) -> String {
    if secs < 120 {
        format!("{secs}s")
    } else if secs < 3_600 {
        format!("{:.1}m", secs as f64 / 60.0)
    } else if secs < 86_400 {
        format!("{:.1}h", secs as f64 / 3_600.0)
    } else {
        format!("{:.1}d", secs as f64 / 86_400.0)
    }
}

/// Formats a ticket vote duration for prominent stat headlines (`"42 secs"`, `"14.2 hrs"`, `"26.4 days"`).
#[must_use]
pub fn format_vote_duration_long(secs: u64) -> String {
    if secs < 120 {
        format!("{secs} secs")
    } else if secs < 3_600 {
        format!("{:.1} mins", secs as f64 / 60.0)
    } else if secs < 86_400 {
        format!("{:.1} hrs", secs as f64 / 3_600.0)
    } else {
        format!("{:.1} days", secs as f64 / 86_400.0)
    }
}

/// Automated staking configuration and live metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StakingConfig {
    /// Whether the automated ticket buyer is active.
    pub auto_staking_enabled: bool,
    /// Minimum spendable DCR reserve kept liquid.
    pub liquid_reserve: Atoms,
    /// Current ticket price on the network.
    pub current_ticket_price: Atoms,
    /// Countdown to next stake difficulty window.
    pub next_window_in: String,
    /// Cumulative staking rewards earned.
    pub total_rewards: Atoms,
    /// Estimated annual yield string (e.g. `"6.4%"`).
    pub est_apy: String,
    /// Auto-selected or user-pinned VSP host.
    pub active_vsp_host: String,
    /// VSP fee percentage string (e.g. `"1.5%"`).
    pub active_vsp_fee: String,
    /// VSP uptime string (e.g. `"99.98%"`).
    pub active_vsp_uptime: String,
    /// Whether an active VSP client is currently connected and ready for tickets.
    pub active_vsp_connected: bool,
    /// Whether Koban automatically chooses the healthiest low-fee VSP.
    pub auto_vsp: bool,
    /// Total live tickets across the entire wallet (not capped by display rows).
    pub live_ticket_count: u32,
    /// Total immature / unmined tickets across the entire wallet (not capped by display rows).
    pub immature_ticket_count: u32,
    /// Total active (live + immature) tickets with a paid or confirmed VSP fee.
    pub active_fee_paid_count: u32,
    /// Total active (live + immature) tickets that have no VSP registered (non-Simnet).
    pub active_unregistered_count: u32,
    /// Total tickets recorded in the wallet across all statuses.
    pub total_ticket_count: u32,
    /// Discovered public Decred VSPs (and any custom VSP) selectable by the user.
    pub available_vsps: Vec<VspOption>,
    /// Real historical staking reward curves for `30D`, `90D`, `1Y`, and `ALL`.
    pub reward_series: StakingRewardSeries,
    /// Comprehensive wallet-wide PoS staking statistics.
    pub statistics: StakingStatistics,
    /// Recent VSP fee payment transactions linked to wallet tickets (newest first).
    pub vsp_fees: Vec<VspFeeRecord>,
    /// Total VSP fee transactions recorded across the entire wallet.
    pub total_vsp_fee_count: u32,
}

/// Status of a Politeia governance proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalStatus {
    /// Currently open for stakeholder ticket voting.
    VotingActive,
    /// Voting window finished, awaiting final tally state.
    Finished,
    /// Approved by stakeholders.
    Approved,
    /// Rejected by stakeholders.
    Rejected,
    /// Open for public discussion prior to vote start.
    PreVote,
    /// Unrecognized or ineligible proposal status.
    Unknown,
}

/// User vote choice on a proposal, agenda, or treasury spend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoteChoice {
    /// Not yet voted / abstain.
    Abstain,
    /// Approve / Yes.
    Yes,
    /// Reject / No.
    No,
}

/// Politeia proposal model displayed in the Governance view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernanceProposal {
    /// Short proposal token.
    pub token: String,
    /// Proposal title.
    pub title: String,
    /// Author handle.
    pub author: String,
    /// Requested budget label (e.g. `"$85,000"`).
    pub budget: String,
    /// Current proposal lifecycle status.
    pub status: ProposalStatus,
    /// Time remaining or completion label (e.g. `"4d left"`).
    pub time_label: String,
    /// Clean multi-paragraph summary.
    pub summary: String,
    /// Yes vote percentage in tenths of a percent (`784` = `78.4%`).
    pub yes_tenths: u16,
    /// Quorum turnout percentage in tenths of a percent (`342` = `34.2%`).
    pub quorum_tenths: u16,
    /// Required quorum threshold in tenths of a percent (`200` = `20.0%`).
    pub quorum_required_tenths: u16,
    /// Number of wallet tickets eligible to vote on this proposal.
    pub eligible_tickets: u32,
    /// User's cast vote choice (if voted).
    pub user_vote: VoteChoice,
}

/// On-chain consensus rule upgrade agenda.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusAgenda {
    /// Short agenda identifier (e.g. `"DCP0012"`).
    pub id: String,
    /// Human-readable title.
    pub title: String,
    /// Concise description of the consensus change.
    pub description: String,
    /// Agenda deployment status (`Active`, `Voting`, `Defined`).
    pub status: String,
    /// Wallet's configured vote preference.
    pub choice: VoteChoice,
}

/// On-chain decentralized treasury spend (`tspend`) item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreasurySpend {
    /// Full 64-character `tspend` transaction hash (stable immutable identifier).
    pub full_hash: String,
    /// Truncated `tspend` transaction hash for compact display.
    pub hash: String,
    /// Human-readable label.
    pub label: String,
    /// Requested DCR amount.
    pub amount: Atoms,
    /// Remaining voting window.
    pub expires_in: String,
    /// Wallet's configured vote preference.
    pub choice: VoteChoice,
}

/// Semantic role of a BIP0044 wallet account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountRole {
    /// Mixed private spending & staking account.
    Mixed,
    /// Unmixed receiving & change-remixing account.
    Unmixed,
    /// Standard default or custom account.
    Standard,
}

/// Privacy-aware UTXO consolidation strategy for the UTXO Optimizer.
///
/// The `"mixed"` StakeShuffle account (and `"voting"`) is never touched by any
/// consolidation mode so standard CoinJoin denominations and independent round
/// anonymity sets are strictly preserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UtxoConsolidationMode {
    /// Merge only confirmed UTXOs in a non-mixed account that already share the
    /// exact same `(script_version, pk_script)` / receive address (zero new
    /// Common-Input-Ownership address linkage on-chain).
    #[default]
    SameAddress,
    /// Merge only confirmed sub-denomination dust outputs (`< smallest_mix_change`)
    /// in a non-mixed account (`"unmixed"` / `"default"`) that are too small to
    /// enter StakeShuffle on their own, paying to a fresh internal address of
    /// that account so StakeShuffle can mix the combined output.
    UnmixableDust,
    /// Consolidate confirmed UTXOs across distinct addresses within a single
    /// non-mixed account (`"unmixed"` / `"default"` / custom non-mixed account)
    /// via `Wallet::consolidate`. Links those non-mixed addresses under
    /// Common-Input-Ownership; `"mixed"` remains excluded.
    FullNonMixed,
}

impl UtxoConsolidationMode {
    /// Converts a Slint UI mode code (`0`, `1`, `2`) into a [`UtxoConsolidationMode`].
    #[must_use]
    pub const fn from_code(code: i32) -> Self {
        match code {
            1 => Self::UnmixableDust,
            2 => Self::FullNonMixed,
            _ => Self::SameAddress,
        }
    }
}

/// Wallet account card summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSummary {
    /// BIP0044 account index.
    pub index: u32,
    /// Account display name.
    pub name: String,
    /// Semantic automation role.
    pub role: AccountRole,
    /// Total balance held in this account.
    pub total: Atoms,
    /// Immediately spendable balance.
    pub spendable: Atoms,
    /// Extended public key preview (`dpub...`).
    pub xpub_preview: String,
    /// Full extended public key (`dpub...`/`tpub...`) for clipboard copy.
    pub xpub_full: String,
    /// Whether hidden from default balance views.
    pub hidden: bool,
}

/// Encoding mode for the Send composer's optional `OP_RETURN` payload input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OpReturnInputMode {
    /// Hexadecimal byte string (with optional `0x` / `0X` prefix), e.g. binary bridge payloads.
    #[default]
    Hex,
    /// Plain UTF-8 text memo, e.g. Maya Protocol / THORChain swap memos (`=:BTC.BTC:bc1q...`).
    Text,
}

impl OpReturnInputMode {
    /// Converts this mode into its Slint UI selector integer (`0 = Hex`, `1 = Text Memo`).
    #[must_use]
    pub const fn to_ui_code(self) -> i32 {
        match self {
            Self::Hex => 0,
            Self::Text => 1,
        }
    }

    /// Converts a Slint UI selector integer back into an [`OpReturnInputMode`].
    #[must_use]
    pub const fn from_ui_code(code: i32) -> Self {
        match code {
            1 => Self::Text,
            _ => Self::Hex,
        }
    }
}

/// Local wallet transaction history summary for a single Decred address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AddressHistorySummary {
    /// Number of prior outgoing transactions from this wallet that paid this address.
    pub sent_count: u32,
    /// Number of prior transactions where this wallet received funds on this address.
    pub received_count: u32,
    /// UNIX timestamp (seconds) of the most recent transaction involving this address.
    pub last_timestamp_unix: i64,
    /// Positive output amount (in atoms) from the most recent transaction involving this address.
    pub last_amount: Atoms,
}

impl AddressHistorySummary {
    /// Total prior wallet transactions involving this address (sent + received).
    #[must_use]
    pub const fn total_count(self) -> u32 {
        self.sent_count.saturating_add(self.received_count)
    }

    /// Records a transaction occurrence against this address summary.
    pub fn record_tx(&mut self, is_sent: bool, timestamp_unix: i64, amount: Atoms) {
        if is_sent {
            self.sent_count = self.sent_count.saturating_add(1);
        } else {
            self.received_count = self.received_count.saturating_add(1);
        }
        if timestamp_unix >= self.last_timestamp_unix || self.last_timestamp_unix <= 0 {
            self.last_timestamp_unix = timestamp_unix;
            if amount.0 > 0 {
                self.last_amount = amount;
            }
        }
    }
}

/// Live validation result for the Send DCR recipient address or payment URI input.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecipientValidation {
    /// UI validation state:
    /// - `0` = Empty / neutral
    /// - `1` = Valid external address or Payment URI (mint green)
    /// - `2` = Invalid address, wrong network, or malformed Payment URI (red)
    /// - `3` = Valid address belonging to this wallet (mint green border + own-wallet callout)
    pub state_code: i32,
    /// Short status label displayed inline beside the Recipient field label.
    pub status: String,
    /// Optional contextual notice shown beneath the input (own-wallet note or prior-tx history).
    pub notice: String,
    /// Privacy-masked variant of `notice` (omits DCR amounts when Hide Balances is active).
    pub notice_masked: String,
    /// First 5 characters of the validated target address (highlighted in mint).
    pub addr_prefix: String,
    /// Space-separated 5-character middle groups of the validated target address.
    pub addr_middle: String,
    /// Last 5 characters of the validated target address (highlighted in mint).
    pub addr_suffix: String,
}

/// Splits a Decred address into `(prefix_5, chunked_middle, suffix_5)` for
/// high-contrast visual verification (e.g. `DscUJ` · `cXSPz Zh2tB uNHtG VfC4N 12QDv` · `egtMZ`).
///
/// Returns empty strings if `raw` is not ASCII or shorter than 12 characters.
#[must_use]
pub fn split_address_for_display(raw: &str) -> (String, String, String) {
    let trimmed = raw.trim();
    if !trimmed.is_ascii() || trimmed.len() < 12 {
        return (String::new(), String::new(), String::new());
    }
    let prefix = trimmed[..5].to_string();
    let suffix = trimmed[trimmed.len() - 5..].to_string();
    let mid_slice = &trimmed[5..trimmed.len() - 5];
    let mut middle = String::with_capacity(mid_slice.len() + mid_slice.len() / 5);
    for (i, chunk) in mid_slice.as_bytes().chunks(5).enumerate() {
        if i > 0 {
            middle.push(' ');
        }
        if let Ok(s) = std::str::from_utf8(chunk) {
            middle.push_str(s);
        }
    }
    (prefix, middle, suffix)
}

/// Returns true if `trimmed` uses `decred:` payment URI syntax or query parameters.
#[must_use]
pub fn is_payment_uri_syntax(trimmed: &str) -> bool {
    (trimmed.len() >= 7
        && trimmed
            .as_bytes()
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"decred:")))
        || trimmed.contains('?')
}

/// Validates optional `?amount=`, `?memo=`, and `?op_return=` query parameters
/// on a parsed payment URI, returning the formatted DCR amount when present.
///
/// # Errors
/// Returns a concise user-facing error if the URI amount or OP_RETURN parameters
/// are invalid or conflicting.
pub fn validate_payment_uri_extras(parsed: &ParsedPaymentUri) -> Result<Option<String>, String> {
    let formatted_amt = if let Some(raw_amt) = parsed.amount.as_deref() {
        let atoms = Atoms::parse_dcr(raw_amt).map_err(|err| match err {
            "amount has more than 8 decimal places" => {
                "Payment URI amount has more than 8 decimal places".to_string()
            }
            "amount overflows range" => {
                "Payment URI amount exceeds 21,000,000 DCR max supply".to_string()
            }
            _ => "Invalid payment URI amount".to_string(),
        })?;
        if atoms.0 <= 0 {
            return Err("Payment URI amount must be greater than zero".to_string());
        }
        if atoms.0 > MAX_DCR_ATOMS {
            return Err("Payment URI amount exceeds 21,000,000 DCR max supply".to_string());
        }
        Some(atoms.format_input())
    } else {
        None
    };
    let _ = resolve_uri_op_return(parsed.op_return_hex.as_deref(), parsed.memo.as_deref())?;
    Ok(formatted_amt)
}

/// Formats a [`RecipientValidation`] for a valid address belonging to one of
/// this wallet's own accounts, optionally annotated with prior local usage.
#[must_use]
pub fn format_own_address_validation(
    address: &str,
    acct_name: &str,
    is_change: bool,
    is_uri: bool,
    history: Option<(AddressHistorySummary, &str)>,
) -> RecipientValidation {
    let trimmed_acct = acct_name.trim();
    let scope = match (trimmed_acct.is_empty(), is_change) {
        (false, true) => format!("{trimmed_acct} · change"),
        (false, false) => trimmed_acct.to_string(),
        (true, true) => "change".to_string(),
        (true, false) => "this wallet".to_string(),
    };
    let status = if is_uri {
        format!("Payment URI · Own address ({scope})")
    } else {
        format!("Own wallet address ({scope})")
    };
    let acct_desc = match (trimmed_acct.is_empty(), is_change) {
        (false, true) => format!("your own \"{trimmed_acct}\" account (change address)"),
        (false, false) => format!("your own \"{trimmed_acct}\" account"),
        (true, true) => "this wallet (change address)".to_string(),
        (true, false) => "this wallet".to_string(),
    };
    let notice = if let Some((hist, rel_time)) = history
        && hist.total_count() > 0
    {
        let total = hist.total_count();
        let times = if total == 1 {
            "used once before".to_string()
        } else {
            format!("used {total}× before")
        };
        let when = if rel_time.trim().is_empty() {
            String::new()
        } else {
            format!(" · last {}", rel_time.trim())
        };
        format!(
            "Belongs to {acct_desc} ({times}{when}) — funds stay in this wallet; reusing addresses reduces privacy."
        )
    } else {
        format!("Belongs to {acct_desc} (unused) — funds stay in this wallet (mining fee only).")
    };
    let (addr_prefix, addr_middle, addr_suffix) = split_address_for_display(address);
    RecipientValidation {
        state_code: 3,
        status,
        notice_masked: notice.clone(),
        notice,
        addr_prefix,
        addr_middle,
        addr_suffix,
    }
}

/// Formats a [`RecipientValidation`] for a valid external Decred address or
/// payment URI, optionally noting prior outgoing transactions to that address.
#[must_use]
pub fn format_external_address_validation(
    address: &str,
    net_name: &str,
    is_uri: bool,
    uri_amt: Option<&str>,
    history: Option<(AddressHistorySummary, &str)>,
) -> RecipientValidation {
    let status = if is_uri {
        match uri_amt {
            Some(amt) => format!("Valid {net_name} URI · {amt} DCR"),
            None => format!("Valid {net_name} Payment URI"),
        }
    } else {
        format!("Valid {net_name} address")
    };
    let (notice, notice_masked) = if let Some((hist, rel_time)) = history
        && hist.sent_count > 0
    {
        let times = if hist.sent_count == 1 {
            "Previously sent to this address".to_string()
        } else {
            format!("Previously sent to this address {}×", hist.sent_count)
        };
        let when = if rel_time.trim().is_empty() {
            String::new()
        } else {
            format!("last {}", rel_time.trim())
        };
        let amt_part = if hist.last_amount.0 > 0 {
            format!("{} DCR", hist.last_amount.format_short())
        } else {
            String::new()
        };
        let detail_full = match (when.is_empty(), amt_part.is_empty()) {
            (false, false) => format!(" ({when} · {amt_part})"),
            (false, true) => format!(" ({when})"),
            (true, false) => format!(" ({amt_part})"),
            (true, true) => String::new(),
        };
        let detail_masked = if when.is_empty() {
            String::new()
        } else {
            format!(" ({when})")
        };
        (
            format!("{times}{detail_full} — reusing addresses can link payments on-chain."),
            format!("{times}{detail_masked} — reusing addresses can link payments on-chain."),
        )
    } else {
        (String::new(), String::new())
    };
    let (addr_prefix, addr_middle, addr_suffix) = split_address_for_display(address);
    RecipientValidation {
        state_code: 1,
        status,
        notice,
        notice_masked,
        addr_prefix,
        addr_middle,
        addr_suffix,
    }
}

/// Maximum number of tickets permitted in a single unmixed manual purchase request.
pub const MAX_MANUAL_TICKET_COUNT: u32 = 1_000;

/// Maximum number of tickets permitted in a single StakeShuffle mixed purchase
/// request (`dcroxide_mixing::MAX_MCOUNT` / `dcrd/mixing.MaxMcount`).
pub const MAX_MIXED_MANUAL_TICKET_COUNT: u32 = 16;

/// Preview of a pending manual PoS ticket purchase prior to final user confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketPurchasePreview {
    /// Number of tickets requested (`1..=MAX_MANUAL_TICKET_COUNT`, or
    /// `1..=MAX_MIXED_MANUAL_TICKET_COUNT` when mixing is enabled).
    pub count: u32,
    /// Current per-ticket stake difficulty price in atoms.
    pub ticket_price: Atoms,
    /// Total ticket principal cost (`count * ticket_price`) in atoms.
    pub total_ticket_cost: Atoms,
    /// Source account index funding the purchase.
    pub source_account: u32,
    /// Source account display name (e.g. `"mixed"` or `"default"`).
    pub source_account_name: String,
    /// Spendable unlocked balance available in the source account in atoms.
    pub available_balance: Atoms,
    /// Maximum whole tickets currently affordable (capped at
    /// [`MAX_MIXED_MANUAL_TICKET_COUNT`] when mixing, else [`MAX_MANUAL_TICKET_COUNT`]).
    pub max_affordable: u32,
    /// Active VSP label (e.g. `"dcrvsp.com (1.5% fee)"`, `"Auto-VSP"`, or `"Solo (Simnet)"`).
    pub vsp_label: String,
    /// Whether StakeShuffle mixed-funds routing is enabled for this purchase.
    pub mixing_enabled: bool,
    /// Optional blocking validation message explaining why this purchase cannot
    /// currently proceed (e.g. insufficient balance, locked UTXOs, count > 16
    /// under mixing, or missing separate VSP-fee UTXO in `mixed`).
    pub validation_error: Option<String>,
}

/// Parses and validates a user-entered ticket quantity (`1..=MAX_MANUAL_TICKET_COUNT`).
///
/// # Errors
/// Returns a clear user-facing error if empty, non-numeric, zero, or above
/// [`MAX_MANUAL_TICKET_COUNT`].
pub fn parse_ticket_count(input: &str) -> Result<u32, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Enter the number of tickets to purchase".to_string());
    }
    if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "Enter a whole number between 1 and {MAX_MANUAL_TICKET_COUNT}"
        ));
    }
    let count = trimmed
        .parse::<u32>()
        .map_err(|_| format!("Maximum {MAX_MANUAL_TICKET_COUNT} tickets per manual purchase"))?;
    if count == 0 {
        return Err("Ticket count must be at least 1".to_string());
    }
    if count > MAX_MANUAL_TICKET_COUNT {
        return Err(format!(
            "Maximum {MAX_MANUAL_TICKET_COUNT} tickets per manual purchase"
        ));
    }
    Ok(count)
}

/// Preview of a pending send transaction prior to final user confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendPreview {
    /// Decoded recipient address.
    pub recipient: String,
    /// Send amount in atoms.
    pub amount: Atoms,
    /// Estimated transaction fee in atoms.
    pub estimated_fee: Atoms,
    /// Source account index.
    pub source_account: u32,
    /// Source account display name.
    pub source_account_name: String,
    /// Optional canonical lowercase hex payload for an attached 0-DCR `OP_RETURN` output.
    pub op_return_hex: Option<String>,
    /// Optional decoded printable UTF-8 memo preview of `op_return_hex` for user verification.
    pub op_return_text: Option<String>,
}

/// Parsed `decred:` payment URI or plain Decred address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPaymentUri {
    /// Target Decred address string.
    pub address: String,
    /// Optional prefilled amount string from `?amount=...`.
    pub amount: Option<String>,
    /// Optional raw hex payload from `?op_return=<hex>`.
    pub op_return_hex: Option<String>,
    /// Optional UTF-8 text memo from `?memo=<text>`.
    pub memo: Option<String>,
}

/// Maximum query-value length decoded from a single `decred:` URI parameter.
const MAX_URI_PARAM_BYTES: usize = 2048;

fn percent_decode_uri_value(raw: &str) -> Option<String> {
    if raw.len() > MAX_URI_PARAM_BYTES {
        return None;
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Encodes a byte slice as lowercase hexadecimal.
#[must_use]
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    koban_services::dcrtime::encode_hex_lower(bytes)
}

/// Parses either a plain Decred address (`Ds...`, `Ts...`) or a BIP-21-style
/// `decred:<address>?amount=<dcr>&op_return=<hex>&memo=<text>` payment URI.
#[must_use]
pub fn parse_decred_uri(raw: &str) -> ParsedPaymentUri {
    let trimmed = raw.trim();
    let without_fragment = match trimmed.split_once('#') {
        Some((before, _)) => before,
        None => trimmed,
    };
    let without_scheme = if without_fragment.len() >= 7
        && without_fragment
            .as_bytes()
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"decred:"))
    {
        let rest = &without_fragment[7..];
        rest.strip_prefix("//").unwrap_or(rest)
    } else {
        without_fragment
    };
    let (addr_part, query_part) = match without_scheme.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (without_scheme, None),
    };
    let mut amount = None;
    let mut op_return_hex = None;
    let mut memo = None;
    if let Some(q) = query_part {
        for pair in q.split('&').take(32) {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            let is_amount = k.eq_ignore_ascii_case("amount");
            let is_op_return =
                k.eq_ignore_ascii_case("op_return") || k.eq_ignore_ascii_case("opreturn");
            let is_memo = k.eq_ignore_ascii_case("memo");
            if !(is_amount || is_op_return || is_memo) {
                continue;
            }
            let Some(decoded) = percent_decode_uri_value(v) else {
                continue;
            };
            let val = decoded.trim();
            if val.is_empty() {
                continue;
            }
            if is_amount {
                amount = Some(val.to_string());
            } else if is_op_return {
                op_return_hex = Some(val.to_string());
            } else if is_memo {
                memo = Some(val.to_string());
            }
        }
    }
    ParsedPaymentUri {
        address: addr_part.trim().to_string(),
        amount,
        op_return_hex,
        memo,
    }
}

/// Parses and validates an optional `OP_RETURN` hex payload against Decred's
/// 256-byte standard null-data carrier limit (`MaxDataCarrierSizeV0`).
///
/// Empty or whitespace-only input returns `Ok(None)`. An optional `0x` / `0X`
/// prefix is stripped.
///
/// # Errors
/// Returns a user-facing error if the hex string is empty after `0x`, has an
/// odd length, contains non-hex characters, or exceeds 256 bytes.
pub fn parse_op_return_hex(hex_raw: &str) -> Result<Option<Vec<u8>>, String> {
    let trimmed = hex_raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if stripped.is_empty() {
        return Err("OP_RETURN data cannot be empty".to_string());
    }
    if !stripped.len().is_multiple_of(2) {
        return Err("OP_RETURN hex must have an even number of hex digits".to_string());
    }
    let max_bytes = dcroxide_txscript::stdscript::MAX_DATA_CARRIER_SIZE_V0;
    let bytes = stripped.as_bytes();
    let scan_limit = bytes.len().min(max_bytes * 2 + 2);
    if !bytes[..scan_limit].iter().all(|b| hex_nibble(*b).is_some()) {
        return Err("OP_RETURN data must be valid hexadecimal".to_string());
    }
    if bytes.len() / 2 > max_bytes {
        return Err(format!(
            "OP_RETURN payload exceeds Decred's {max_bytes}-byte standard limit"
        ));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let Some(hi) = hex_nibble(pair[0]) else {
            return Err("OP_RETURN data must be valid hexadecimal".to_string());
        };
        let Some(lo) = hex_nibble(pair[1]) else {
            return Err("OP_RETURN data must be valid hexadecimal".to_string());
        };
        out.push((hi << 4) | lo);
    }
    Ok(Some(out))
}

/// Parses and validates an optional UTF-8 `OP_RETURN` text memo against Decred's
/// 256-byte standard null-data carrier limit (`MaxDataCarrierSizeV0`).
///
/// Empty or whitespace-only input returns `Ok(None)`.
///
/// # Errors
/// Returns a user-facing error if the UTF-8 byte length exceeds 256 bytes.
pub fn parse_op_return_text(text_raw: &str) -> Result<Option<Vec<u8>>, String> {
    let trimmed = text_raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let max_bytes = dcroxide_txscript::stdscript::MAX_DATA_CARRIER_SIZE_V0;
    let bytes = trimmed.as_bytes();
    if bytes.len() > max_bytes {
        return Err(format!(
            "OP_RETURN memo exceeds Decred's {max_bytes}-byte standard limit ({} bytes)",
            bytes.len()
        ));
    }
    Ok(Some(bytes.to_vec()))
}

/// Parses an optional `OP_RETURN` input string using the selected [`OpReturnInputMode`].
///
/// # Errors
/// Returns a user-facing error if the payload is malformed or exceeds 256 bytes.
pub fn parse_op_return_input(
    raw: &str,
    mode: OpReturnInputMode,
) -> Result<Option<Vec<u8>>, String> {
    match mode {
        OpReturnInputMode::Hex => parse_op_return_hex(raw),
        OpReturnInputMode::Text => parse_op_return_text(raw),
    }
}

/// Returns a printable UTF-8 preview of `OP_RETURN` payload bytes if the payload
/// is non-empty valid UTF-8 free of control and Unicode bidi-override characters.
#[must_use]
pub fn decode_printable_op_return_utf8(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let safe = text.chars().all(|c| {
        !c.is_control()
            && !matches!(
                c,
                '\u{061C}'
                    | '\u{200E}'
                    | '\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
            )
    });
    safe.then(|| text.to_string())
}

/// Formats a compact live byte-counter / validation status string for the Send
/// composer's `OP_RETURN` input field, returning `(label, is_error)`.
#[must_use]
pub fn format_op_return_input_status(raw: &str, mode: OpReturnInputMode) -> (String, bool) {
    let max_bytes = dcroxide_txscript::stdscript::MAX_DATA_CARRIER_SIZE_V0;
    match parse_op_return_input(raw, mode) {
        Ok(None) => (format!("0 / {max_bytes} B"), false),
        Ok(Some(bytes)) => (format!("{} / {max_bytes} B", bytes.len()), false),
        Err(_) => match mode {
            OpReturnInputMode::Text => (
                format!("{} / {max_bytes} B · exceeds limit", raw.trim().len()),
                true,
            ),
            OpReturnInputMode::Hex => {
                let trimmed = raw.trim();
                let stripped = trimmed
                    .strip_prefix("0x")
                    .or_else(|| trimmed.strip_prefix("0X"))
                    .unwrap_or(trimmed);
                if stripped.is_empty() {
                    ("Empty after 0x".to_string(), true)
                } else if !stripped.len().is_multiple_of(2) {
                    ("Invalid hex (odd digits)".to_string(), true)
                } else if !stripped.bytes().all(|b| hex_nibble(b).is_some()) {
                    ("Invalid hex".to_string(), true)
                } else {
                    (
                        format!("{} / {max_bytes} B · exceeds limit", stripped.len() / 2),
                        true,
                    )
                }
            }
        },
    }
}

/// Resolves an `OP_RETURN` payload encoded inside a `decred:` payment URI's
/// `?op_return=<hex>` and/or `?memo=<text>` parameters, failing closed if both
/// are present and decode to different bytes.
///
/// # Errors
/// Returns a user-facing error if either parameter is invalid or if both are
/// present with conflicting payload bytes.
pub fn resolve_uri_op_return(
    uri_op_return_hex: Option<&str>,
    uri_memo: Option<&str>,
) -> Result<Option<Vec<u8>>, String> {
    let from_hex = match uri_op_return_hex {
        Some(raw) => parse_op_return_hex(raw)?,
        None => None,
    };
    let from_memo = match uri_memo {
        Some(raw) => parse_op_return_text(raw)?,
        None => None,
    };
    match (from_hex, from_memo) {
        (Some(a), Some(b)) if a != b => Err(
            "Conflicting ?op_return= and ?memo= parameters in decred: URI — keep only one"
                .to_string(),
        ),
        (Some(a), _) => Ok(Some(a)),
        (None, Some(b)) => Ok(Some(b)),
        (None, None) => Ok(None),
    }
}

/// Resolves an optional `OP_RETURN` payload from a parsed `decred:` URI
/// (`?op_return=` / `?memo=`) and an explicit input field parsed with `mode`,
/// rejecting conflicting non-empty payloads.
///
/// # Errors
/// Returns an error if any payload is malformed, exceeds 256 bytes, or if the
/// URI and explicit field specify different payload bytes.
pub fn resolve_op_return_payload_with_mode(
    uri_op_return_hex: Option<&str>,
    uri_memo: Option<&str>,
    explicit_op_return: &str,
    mode: OpReturnInputMode,
) -> Result<Option<Vec<u8>>, String> {
    let from_uri = resolve_uri_op_return(uri_op_return_hex, uri_memo)?;
    let from_field = parse_op_return_input(explicit_op_return, mode)?;
    match (from_uri, from_field) {
        (Some(a), Some(b)) if a != b => Err(
            "Conflicting OP_RETURN data in URI and OP_RETURN field — clear one before sending"
                .to_string(),
        ),
        (_, Some(b)) => Ok(Some(b)),
        (Some(a), None) => Ok(Some(a)),
        (None, None) => Ok(None),
    }
}

/// Resolves an optional `OP_RETURN` hex payload from both a parsed `decred:` URI
/// and an explicit hex input field, rejecting conflicting non-empty values.
///
/// # Errors
/// Returns an error if either hex string is invalid or if both are provided
/// with different decoded payloads.
pub fn resolve_op_return_payload(
    uri_op_return: Option<&str>,
    explicit_op_return: &str,
) -> Result<Option<Vec<u8>>, String> {
    resolve_op_return_payload_with_mode(
        uri_op_return,
        None,
        explicit_op_return,
        OpReturnInputMode::Hex,
    )
}

/// Resolves a Decred send amount from both an optional `decred:` URI `?amount=`
/// query parameter and the explicit `Amount (DCR)` field, failing closed when
/// both are non-empty and encode different atom amounts.
///
/// # Errors
/// Returns a user-facing error if either amount string is malformed, neither is
/// provided, or both are provided with conflicting atom amounts.
pub fn resolve_send_amount(
    uri_amount: Option<&str>,
    explicit_amount: &str,
) -> Result<Atoms, String> {
    let from_uri = match uri_amount.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            if raw.contains(',') {
                return Err("invalid numeric amount".to_string());
            }
            Some(Atoms::parse_dcr(raw).map_err(str::to_string)?)
        }
        None => None,
    };
    let from_field = if explicit_amount.trim().is_empty() {
        None
    } else {
        Some(Atoms::parse_dcr(explicit_amount).map_err(str::to_string)?)
    };
    match (from_uri, from_field) {
        (Some(a), Some(b)) if a != b => Err(
            "Conflicting amount in decred: URI and Amount field — clear one before sending"
                .to_string(),
        ),
        (_, Some(b)) => Ok(b),
        (Some(a), None) => Ok(a),
        (None, None) => Atoms::parse_dcr("").map_err(str::to_string),
    }
}

/// Builds a standard version-0 provably-pruneable `OP_RETURN` script (`STNullData`)
/// carrying `data` (at most 256 bytes) using `dcroxide_txscript`.
///
/// # Errors
/// Returns a user-facing error if `data` exceeds 256 bytes or fails script assembly.
pub fn build_op_return_script(data: &[u8]) -> Result<Vec<u8>, String> {
    dcroxide_txscript::stdscript::provably_pruneable_script_v0(data)
        .map_err(|err| format!("Invalid OP_RETURN payload: {err}"))
}

/// Extracts the raw pushed payload bytes from a standard version-0 `OP_RETURN`
/// null-data script, returning `None` if `script_version != 0` or `script` is
/// not a canonical null-data script.
#[must_use]
pub fn extract_op_return_payload(script_version: u16, script: &[u8]) -> Option<Vec<u8>> {
    if script_version != 0 || !dcroxide_txscript::stdscript::is_null_data_script_v0(script) {
        return None;
    }
    match script {
        [0x6a] | [0x6a, 0x00] => Some(Vec::new()),
        [0x6a, 0x4f] => Some(vec![0x81]),
        [0x6a, op @ 0x51..=0x60] => Some(vec![op - 0x50]),
        [0x6a, len @ 0x01..=0x4b, rest @ ..] if rest.len() == usize::from(*len) => {
            Some(rest.to_vec())
        }
        [0x6a, 0x4c, len, rest @ ..] if rest.len() == usize::from(*len) => Some(rest.to_vec()),
        [0x6a, 0x4d, lo, hi, rest @ ..]
            if rest.len() == usize::from(u16::from_le_bytes([*lo, *hi])) =>
        {
            Some(rest.to_vec())
        }
        _ => None,
    }
}

/// Formats wallet transactions into a Decrediton-compatible RFC-4180 CSV string.
#[must_use]
pub fn format_transactions_csv(transactions: &[TxRecord]) -> String {
    format_transactions_csv_with_notes(transactions, &std::collections::BTreeMap::new())
}

/// Formats wallet transactions into an RFC-4180 CSV string, appending a `note`
/// column populated from local private transaction notes when present.
#[must_use]
pub fn format_transactions_csv_with_notes(
    transactions: &[TxRecord],
    tx_notes: &std::collections::BTreeMap<String, String>,
) -> String {
    let has_notes = !tx_notes.is_empty();
    let mut out = if has_notes {
        String::from(
            "timestamp,txid,type,account,amount_dcr,fee_dcr,confirmations,block_height,counterparty,note\n",
        )
    } else {
        String::from(
            "timestamp,txid,type,account,amount_dcr,fee_dcr,confirmations,block_height,counterparty\n",
        )
    };
    for tx in transactions {
        let kind = match tx.kind {
            TxKind::Received => "received",
            TxKind::Sent => "sent",
            TxKind::TicketPurchase => "ticket_purchase",
            TxKind::TicketVote => "ticket_vote",
            TxKind::TicketRevocation => "ticket_revocation",
            TxKind::VspFee => "vsp_fee",
            TxKind::CoinJoinMix => "coinjoin_mix",
            TxKind::SelfTransfer => "self_transfer",
        };
        let block = tx
            .block_height
            .map_or_else(|| "unmined".to_string(), |h| h.to_string());
        let ts = if tx.timestamp_unix > 0 {
            format_utc_iso8601(tx.timestamp_unix)
        } else {
            tx.timestamp.clone()
        };
        if has_notes {
            let note = tx_notes
                .get(&tx.txid.to_ascii_lowercase())
                .map(String::as_str)
                .unwrap_or("");
            out.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{}\n",
                csv_escape(&ts),
                csv_escape(&tx.txid),
                kind,
                csv_escape(&tx.account),
                tx.amount.format_precise().replace(',', ""),
                tx.fee.format_precise().replace(',', ""),
                tx.confirmations,
                block,
                csv_escape(&tx.counterparty),
                csv_escape(note),
            ));
        } else {
            out.push_str(&format!(
                "{},{},{},{},{},{},{},{},{}\n",
                csv_escape(&ts),
                csv_escape(&tx.txid),
                kind,
                csv_escape(&tx.account),
                tx.amount.format_precise().replace(',', ""),
                tx.fee.format_precise().replace(',', ""),
                tx.confirmations,
                block,
                csv_escape(&tx.counterparty),
            ));
        }
    }
    out
}

/// Formats all PoS vote reward transactions into an RFC-4180 staking income CSV
/// for tax/accounting records (newest first).
#[must_use]
pub fn format_staking_income_csv(
    transactions: &[TxRecord],
    currency: FiatCurrency,
    rate_minor_units: i64,
) -> String {
    let fiat_header = match currency {
        FiatCurrency::Off => "fiat_value".to_string(),
        other => format!("spot_value_{}", other.code().to_ascii_lowercase()),
    };
    let mut out =
        format!("date_utc,vote_txid,account,reward_dcr,block_height,confirmations,{fiat_header}\n");
    for tx in transactions {
        if tx.kind != TxKind::TicketVote {
            continue;
        }
        let ts = if tx.timestamp_unix > 0 {
            format_utc_iso8601(tx.timestamp_unix)
        } else {
            tx.timestamp.clone()
        };
        let block = tx
            .block_height
            .map_or_else(|| "unmined".to_string(), |h| h.to_string());
        let fiat_cell = if currency != FiatCurrency::Off && rate_minor_units > 0 {
            currency.format_plain_value(tx.amount, rate_minor_units)
        } else {
            String::new()
        };
        out.push_str(&format!(
            "{},{},{},{},{},{},{}\n",
            csv_escape(&ts),
            csv_escape(&tx.txid),
            csv_escape(&tx.account),
            tx.amount.format_precise().replace(',', ""),
            block,
            tx.confirmations,
            csv_escape(&fiat_cell),
        ));
    }
    out
}

/// Display fiat or BTC spot currency for balance and amount conversions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FiatCurrency {
    /// US Dollar (`$`, 2 decimals).
    #[default]
    Usd,
    /// Euro (`€`, 2 decimals).
    Eur,
    /// British Pound (`£`, 2 decimals).
    Gbp,
    /// Canadian Dollar (`CA$`, 2 decimals).
    Cad,
    /// Japanese Yen (`¥`, 0 decimals).
    Jpy,
    /// Bitcoin (`₿`, 8 decimals / satoshis).
    Btc,
    /// Fiat conversion disabled (DCR-only display).
    Off,
}

impl FiatCurrency {
    /// Slint selector index (`0..=6`).
    #[must_use]
    pub const fn ui_code(self) -> i32 {
        match self {
            Self::Usd => 0,
            Self::Eur => 1,
            Self::Gbp => 2,
            Self::Cad => 3,
            Self::Jpy => 4,
            Self::Btc => 5,
            Self::Off => 6,
        }
    }

    /// Parses a Slint selector index (`0..=6`).
    #[must_use]
    pub const fn from_ui_code(code: i32) -> Self {
        match code {
            1 => Self::Eur,
            2 => Self::Gbp,
            3 => Self::Cad,
            4 => Self::Jpy,
            5 => Self::Btc,
            6 => Self::Off,
            _ => Self::Usd,
        }
    }

    /// Canonical `settings.toml` key string.
    #[must_use]
    pub const fn settings_key(self) -> &'static str {
        match self {
            Self::Usd => "usd",
            Self::Eur => "eur",
            Self::Gbp => "gbp",
            Self::Cad => "cad",
            Self::Jpy => "jpy",
            Self::Btc => "btc",
            Self::Off => "off",
        }
    }

    /// Parses a `settings.toml` currency key.
    #[must_use]
    pub fn from_settings_key(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "eur" => Self::Eur,
            "gbp" => Self::Gbp,
            "cad" => Self::Cad,
            "jpy" => Self::Jpy,
            "btc" => Self::Btc,
            "off" => Self::Off,
            _ => Self::Usd,
        }
    }

    /// Uppercase display ticker (`"USD"`, `"EUR"`, ..., `"BTC"`, `"OFF"`).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Usd => "USD",
            Self::Eur => "EUR",
            Self::Gbp => "GBP",
            Self::Cad => "CAD",
            Self::Jpy => "JPY",
            Self::Btc => "BTC",
            Self::Off => "OFF",
        }
    }

    /// Lowercase API query code, or `None` when disabled.
    #[must_use]
    pub const fn api_code(self) -> Option<&'static str> {
        match self {
            Self::Off => None,
            other => Some(other.settings_key()),
        }
    }

    /// Leading currency symbol (`"$"`, `"€"`, `"£"`, `"CA$"`, `"¥"`, `""`).
    #[must_use]
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Usd => "$",
            Self::Eur => "€",
            Self::Gbp => "£",
            Self::Cad => "CA$",
            Self::Jpy => "¥",
            Self::Btc | Self::Off => "",
        }
    }

    /// Minor-unit scale factor per 1 whole unit (`100` for cents, `1` for JPY, `1e8` for BTC).
    #[must_use]
    pub const fn minor_scale(self) -> i128 {
        match self {
            Self::Usd | Self::Eur | Self::Gbp | Self::Cad => 100,
            Self::Jpy => 1,
            Self::Btc => 100_000_000,
            Self::Off => 1,
        }
    }

    /// Formats an [`Atoms`] balance with hero tilde prefix & ticker (e.g. `"~ $64,281.00 USD"`).
    #[must_use]
    pub fn format_hero_balance(self, atoms: Atoms, rate_minor_units: i64) -> String {
        if self == Self::Off {
            return String::new();
        }
        if rate_minor_units <= 0 {
            return format!("Rate unavailable · {}", self.code());
        }
        format!(
            "~ {}{} {}",
            self.symbol(),
            self.format_plain_grouped(atoms, rate_minor_units),
            self.code()
        )
    }

    /// Formats a compact inline preview (e.g. `"~ $75.68"`, `"~ 0.001555 BTC"`).
    #[must_use]
    pub fn format_compact(self, atoms: Atoms, rate_minor_units: i64) -> String {
        if self == Self::Off || rate_minor_units <= 0 {
            return String::new();
        }
        let grouped = self.format_plain_grouped(atoms, rate_minor_units);
        if self == Self::Btc {
            format!("~ {grouped} BTC")
        } else {
            format!("~ {}{grouped}", self.symbol())
        }
    }

    /// Formats a plain numeric value without currency symbol or commas (for CSV or inputs).
    #[must_use]
    pub fn format_plain_value(self, atoms: Atoms, rate_minor_units: i64) -> String {
        self.format_plain_grouped(atoms, rate_minor_units)
            .replace(',', "")
    }

    fn format_plain_grouped(self, atoms: Atoms, rate_minor_units: i64) -> String {
        let neg = atoms.0 < 0;
        let abs_atoms = i128::from(atoms.0.unsigned_abs());
        let rate = i128::from(rate_minor_units.max(0));
        let half = i128::from(ATOMS_PER_DCR) / 2;
        let minor =
            (abs_atoms.saturating_mul(rate).saturating_add(half)) / i128::from(ATOMS_PER_DCR);
        let sign = if neg && minor > 0 { "-" } else { "" };
        match self {
            Self::Usd | Self::Eur | Self::Gbp | Self::Cad => {
                let whole = (minor / 100).min(i128::from(u64::MAX)) as u64;
                let frac = (minor % 100) as u64;
                format!("{sign}{}.{frac:02}", format_with_commas(whole))
            }
            Self::Jpy => {
                let whole = minor.min(i128::from(u64::MAX)) as u64;
                format!("{sign}{}", format_with_commas(whole))
            }
            Self::Btc => {
                let whole = (minor / 100_000_000).min(i128::from(u64::MAX)) as u64;
                let frac = (minor % 100_000_000) as u64;
                let full = format!("{frac:08}");
                let trimmed = full.trim_end_matches('0');
                let shown = if trimmed.len() <= 4 {
                    &full[..4]
                } else {
                    trimmed
                };
                format!("{sign}{}.{shown}", format_with_commas(whole))
            }
            Self::Off => String::new(),
        }
    }

    /// Converts a user-typed currency amount string (e.g. `"50"`, `"12.50"`) into
    /// exact [`Atoms`] using `rate_minor_units` (`minor units per 1 DCR`).
    ///
    /// # Errors
    /// Returns a concise error string if the input is malformed, negative, or exceeds limits.
    pub fn parse_input_to_atoms(
        self,
        raw: &str,
        rate_minor_units: i64,
    ) -> Result<Atoms, &'static str> {
        if self == Self::Off || rate_minor_units <= 0 {
            return Err("exchange rate unavailable");
        }
        let cleaned = raw
            .trim()
            .trim_start_matches(['$', '€', '£', '¥', '₿'])
            .trim();
        if cleaned.is_empty() {
            return Err("amount is empty");
        }
        if cleaned.starts_with('-') {
            return Err("amount must be non-negative");
        }
        let unsigned = cleaned
            .strip_prefix('+')
            .unwrap_or(cleaned)
            .replace(',', "");
        let (whole_s, frac_s) = match unsigned.split_once('.') {
            Some((w, f)) => (w, f),
            None => (unsigned.as_str(), ""),
        };
        if (whole_s.is_empty() && frac_s.is_empty())
            || !whole_s.bytes().all(|b| b.is_ascii_digit())
            || !frac_s.bytes().all(|b| b.is_ascii_digit())
        {
            return Err("invalid numeric amount");
        }
        let max_frac = match self {
            Self::Jpy => 0,
            Self::Btc => 8,
            _ => 2,
        };
        if frac_s.len() > max_frac {
            return Err(match self {
                Self::Jpy => "JPY does not support decimal places",
                Self::Btc => "amount has more than 8 decimal places",
                _ => "max 2 decimal places for fiat",
            });
        }
        let whole: i128 = if whole_s.is_empty() {
            0
        } else {
            whole_s.parse().map_err(|_| "amount overflows range")?
        };
        let frac: i128 = if max_frac == 0 {
            0
        } else {
            let mut padded = String::with_capacity(max_frac);
            padded.push_str(frac_s);
            while padded.len() < max_frac {
                padded.push('0');
            }
            padded.parse().map_err(|_| "invalid numeric amount")?
        };
        let scale = self.minor_scale();
        let total_minor = whole
            .checked_mul(scale)
            .and_then(|w| w.checked_add(frac))
            .ok_or("amount overflows range")?;
        let rate = i128::from(rate_minor_units);
        let atoms = total_minor
            .checked_mul(i128::from(ATOMS_PER_DCR))
            .and_then(|num| num.checked_add(rate / 2))
            .map(|num| num / rate)
            .ok_or("amount overflows range")?;
        if atoms > i128::from(MAX_DCR_ATOMS) {
            return Err("amount overflows range");
        }
        Ok(Atoms(atoms as i64))
    }
}

/// Saved local address book contact entry (persisted in `<wallet-dir>/koban-metadata.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactEntry {
    /// Human-readable contact label (e.g. `"Cold Vault"`, `"Alice"`).
    pub label: String,
    /// Decred Base58 address.
    pub address: String,
    /// Optional local note (e.g. `"Hardware backup address"`).
    #[serde(default)]
    pub note: String,
    /// Creation UNIX timestamp in seconds.
    #[serde(default)]
    pub created_at: i64,
}

/// Spendable or frozen UTXO entry exposed for Coin Control & the UTXO Inspector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtxoRecord {
    /// Canonical outpoint identifier (`"<txid>:<vout>"`).
    pub outpoint_key: String,
    /// Funding transaction ID.
    pub txid: String,
    /// Short display txid (`89ab...12cd:0`).
    pub short_outpoint: String,
    /// Output index within `txid`.
    pub vout: u32,
    /// BIP-44 account index.
    pub account_index: u32,
    /// Account display name (`mixed`, `unmixed`, `default`, etc.).
    pub account_name: String,
    /// Receiving address holding this UTXO.
    pub address: String,
    /// UTXO value in atoms.
    pub amount: Atoms,
    /// Number of confirmations (`0` = mempool).
    pub confirmations: u32,
    /// True if held in the StakeShuffle `"mixed"` privacy account.
    pub is_mixed: bool,
    /// True if frozen by the user in local metadata.
    pub frozen: bool,
}

/// Single monthly bar in the Staking Statistics 6-month reward breakdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonthlyRewardBar {
    /// Short calendar month label (e.g. `"Aug"`, `"Sep"`).
    pub month_label: String,
    /// Total vote rewards earned during that UTC month.
    pub amount: Atoms,
    /// Normalized bar height in per-mille (`0..=1000`).
    pub height_milli: u16,
}

/// Computes a 6-month UTC calendar bar chart of `TxKind::TicketVote` rewards.
#[must_use]
pub fn compute_monthly_reward_bars(txs: &[TxRecord], now_unix: i64) -> Vec<MonthlyRewardBar> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let effective_now = if now_unix > 0 {
        now_unix
    } else {
        txs.iter().map(|t| t.timestamp_unix).max().unwrap_or(0)
    };
    if effective_now <= 0 {
        return Vec::new();
    }
    let (end_y, end_m, _) = civil_from_days(effective_now.div_euclid(86_400));
    let mut ym_slots: [(i64, i64, i64); 6] = [(0, 1, 0); 6];
    let end_total_months = end_y * 12 + end_m - 1;
    for (idx, slot) in ym_slots.iter_mut().enumerate() {
        let m_abs = end_total_months - (5 - idx as i64);
        let y = m_abs.div_euclid(12);
        let m = m_abs.rem_euclid(12) + 1;
        *slot = (y, m, 0);
    }
    for tx in txs {
        if tx.kind != TxKind::TicketVote || tx.amount.0 <= 0 || tx.timestamp_unix <= 0 {
            continue;
        }
        let (ty, tm, _) = civil_from_days(tx.timestamp_unix.div_euclid(86_400));
        for slot in &mut ym_slots {
            if slot.0 == ty && slot.1 == tm {
                slot.2 = slot.2.saturating_add(tx.amount.0);
                break;
            }
        }
    }
    let max_atoms = ym_slots.iter().map(|s| s.2).max().unwrap_or(0);
    ym_slots
        .iter()
        .map(|&(_, m, sum)| {
            let height_milli = if max_atoms > 0 && sum > 0 {
                let ratio = ((i128::from(sum) * 1000) / i128::from(max_atoms)).clamp(80, 1000);
                ratio as u16
            } else {
                0
            };
            MonthlyRewardBar {
                month_label: MONTHS[(m as usize).saturating_sub(1).min(11)].to_string(),
                amount: Atoms(sum),
                height_milli,
            }
        })
        .collect()
}

/// Formats the Poisson expected wait time until the wallet's next PoS vote
/// given `live_tickets` and the network's mean vote duration (`expected_vote_secs`).
#[must_use]
pub fn format_next_vote_eta(live_tickets: u32, expected_vote_secs: u64) -> String {
    if live_tickets == 0 || expected_vote_secs == 0 {
        return String::new();
    }
    let eta_secs = expected_vote_secs / u64::from(live_tickets);
    format!(
        "~{} next vote",
        format_vote_duration_compact(eta_secs.max(60))
    )
}

fn csv_escape(field: &str) -> String {
    // Neutralize spreadsheet formula injection (CWE-1236) on untrusted text cells.
    let needs_formula_guard = field
        .as_bytes()
        .first()
        .is_some_and(|&b| matches!(b, b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r'));
    let guarded = if needs_formula_guard {
        format!("'{field}")
    } else {
        field.to_string()
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

/// Preferred external block explorer (disabled automatically in Strict Privacy mode).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlockExplorer {
    /// `data.dcr.pw` (Decred Koban default).
    #[default]
    DataDcrPw,
    /// `dcrdata.org` (optional alternative).
    DcrdataOrg,
}

impl BlockExplorer {
    /// Human-readable domain label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::DataDcrPw => "data.dcr.pw",
            Self::DcrdataOrg => "dcrdata.org",
        }
    }

    /// Builds a transaction URL for the given network (`None` on local simnet).
    #[must_use]
    pub fn tx_url(self, network_name: &str, txid: &str) -> Option<String> {
        let base = match (self, network_name) {
            (Self::DataDcrPw, "Mainnet") => "https://data.dcr.pw",
            (Self::DataDcrPw, "Testnet3") => "https://testnet.data.dcr.pw",
            (Self::DcrdataOrg, "Mainnet") => "https://dcrdata.org",
            (Self::DcrdataOrg, "Testnet3") => "https://testnet.dcrdata.org",
            _ => return None,
        };
        Some(format!("{base}/tx/{}", txid.trim()))
    }
}

/// Network and privacy settings persisted across sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkPrivacyConfig {
    /// Synchronization engine (`SPV`, managed `dcroxide`, or external RPC).
    pub sync_mode: SyncBackendMode,
    /// Network privacy transport (`Direct`, `BuiltInArti`, or `ExternalSocks5`).
    pub tor_mode: TorMode,
    /// Preferred external block explorer (`data.dcr.pw` default, or `dcrdata.org`).
    pub block_explorer: BlockExplorer,
    /// Arti bootstrap progress percentage (`0..=100`).
    pub arti_bootstrap_pct: u8,
    /// External SOCKS5 proxy address (e.g. `"127.0.0.1:9050"`).
    pub socks5_addr: String,
    /// Enable per-connection Tor stream isolation credentials.
    pub tor_isolation: bool,
    /// Strict privacy mode: disables optional fiat rates & external explorers.
    pub strict_privacy: bool,
    /// Active network label (`Mainnet`, `Testnet3`, `Simnet`).
    pub network_name: String,
    /// Number of connected peers.
    pub peer_count: u32,
    /// Current synced block height.
    pub block_height: u32,
    /// Sync progress percentage (`0..=100`).
    pub sync_pct: u8,
    /// Human-readable live synchronization stage (e.g. `"Synced"`, `"Fetching headers"`).
    pub sync_stage: String,
    /// Whether the active wallet is watching-only (`dpub...`).
    pub watch_only: bool,
    /// Paired hardware wallet display label (e.g. `"Trezor Model T"`, `"Ledger Nano X"`), if any.
    pub hardware_device: Option<String>,
}

/// Verification and on-chain anchoring state of a `dcrtime` file/digest timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimestampStatus {
    /// Confirmed on the Decred blockchain with a locally verified Merkle proof
    /// returned by a live `dcrtime` verification query.
    Anchored,
    /// Merkle inclusion proof is internally consistent offline, but the claimed
    /// on-chain anchor transaction has not been verified against `dcrtime` or a node.
    UnverifiedAnchor,
    /// Accepted by `dcrtime` (either queued for hourly flush or broadcast awaiting confirmations).
    PendingAnchor,
    /// Digest has not been submitted to `dcrtime`.
    NotFound,
    /// Cryptographic Merkle proof failed local verification.
    InvalidProof,
}

/// Persisted `dcrtime` timestamp entry displayed in the Timestamps ledger and proof drawer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampRecord {
    /// Friendly filename (e.g. `"contract.pdf"`) or shortened SHA-256 label.
    pub label: String,
    /// Full 64-character lowercase SHA-256 hex digest.
    pub digest: String,
    /// Compact SHA-256 preview (`895add4e…5dae0f`).
    pub short_digest: String,
    /// Human-readable file size (e.g. `"2.4 MiB"`) or `"Pre-hashed SHA-256"`.
    pub file_size_label: String,
    /// Current anchor and verification status.
    pub status: TimestampStatus,
    /// Detailed status explanation shown in the proof drawer and verification verdict card.
    pub status_detail: String,
    /// Formatted UTC server receipt bucket timestamp (or `"—"`).
    pub server_timestamp_label: String,
    /// Server receipt bucket timestamp in UNIX seconds (`0` if unavailable).
    #[serde(default)]
    pub server_timestamp_unix: i64,
    /// Formatted UTC Decred block anchor timestamp (or `"Awaiting anchor"` / `"Confirming (2/6)"`).
    pub chain_timestamp_label: String,
    /// Decred block anchor timestamp in UNIX seconds (`0` while pending/unanchored).
    #[serde(default)]
    pub chain_timestamp_unix: i64,
    /// Full 64-character Decred anchor transaction hash (`""` while queued).
    pub txid: String,
    /// Compact anchor TxID preview (`"5e1d0621…0960d160"` or `"—"`).
    pub short_txid: String,
    /// Full 64-character Merkle root committed on-chain (`""` while queued).
    pub merkle_root: String,
    /// Whether the partial Merkle authentication path cryptographically verified locally.
    pub merkle_verified: bool,
    /// Number of leaves in the hourly `dcrtime` Merkle tree (`0` while queued).
    pub num_leaves: u32,
    /// `dcrtime` server host:port that issued or verified this proof.
    pub server_host: String,
    /// Pretty-printed canonical `dcrtime` `VerifyDigest` JSON proof.
    pub proof_json: String,
}

impl TimestampStatus {
    /// Machine-readable snake_case identifier used in CSV and JSON exports.
    #[must_use]
    pub const fn as_export_str(self) -> &'static str {
        match self {
            Self::Anchored => "anchored",
            Self::UnverifiedAnchor => "unverified_anchor",
            Self::PendingAnchor => "pending_anchor",
            Self::NotFound => "not_found",
            Self::InvalidProof => "invalid_proof",
        }
    }
}

impl TimestampRecord {
    /// Builds a [`TimestampRecord`] from an evaluated [`DcrtimeDigestReport`].
    #[must_use]
    pub fn from_report(
        label: String,
        file_size: Option<u64>,
        server_host: String,
        report: &DcrtimeDigestReport,
    ) -> Self {
        let short_digest = short_hex_id(&report.digest);
        let file_size_label = file_size
            .map(format_byte_size)
            .unwrap_or_else(|| "Pre-hashed SHA-256".to_string());
        let server_timestamp_label = format_utc_timestamp(report.server_timestamp);
        let short_txid = if report.transaction.is_empty() {
            "—".to_string()
        } else {
            short_hex_id(&report.transaction)
        };

        let (status, status_detail, chain_timestamp_label) = match &report.state {
            DcrtimeAnchorState::Anchored => {
                let chain_utc = format_utc_timestamp(report.chain_timestamp);
                let leaf_word = if report.num_leaves == 1 {
                    "leaf"
                } else {
                    "leaves"
                };
                if report.anchor_verified {
                    (
                        TimestampStatus::Anchored,
                        format!(
                            "Anchored on Decred · {chain_utc} · Merkle proof verified ({} {leaf_word})",
                            format_with_commas(u64::from(report.num_leaves))
                        ),
                        chain_utc,
                    )
                } else {
                    (
                        TimestampStatus::UnverifiedAnchor,
                        format!(
                            "Merkle proof consistent (anchor not verified on-chain) · claimed {chain_utc} ({} {leaf_word})",
                            format_with_commas(u64::from(report.num_leaves))
                        ),
                        format!("Unverified ({chain_utc})"),
                    )
                }
            }
            DcrtimeAnchorState::Confirming {
                confirmations,
                min_confirmations,
            } => {
                if report.anchor_verified {
                    (
                        TimestampStatus::PendingAnchor,
                        format!(
                            "Anchor tx broadcast ({confirmations}/{min_confirmations} confirmations) · Merkle proof verified locally"
                        ),
                        format!("Confirming ({confirmations}/{min_confirmations})"),
                    )
                } else {
                    (
                        TimestampStatus::UnverifiedAnchor,
                        format!(
                            "Merkle proof consistent (anchor not verified on-chain) · claimed {confirmations}/{min_confirmations} confirmations"
                        ),
                        "Unverified (offline)".to_string(),
                    )
                }
            }
            DcrtimeAnchorState::PendingServerFlush => (
                TimestampStatus::PendingAnchor,
                if report.server_timestamp > 0 {
                    format!(
                        "Received by dcrtime ({server_timestamp_label}) · queued for next hourly Decred anchor tx"
                    )
                } else {
                    "Received by dcrtime · queued for next hourly Decred anchor tx".to_string()
                },
                "Awaiting hourly anchor".to_string(),
            ),
            DcrtimeAnchorState::NotFound => (
                TimestampStatus::NotFound,
                "Digest not found on dcrtime — submit it to anchor on the Decred blockchain"
                    .to_string(),
                "—".to_string(),
            ),
            DcrtimeAnchorState::InvalidProof(reason) => (
                TimestampStatus::InvalidProof,
                format!("Merkle proof verification failed: {reason}"),
                if report.chain_timestamp > 0 {
                    format_utc_timestamp(report.chain_timestamp)
                } else {
                    "Invalid".to_string()
                },
            ),
        };

        Self {
            label,
            digest: report.digest.clone(),
            short_digest,
            file_size_label,
            status,
            status_detail,
            server_timestamp_label,
            server_timestamp_unix: report.server_timestamp.max(0),
            chain_timestamp_label,
            chain_timestamp_unix: report.chain_timestamp.max(0),
            txid: report.transaction.clone(),
            short_txid,
            merkle_root: report.merkle_root.clone(),
            merkle_verified: report.merkle_verified,
            num_leaves: report.num_leaves,
            server_host,
            proof_json: report.proof_json.clone(),
        }
    }
}

fn parse_utc_label_to_iso8601(label: &str) -> Option<String> {
    let trimmed = label.trim();
    let core = trimmed
        .strip_prefix("Unverified (")
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(trimmed);
    let bytes = core.as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b' '
        || bytes[13] != b':'
        || &bytes[16..20] != b" UTC"
    {
        return None;
    }
    if !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
        || !bytes[11..13].iter().all(u8::is_ascii_digit)
        || !bytes[14..16].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    Some(format!("{}T{}:00Z", &core[0..10], &core[11..16]))
}

fn resolve_timestamp_export_times_with_proof(
    rec: &TimestampRecord,
    proof_val: Option<&serde_json::Value>,
) -> (Option<i64>, Option<String>, Option<i64>, Option<String>) {
    let proof_digest = proof_val.and_then(|v| v.get("digests").and_then(|d| d.get(0)).or(Some(v)));
    let proof_server_unix = proof_digest
        .and_then(|v| v.get("servertimestamp"))
        .and_then(serde_json::Value::as_i64)
        .filter(|&t| t > 0);
    let proof_chain_unix = proof_digest
        .and_then(|v| v.get("chaininformation"))
        .and_then(|c| c.get("chaintimestamp"))
        .and_then(serde_json::Value::as_i64)
        .filter(|&t| t > 0);

    let server_unix = if rec.server_timestamp_unix > 0 {
        Some(rec.server_timestamp_unix)
    } else {
        proof_server_unix
    };
    let server_iso = server_unix
        .map(format_utc_iso8601)
        .or_else(|| parse_utc_label_to_iso8601(&rec.server_timestamp_label));

    let chain_unix = if rec.chain_timestamp_unix > 0 {
        Some(rec.chain_timestamp_unix)
    } else {
        proof_chain_unix
    };
    let chain_iso = chain_unix
        .map(format_utc_iso8601)
        .or_else(|| parse_utc_label_to_iso8601(&rec.chain_timestamp_label));

    (server_unix, server_iso, chain_unix, chain_iso)
}

fn resolve_timestamp_export_times(
    rec: &TimestampRecord,
) -> (Option<i64>, Option<String>, Option<i64>, Option<String>) {
    let proof_val = if (rec.server_timestamp_unix > 0 && rec.chain_timestamp_unix > 0)
        || rec.proof_json.trim().is_empty()
    {
        None
    } else {
        serde_json::from_str::<serde_json::Value>(&rec.proof_json).ok()
    };
    resolve_timestamp_export_times_with_proof(rec, proof_val.as_ref())
}

/// Formats tracked `dcrtime` timestamps into an RFC-4180 CSV table with
/// ISO-8601 UTC timestamps (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn format_timestamps_csv(records: &[TimestampRecord]) -> String {
    let mut out = String::from(
        "label,digest,status,server_timestamp,chain_timestamp,txid,merkle_root,merkle_verified,num_leaves,file_size,server_host\n",
    );
    for rec in records {
        let (_, server_iso, _, chain_iso) = resolve_timestamp_export_times(rec);
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{}\n",
            csv_escape(&rec.label),
            csv_escape(&rec.digest),
            rec.status.as_export_str(),
            csv_escape(server_iso.as_deref().unwrap_or("")),
            csv_escape(chain_iso.as_deref().unwrap_or("")),
            csv_escape(&rec.txid),
            csv_escape(&rec.merkle_root),
            rec.merkle_verified,
            rec.num_leaves,
            csv_escape(&rec.file_size_label),
            csv_escape(&rec.server_host),
        ));
    }
    out
}

#[derive(Serialize)]
struct TimestampsExportDocument {
    format: &'static str,
    exported_at: Option<String>,
    count: usize,
    timestamps: Vec<TimestampExportEntry>,
}

#[derive(Serialize)]
struct TimestampExportEntry {
    label: String,
    digest: String,
    status: &'static str,
    status_detail: String,
    file_size: String,
    server_timestamp: Option<String>,
    server_timestamp_unix: Option<i64>,
    chain_timestamp: Option<String>,
    chain_timestamp_unix: Option<i64>,
    txid: Option<String>,
    merkle_root: Option<String>,
    merkle_verified: bool,
    num_leaves: u32,
    server_host: String,
    proof: Option<serde_json::Value>,
}

/// Formats tracked `dcrtime` timestamps and their embedded Merkle proofs into
/// a pretty-printed JSON document with ISO-8601 UTC timestamps.
///
/// # Errors
/// Returns an error if JSON serialization fails.
pub fn format_timestamps_json(
    records: &[TimestampRecord],
    exported_at_unix: i64,
) -> Result<String, String> {
    let timestamps = records
        .iter()
        .map(|rec| {
            let proof = if rec.proof_json.trim().is_empty() {
                None
            } else {
                serde_json::from_str::<serde_json::Value>(&rec.proof_json).ok()
            };
            let (server_unix, server_iso, chain_unix, chain_iso) =
                resolve_timestamp_export_times_with_proof(rec, proof.as_ref());
            TimestampExportEntry {
                label: rec.label.clone(),
                digest: rec.digest.clone(),
                status: rec.status.as_export_str(),
                status_detail: rec.status_detail.clone(),
                file_size: rec.file_size_label.clone(),
                server_timestamp: server_iso,
                server_timestamp_unix: server_unix,
                chain_timestamp: chain_iso,
                chain_timestamp_unix: chain_unix,
                txid: (!rec.txid.is_empty()).then(|| rec.txid.clone()),
                merkle_root: (!rec.merkle_root.is_empty()).then(|| rec.merkle_root.clone()),
                merkle_verified: rec.merkle_verified,
                num_leaves: rec.num_leaves,
                server_host: rec.server_host.clone(),
                proof,
            }
        })
        .collect();
    let doc = TimestampsExportDocument {
        format: "decred-koban-timestamps-v1",
        exported_at: (exported_at_unix > 0).then(|| format_utc_iso8601(exported_at_unix)),
        count: records.len(),
        timestamps,
    };
    let mut json = serde_json::to_string_pretty(&doc)
        .map_err(|err| format!("Failed to encode timestamps JSON: {err}"))?;
    json.push('\n');
    Ok(json)
}

/// Formats a byte count using human-readable IEC units (`B`, `KiB`, `MiB`, `GiB`).
#[must_use]
pub fn format_byte_size(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{} B", format_with_commas(bytes))
    } else if b < MIB {
        format!("{:.1} KiB", b / KIB)
    } else if b < GIB {
        format!("{:.2} MiB", b / MIB)
    } else {
        format!("{:.2} GiB", b / GIB)
    }
}

/// Converts UTC Unix day count (`unix_secs.div_euclid(86_400)`) to `(year, month, day)`
/// using Howard Hinnant's civil-from-days integer algorithm.
const fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}

/// Formats a positive UNIX timestamp (seconds) as a UTC ISO-8601 calendar date
/// (`YYYY-MM-DD`) using Howard Hinnant's civil-from-days algorithm, or `"—"` when `<= 0`.
#[must_use]
pub fn format_utc_iso_date(unix_secs: i64) -> String {
    if unix_secs <= 0 {
        return "—".to_string();
    }
    let (year, month, day) = civil_from_days(unix_secs.div_euclid(86_400));
    format!("{year:04}-{month:02}-{day:02}")
}

/// Formats a positive UNIX timestamp (seconds) as `YYYY-MM-DD HH:MM UTC`
/// using Howard Hinnant's civil-from-days algorithm, or `"—"` when `<= 0`.
#[must_use]
pub fn format_utc_timestamp(unix_secs: i64) -> String {
    if unix_secs <= 0 {
        return "—".to_string();
    }
    let (year, month, day) = civil_from_days(unix_secs.div_euclid(86_400));
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02} UTC")
}

/// Formats a positive UNIX timestamp (seconds) as an RFC 3339 / ISO-8601 UTC
/// timestamp (`YYYY-MM-DDTHH:MM:SSZ`) for machine-readable exports such as CSV,
/// or an empty string when `<= 0`.
#[must_use]
pub fn format_utc_iso8601(unix_secs: i64) -> String {
    if unix_secs <= 0 {
        return String::new();
    }
    let (year, month, day) = civil_from_days(unix_secs.div_euclid(86_400));
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Formats a UNIX timestamp (seconds) as a compact UTC calendar label for chart
/// tooltips (`"Nov 28"` when `include_year` is false, `"Nov 28, 2026"` when true).
#[must_use]
pub fn format_short_utc_date(unix_secs: i64, include_year: bool) -> String {
    if unix_secs <= 0 {
        return "—".to_string();
    }
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (year, month, day) = civil_from_days(unix_secs.div_euclid(86_400));
    let mon = MONTHS[(month as usize).saturating_sub(1).min(11)];
    if include_year {
        format!("{mon} {day}, {year:04}")
    } else {
        format!("{mon} {day}")
    }
}

/// Validates the optional Receive DCR request amount input for live UI feedback
/// and payment URI embedding.
///
/// Returns `(validation_state, status_message)` matching `KobanInput`:
/// - `0`: neutral (empty input)
/// - `1`: valid (`0 < atoms <= MAX_DCR_ATOMS`)
/// - `2`: invalid (omitted from `?amount=` in the generated payment URI)
#[must_use]
pub fn validate_receive_request_amount(request_amount_input: &str) -> (i32, String) {
    let trimmed = request_amount_input.trim();
    if trimmed.is_empty() {
        return (0, String::new());
    }
    match Atoms::parse_dcr(trimmed) {
        Ok(atoms) if atoms.0 <= 0 => (2, "Amount must be greater than 0".to_string()),
        Ok(atoms) if atoms.0 > MAX_DCR_ATOMS => {
            (2, "Exceeds 21,000,000 DCR max supply".to_string())
        }
        Ok(_) => (1, "Embedded in QR & URI".to_string()),
        Err("amount has more than 8 decimal places") => (2, "Max 8 decimal places".to_string()),
        Err("amount overflows range") => (2, "Exceeds 21,000,000 DCR max supply".to_string()),
        Err("amount must be non-negative") => (2, "Amount must be positive".to_string()),
        Err(_) => (2, "Invalid DCR amount".to_string()),
    }
}

/// Validates the optional Receive DCR payment URI memo (`<= 256` UTF-8 bytes).
///
/// Returns `(validation_state, status_message)` matching `KobanInput`.
#[must_use]
pub fn validate_receive_memo(memo_input: &str) -> (i32, String) {
    let trimmed = memo_input.trim();
    if trimmed.is_empty() {
        return (0, String::new());
    }
    let len = trimmed.len();
    if len > 256 {
        (2, format!("Exceeds 256 B ({len} B)"))
    } else {
        (1, format!("{len} / 256 B"))
    }
}

/// Validates live Send DCR amount input in either DCR mode or Fiat input mode.
///
/// Returns `(validation_state, status_message, equivalent_preview, parsed_dcr_atoms)`:
/// - `0`: neutral (empty input)
/// - `1`: valid and within `spendable`
/// - `2`: invalid or exceeds `spendable`
#[must_use]
pub fn validate_send_amount_input(
    raw: &str,
    spendable: Atoms,
    fiat_mode: bool,
    currency: FiatCurrency,
    rate_minor_units: i64,
) -> (i32, String, String, Option<Atoms>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (0, String::new(), String::new(), None);
    }
    let parsed = if fiat_mode && currency != FiatCurrency::Off {
        currency.parse_input_to_atoms(trimmed, rate_minor_units)
    } else {
        Atoms::parse_dcr(trimmed)
    };
    match parsed {
        Ok(atoms) if atoms.0 <= 0 => (
            2,
            "Amount must be greater than 0".to_string(),
            String::new(),
            None,
        ),
        Ok(atoms) if atoms.0 > MAX_DCR_ATOMS => (
            2,
            "Exceeds 21,000,000 DCR max supply".to_string(),
            String::new(),
            None,
        ),
        Ok(atoms) => {
            let equiv = if fiat_mode && currency != FiatCurrency::Off {
                format!("~ {} DCR", atoms.format_precise())
            } else {
                currency.format_compact(atoms, rate_minor_units)
            };
            if atoms.0 > spendable.0 {
                (
                    2,
                    "Exceeds available balance".to_string(),
                    equiv,
                    Some(atoms),
                )
            } else {
                (1, String::new(), equiv, Some(atoms))
            }
        }
        Err("amount has more than 8 decimal places") => {
            (2, "Max 8 decimal places".to_string(), String::new(), None)
        }
        Err("max 2 decimal places for fiat") => {
            (2, "Max 2 decimal places".to_string(), String::new(), None)
        }
        Err("JPY does not support decimal places") => {
            (2, "Whole JPY only".to_string(), String::new(), None)
        }
        Err("amount overflows range") => (
            2,
            "Exceeds 21,000,000 DCR max supply".to_string(),
            String::new(),
            None,
        ),
        Err("amount must be non-negative") => (
            2,
            "Amount must be positive".to_string(),
            String::new(),
            None,
        ),
        Err("exchange rate unavailable") => (
            2,
            "Exchange rate unavailable".to_string(),
            String::new(),
            None,
        ),
        Err(_) => (2, "Invalid amount".to_string(), String::new(), None),
    }
}

/// Percent-encodes a payment URI query parameter value (RFC-3986 unreserved set).
fn percent_encode_uri_query(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Builds a canonical `decred:<address>` payment request URI with optional
/// `?amount=<dcr>` and `?memo=<encoded>` query parameters.
#[must_use]
pub fn build_receive_payment_uri_with_memo(
    address: &str,
    request_amount_input: &str,
    memo_input: &str,
) -> String {
    let addr = address.trim();
    if addr.is_empty() {
        return String::new();
    }
    let base = if addr
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"decred:"))
    {
        addr.to_string()
    } else if addr.starts_with('D') || addr.starts_with('T') || addr.starts_with('S') {
        format!("decred:{addr}")
    } else {
        return addr.to_string();
    };

    let mut params: Vec<String> = Vec::with_capacity(2);
    let amt_trimmed = request_amount_input.trim();
    if !amt_trimmed.is_empty()
        && let Ok(atoms) = Atoms::parse_dcr(amt_trimmed)
        && atoms.0 > 0
        && atoms.0 <= MAX_DCR_ATOMS
    {
        params.push(format!("amount={}", atoms.format_input()));
    }
    let memo_trimmed = memo_input.trim();
    if !memo_trimmed.is_empty() && memo_trimmed.len() <= 256 {
        params.push(format!("memo={}", percent_encode_uri_query(memo_trimmed)));
    }
    if params.is_empty() {
        base
    } else {
        let sep = if base.contains('?') { '&' } else { '?' };
        format!("{base}{sep}{}", params.join("&"))
    }
}

/// Builds a canonical `decred:<address>` or `decred:<address>?amount=<dcr>`
/// payment request URI for QR rendering and clipboard sharing.
#[must_use]
pub fn build_receive_payment_uri(address: &str, request_amount_input: &str) -> String {
    build_receive_payment_uri_with_memo(address, request_amount_input, "")
}

/// Complete immutable snapshot of wallet state pushed to the UI layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletSnapshot {
    /// Active wallet name.
    pub wallet_name: String,
    /// Whether wallet spending/mixing keys are locked.
    pub locked: bool,
    /// Whether balances are masked in the UI.
    pub hide_balances: bool,
    /// Active theme.
    pub theme: ThemeMode,
    /// Simulated or fetched USD price per DCR in cents (`1500` = `$15.00`).
    pub usd_cents_per_dcr: i64,
    /// Portfolio balance summary.
    pub balances: BalanceSummary,
    /// Active receive address.
    pub receive_address: String,
    /// StakeShuffle privacy status.
    pub mix: MixStatus,
    /// Automated staking configuration and telemetry.
    pub staking: StakingConfig,
    /// Network & Tor privacy status.
    pub network: NetworkPrivacyConfig,
    /// Transaction ledger (newest first).
    pub transactions: Vec<TxRecord>,
    /// Owned staking tickets.
    pub tickets: Vec<TicketRecord>,
    /// Politeia governance proposals.
    pub proposals: Vec<GovernanceProposal>,
    /// On-chain consensus agendas.
    pub agendas: Vec<ConsensusAgenda>,
    /// On-chain treasury spends.
    pub tspends: Vec<TreasurySpend>,
    /// Wallet accounts.
    pub accounts: Vec<AccountSummary>,
    /// Tracked `dcrtime` file/digest timestamps and proofs (newest first).
    pub timestamps: Vec<TimestampRecord>,
    /// Active `dcrtime` server endpoint label (`time.decred.org:49152` on Mainnet).
    pub dcrtime_server: String,
    /// Last verified `.redb` backup summary.
    pub last_backup_label: String,
    /// Recommended default BIP-44 source account index for spending.
    pub default_send_account: u32,
}

impl WalletSnapshot {
    /// Number of active Politeia proposals where the user has eligible tickets
    /// and has not yet cast a vote.
    #[must_use]
    pub fn proposals_needing_vote(&self) -> usize {
        self.proposals
            .iter()
            .filter(|p| {
                p.status == ProposalStatus::VotingActive
                    && p.eligible_tickets > 0
                    && p.user_vote == VoteChoice::Abstain
            })
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atoms_parse_and_format_exact() {
        assert_eq!(Atoms::parse_dcr("25").unwrap(), Atoms(2_500_000_000));
        assert_eq!(Atoms::parse_dcr("25.5").unwrap(), Atoms(2_550_000_000));
        assert_eq!(Atoms::parse_dcr("0.00012").unwrap(), Atoms(12_000));
        assert_eq!(
            Atoms::parse_dcr("4,285.40").unwrap().format_short(),
            "4,285.40"
        );
        assert_eq!(format_with_commas(0), "0");
        assert_eq!(format_with_commas(999), "999");
        assert_eq!(format_with_commas(1_000), "1,000");
        assert_eq!(format_with_commas(1_126_408), "1,126,408");
        assert!(Atoms::parse_dcr("-1").is_err());
        assert!(Atoms::parse_dcr("1.123456789").is_err());
        assert!(Atoms::parse_dcr("").is_err());

        for atoms in [1, 5_000, 12_000, 25_400, 123_456_789, 1_250_000_000] {
            let a = Atoms(atoms);
            assert_eq!(Atoms::parse_dcr(&a.format_exact()).unwrap(), a);
        }
        assert_eq!(Atoms(123_456_789).format_exact(), "1.23456789");
        assert_eq!(Atoms(5_000).format_exact(), "0.00005000");
        assert_eq!(Atoms(123_456_789).format_precise(), "1.23456789");
        assert_eq!(Atoms(2_540).format_precise(), "0.0000254");
        assert_eq!(Atoms(125_000_000_000).format_precise(), "1,250.0000");

        for (atoms, expected) in [
            (0, "0.00"),
            (500, "0.000005"),
            (2_540, "0.0000254"),
            (49_997_470, "0.4999747"),
            (100_000_000, "1.00"),
            (125_000_000_000, "1250.00"),
        ] {
            let a = Atoms(atoms);
            let formatted = a.format_input();
            assert_eq!(formatted, expected);
            assert!(!formatted.contains(','));
            assert_eq!(Atoms::parse_dcr(&formatted).unwrap(), a);
        }
    }

    #[test]
    fn balance_privacy_percentage() {
        let b = BalanceSummary {
            spendable: Atoms::from_dcr_cents(1120, 40),
            staked: Atoms::from_dcr_cents(3140, 0),
            mixing_immature: Atoms::from_dcr_cents(25, 0),
            mixed: Atoms::from_dcr_cents(4028, 20),
            unmixed: Atoms::from_dcr_cents(257, 20),
        };
        assert_eq!(b.total(), Atoms::from_dcr_cents(4285, 40));
        assert_eq!(b.privacy_percent(), 94);
    }

    #[test]
    fn parse_decred_uri_and_csv_export() {
        let parsed = parse_decred_uri("decred:Dsf8k2Q9mL4p?amount=12.5&label=Coffee");
        assert_eq!(parsed.address, "Dsf8k2Q9mL4p");
        assert_eq!(parsed.amount.as_deref(), Some("12.5"));

        let plain = parse_decred_uri("Dsf8k2Q9mL4p");
        assert_eq!(plain.address, "Dsf8k2Q9mL4p");
        assert_eq!(plain.amount, None);

        let csv = format_transactions_csv(&[
            TxRecord {
                txid: "abc123".to_string(),
                short_txid: "abc123".to_string(),
                kind: TxKind::Received,
                amount: Atoms::from_dcr_cents(10, 0),
                fee: Atoms(10_000),
                timestamp: "2h ago".to_string(),
                timestamp_unix: 1_700_000_000,
                account: "Mixed".to_string(),
                confirmations: 6,
                block_height: Some(100),
                address: "Ds...1".to_string(),
                counterparty: "Ds...1".to_string(),
                ticket_immature: false,
                vsp_ticket_hash: None,
            },
            TxRecord {
                txid: "def456".to_string(),
                short_txid: "def456".to_string(),
                kind: TxKind::Sent,
                amount: Atoms(-780_000),
                fee: Atoms(5_140),
                timestamp: "Today, 14:22".to_string(),
                timestamp_unix: 0,
                account: "default".to_string(),
                confirmations: 0,
                block_height: None,
                address: "Ds...2".to_string(),
                counterparty: "Ds...2".to_string(),
                ticket_immature: false,
                vsp_ticket_hash: None,
            },
            TxRecord {
                txid: "fee789".to_string(),
                short_txid: "fee789".to_string(),
                kind: TxKind::VspFee,
                amount: Atoms(-2_654),
                fee: Atoms(2_530),
                timestamp: "4m ago".to_string(),
                timestamp_unix: 1_700_000_060,
                account: "mixed".to_string(),
                confirmations: 1,
                block_height: Some(101),
                address: "Ts...vsp".to_string(),
                counterparty: "testnet-vsp.example.org".to_string(),
                ticket_immature: false,
                vsp_ticket_hash: Some("tk0001".to_string()),
            },
        ]);
        assert!(
            csv.contains("2023-11-14T22:13:20Z,abc123,received,Mixed,10.0000,0.0001,6,100,Ds...1"),
            "CSV must format real ISO-8601 UTC timestamp instead of relative age, got:\n{csv}"
        );
        assert!(
            !csv.contains("2h ago"),
            "CSV must not emit relative timestamps when unix seconds are present"
        );
        assert!(
            csv.contains("\"Today, 14:22\",def456,sent,default,-0.0078,0.0000514,0,unmined,Ds...2"),
            "CSV must preserve full precision for small fees and fall back only when unix_secs == 0, got:\n{csv}"
        );
        assert!(
            csv.contains(
                "2023-11-14T22:14:20Z,fee789,vsp_fee,mixed,-0.00002654,0.0000253,1,101,testnet-vsp.example.org"
            ),
            "CSV must export VSP fee records under type vsp_fee with full precision, got:\n{csv}"
        );
        assert_eq!(format_utc_iso8601(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(format_utc_iso8601(0), "");

        let anchored_proof = r#"{"id":"dcr-koban","digests":[{"digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","servertimestamp":1700000000,"flushtimestamp":1700003600,"result":1,"chaininformation":{"chaintimestamp":1700003725,"transaction":"1111111111111111111111111111111111111111111111111111111111111111","merkleroot":"2222222222222222222222222222222222222222222222222222222222222222"}}]}"#;
        let anchored_rec = TimestampRecord {
            label: "contract, v2.pdf".to_string(),
            digest: "a".repeat(64),
            short_digest: "aaaaaaaa…aaaaaa".to_string(),
            file_size_label: "1.50 MiB".to_string(),
            status: TimestampStatus::Anchored,
            status_detail: "Anchored on Decred".to_string(),
            server_timestamp_label: format_utc_timestamp(1_700_000_000),
            server_timestamp_unix: 0, // intentionally 0 to verify legacy proof_json fallback
            chain_timestamp_label: format_utc_timestamp(1_700_003_725),
            chain_timestamp_unix: 0,
            txid: "1".repeat(64),
            short_txid: "11111111…111111".to_string(),
            merkle_root: "2".repeat(64),
            merkle_verified: true,
            num_leaves: 4,
            server_host: "time.decred.org:49152".to_string(),
            proof_json: anchored_proof.to_string(),
        };
        let pending_rec = TimestampRecord {
            label: "draft.md".to_string(),
            digest: "b".repeat(64),
            short_digest: "bbbbbbbb…bbbbbb".to_string(),
            file_size_label: "12.0 KiB".to_string(),
            status: TimestampStatus::PendingAnchor,
            status_detail: "Queued".to_string(),
            server_timestamp_label: "2026-12-22 15:00 UTC".to_string(),
            server_timestamp_unix: 0, // intentionally 0 to verify legacy label fallback
            chain_timestamp_label: "Awaiting hourly anchor".to_string(),
            chain_timestamp_unix: 0,
            txid: String::new(),
            short_txid: "—".to_string(),
            merkle_root: String::new(),
            merkle_verified: false,
            num_leaves: 0,
            server_host: "time.decred.org:49152".to_string(),
            proof_json: String::new(),
        };

        let ts_csv = format_timestamps_csv(&[anchored_rec.clone(), pending_rec.clone()]);
        let ts_lines: Vec<&str> = ts_csv.lines().collect();
        assert_eq!(
            ts_lines[0],
            "label,digest,status,server_timestamp,chain_timestamp,txid,merkle_root,merkle_verified,num_leaves,file_size,server_host"
        );
        assert_eq!(
            ts_lines[1],
            format!(
                "\"contract, v2.pdf\",{},anchored,2023-11-14T22:13:20Z,2023-11-14T23:15:25Z,{},{},true,4,1.50 MiB,time.decred.org:49152",
                "a".repeat(64),
                "1".repeat(64),
                "2".repeat(64)
            )
        );
        assert_eq!(
            ts_lines[2],
            format!(
                "draft.md,{},pending_anchor,2026-12-22T15:00:00Z,,,,false,0,12.0 KiB,time.decred.org:49152",
                "b".repeat(64)
            )
        );

        let ts_json = format_timestamps_json(&[anchored_rec, pending_rec], 1_766_415_000).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&ts_json).unwrap();
        assert_eq!(parsed["format"], "decred-koban-timestamps-v1");
        assert_eq!(parsed["exported_at"], "2025-12-22T14:50:00Z");
        assert_eq!(parsed["count"], 2);
        assert_eq!(parsed["timestamps"][0]["status"], "anchored");
        assert_eq!(
            parsed["timestamps"][0]["chain_timestamp"],
            "2023-11-14T23:15:25Z"
        );
        assert_eq!(
            parsed["timestamps"][0]["chain_timestamp_unix"],
            1_700_003_725
        );
        assert_eq!(
            parsed["timestamps"][0]["proof"]["digests"][0]["chaininformation"]["chaintimestamp"],
            1_700_003_725
        );
        assert_eq!(parsed["timestamps"][1]["status"], "pending_anchor");
        assert_eq!(
            parsed["timestamps"][1]["server_timestamp"],
            "2026-12-22T15:00:00Z"
        );
        assert!(parsed["timestamps"][1]["chain_timestamp"].is_null());
        assert!(parsed["timestamps"][1]["proof"].is_null());

        assert_eq!(
            BlockExplorer::DataDcrPw
                .tx_url("Mainnet", "abcd")
                .as_deref(),
            Some("https://data.dcr.pw/tx/abcd")
        );
        assert_eq!(
            BlockExplorer::DcrdataOrg
                .tx_url("Testnet3", "abcd")
                .as_deref(),
            Some("https://testnet.dcrdata.org/tx/abcd")
        );
        assert_eq!(BlockExplorer::DataDcrPw.tx_url("Simnet", "abcd"), None);
    }

    #[test]
    fn staking_reward_series_computes_window_totals_and_zero_baseline() {
        let empty = StakingRewardSeries::empty();
        for range in &empty.ranges {
            assert_eq!(range.earned, Atoms::ZERO);
            assert_eq!(range.end_y_tenths, 1080);
            assert!(range.line_svg.contains("108.0"));
            assert!(range.area_svg.ends_with("L 0.0 120.0 Z"));
        }

        let now = 1_800_000_000i64;
        let day = 86_400i64;
        let events = [
            (now - 500 * day, Atoms::from_dcr_cents(20, 0).0),
            (now - 200 * day, Atoms::from_dcr_cents(15, 0).0),
            (now - 60 * day, Atoms::from_dcr_cents(10, 0).0),
            (now - 10 * day, Atoms::from_dcr_cents(5, 0).0),
        ];
        let series = StakingRewardSeries::from_events(&events, now);
        assert_eq!(series.ranges[0].earned, Atoms::from_dcr_cents(5, 0));
        assert_eq!(series.ranges[1].earned, Atoms::from_dcr_cents(15, 0));
        assert_eq!(series.ranges[2].earned, Atoms::from_dcr_cents(30, 0));
        assert_eq!(series.ranges[3].earned, Atoms::from_dcr_cents(50, 0));
        for range in &series.ranges {
            assert_eq!(range.end_y_tenths, 120);
            assert!(range.line_svg.starts_with("M 0.0 108.0"));
            assert!(range.line_svg.ends_with("294.0 12.0"));
            assert!(range.area_svg.ends_with("L 294.0 120.0 L 0.0 120.0 Z"));
            assert_eq!(range.hover_points.len(), 13);
            assert_eq!(range.hover_points[0].earned, Atoms::ZERO);
            assert_eq!(range.hover_points[0].y_tenths, 1080);
            assert_eq!(range.hover_points[12].earned, range.earned);
            assert_eq!(range.hover_points[12].y_tenths, 120);
            assert!(!range.hover_points[6].date_label.is_empty());
        }

        // Split-decimal balance formatting and payment request URI builder
        assert_eq!(
            Atoms::parse_dcr("4285.4").unwrap().format_split_short(),
            ("4,285".to_string(), ".40".to_string())
        );
        assert_eq!(
            Atoms::parse_dcr("4285.4").unwrap().format_split_precise(),
            ("4,285".to_string(), ".4000".to_string())
        );
        assert_eq!(
            Atoms::parse_dcr("0.12345678")
                .unwrap()
                .format_split_precise(),
            ("0".to_string(), ".12345678".to_string())
        );
        let built_uri = build_receive_payment_uri("Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx", "25");
        assert_eq!(
            built_uri,
            "decred:Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx?amount=25.00"
        );
        let reparsed = parse_decred_uri(&built_uri);
        assert_eq!(reparsed.address, "Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx");
        assert_eq!(reparsed.amount.as_deref(), Some("25.00"));
        assert_eq!(
            build_receive_payment_uri("Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx", ""),
            "decred:Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx"
        );
        // Request amount validation & max-supply / 8-decimal enforcement
        assert_eq!(validate_receive_request_amount(""), (0, String::new()));
        assert_eq!(
            validate_receive_request_amount("1.12345678"),
            (1, "Embedded in QR & URI".to_string())
        );
        assert_eq!(
            validate_receive_request_amount("1.123456789"),
            (2, "Max 8 decimal places".to_string())
        );
        assert_eq!(
            validate_receive_request_amount("21000000"),
            (1, "Embedded in QR & URI".to_string())
        );
        assert_eq!(
            build_receive_payment_uri("Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx", "21000000"),
            "decred:Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx?amount=21000000.00"
        );
        assert_eq!(
            validate_receive_request_amount("21000000.00000001"),
            (2, "Exceeds 21,000,000 DCR max supply".to_string())
        );
        assert_eq!(
            validate_receive_request_amount("111111111111"),
            (2, "Exceeds 21,000,000 DCR max supply".to_string())
        );
        assert_eq!(
            build_receive_payment_uri("Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx", "1111111111.12345678"),
            "decred:Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx"
        );
        assert_eq!(
            build_receive_payment_uri("Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx", "1.123456789"),
            "decred:Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx"
        );
        assert_eq!(
            validate_receive_request_amount("0"),
            (2, "Amount must be greater than 0".to_string())
        );
        assert_eq!(
            validate_receive_request_amount("-5"),
            (2, "Amount must be positive".to_string())
        );
        assert_eq!(
            validate_receive_request_amount("abc"),
            (2, "Invalid DCR amount".to_string())
        );
        let over_supply_uri =
            parse_decred_uri("decred:Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx?amount=21000000.00000001");
        assert!(
            validate_payment_uri_extras(&over_supply_uri)
                .unwrap_err()
                .contains("21,000,000 DCR")
        );
        let too_many_dec_uri =
            parse_decred_uri("decred:Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx?amount=1.123456789");
        assert!(
            validate_payment_uri_extras(&too_many_dec_uri)
                .unwrap_err()
                .contains("8 decimal places")
        );
        // Multi-currency formatting & fiat-to-atoms round-trip
        assert_eq!(
            FiatCurrency::Usd.format_hero_balance(Atoms(10 * ATOMS_PER_DCR), 1500),
            "~ $150.00 USD"
        );
        assert_eq!(
            FiatCurrency::Jpy.format_compact(Atoms(2 * ATOMS_PER_DCR), 2350),
            "~ ¥4,700"
        );
        assert_eq!(
            FiatCurrency::Btc.format_compact(Atoms(10 * ATOMS_PER_DCR), 15_550),
            "~ 0.001555 BTC"
        );
        assert_eq!(
            FiatCurrency::Usd
                .parse_input_to_atoms("$15.00", 1500)
                .unwrap(),
            Atoms(ATOMS_PER_DCR)
        );
        // Payment URI with memo
        assert_eq!(
            build_receive_payment_uri_with_memo(
                "Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx",
                "12.5",
                "Invoice #42"
            ),
            "decred:Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx?amount=12.50&memo=Invoice%20%2342"
        );
        assert_eq!(validate_receive_memo("hello").0, 1);
        assert_eq!(validate_receive_memo(&"a".repeat(257)).0, 2);
        // Live Send amount validation (DCR & Fiat modes)
        let (st_ok, _, equiv_ok, atoms_ok) = validate_send_amount_input(
            "2",
            Atoms(5 * ATOMS_PER_DCR),
            false,
            FiatCurrency::Usd,
            1500,
        );
        assert_eq!(st_ok, 1);
        assert_eq!(equiv_ok, "~ $30.00");
        assert_eq!(atoms_ok, Some(Atoms(2 * ATOMS_PER_DCR)));
        let (st_over, msg_over, _, _) = validate_send_amount_input(
            "10",
            Atoms(5 * ATOMS_PER_DCR),
            false,
            FiatCurrency::Usd,
            1500,
        );
        assert_eq!(st_over, 2);
        assert!(msg_over.contains("available"));
        let (st_fiat, _, equiv_fiat, atoms_fiat) = validate_send_amount_input(
            "30",
            Atoms(5 * ATOMS_PER_DCR),
            true,
            FiatCurrency::Usd,
            1500,
        );
        assert_eq!(st_fiat, 1);
        assert!(equiv_fiat.contains("2.0000 DCR"));
        assert_eq!(atoms_fiat, Some(Atoms(2 * ATOMS_PER_DCR)));
        // Next vote ETA & staking income CSV
        assert!(format_next_vote_eta(10, 28 * 86_400).contains("next vote"));
        assert_eq!(format_next_vote_eta(0, 28 * 86_400), "");
    }

    #[test]
    fn byte_size_and_utc_timestamp_formatters_work() {
        assert_eq!(format_byte_size(0), "0 B");
        assert_eq!(format_byte_size(842), "842 B");
        assert_eq!(format_byte_size(1536), "1.5 KiB");
        assert_eq!(format_byte_size(2 * 1024 * 1024), "2.00 MiB");
        assert_eq!(format_utc_timestamp(0), "—");
        assert_eq!(format_utc_timestamp(-10), "—");
        // 2020-02-21 00:57:15 UTC = 1582246635 -> 1582247835 = 2020-02-21 01:17 UTC
        assert_eq!(format_utc_timestamp(1_582_247_835), "2020-02-21 01:17 UTC");
        // Leap day: 2024-02-29 12:34:00 UTC = 1709210040
        assert_eq!(format_utc_timestamp(1_709_210_040), "2024-02-29 12:34 UTC");
    }

    #[test]
    fn parse_decred_uri_and_op_return_helpers_roundtrip() {
        let uri = "decred:Dsf8k2Q9mL4p?amount=12.5&op_return=00010203deadbeef%20";
        let parsed = parse_decred_uri(uri);
        assert_eq!(parsed.address, "Dsf8k2Q9mL4p");
        assert_eq!(parsed.amount.as_deref(), Some("12.5"));
        assert_eq!(parsed.op_return_hex.as_deref(), Some("00010203deadbeef"));

        // Uppercase / mixed-case scheme, optional //, query keys, and trailing #fragment
        let upper =
            parse_decred_uri("Decred://TsAddr123456?AMOUNT=1.25&OP_RETURN=0xCAFE#bridge-lock");
        assert_eq!(upper.address, "TsAddr123456");
        assert_eq!(upper.amount.as_deref(), Some("1.25"));
        assert_eq!(upper.op_return_hex.as_deref(), Some("0xCAFE"));

        // Single-byte small-int canonical encodings (OP_0, OP_1..OP_16, OP_1NEGATE, OP_DATA_1)
        assert_eq!(build_op_return_script(&[0x00]).unwrap(), vec![0x6a, 0x00]);
        assert_eq!(
            extract_op_return_payload(0, &[0x6a, 0x00]),
            Some(Vec::new())
        );
        assert_eq!(build_op_return_script(&[0x05]).unwrap(), vec![0x6a, 0x55]);
        assert_eq!(
            extract_op_return_payload(0, &[0x6a, 0x55]),
            Some(vec![0x05])
        );
        assert_eq!(build_op_return_script(&[0x81]).unwrap(), vec![0x6a, 0x4f]);
        assert_eq!(
            extract_op_return_payload(0, &[0x6a, 0x4f]),
            Some(vec![0x81])
        );
        assert_eq!(extract_op_return_payload(0, &[0x6a, 0x50]), None);

        // Validation boundaries: 38B, 75B (direct push), 76B (OP_PUSHDATA1), 256B (OP_PUSHDATA2)
        for len in [1usize, 38, 75, 76, 255, 256] {
            let payload: Vec<u8> = (0..len).map(|i| ((i * 7 + 0x11) & 0xff) as u8).collect();
            let hex = encode_hex_lower(&payload);
            assert_eq!(parse_op_return_hex(&hex).unwrap(), Some(payload.clone()));
            let script = build_op_return_script(&payload).unwrap();
            assert_eq!(script[0], 0x6a);
            assert_eq!(extract_op_return_payload(0, &script), Some(payload));
            assert_eq!(extract_op_return_payload(1, &script), None);
        }

        // Reject >256 bytes, odd length, non-hex, empty after 0x, and conflicting URI/field
        assert!(parse_op_return_hex(&"aa".repeat(257)).is_err());
        assert!(parse_op_return_hex("abc").is_err());
        assert!(parse_op_return_hex("zzzz").is_err());
        assert!(parse_op_return_hex("0x").is_err());
        assert_eq!(parse_op_return_hex("   ").unwrap(), None);
        assert!(resolve_op_return_payload(Some("aabb"), "ccdd").is_err());
        assert_eq!(
            resolve_op_return_payload(Some("aabb"), "AABB").unwrap(),
            Some(vec![0xaa, 0xbb])
        );
        assert_eq!(
            resolve_send_amount(Some("12.5"), "").unwrap(),
            Atoms(1_250_000_000)
        );
        assert_eq!(
            resolve_send_amount(None, "12.5").unwrap(),
            Atoms(1_250_000_000)
        );
        assert_eq!(
            resolve_send_amount(Some("12.50000000"), "12.5").unwrap(),
            Atoms(1_250_000_000)
        );
        assert!(resolve_send_amount(Some("25.5"), "1.0").is_err());
        assert!(resolve_send_amount(Some("not-a-number"), "1.0").is_err());
        assert!(resolve_send_amount(None, "").is_err());
        // Reject comma-decimal locale typos and commas inside decred: URI ?amount=
        assert!(Atoms::parse_dcr("1,2").is_err());
        assert!(Atoms::parse_dcr("12,34").is_err());
        assert!(Atoms::parse_dcr("1.2,3").is_err());
        assert_eq!(
            Atoms::parse_dcr("1,234.50").unwrap(),
            Atoms(123_450_000_000)
        );
        assert!(resolve_send_amount(Some("1,2"), "").is_err());
        assert!(resolve_send_amount(Some("1,234"), "").is_err());
    }

    #[test]
    fn parse_decred_uri_memo_and_utf8_op_return_modes_work() {
        // Maya / THORChain swap memo (raw =: and percent-encoded %3D%3A) and add-liquidity +:
        let swap_uri = "decred:DsVault1234567890?amount=5.5&memo==:BTC.BTC:bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
        let parsed = parse_decred_uri(swap_uri);
        assert_eq!(parsed.address, "DsVault1234567890");
        assert_eq!(parsed.amount.as_deref(), Some("5.5"));
        assert_eq!(parsed.op_return_hex, None);
        assert_eq!(
            parsed.memo.as_deref(),
            Some("=:BTC.BTC:bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh")
        );

        let encoded_uri = "decred:DsVault1234567890?amount=2&memo=%3D%3AETH.ETH%3A0xabc123%3A1000";
        let encoded_parsed = parse_decred_uri(encoded_uri);
        assert_eq!(
            encoded_parsed.memo.as_deref(),
            Some("=:ETH.ETH:0xabc123:1000")
        );

        // '+' must remain literal '+' for Maya/THOR add-liquidity memos (+:DCR.DCR:...)
        let lp_uri = "decred:DsVault1234567890?amount=10&memo=+:DCR.DCR:maya1abc123";
        let lp_parsed = parse_decred_uri(lp_uri);
        assert_eq!(lp_parsed.memo.as_deref(), Some("+:DCR.DCR:maya1abc123"));

        // Text mode parsing up to 256 bytes and rejecting 257 bytes
        let max_memo = "a".repeat(256);
        assert_eq!(
            parse_op_return_input(&max_memo, OpReturnInputMode::Text).unwrap(),
            Some(max_memo.as_bytes().to_vec())
        );
        assert!(parse_op_return_input(&"a".repeat(257), OpReturnInputMode::Text).is_err());
        assert_eq!(
            parse_op_return_input("   ", OpReturnInputMode::Text).unwrap(),
            None
        );

        // Matching URI ?memo= and explicit hex (or matching ?op_return= and ?memo=) succeed; conflicts reject
        let memo_str = "=:BTC.BTC:bc1qtest";
        let memo_hex = encode_hex_lower(memo_str.as_bytes());
        assert_eq!(
            resolve_op_return_payload_with_mode(
                Some(&memo_hex),
                Some(memo_str),
                "",
                OpReturnInputMode::Text,
            )
            .unwrap(),
            Some(memo_str.as_bytes().to_vec())
        );
        assert_eq!(
            resolve_op_return_payload_with_mode(
                None,
                Some(memo_str),
                &memo_hex,
                OpReturnInputMode::Hex,
            )
            .unwrap(),
            Some(memo_str.as_bytes().to_vec())
        );
        assert!(
            resolve_op_return_payload_with_mode(
                Some("00cafe"),
                Some(memo_str),
                "",
                OpReturnInputMode::Text,
            )
            .is_err()
        );
        assert!(
            resolve_op_return_payload_with_mode(
                None,
                Some(memo_str),
                "=:ETH.ETH:0xother",
                OpReturnInputMode::Text,
            )
            .is_err()
        );

        // Printable UTF-8 detection allows swap memos and rejects binary / bidi-override spoofing
        assert_eq!(
            decode_printable_op_return_utf8(memo_str.as_bytes()).as_deref(),
            Some(memo_str)
        );
        assert_eq!(decode_printable_op_return_utf8(&[0x00, 0xca, 0xfe]), None);
        assert_eq!(
            decode_printable_op_return_utf8("=:BTC.BTC:\u{202E}spoof".as_bytes()),
            None
        );

        // Live byte status formatting
        assert_eq!(
            format_op_return_input_status("", OpReturnInputMode::Text),
            ("0 / 256 B".to_string(), false)
        );
        assert_eq!(
            format_op_return_input_status(memo_str, OpReturnInputMode::Text),
            (format!("{} / 256 B", memo_str.len()), false)
        );
        assert!(format_op_return_input_status(&"x".repeat(257), OpReturnInputMode::Text).1);
        assert_eq!(
            format_op_return_input_status("0x00cafe", OpReturnInputMode::Hex),
            ("3 / 256 B".to_string(), false)
        );
        assert!(format_op_return_input_status("0x00caf", OpReturnInputMode::Hex).1);
    }

    #[test]
    fn utxo_consolidation_mode_defaults_to_same_address_and_maps_codes() {
        assert_eq!(
            UtxoConsolidationMode::default(),
            UtxoConsolidationMode::SameAddress
        );
        assert_eq!(
            UtxoConsolidationMode::from_code(0),
            UtxoConsolidationMode::SameAddress
        );
        assert_eq!(
            UtxoConsolidationMode::from_code(1),
            UtxoConsolidationMode::UnmixableDust
        );
        assert_eq!(
            UtxoConsolidationMode::from_code(2),
            UtxoConsolidationMode::FullNonMixed
        );
        assert_eq!(
            UtxoConsolidationMode::from_code(99),
            UtxoConsolidationMode::SameAddress
        );
    }

    #[test]
    fn parse_ticket_count_and_utc_iso_date_validate_boundaries() {
        assert_eq!(parse_ticket_count("1").unwrap(), 1);
        assert_eq!(parse_ticket_count(" 12 ").unwrap(), 12);
        assert_eq!(
            parse_ticket_count(&MAX_MANUAL_TICKET_COUNT.to_string()).unwrap(),
            MAX_MANUAL_TICKET_COUNT
        );
        assert!(parse_ticket_count("").is_err());
        assert!(parse_ticket_count("0").is_err());
        assert!(parse_ticket_count("-2").is_err());
        assert!(parse_ticket_count("1.5").is_err());
        assert!(parse_ticket_count("abc").is_err());
        assert!(parse_ticket_count(&(MAX_MANUAL_TICKET_COUNT + 1).to_string()).is_err());

        // 2026-12-22 00:00:00 UTC = 1_797_897_600
        assert_eq!(format_utc_iso_date(1_797_897_600), "2026-12-22");
        assert_eq!(format_utc_iso_date(1_454_889_600), "2016-02-08");
        assert_eq!(format_utc_iso_date(0), "—");

        // CSV formula neutralization (CWE-1236) and strict UTF-8 URI percent-decoding.
        assert_eq!(csv_escape("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0");
        assert_eq!(csv_escape("+1+1,2"), "\"'+1+1,2\"");
        assert_eq!(csv_escape("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(percent_decode_uri_value("%FF"), None);
        assert_eq!(percent_decode_uri_value("%2"), None);
    }

    #[test]
    fn staking_statistics_computes_distribution_yield_and_network_buckets() {
        const DAY: u64 = 86_400;
        const HOUR: u64 = 3_600;

        let empty = StakingStatistics::empty();
        assert_eq!(empty.total_tickets, 0);
        assert_eq!(empty.vote_success_rate_tenths, None);
        assert_eq!(empty.avg_vote_secs, None);
        assert_eq!(empty.realized_apy_tenths, None);
        assert_eq!(empty.vote_time_buckets[0].label, "0–7d");
        assert_eq!(empty.vote_time_buckets[5].label, "90–142d");
        assert!(empty.vote_time_buckets.iter().all(|b| b.count == 0));

        // Mainnet wallet with 6 timed voted tickets, 1 expired, 0 missed, 2 live, 1 immature.
        let durations = [2 * DAY, 10 * DAY, 20 * DAY, 30 * DAY, 60 * DAY, 100 * DAY];
        let ticket_price = Atoms::from_dcr_cents(200, 0).0;
        let reward_per_vote = Atoms::from_dcr_cents(1, 0).0;
        let stats = StakingStatistics::compute(StakingStatisticsInput {
            live_tickets: 2,
            immature_tickets: 1,
            voted_tickets: 6,
            missed_tickets: 0,
            expired_tickets: 1,
            revoked_other_tickets: 0,
            lifetime_rewards: Atoms(6 * reward_per_vote),
            total_vsp_fees_paid: Atoms(72_000),
            rewards_30d: Atoms(2 * reward_per_vote),
            rewards_1y: Atoms(6 * reward_per_vote),
            all_prices_sum_atoms: 10 * i128::from(ticket_price),
            all_prices_count: 10,
            voted_prices_sum_atoms: 6 * i128::from(ticket_price),
            voted_rewards_sum_atoms: 6 * i128::from(reward_per_vote),
            vote_durations_secs: &durations,
            active_staked: Atoms(3 * ticket_price),
            est_apy_pct: Some(6.0),
            expected_vote_secs: (8_192 + 256) * 300,
            expiry_secs: 40_960 * 300,
        });
        assert_eq!(stats.total_tickets, 10);
        assert_eq!(stats.revoked_total(), 1);
        assert_eq!(stats.vote_success_rate_tenths, Some(857)); // 6 / 7 = 85.7%
        assert_eq!(stats.avg_reward_per_vote, Atoms(reward_per_vote));
        assert_eq!(stats.avg_ticket_price, Atoms(ticket_price));
        assert_eq!(stats.total_staked_volume, Atoms(10 * ticket_price));
        assert_eq!(stats.avg_return_per_ticket_bps, Some(50)); // 0.50% per ticket
        assert_eq!(stats.fastest_vote_secs, Some(2 * DAY));
        assert_eq!(stats.slowest_vote_secs, Some(100 * DAY));
        assert_eq!(stats.median_vote_secs, Some(25 * DAY)); // midpoint(20d, 30d)
        assert_eq!(stats.avg_vote_secs, Some(37 * DAY)); // 222d / 6 = 37d
        assert!(stats.realized_apy_tenths.is_some());
        // 600 DCR staked * 6.0% = 36 DCR/yr, 3 DCR/mo
        assert_eq!(stats.projected_annual_rewards, Atoms::from_dcr_cents(36, 0));
        assert_eq!(stats.projected_monthly_rewards, Atoms::from_dcr_cents(3, 0));
        assert!(stats.vote_time_buckets.iter().all(|b| b.count == 1));
        assert!(
            stats
                .vote_time_buckets
                .iter()
                .all(|b| b.height_ratio_thousandths == 1_000)
        );

        // Fewer than 3 timed votes suppresses noisy realized APY while keeping per-ticket return.
        let small = StakingStatistics::compute(StakingStatisticsInput {
            live_tickets: 1,
            immature_tickets: 0,
            voted_tickets: 1,
            missed_tickets: 0,
            expired_tickets: 0,
            revoked_other_tickets: 0,
            lifetime_rewards: Atoms(reward_per_vote),
            total_vsp_fees_paid: Atoms::ZERO,
            rewards_30d: Atoms(reward_per_vote),
            rewards_1y: Atoms(reward_per_vote),
            all_prices_sum_atoms: 2 * i128::from(ticket_price),
            all_prices_count: 2,
            voted_prices_sum_atoms: i128::from(ticket_price),
            voted_rewards_sum_atoms: i128::from(reward_per_vote),
            vote_durations_secs: &[2 * DAY],
            active_staked: Atoms(ticket_price),
            est_apy_pct: Some(6.0),
            expected_vote_secs: (8_192 + 256) * 300,
            expiry_secs: 40_960 * 300,
        });
        assert_eq!(small.avg_return_per_ticket_bps, Some(50));
        assert_eq!(small.realized_apy_tenths, None);

        // Testnet3 uses sub-day/multi-day buckets matching its ~1.4d mean.
        let testnet = StakingStatistics::compute(StakingStatisticsInput {
            live_tickets: 0,
            immature_tickets: 0,
            voted_tickets: 2,
            missed_tickets: 0,
            expired_tickets: 0,
            revoked_other_tickets: 0,
            lifetime_rewards: Atoms::ZERO,
            total_vsp_fees_paid: Atoms::ZERO,
            rewards_30d: Atoms::ZERO,
            rewards_1y: Atoms::ZERO,
            all_prices_sum_atoms: 0,
            all_prices_count: 0,
            voted_prices_sum_atoms: 0,
            voted_rewards_sum_atoms: 0,
            vote_durations_secs: &[4 * HOUR, 36 * HOUR],
            active_staked: Atoms::ZERO,
            est_apy_pct: None,
            expected_vote_secs: (1_024 + 16) * 120,
            expiry_secs: 6_144 * 120,
        });
        assert_eq!(testnet.vote_time_buckets[0].label, "0–12h");
        assert_eq!(testnet.vote_time_buckets[0].count, 1);
        assert_eq!(testnet.vote_time_buckets[2].label, "1–2d");
        assert_eq!(testnet.vote_time_buckets[2].count, 1);

        assert_eq!(format_vote_duration_compact(45), "45s");
        assert_eq!(format_vote_duration_compact(900), "15.0m");
        assert_eq!(format_vote_duration_compact(18 * HOUR), "18.0h");
        assert_eq!(format_vote_duration_compact(26 * DAY + 12 * HOUR), "26.5d");
        assert_eq!(format_vote_duration_long(26 * DAY + 12 * HOUR), "26.5 days");
    }
}
