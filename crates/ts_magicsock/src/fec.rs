//! Pure-Rust GF(256) systematic micro-window Forward Error Correction (`k in 2..=8, m in 1..=2`)
//! and congestion-safe auto controller (`FecAutoController`).
//!
//! Wire framing (8-byte header, only when both peers advertise `keelscale.io/cap/udp-fec` and
//! local `--udp-fec != off`):
//! - `[0..2]`: Magic `0x4B, 0x46` (`"KF"`).
//! - `[2..4]`: `block_id: u16` (big-endian monotonic block sequence).
//! - `[4]`: `shard_idx: u8` (`0..k` = systematic data shard, `k..k+m` = GF(256) parity shard).
//! - `[5]`: `(k << 4) | (m & 0x0f)` (`k in 2..=8`, `m in 1..=2`).
//! - `[6..8]`: `orig_len: u16` (big-endian original payload length, `1..=MAX_FEC_SHARD_LEN`).
//!
//! Parity shards protect `[orig_len_be(2B) || payload]` zero-padded to the block's maximum data
//! shard length, so any recovered missing data shard restores its exact original length even when
//! packets within the same micro-block have variable lengths.

use core::{fmt, str::FromStr, time::Duration};
use std::{
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

use ring::{
    digest::{Context as Sha256Context, SHA256},
    hkdf::{HKDF_SHA256, KeyType as HkdfKeyType, Salt as HkdfSalt},
    hmac::{self, HMAC_SHA256},
};

/// 2-byte wire magic prefix (`"KF"`) distinguishing FEC-wrapped UDP payloads from WireGuard,
/// STUN, Disco, and Geneve frames.
pub const FEC_MAGIC: [u8; 2] = [0x4B, 0x46];

/// Fixed FEC wire header size in bytes.
pub const FEC_HEADER_LEN: usize = 8;

/// Truncated DH-keyed HMAC-SHA256 authentication tag size in bytes.
pub const FEC_TAG_LEN: usize = 8;

/// Authenticated FEC wire envelope prefix size (`8B FecHeader || 8B tag8`).
pub const FEC_ENVELOPE_LEN: usize = FEC_HEADER_LEN + FEC_TAG_LEN;

/// HKDF-SHA256 info domain separator for per-peer DH-keyed FEC authentication.
pub const FEC_AUTH_HKDF_INFO: &[u8] = b"keelscale-udp-fec-auth-v1";
const FEC_AUTH_HKDF_SALT: &[u8] = b"keelscale-udp-fec-auth-salt-v1";

/// Maximum single-shard payload length in bytes.
pub const MAX_FEC_SHARD_LEN: usize = 1500;

/// Maximum length of a length-prefixed parity-protected shard (`2B orig_len + payload`).
const MAX_PROTECTED_LEN: usize = 2 + MAX_FEC_SHARD_LEN;

/// Maximum framed FEC codec packet size (`header + 2B orig_len + payload`).
const MAX_WIRE_LEN: usize = FEC_HEADER_LEN + MAX_PROTECTED_LEN;

/// Maximum authenticated FEC wire envelope size (`8B header + 8B tag8 + 2B orig_len + payload`).
const MAX_ENVELOPE_WIRE_LEN: usize = FEC_ENVELOPE_LEN + MAX_PROTECTED_LEN;

/// Minimum systematic data shards per micro-block.
pub const MIN_FEC_K: u8 = 2;
/// Maximum systematic data shards per micro-block.
pub const MAX_FEC_K: u8 = 8;
/// Minimum parity shards per micro-block.
pub const MIN_FEC_M: u8 = 1;
/// Maximum parity shards per micro-block.
pub const MAX_FEC_M: u8 = 2;

/// Maximum total shards (`k + m`) in a single micro-block.
const MAX_FEC_SHARDS: usize = (MAX_FEC_K + MAX_FEC_M) as usize;

/// Number of active FEC blocks tracked concurrently in [`FecDecoder`].
pub const FEC_DECODER_RING_SIZE: usize = 8;

/// Minimum EWMA RTT (`60 ms`) required before [`FecAutoController`] engages FEC.
pub const FEC_AUTO_MIN_RTT: Duration = Duration::from_millis(60);
/// Minimum random packet loss percentage (`2%`) required to engage [`FecAutoController`].
pub const FEC_AUTO_ENGAGE_LOSS_MIN_PCT: u8 = 2;
/// Maximum random packet loss percentage (`8%`) allowed to engage [`FecAutoController`].
pub const FEC_AUTO_ENGAGE_LOSS_MAX_PCT: u8 = 8;
/// Severe congestion threshold (`> 15%`) that immediately disengages [`FecAutoController`].
pub const FEC_AUTO_CONGESTION_DISENGAGE_LOSS_PCT: u8 = 15;
/// Sustained low-loss duration (`30s` at `< 1%` loss) before [`FecAutoController`] disengages.
pub const FEC_AUTO_LOW_LOSS_HOLD: Duration = Duration::from_secs(30);

static FEC_RECOVERED_PACKETS_TOTAL: AtomicU64 = AtomicU64::new(0);
static FEC_PARITY_TX_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Total number of missing data packets recovered via GF(256) FEC across all peers.
pub fn fec_recovered_packets_total() -> u64 {
    FEC_RECOVERED_PACKETS_TOTAL.load(Ordering::Relaxed)
}

/// Total number of GF(256) FEC parity shards transmitted across all peers.
pub fn fec_parity_tx_total() -> u64 {
    FEC_PARITY_TX_TOTAL.load(Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// Clean-room GF(256) arithmetic over x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
// ---------------------------------------------------------------------------

const GF_POLY: u16 = 0x11D;

const fn build_gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i: usize = 0;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= GF_POLY;
        }
        i += 1;
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    (exp, log)
}

const GF_TABLES: ([u8; 512], [u8; 256]) = build_gf_tables();
const GF_EXP: &[u8; 512] = &GF_TABLES.0;
const GF_LOG: &[u8; 256] = &GF_TABLES.1;

/// Distinct nonzero Vandermonde coefficients `2^i` in GF(256) for parity shard 1 (`i in 0..8`).
/// Because all 8 values are distinct and nonzero, any 2x2 submatrix with parity 0 (`1`) and
/// parity 1 (`2^i`) has nonzero determinant `2^a ^ 2^b != 0` and is always invertible.
const PARITY1_COEFF: [u8; MAX_FEC_K as usize] = [1, 2, 4, 8, 16, 32, 64, 128];

#[inline]
const fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF_EXP[GF_LOG[a as usize] as usize + GF_LOG[b as usize] as usize]
    }
}

#[inline]
const fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        0
    } else {
        GF_EXP[255 - GF_LOG[a as usize] as usize]
    }
}

#[inline]
fn xor_slice(dst: &mut [u8], src: &[u8]) {
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= s;
    }
}

#[inline]
fn gf_mul_add_slice(dst: &mut [u8], src: &[u8], coeff: u8) {
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        xor_slice(dst, src);
        return;
    }
    let log_c = GF_LOG[coeff as usize] as usize;
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        if s != 0 {
            *d ^= GF_EXP[GF_LOG[s as usize] as usize + log_c];
        }
    }
}

// ---------------------------------------------------------------------------
// Public configuration, wire header, and error types
// ---------------------------------------------------------------------------

/// Operator policy for capability-negotiated UDP Forward Error Correction (`--udp-fec`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum FecMode {
    /// Disabled (default): zero header overhead and zero extra allocations.
    #[default]
    Off,
    /// Dynamic congestion-safe auto FEC (`8+1` for `2–4%` loss, `4+1` for `5–8%` loss when
    /// `RTT >= 60 ms`; disengages at `< 1%` for `>= 30s` or `> 15%`).
    Auto,
    /// Fixed `4+1` FEC whenever the peer advertises `keelscale.io/cap/udp-fec`.
    On,
}

impl FecMode {
    /// Canonical CLI/IPC string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Auto => "auto",
            Self::On => "on",
        }
    }

    /// Encode as a compact `u8` for lock-free atomic storage.
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Auto => 1,
            Self::On => 2,
        }
    }

    /// Decode from [`Self::to_u8`], defaulting unknown values to [`Self::Off`].
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::Auto,
            2 => Self::On,
            _ => Self::Off,
        }
    }
}

impl fmt::Display for FecMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FecMode {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "auto" => Ok(Self::Auto),
            "on" => Ok(Self::On),
            _ => Err("invalid udp-fec mode (expected off, auto, or on)"),
        }
    }
}

/// Active micro-block `(k, m)` parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FecParams {
    /// Systematic data shards per block (`2..=8`).
    pub k: u8,
    /// GF(256) parity shards per block (`1..=2`).
    pub m: u8,
}

/// Parsed 8-byte FEC wire header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecHeader {
    pub block_id: u16,
    pub shard_idx: u8,
    pub k: u8,
    pub m: u8,
    pub orig_len: u16,
}

/// Metadata delivered alongside each decoded or recovered data packet from [`FecDecoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecDecodedMeta {
    pub block_id: u16,
    pub shard_idx: u8,
    pub k: u8,
    pub m: u8,
    /// `true` if this packet was reconstructed via GF(256) parity rather than received directly.
    pub recovered: bool,
}

/// Errors returned by [`FecEncoder`] and [`FecDecoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FecError {
    InvalidParams,
    InvalidPayloadLen,
    MalformedHeader,
    ConflictingBlockParams,
}

/// Fast prefix check for whether a UDP datagram begins with [`FEC_MAGIC`].
#[inline]
pub fn looks_like_fec(packet: &[u8]) -> bool {
    packet.len() >= FEC_HEADER_LEN && packet[0] == FEC_MAGIC[0] && packet[1] == FEC_MAGIC[1]
}

#[inline]
const fn valid_km(k: u8, m: u8) -> bool {
    k >= MIN_FEC_K && k <= MAX_FEC_K && m >= MIN_FEC_M && m <= MAX_FEC_M
}

impl FecHeader {
    /// Parse and strictly validate an 8-byte FEC header and its accompanying payload slice.
    pub fn parse_parts(hdr: &[u8; FEC_HEADER_LEN], payload: &[u8]) -> Option<Self> {
        if hdr[0] != FEC_MAGIC[0] || hdr[1] != FEC_MAGIC[1] {
            return None;
        }
        let block_id = u16::from_be_bytes([hdr[2], hdr[3]]);
        let shard_idx = hdr[4];
        let k = hdr[5] >> 4;
        let m = hdr[5] & 0x0f;
        let orig_len = u16::from_be_bytes([hdr[6], hdr[7]]);

        if !valid_km(k, m) || shard_idx >= k + m {
            return None;
        }
        let orig_len_usize = usize::from(orig_len);
        if orig_len_usize == 0 || orig_len_usize > MAX_FEC_SHARD_LEN {
            return None;
        }

        let expected_payload_len = if shard_idx < k {
            orig_len_usize
        } else {
            2 + orig_len_usize
        };
        if payload.len() != expected_payload_len {
            return None;
        }

        Some(Self {
            block_id,
            shard_idx,
            k,
            m,
            orig_len,
        })
    }

    /// Parse and strictly validate an 8-byte FEC wire header and its payload slice.
    pub fn parse(packet: &[u8]) -> Option<(Self, &[u8])> {
        if packet.len() < FEC_HEADER_LEN {
            return None;
        }
        let mut hdr = [0u8; FEC_HEADER_LEN];
        hdr.copy_from_slice(&packet[..FEC_HEADER_LEN]);
        let payload = &packet[FEC_HEADER_LEN..];
        Self::parse_parts(&hdr, payload).map(|parsed| (parsed, payload))
    }

    #[inline]
    fn write_to(&self, dst: &mut [u8; FEC_HEADER_LEN]) {
        dst[0] = FEC_MAGIC[0];
        dst[1] = FEC_MAGIC[1];
        let bid = self.block_id.to_be_bytes();
        dst[2] = bid[0];
        dst[3] = bid[1];
        dst[4] = self.shard_idx;
        dst[5] = (self.k << 4) | (self.m & 0x0f);
        let olen = self.orig_len.to_be_bytes();
        dst[6] = olen[0];
        dst[7] = olen[1];
    }
}

// ---------------------------------------------------------------------------
// Systematic GF(256) Micro-Window Encoder (zero steady-state allocations)
// ---------------------------------------------------------------------------

struct EncoderBufs {
    p0: [u8; MAX_PROTECTED_LEN],
    p1: [u8; MAX_PROTECTED_LEN],
    tx_buf: [u8; MAX_WIRE_LEN],
}

/// Systematic GF(256) micro-window FEC encoder (`k in 2..=8, m in 1..=2`).
///
/// Emits each data shard with its 8-byte FEC header immediately (zero buffering delay), and emits
/// `m` parity shards at block completion. Uses pre-allocated scratch buffers for zero steady-state
/// heap allocations.
pub struct FecEncoder {
    k: u8,
    m: u8,
    pending_km: Option<(u8, u8)>,
    block_id: u16,
    shard_pos: u8,
    max_len: usize,
    bufs: Box<EncoderBufs>,
}

impl FecEncoder {
    /// Create a new encoder with `(k, m)` where `k in 2..=8` and `m in 1..=2`.
    pub fn new(k: u8, m: u8) -> Result<Self, FecError> {
        if !valid_km(k, m) {
            return Err(FecError::InvalidParams);
        }
        Ok(Self {
            k,
            m,
            pending_km: None,
            block_id: 0,
            shard_pos: 0,
            max_len: 0,
            bufs: Box::new(EncoderBufs {
                p0: [0u8; MAX_PROTECTED_LEN],
                p1: [0u8; MAX_PROTECTED_LEN],
                tx_buf: [0u8; MAX_WIRE_LEN],
            }),
        })
    }

    /// Return the currently active `(k, m)` parameters.
    #[inline]
    pub const fn params(&self) -> FecParams {
        FecParams {
            k: self.k,
            m: self.m,
        }
    }

    /// Update `(k, m)` parameters. Applied immediately if between blocks, or cleanly at the next
    /// block boundary so in-flight blocks never mix parameters.
    pub fn reconfigure(&mut self, k: u8, m: u8) -> Result<(), FecError> {
        if !valid_km(k, m) {
            return Err(FecError::InvalidParams);
        }
        if self.shard_pos == 0 {
            self.k = k;
            self.m = m;
            self.pending_km = None;
        } else {
            self.pending_km = Some((k, m));
        }
        Ok(())
    }

    /// Encode one outbound payload. Invokes `emit` immediately with the framed systematic data
    /// shard, and if this packet completes the `k`-shard block, invokes `emit` `m` additional
    /// times with the GF(256) parity shards.
    pub fn encode<F>(&mut self, payload: &[u8], mut emit: F) -> Result<(), FecError>
    where
        F: FnMut(&[u8]),
    {
        if payload.is_empty() || payload.len() > MAX_FEC_SHARD_LEN {
            return Err(FecError::InvalidPayloadLen);
        }

        let orig_len = payload.len() as u16;
        let hdr = FecHeader {
            block_id: self.block_id,
            shard_idx: self.shard_pos,
            k: self.k,
            m: self.m,
            orig_len,
        };

        // 1) Emit systematic data shard immediately.
        let mut hdr_bytes = [0u8; FEC_HEADER_LEN];
        hdr.write_to(&mut hdr_bytes);
        self.bufs.tx_buf[..FEC_HEADER_LEN].copy_from_slice(&hdr_bytes);
        self.bufs.tx_buf[FEC_HEADER_LEN..FEC_HEADER_LEN + payload.len()].copy_from_slice(payload);
        emit(&self.bufs.tx_buf[..FEC_HEADER_LEN + payload.len()]);

        // 2) Accumulate [orig_len_be(2B) || payload] into parity buffers.
        let len_be = orig_len.to_be_bytes();
        self.bufs.p0[0] ^= len_be[0];
        self.bufs.p0[1] ^= len_be[1];
        xor_slice(&mut self.bufs.p0[2..2 + payload.len()], payload);

        if self.m == 2 {
            let coeff = PARITY1_COEFF[self.shard_pos as usize];
            self.bufs.p1[0] ^= gf_mul(len_be[0], coeff);
            self.bufs.p1[1] ^= gf_mul(len_be[1], coeff);
            gf_mul_add_slice(&mut self.bufs.p1[2..2 + payload.len()], payload, coeff);
        }

        if payload.len() > self.max_len {
            self.max_len = payload.len();
        }
        self.shard_pos += 1;

        // 3) If block is complete, emit parity shards and reset block state.
        if self.shard_pos == self.k {
            let protected_len = 2 + self.max_len;
            let parity_orig_len = self.max_len as u16;

            let p0_hdr = FecHeader {
                block_id: self.block_id,
                shard_idx: self.k,
                k: self.k,
                m: self.m,
                orig_len: parity_orig_len,
            };
            p0_hdr.write_to(&mut hdr_bytes);
            self.bufs.tx_buf[..FEC_HEADER_LEN].copy_from_slice(&hdr_bytes);
            self.bufs.tx_buf[FEC_HEADER_LEN..FEC_HEADER_LEN + protected_len]
                .copy_from_slice(&self.bufs.p0[..protected_len]);
            emit(&self.bufs.tx_buf[..FEC_HEADER_LEN + protected_len]);

            if self.m == 2 {
                let p1_hdr = FecHeader {
                    block_id: self.block_id,
                    shard_idx: self.k + 1,
                    k: self.k,
                    m: self.m,
                    orig_len: parity_orig_len,
                };
                p1_hdr.write_to(&mut hdr_bytes);
                self.bufs.tx_buf[..FEC_HEADER_LEN].copy_from_slice(&hdr_bytes);
                self.bufs.tx_buf[FEC_HEADER_LEN..FEC_HEADER_LEN + protected_len]
                    .copy_from_slice(&self.bufs.p1[..protected_len]);
                emit(&self.bufs.tx_buf[..FEC_HEADER_LEN + protected_len]);
            }

            FEC_PARITY_TX_TOTAL.fetch_add(u64::from(self.m), Ordering::Relaxed);

            self.bufs.p0[..protected_len].fill(0);
            if self.m == 2 {
                self.bufs.p1[..protected_len].fill(0);
            }
            self.shard_pos = 0;
            self.max_len = 0;
            self.block_id = self.block_id.wrapping_add(1);

            if let Some((next_k, next_m)) = self.pending_km.take() {
                self.k = next_k;
                self.m = next_m;
            }
        }

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Bounded-Ring GF(256) Micro-Window Decoder (zero steady-state allocations)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct BlockSlot {
    active: bool,
    block_id: u16,
    k: u8,
    m: u8,
    max_data_len: usize,
    present_mask: u16,
    delivered_mask: u16,
    last_touch: u64,
    shard_lens: [usize; MAX_FEC_SHARDS],
    shards: [[u8; MAX_PROTECTED_LEN]; MAX_FEC_SHARDS],
}

impl BlockSlot {
    fn empty() -> Self {
        Self {
            active: false,
            block_id: 0,
            k: 0,
            m: 0,
            max_data_len: 0,
            present_mask: 0,
            delivered_mask: 0,
            last_touch: 0,
            shard_lens: [0usize; MAX_FEC_SHARDS],
            shards: [[0u8; MAX_PROTECTED_LEN]; MAX_FEC_SHARDS],
        }
    }

    fn reset(&mut self, block_id: u16, k: u8, m: u8, touch: u64) {
        self.active = true;
        self.block_id = block_id;
        self.k = k;
        self.m = m;
        self.max_data_len = 0;
        self.present_mask = 0;
        self.delivered_mask = 0;
        self.last_touch = touch;
        self.shard_lens = [0usize; MAX_FEC_SHARDS];
    }
}

struct DecoderScratch {
    s0: [u8; MAX_PROTECTED_LEN],
    s1: [u8; MAX_PROTECTED_LEN],
    rec_a: [u8; MAX_PROTECTED_LEN],
    rec_b: [u8; MAX_PROTECTED_LEN],
}

/// Maximum forward `block_id` jump accepted in a single packet without two-block confirmation.
const FEC_DECODER_MAX_FORWARD_JUMP: i16 = 256;

/// Bounded active-block-ring (`8` blocks) GF(256) systematic FEC decoder.
///
/// Delivers each received data shard immediately, recovers 1 erasure for `m == 1` and up to 2
/// simultaneous erasures for `m == 2`, enforces a sliding anti-replay window over `block_id`,
/// and rejects all malformed/oversized/conflicting packets cleanly with zero panics and zero
/// steady-state heap allocations.
pub struct FecDecoder {
    slots: Box<[BlockSlot]>,
    scratch: Box<DecoderScratch>,
    clock: u64,
    replay_initialized: bool,
    max_block_id: u16,
    pending_jump_block: Option<u16>,
}

impl Default for FecDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FecDecoder {
    /// Allocate a new decoder with a fixed 8-block active ring.
    pub fn new() -> Self {
        Self {
            slots: vec![BlockSlot::empty(); FEC_DECODER_RING_SIZE].into_boxed_slice(),
            scratch: Box::new(DecoderScratch {
                s0: [0u8; MAX_PROTECTED_LEN],
                s1: [0u8; MAX_PROTECTED_LEN],
                rec_a: [0u8; MAX_PROTECTED_LEN],
                rec_b: [0u8; MAX_PROTECTED_LEN],
            }),
            clock: 0,
            replay_initialized: false,
            max_block_id: 0,
            pending_jump_block: None,
        }
    }

    /// Feed one raw FEC-framed UDP packet into the decoder.
    ///
    /// Invokes `emit` immediately for a newly received data shard (`recovered = false`), and
    /// invokes `emit` for any missing data shard(s) reconstructed via GF(256) parity
    /// (`recovered = true`).
    pub fn decode<F>(&mut self, packet: &[u8], emit: F) -> Result<(), FecError>
    where
        F: FnMut(FecDecodedMeta, &[u8]),
    {
        let (hdr, payload) = FecHeader::parse(packet).ok_or(FecError::MalformedHeader)?;
        self.decode_parsed(hdr, payload, emit)
    }

    /// Feed an already-validated `(FecHeader, payload)` pair (e.g. after constant-time HMAC
    /// envelope verification) into the decoder.
    pub fn decode_parsed<F>(
        &mut self,
        hdr: FecHeader,
        payload: &[u8],
        mut emit: F,
    ) -> Result<(), FecError>
    where
        F: FnMut(FecDecodedMeta, &[u8]),
    {
        self.clock = self.clock.wrapping_add(1);
        let touch = self.clock;

        if !self.replay_initialized {
            self.replay_initialized = true;
            self.max_block_id = hdr.block_id;
            self.pending_jump_block = None;
        } else {
            let delta = hdr.block_id.wrapping_sub(self.max_block_id) as i16;
            if delta > FEC_DECODER_MAX_FORWARD_JUMP {
                // Single-packet far-future jump: require a second consecutive/nearby block
                // before resyncing so a single replayed packet cannot evict active slots.
                let confirmed = self.pending_jump_block.is_some_and(|prev| {
                    let step = hdr.block_id.wrapping_sub(prev) as i16;
                    step > 0 && step <= FEC_DECODER_RING_SIZE as i16
                });
                if confirmed {
                    self.pending_jump_block = None;
                    self.max_block_id = hdr.block_id;
                    for slot in self.slots.iter_mut() {
                        slot.active = false;
                    }
                } else {
                    self.pending_jump_block = Some(hdr.block_id);
                    return Ok(());
                }
            } else if delta < -(FEC_DECODER_RING_SIZE as i16) {
                // Stale/replayed block outside the active 8-block window: ignore without
                // evicting active blocks or emitting duplicate shards.
                return Ok(());
            } else if delta > 0 {
                self.max_block_id = hdr.block_id;
                self.pending_jump_block = None;
            } else {
                self.pending_jump_block = None;
            }
        }

        let slot_idx = self.find_or_alloc_slot(hdr.block_id, hdr.k, hdr.m, touch)?;
        let slot = &mut self.slots[slot_idx];
        slot.last_touch = touch;

        let idx = usize::from(hdr.shard_idx);
        let bit = 1u16 << idx;
        if (slot.present_mask & bit) != 0 {
            // Duplicate shard — idempotent no-op.
            return Ok(());
        }

        if hdr.shard_idx < hdr.k {
            // Systematic data shard: deliver immediately if not already recovered/delivered.
            if (slot.delivered_mask & bit) == 0 {
                slot.delivered_mask |= bit;
                emit(
                    FecDecodedMeta {
                        block_id: hdr.block_id,
                        shard_idx: hdr.shard_idx,
                        k: hdr.k,
                        m: hdr.m,
                        recovered: false,
                    },
                    payload,
                );
            }
            let len_be = hdr.orig_len.to_be_bytes();
            slot.shards[idx][0] = len_be[0];
            slot.shards[idx][1] = len_be[1];
            slot.shards[idx][2..2 + payload.len()].copy_from_slice(payload);
            slot.shard_lens[idx] = payload.len();
            if payload.len() > slot.max_data_len {
                slot.max_data_len = payload.len();
            }
        } else {
            // Parity shard: payload is already length-prefixed [2 + orig_len].
            slot.shards[idx][..payload.len()].copy_from_slice(payload);
            slot.shard_lens[idx] = usize::from(hdr.orig_len);
        }
        slot.present_mask |= bit;

        self.try_recover(slot_idx, &mut emit);
        Ok(())
    }

    fn find_or_alloc_slot(
        &mut self,
        block_id: u16,
        k: u8,
        m: u8,
        touch: u64,
    ) -> Result<usize, FecError> {
        let mut free_idx: Option<usize> = None;
        let mut lru_idx: usize = 0;
        let mut lru_touch: u64 = u64::MAX;

        for (i, slot) in self.slots.iter().enumerate() {
            if slot.active {
                if slot.block_id == block_id {
                    if slot.k != k || slot.m != m {
                        return Err(FecError::ConflictingBlockParams);
                    }
                    return Ok(i);
                }
                if slot.last_touch < lru_touch {
                    lru_touch = slot.last_touch;
                    lru_idx = i;
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }

        let target = free_idx.unwrap_or(lru_idx);
        self.slots[target].reset(block_id, k, m, touch);
        Ok(target)
    }

    fn try_recover<F>(&mut self, slot_idx: usize, emit: &mut F)
    where
        F: FnMut(FecDecodedMeta, &[u8]),
    {
        let slot = &mut self.slots[slot_idx];
        let k = usize::from(slot.k);
        let m = usize::from(slot.m);

        let mut missing = [0usize; 3];
        let mut missing_count = 0usize;
        for i in 0..k {
            if (slot.present_mask & (1u16 << i)) == 0 {
                if missing_count < missing.len() {
                    missing[missing_count] = i;
                }
                missing_count += 1;
            }
        }

        if missing_count == 0 || missing_count > m {
            return;
        }

        let has_p0 = (slot.present_mask & (1u16 << k)) != 0;
        let has_p1 = m == 2 && (slot.present_mask & (1u16 << (k + 1))) != 0;

        if missing_count == 1 {
            let a = missing[0];
            if has_p0 {
                let parity_len = slot.shard_lens[k];
                if parity_len < slot.max_data_len || parity_len > MAX_FEC_SHARD_LEN {
                    return;
                }
                let total_len = 2 + parity_len;
                self.scratch.rec_a[..total_len].copy_from_slice(&slot.shards[k][..total_len]);
                for j in 0..k {
                    if j == a {
                        continue;
                    }
                    let j_len = 2 + slot.shard_lens[j];
                    xor_slice(&mut self.scratch.rec_a[..j_len], &slot.shards[j][..j_len]);
                }
                Self::commit_recovered_shard(slot, a, parity_len, &self.scratch.rec_a, emit);
            } else if has_p1 {
                let parity_len = slot.shard_lens[k + 1];
                if parity_len < slot.max_data_len || parity_len > MAX_FEC_SHARD_LEN {
                    return;
                }
                let total_len = 2 + parity_len;
                self.scratch.rec_a[..total_len].copy_from_slice(&slot.shards[k + 1][..total_len]);
                for j in 0..k {
                    if j == a {
                        continue;
                    }
                    let j_len = 2 + slot.shard_lens[j];
                    gf_mul_add_slice(
                        &mut self.scratch.rec_a[..j_len],
                        &slot.shards[j][..j_len],
                        PARITY1_COEFF[j],
                    );
                }
                let inv_ca = gf_inv(PARITY1_COEFF[a]);
                for byte in &mut self.scratch.rec_a[..total_len] {
                    *byte = gf_mul(*byte, inv_ca);
                }
                Self::commit_recovered_shard(slot, a, parity_len, &self.scratch.rec_a, emit);
            }
            return;
        }

        // missing_count == 2 (requires m == 2 and both parity shards present).
        if has_p0 && has_p1 {
            let a = missing[0];
            let b = missing[1];
            let parity_len = slot.shard_lens[k];
            if parity_len != slot.shard_lens[k + 1]
                || parity_len < slot.max_data_len
                || parity_len > MAX_FEC_SHARD_LEN
            {
                return;
            }
            let total_len = 2 + parity_len;
            self.scratch.s0[..total_len].copy_from_slice(&slot.shards[k][..total_len]);
            self.scratch.s1[..total_len].copy_from_slice(&slot.shards[k + 1][..total_len]);

            for j in 0..k {
                if j == a || j == b {
                    continue;
                }
                let j_len = 2 + slot.shard_lens[j];
                xor_slice(&mut self.scratch.s0[..j_len], &slot.shards[j][..j_len]);
                gf_mul_add_slice(
                    &mut self.scratch.s1[..j_len],
                    &slot.shards[j][..j_len],
                    PARITY1_COEFF[j],
                );
            }

            let c_a = PARITY1_COEFF[a];
            let c_b = PARITY1_COEFF[b];
            let inv_det = gf_inv(c_a ^ c_b);

            for t in 0..total_len {
                let s0_t = self.scratch.s0[t];
                let s1_t = self.scratch.s1[t];
                let vb = gf_mul(s1_t ^ gf_mul(c_a, s0_t), inv_det);
                let va = s0_t ^ vb;
                self.scratch.rec_a[t] = va;
                self.scratch.rec_b[t] = vb;
            }

            Self::commit_recovered_shard(slot, a, parity_len, &self.scratch.rec_a, emit);
            Self::commit_recovered_shard(slot, b, parity_len, &self.scratch.rec_b, emit);
        }
    }

    fn commit_recovered_shard<F>(
        slot: &mut BlockSlot,
        shard_idx: usize,
        parity_len: usize,
        recovered: &[u8; MAX_PROTECTED_LEN],
        emit: &mut F,
    ) where
        F: FnMut(FecDecodedMeta, &[u8]),
    {
        let orig_len = usize::from(u16::from_be_bytes([recovered[0], recovered[1]]));
        if orig_len == 0 || orig_len > parity_len || orig_len > MAX_FEC_SHARD_LEN {
            // Corrupted parity bytes — reject cleanly without emitting invalid data.
            return;
        }
        let bit = 1u16 << shard_idx;
        slot.shards[shard_idx][..2 + orig_len].copy_from_slice(&recovered[..2 + orig_len]);
        slot.shard_lens[shard_idx] = orig_len;
        if orig_len > slot.max_data_len {
            slot.max_data_len = orig_len;
        }
        slot.present_mask |= bit;
        if (slot.delivered_mask & bit) == 0 {
            slot.delivered_mask |= bit;
            FEC_RECOVERED_PACKETS_TOTAL.fetch_add(1, Ordering::Relaxed);
            emit(
                FecDecodedMeta {
                    block_id: slot.block_id,
                    shard_idx: shard_idx as u8,
                    k: slot.k,
                    m: slot.m,
                    recovered: true,
                },
                &recovered[2..2 + orig_len],
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Congestion-Safe FEC Auto Controller
// ---------------------------------------------------------------------------

/// Congestion-safe FEC auto controller (`Off` / `Auto` / `On`).
///
/// In `Auto` mode:
/// - Engages only when `ewma_rtt >= 60 ms` AND `2% <= loss_pct <= 8%` (`2..=4%` -> `8+1`,
///   `5..=8%` -> `4+1`).
/// - Disengages immediately when `loss_pct > 15%` (severe congestion safety — avoids amplifying
///   congestion with parity traffic).
/// - Disengages when `loss_pct < 1%` persists for `>= 30s`.
#[derive(Debug, Clone, Copy)]
pub struct FecAutoController {
    mode: FecMode,
    active: Option<FecParams>,
    low_loss_since: Option<Instant>,
}

impl FecAutoController {
    /// Create a controller initialized for `mode`.
    pub fn new(mode: FecMode) -> Self {
        let active = match mode {
            FecMode::On => Some(FecParams { k: 4, m: 1 }),
            FecMode::Off | FecMode::Auto => None,
        };
        Self {
            mode,
            active,
            low_loss_since: None,
        }
    }

    /// Current configured [`FecMode`].
    #[inline]
    pub const fn mode(&self) -> FecMode {
        self.mode
    }

    /// Change the configured [`FecMode`], resetting hysteresis timers cleanly.
    pub fn set_mode(&mut self, mode: FecMode) {
        self.mode = mode;
        self.low_loss_since = None;
        self.active = match mode {
            FecMode::Off => None,
            FecMode::On => Some(FecParams { k: 4, m: 1 }),
            FecMode::Auto => self.active,
        };
    }

    /// Currently active `(k, m)` parameters, or `None` if FEC is disengaged.
    #[inline]
    pub const fn active_params(&self) -> Option<FecParams> {
        self.active
    }

    /// Update controller state from the latest link telemetry and return the active `(k, m)`.
    pub fn update(&mut self, now: Instant, ewma_rtt: Duration, loss_pct: u8) -> Option<FecParams> {
        match self.mode {
            FecMode::Off => {
                self.active = None;
                self.low_loss_since = None;
                None
            }
            FecMode::On => {
                self.low_loss_since = None;
                self.active = Some(FecParams { k: 4, m: 1 });
                self.active
            }
            FecMode::Auto => {
                // Severe congestion (> 15% loss): disengage IMMEDIATELY.
                if loss_pct > FEC_AUTO_CONGESTION_DISENGAGE_LOSS_PCT {
                    self.active = None;
                    self.low_loss_since = None;
                    return None;
                }

                if self.active.is_some() {
                    if loss_pct < 1 {
                        let since = *self.low_loss_since.get_or_insert(now);
                        if now.saturating_duration_since(since) >= FEC_AUTO_LOW_LOSS_HOLD {
                            self.active = None;
                            self.low_loss_since = None;
                        }
                    } else {
                        self.low_loss_since = None;
                        if (FEC_AUTO_ENGAGE_LOSS_MIN_PCT..=4).contains(&loss_pct) {
                            self.active = Some(FecParams { k: 8, m: 1 });
                        } else if (5..=FEC_AUTO_CONGESTION_DISENGAGE_LOSS_PCT).contains(&loss_pct) {
                            self.active = Some(FecParams { k: 4, m: 1 });
                        }
                    }
                    return self.active;
                }

                // Currently inactive: engage only when RTT >= 60 ms AND 2% <= loss <= 8%.
                self.low_loss_since = None;
                if ewma_rtt >= FEC_AUTO_MIN_RTT
                    && (FEC_AUTO_ENGAGE_LOSS_MIN_PCT..=FEC_AUTO_ENGAGE_LOSS_MAX_PCT)
                        .contains(&loss_pct)
                {
                    let params = if loss_pct <= 4 {
                        FecParams { k: 8, m: 1 }
                    } else {
                        FecParams { k: 4, m: 1 }
                    };
                    self.active = Some(params);
                }
                self.active
            }
        }
    }
}

// ---------------------------------------------------------------------------
// DH-Keyed Authenticated FEC Envelope & Outer Header Masking
// ---------------------------------------------------------------------------

struct FecAuthKeyLen32;

impl HkdfKeyType for FecAuthKeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

/// Per-peer DH-keyed `HMAC-SHA256` authentication key for the 16-byte FEC wire envelope
/// (`[8B FecHeader || 8B tag8 || payload]`).
///
/// Derived from the X25519 Diffie-Hellman shared secret (`local_disco_secret * remote_disco_pub`)
/// via `HKDF-SHA256` with domain `"keelscale-udp-fec-auth-v1"`, so an off-path attacker who knows
/// both public keys cannot forge a valid 8-byte tag.
#[derive(Clone)]
pub struct FecAuthKey(hmac::Key);

impl fmt::Debug for FecAuthKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FecAuthKey([REDACTED])")
    }
}

/// Directional pair of per-peer DH-keyed `HMAC-SHA256` authentication keys (`tx` for outbound
/// packets we sign, `rx` for inbound packets we verify).
///
/// Mixing `sender_disco_pub || receiver_disco_pub` into HKDF `info` ensures `tx != rx` for any
/// distinct peer pair, preventing an on-path attacker from reflecting our own outbound FEC packets
/// back into our inbound decoder.
#[derive(Clone, Debug)]
pub struct FecAuthKeyPair {
    pub tx: FecAuthKey,
    pub rx: FecAuthKey,
}

impl FecAuthKey {
    fn derive_with_direction(
        shared: &[u8; 32],
        sender_pub: &[u8; 32],
        receiver_pub: &[u8; 32],
    ) -> Self {
        let prk = HkdfSalt::new(HKDF_SHA256, FEC_AUTH_HKDF_SALT).extract(shared);
        let mut okm_bytes = zeroize::Zeroizing::new([0u8; 32]);
        if let Ok(okm) = prk.expand(
            &[FEC_AUTH_HKDF_INFO, sender_pub, receiver_pub],
            FecAuthKeyLen32,
        ) && okm.fill(okm_bytes.as_mut()).is_ok()
        {
            return Self(hmac::Key::new(HMAC_SHA256, okm_bytes.as_ref()));
        }
        let mut ctx = Sha256Context::new(&SHA256);
        ctx.update(FEC_AUTH_HKDF_INFO);
        ctx.update(sender_pub);
        ctx.update(receiver_pub);
        ctx.update(shared);
        let digest = ctx.finish();
        okm_bytes.copy_from_slice(digest.as_ref());
        Self(hmac::Key::new(HMAC_SHA256, okm_bytes.as_ref()))
    }

    /// Derive directional `(tx, rx)` per-peer `FecAuthKey`s from the local Disco private key and
    /// remote Disco public key. Returns `None` if the remote public key is non-contributory
    /// (low-order / all-zero).
    pub fn derive_directional(
        local_disco: &ts_keys::DiscoPrivateKey,
        remote_disco: &ts_keys::DiscoPublicKey,
    ) -> Option<FecAuthKeyPair> {
        let local_bytes = zeroize::Zeroizing::new(local_disco.to_bytes());
        let shared = zeroize::Zeroizing::new(ts_keys::x25519_shared_secret(
            &local_bytes,
            &remote_disco.to_bytes(),
        )?);
        let local_pub = local_disco.public_key().to_bytes();
        let remote_pub = remote_disco.to_bytes();
        Some(FecAuthKeyPair {
            tx: Self::derive_with_direction(&shared, &local_pub, &remote_pub),
            rx: Self::derive_with_direction(&shared, &remote_pub, &local_pub),
        })
    }

    /// Derive a symmetric `FecAuthKey` (test helper; production code uses
    /// [`Self::derive_directional`]).
    #[cfg(test)]
    pub fn derive(
        local_disco: &ts_keys::DiscoPrivateKey,
        remote_disco: &ts_keys::DiscoPublicKey,
    ) -> Option<Self> {
        let local_bytes = zeroize::Zeroizing::new(local_disco.to_bytes());
        let shared = zeroize::Zeroizing::new(ts_keys::x25519_shared_secret(
            &local_bytes,
            &remote_disco.to_bytes(),
        )?);
        let prk = HkdfSalt::new(HKDF_SHA256, FEC_AUTH_HKDF_SALT).extract(shared.as_ref());
        let mut okm_bytes = zeroize::Zeroizing::new([0u8; 32]);
        if let Ok(okm) = prk.expand(&[FEC_AUTH_HKDF_INFO], FecAuthKeyLen32)
            && okm.fill(okm_bytes.as_mut()).is_ok()
        {
            return Some(Self(hmac::Key::new(HMAC_SHA256, okm_bytes.as_ref())));
        }
        let mut ctx = Sha256Context::new(&SHA256);
        ctx.update(FEC_AUTH_HKDF_INFO);
        ctx.update(shared.as_ref());
        let digest = ctx.finish();
        okm_bytes.copy_from_slice(digest.as_ref());
        Some(Self(hmac::Key::new(HMAC_SHA256, okm_bytes.as_ref())))
    }

    /// Compute the truncated 8-byte `HMAC-SHA256(key, unmasked_8B_hdr || payload)[..8]`.
    #[inline]
    pub fn compute_tag8(
        &self,
        unmasked_hdr: &[u8; FEC_HEADER_LEN],
        payload: &[u8],
    ) -> [u8; FEC_TAG_LEN] {
        let mut ctx = hmac::Context::with_key(&self.0);
        ctx.update(unmasked_hdr);
        ctx.update(payload);
        let sig = ctx.sign();
        let mut tag8 = [0u8; FEC_TAG_LEN];
        tag8.copy_from_slice(&sig.as_ref()[..FEC_TAG_LEN]);
        tag8
    }

    /// Verify `tag8` over `unmasked_hdr || payload` in constant time.
    #[inline]
    pub fn verify_tag8(
        &self,
        unmasked_hdr: &[u8; FEC_HEADER_LEN],
        payload: &[u8],
        tag8: &[u8; FEC_TAG_LEN],
    ) -> bool {
        let expected = self.compute_tag8(unmasked_hdr, payload);
        let mut diff = 0u8;
        for i in 0..FEC_TAG_LEN {
            diff |= expected[i] ^ tag8[i];
        }
        core::hint::black_box(diff) == 0
    }
}

/// Unmask (if `mask_key` is active, with cleartext fallback), parse, and verify the DH-keyed
/// 8-byte HMAC-SHA256 tag of an inbound 16-byte FEC envelope without mutating `packet`.
pub fn verify_and_parse_fec_envelope<'a>(
    auth_key: &FecAuthKey,
    mask_key: Option<&crate::header_mask::HeaderMaskKey>,
    packet: &'a [u8],
) -> Option<(FecHeader, &'a [u8])> {
    if packet.len() < FEC_ENVELOPE_LEN {
        return None;
    }
    let mut raw_hdr = [0u8; FEC_HEADER_LEN];
    raw_hdr.copy_from_slice(&packet[..FEC_HEADER_LEN]);
    let mut tag8 = [0u8; FEC_TAG_LEN];
    tag8.copy_from_slice(&packet[FEC_HEADER_LEN..FEC_ENVELOPE_LEN]);
    let payload = &packet[FEC_ENVELOPE_LEN..];

    let try_hdr = |cand: &[u8; FEC_HEADER_LEN]| -> Option<(FecHeader, &'a [u8])> {
        let parsed = FecHeader::parse_parts(cand, payload)?;
        if auth_key.verify_tag8(cand, payload, &tag8) {
            Some((parsed, payload))
        } else {
            None
        }
    };

    if let Some(mk) = mask_key {
        let mask = mk.fec_header_mask8(&tag8);
        let mut unmasked = [0u8; FEC_HEADER_LEN];
        for i in 0..FEC_HEADER_LEN {
            unmasked[i] = raw_hdr[i] ^ mask[i];
        }
        if let Some(ok) = try_hdr(&unmasked) {
            return Some(ok);
        }
    }
    try_hdr(&raw_hdr)
}

/// Unmask (trying `v2_rx`, then `v1`, then cleartext), parse, and verify the DH-keyed 8-byte
/// HMAC-SHA256 tag of an inbound 16-byte FEC envelope without mutating `packet`.
pub(crate) fn verify_and_parse_fec_envelope_rx<'a>(
    auth_key: &FecAuthKey,
    mask_keys: Option<&crate::header_mask::RxHeaderMaskKeys>,
    packet: &'a [u8],
) -> Option<(FecHeader, &'a [u8])> {
    if packet.len() < FEC_ENVELOPE_LEN {
        return None;
    }
    let mut raw_hdr = [0u8; FEC_HEADER_LEN];
    raw_hdr.copy_from_slice(&packet[..FEC_HEADER_LEN]);
    let mut tag8 = [0u8; FEC_TAG_LEN];
    tag8.copy_from_slice(&packet[FEC_HEADER_LEN..FEC_ENVELOPE_LEN]);
    let payload = &packet[FEC_ENVELOPE_LEN..];

    let try_hdr = |cand: &[u8; FEC_HEADER_LEN]| -> Option<(FecHeader, &'a [u8])> {
        let parsed = FecHeader::parse_parts(cand, payload)?;
        if auth_key.verify_tag8(cand, payload, &tag8) {
            Some((parsed, payload))
        } else {
            None
        }
    };

    let try_masked = |mk: &crate::header_mask::HeaderMaskKey| -> Option<(FecHeader, &'a [u8])> {
        let mask = mk.fec_header_mask8(&tag8);
        let mut unmasked = [0u8; FEC_HEADER_LEN];
        for i in 0..FEC_HEADER_LEN {
            unmasked[i] = raw_hdr[i] ^ mask[i];
        }
        try_hdr(&unmasked)
    };

    if let Some(rx) = mask_keys {
        if let Some(ref k2) = rx.v2_rx
            && let Some(ok) = try_masked(k2)
        {
            return Some(ok);
        }
        if let Some(ref k1) = rx.v1
            && let Some(ok) = try_masked(k1)
        {
            return Some(ok);
        }
    }
    try_hdr(&raw_hdr)
}

// ---------------------------------------------------------------------------
// Per-Peer FEC TX/RX State (for MagicSock integration)
// ---------------------------------------------------------------------------

/// Maximum wire shards emitted by a single [`FecEncoder::encode`] call (`1` data + `MAX_FEC_M`).
pub(crate) const MAX_SHARDS_PER_ENCODE: usize = 1 + MAX_FEC_M as usize;

/// Fixed 8-entry block ring mapping `(block_id, shard_idx, k)` into a monotonic `u32` sequence
/// space with exact continuity across `8+1 <-> 4+1` `k` transitions.
#[derive(Debug, Clone, Default)]
struct FecSeqRing {
    entries: [Option<(u16, u8, u32)>; FEC_DECODER_RING_SIZE],
    write_pos: usize,
    initialized: bool,
}

impl FecSeqRing {
    fn reset(&mut self) {
        self.entries = [None; FEC_DECODER_RING_SIZE];
        self.write_pos = 0;
        self.initialized = false;
    }

    fn map(&mut self, block_id: u16, shard_idx: u8, k: u8) -> u32 {
        for entry in self.entries.iter().flatten() {
            if entry.0 == block_id {
                return entry.2.wrapping_add(u32::from(shard_idx));
            }
        }
        if !self.initialized {
            self.initialized = true;
            self.entries[0] = Some((block_id, k, 0));
            self.write_pos = 1 % FEC_DECODER_RING_SIZE;
            return u32::from(shard_idx);
        }

        // Choose the closest known block (preferring the nearest predecessor <= block_id so
        // `block_id == prev_block + 1` advances by exact `prev_k` across `8+1 <-> 4+1` shifts).
        let mut best_pred: Option<(i16, u8, u32)> = None;
        let mut best_any: Option<(i16, u8, u32)> = None;
        for &(eb, ek, eseq) in self.entries.iter().flatten() {
            let delta = block_id.wrapping_sub(eb) as i16;
            if delta > 0 && best_pred.is_none_or(|(d, _, _)| delta < d) {
                best_pred = Some((delta, ek, eseq));
            }
            if best_any.is_none_or(|(d, _, _)| delta.unsigned_abs() < d.unsigned_abs()) {
                best_any = Some((delta, ek, eseq));
            }
        }

        let base_seq = if let Some((delta, pred_k, pred_seq)) = best_pred {
            let d = delta as u32;
            pred_seq
                .wrapping_add(u32::from(pred_k))
                .wrapping_add((d - 1).wrapping_mul(u32::from(k)))
        } else if let Some((delta, _ref_k, ref_seq)) = best_any {
            let back = u32::from(delta.unsigned_abs());
            ref_seq.wrapping_sub(back.wrapping_mul(u32::from(k)))
        } else {
            0
        };

        self.entries[self.write_pos] = Some((block_id, k, base_seq));
        self.write_pos = (self.write_pos + 1) % FEC_DECODER_RING_SIZE;
        base_seq.wrapping_add(u32::from(shard_idx))
    }
}

/// Per-peer FEC TX/RX state managed by [`crate::MagicSock`].
///
/// Lazily allocates [`FecEncoder`], [`FecDecoder`], and [`crate::reorder::JitterReorderBuffer`]
/// only when FEC actually activates on TX or when an authenticated FEC envelope arrives on RX, so
/// peers advertising `keelscale.io/cap/udp-fec` while local `FecMode::Off` incur zero buffer
/// memory.
pub(crate) struct FecPeerState {
    controller: FecAutoController,
    auth_keys: Option<FecAuthKeyPair>,
    encoder: Option<FecEncoder>,
    decoder: Option<FecDecoder>,
    reorder: Option<crate::reorder::JitterReorderBuffer>,
    rx_seq_ring: FecSeqRing,
    last_rx_meta: Option<(SocketAddr, Option<IpAddr>, bool)>,
}

impl FecPeerState {
    pub(crate) fn new(mode: FecMode, auth_keys: Option<FecAuthKeyPair>) -> Self {
        Self {
            controller: FecAutoController::new(mode),
            auth_keys,
            encoder: None,
            decoder: None,
            reorder: None,
            rx_seq_ring: FecSeqRing::default(),
            last_rx_meta: None,
        }
    }

    pub(crate) fn set_auth_keys(&mut self, auth_keys: Option<FecAuthKeyPair>) {
        self.auth_keys = auth_keys;
    }

    #[inline]
    pub(crate) fn has_auth_keys(&self) -> bool {
        self.auth_keys.is_some()
    }

    pub(crate) fn set_mode(&mut self, mode: FecMode) {
        self.controller.set_mode(mode);
        if mode == FecMode::Off {
            self.encoder = None;
            self.decoder = None;
            self.reorder = None;
            self.rx_seq_ring.reset();
            self.last_rx_meta = None;
        }
    }

    #[inline]
    pub(crate) fn is_encoding_active(&self) -> bool {
        self.controller.active_params().is_some() && self.auth_keys.is_some()
    }

    pub(crate) fn update_telemetry(
        &mut self,
        now: Instant,
        ewma_rtt: Duration,
        loss_pct: u8,
    ) -> Option<FecParams> {
        self.controller.update(now, ewma_rtt, loss_pct)
    }

    /// Encode `inner` into `1..=3` pooled authenticated (and optionally header-masked) 16-byte
    /// FEC wire envelopes if FEC is currently active for this peer.
    pub(crate) fn encode_into_packets(
        &mut self,
        inner: &[u8],
        mask_key: Option<&crate::header_mask::HeaderMaskKey>,
    ) -> Option<([Option<ts_packet::PacketMut>; MAX_SHARDS_PER_ENCODE], usize)> {
        let params = self.controller.active_params()?;
        let tx_key = &self.auth_keys.as_ref()?.tx;
        if inner.is_empty() || inner.len() > MAX_FEC_SHARD_LEN {
            return None;
        }
        let enc = match self.encoder.as_mut() {
            Some(enc) => {
                if enc.params() != params {
                    let _ = enc.reconfigure(params.k, params.m);
                }
                enc
            }
            None => {
                let fresh = FecEncoder::new(params.k, params.m).ok()?;
                self.encoder.insert(fresh)
            }
        };

        let mut out: [Option<ts_packet::PacketMut>; MAX_SHARDS_PER_ENCODE] = [None, None, None];
        let mut count = 0usize;
        enc.encode(inner, |shard| {
            if count < MAX_SHARDS_PER_ENCODE && shard.len() >= FEC_HEADER_LEN {
                let mut hdr = [0u8; FEC_HEADER_LEN];
                hdr.copy_from_slice(&shard[..FEC_HEADER_LEN]);
                let payload = &shard[FEC_HEADER_LEN..];
                let wire_len = FEC_ENVELOPE_LEN + payload.len();
                if wire_len <= MAX_ENVELOPE_WIRE_LEN {
                    let tag8 = tx_key.compute_tag8(&hdr, payload);
                    if let Some(mk) = mask_key {
                        let mask = mk.fec_header_mask8(&tag8);
                        for i in 0..FEC_HEADER_LEN {
                            hdr[i] ^= mask[i];
                        }
                    }
                    let mut env_hdr = [0u8; FEC_ENVELOPE_LEN];
                    env_hdr[..FEC_HEADER_LEN].copy_from_slice(&hdr);
                    env_hdr[FEC_HEADER_LEN..FEC_ENVELOPE_LEN].copy_from_slice(&tag8);
                    let mut pkt = ts_packet::pool::acquire_with_headroom_from_slice(
                        FEC_ENVELOPE_LEN,
                        payload,
                        0,
                    );
                    pkt.extend_front_from_slice(&env_hdr);
                    out[count] = Some(pkt);
                    count += 1;
                }
            }
        })
        .ok()?;
        Some((out, count))
    }

    /// Authenticate, decode, and reorder one inbound FEC wire envelope.
    ///
    /// Verifies the DH-keyed 8-byte HMAC-SHA256 tag BEFORE allocating or mutating `decoder`,
    /// `reorder`, or `rx_seq_ring`. Returns `Ok(false)` on non-FEC or forged packets so the caller
    /// can fall through cleanly to standard WireGuard unmask/demux.
    pub(crate) fn try_decode_and_reorder<F>(
        &mut self,
        packet: &[u8],
        mask_key: Option<&crate::header_mask::RxHeaderMaskKeys>,
        rx_meta: (SocketAddr, Option<IpAddr>, bool),
        now: Instant,
        mut emit: F,
    ) -> Result<bool, FecError>
    where
        F: FnMut(&[u8]),
    {
        let Some(rx_key) = self.auth_keys.as_ref().map(|k| &k.rx) else {
            return Ok(false);
        };
        let Some((hdr, payload)) = verify_and_parse_fec_envelope_rx(rx_key, mask_key, packet) else {
            return Ok(false);
        };

        let decoder = self.decoder.get_or_insert_with(FecDecoder::new);
        let reorder = self
            .reorder
            .get_or_insert_with(crate::reorder::JitterReorderBuffer::new);
        let seq_ring = &mut self.rx_seq_ring;
        self.last_rx_meta = Some(rx_meta);

        decoder.decode_parsed(hdr, payload, |meta, data| {
            let seq = seq_ring.map(meta.block_id, meta.shard_idx, meta.k);
            if meta.recovered
                && reorder
                    .next_expected()
                    .is_some_and(|ne| (seq.wrapping_sub(ne) as i32) < 0)
            {
                emit(data);
            } else {
                reorder.push(seq, data, now, |_seq, ordered| emit(ordered));
            }
        })?;
        reorder.flush_expired(now, |_seq, ordered| emit(ordered));
        Ok(true)
    }

    #[inline]
    pub(crate) fn next_reorder_deadline(&self) -> Option<Instant> {
        self.reorder.as_ref().and_then(|r| r.next_flush_deadline())
    }

    #[inline]
    pub(crate) fn reorder_buffered_len(&self) -> usize {
        self.reorder.as_ref().map_or(0, |r| r.buffered_len())
    }

    #[inline]
    pub(crate) fn last_rx_meta(&self) -> Option<(SocketAddr, Option<IpAddr>, bool)> {
        self.last_rx_meta
    }

    pub(crate) fn flush_expired_reorder<F>(&mut self, now: Instant, mut emit: F)
    where
        F: FnMut(&[u8]),
    {
        if let Some(reorder) = self.reorder.as_mut() {
            reorder.flush_expired(now, |_seq, ordered| emit(ordered));
        }
    }

    #[cfg(test)]
    pub(crate) fn has_allocated_buffers(&self) -> bool {
        self.encoder.is_some() || self.decoder.is_some() || self.reorder.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_payload(seed: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| seed.wrapping_mul(31).wrapping_add((i % 251) as u8))
            .collect()
    }

    #[test]
    fn gf256_systematic_fec_recovers_single_and_double_erasures_across_variable_lengths() {
        // 1) m = 1 (k = 4, m = 1): variable-length packets, drop each single data shard in turn.
        let lengths_k4 = [60usize, 1400, 128, 513];
        let packets_k4: Vec<Vec<u8>> = lengths_k4
            .iter()
            .enumerate()
            .map(|(i, &len)| make_payload((i + 1) as u8, len))
            .collect();

        for drop_idx in 0..4usize {
            let mut enc = FecEncoder::new(4, 1).expect("valid 4+1 encoder");
            let mut wire: Vec<Vec<u8>> = Vec::new();
            let parity_before = fec_parity_tx_total();
            for pkt in &packets_k4 {
                enc.encode(pkt, |frame| wire.push(frame.to_vec()))
                    .expect("encode succeeds");
            }
            assert_eq!(wire.len(), 5, "4 data + 1 parity shard");
            assert!(fec_parity_tx_total() > parity_before);

            let mut dec = FecDecoder::new();
            let rec_before = fec_recovered_packets_total();
            let mut recovered: Vec<(u8, Vec<u8>, bool)> = Vec::new();
            for (idx, frame) in wire.iter().enumerate() {
                if idx == drop_idx {
                    continue;
                }
                dec.decode(frame, |meta, payload| {
                    recovered.push((meta.shard_idx, payload.to_vec(), meta.recovered));
                })
                .expect("decode succeeds");
            }

            assert_eq!(recovered.len(), 4);
            assert!(fec_recovered_packets_total() > rec_before);
            let rec_entry = recovered
                .iter()
                .find(|(idx, _, is_rec)| *idx == drop_idx as u8 && *is_rec)
                .expect("dropped shard must be recovered");
            assert_eq!(
                rec_entry.1, packets_k4[drop_idx],
                "recovered shard {drop_idx} must match exact original bytes and length"
            );
        }

        // 2) m = 2 (k = 6, m = 2): variable-length packets including edge sizes (1B and 1500B),
        //    drop every pair (a, b) of data shards simultaneously.
        let lengths_k6 = [1usize, 64, 1500, 333, 999, 17];
        let packets_k6: Vec<Vec<u8>> = lengths_k6
            .iter()
            .enumerate()
            .map(|(i, &len)| make_payload((i + 11) as u8, len))
            .collect();

        let mut enc = FecEncoder::new(6, 2).expect("valid 6+2 encoder");
        let mut wire: Vec<Vec<u8>> = Vec::new();
        for pkt in &packets_k6 {
            enc.encode(pkt, |frame| wire.push(frame.to_vec()))
                .expect("encode succeeds");
        }
        assert_eq!(wire.len(), 8, "6 data + 2 parity shards");

        for a in 0..6usize {
            for b in (a + 1)..6usize {
                let mut dec = FecDecoder::new();
                let rec_before = fec_recovered_packets_total();
                let mut got = vec![None; 6];
                let mut rec_count = 0usize;
                for (idx, frame) in wire.iter().enumerate() {
                    if idx == a || idx == b {
                        continue;
                    }
                    dec.decode(frame, |meta, payload| {
                        got[meta.shard_idx as usize] = Some(payload.to_vec());
                        if meta.recovered {
                            rec_count += 1;
                        }
                    })
                    .expect("decode succeeds");
                }
                assert_eq!(rec_count, 2);
                assert!(fec_recovered_packets_total() >= rec_before + 2);
                assert_eq!(got[a].as_deref(), Some(packets_k6[a].as_slice()));
                assert_eq!(got[b].as_deref(), Some(packets_k6[b].as_slice()));
            }
        }

        // 3) m = 2 with parity 0 lost and 1 data shard lost -> recovers using parity 1 alone.
        let mut dec = FecDecoder::new();
        let mut got = vec![None; 6];
        for (idx, frame) in wire.iter().enumerate() {
            if idx == 2 || idx == 6 {
                // Drop data shard 2 and parity 0 (idx 6); keep parity 1 (idx 7).
                continue;
            }
            dec.decode(frame, |meta, payload| {
                got[meta.shard_idx as usize] = Some(payload.to_vec());
            })
            .expect("decode succeeds");
        }
        assert_eq!(got[2].as_deref(), Some(packets_k6[2].as_slice()));
    }

    #[test]
    fn fec_decoder_rejects_malformed_and_oversized_headers_without_panic() {
        let mut dec = FecDecoder::new();
        let mut emitted = 0usize;

        let bad_frames: Vec<Vec<u8>> = vec![
            // Empty / truncated header
            vec![],
            vec![0x4B],
            vec![0x4B, 0x46, 0, 1, 0, 0x41, 0],
            // Wrong magic
            vec![0x00, 0x00, 0, 1, 0, 0x41, 0, 4, 1, 2, 3, 4],
            // k == 0
            vec![0x4B, 0x46, 0, 1, 0, 0x01, 0, 4, 1, 2, 3, 4],
            // k == 1 (< MIN_FEC_K)
            vec![0x4B, 0x46, 0, 1, 0, 0x11, 0, 4, 1, 2, 3, 4],
            // k == 9 (> MAX_FEC_K)
            vec![0x4B, 0x46, 0, 1, 0, 0x91, 0, 4, 1, 2, 3, 4],
            // m == 0
            vec![0x4B, 0x46, 0, 1, 0, 0x40, 0, 4, 1, 2, 3, 4],
            // m == 3 (> MAX_FEC_M)
            vec![0x4B, 0x46, 0, 1, 0, 0x43, 0, 4, 1, 2, 3, 4],
            // shard_idx >= k + m (k=4, m=1 -> valid 0..5, idx=5 invalid)
            vec![0x4B, 0x46, 0, 1, 5, 0x41, 0, 4, 1, 2, 3, 4],
            // orig_len == 0
            vec![0x4B, 0x46, 0, 1, 0, 0x41, 0, 0],
            // orig_len == 1501 (> MAX_FEC_SHARD_LEN)
            {
                let mut v = vec![0x4B, 0x46, 0, 1, 0, 0x41, 0x05, 0xDD];
                v.resize(FEC_HEADER_LEN + 1501, 0xAA);
                v
            },
            // Truncated data payload (claims orig_len=10, only 3 bytes follow)
            vec![0x4B, 0x46, 0, 1, 0, 0x41, 0, 10, 1, 2, 3],
            // Truncated parity payload (claims orig_len=10 -> needs 12 bytes, only 10 follow)
            vec![0x4B, 0x46, 0, 1, 4, 0x41, 0, 10, 0, 10, 1, 2, 3, 4, 5, 6, 7, 8],
        ];

        for bad in &bad_frames {
            assert!(FecHeader::parse(bad).is_none(), "expected None for {bad:?}");
            assert!(
                dec.decode(bad, |_, _| emitted += 1).is_err(),
                "expected Err for {bad:?}"
            );
        }
        assert_eq!(emitted, 0);

        // Conflicting (k, m) for an already-active block_id is rejected cleanly.
        let valid_k4 = vec![0x4B, 0x46, 0, 7, 0, 0x41, 0, 4, 1, 2, 3, 4];
        let conflict_k8 = vec![0x4B, 0x46, 0, 7, 1, 0x81, 0, 4, 5, 6, 7, 8];
        assert!(dec.decode(&valid_k4, |_, _| emitted += 1).is_ok());
        assert_eq!(emitted, 1);
        assert_eq!(
            dec.decode(&conflict_k8, |_, _| emitted += 1),
            Err(FecError::ConflictingBlockParams)
        );
        // Duplicate shard is idempotent (no double delivery).
        assert!(dec.decode(&valid_k4, |_, _| emitted += 1).is_ok());
        assert_eq!(emitted, 1);

        // Encoder also rejects invalid params and invalid payload lengths.
        assert_eq!(FecEncoder::new(1, 1).err(), Some(FecError::InvalidParams));
        assert_eq!(FecEncoder::new(9, 1).err(), Some(FecError::InvalidParams));
        assert_eq!(FecEncoder::new(4, 0).err(), Some(FecError::InvalidParams));
        assert_eq!(FecEncoder::new(4, 3).err(), Some(FecError::InvalidParams));
        let mut enc = FecEncoder::new(4, 1).expect("valid");
        assert_eq!(enc.encode(&[], |_| {}), Err(FecError::InvalidPayloadLen));
        assert_eq!(
            enc.encode(&vec![0u8; MAX_FEC_SHARD_LEN + 1], |_| {}),
            Err(FecError::InvalidPayloadLen)
        );
    }

    #[test]
    fn fec_auto_controller_engages_2_to_8_pct_and_disengages_below_1_or_above_15_pct() {
        let t0 = Instant::now();

        // Off mode always stays off.
        let mut off = FecAutoController::new(FecMode::Off);
        assert_eq!(off.update(t0, Duration::from_millis(120), 5), None);

        // On mode always uses fixed 4+1.
        let mut on = FecAutoController::new(FecMode::On);
        assert_eq!(
            on.update(t0, Duration::from_millis(10), 0),
            Some(FecParams { k: 4, m: 1 })
        );

        // Auto mode:
        let mut auto = FecAutoController::new(FecMode::Auto);
        // Low RTT (< 60 ms) even with 5% loss -> must NOT engage.
        assert_eq!(auto.update(t0, Duration::from_millis(59), 5), None);
        // High RTT (>= 60 ms) with 1% loss -> must NOT engage.
        assert_eq!(auto.update(t0, Duration::from_millis(60), 1), None);
        // High RTT (>= 60 ms) with 9% loss (> 8%) while inactive -> must NOT engage.
        assert_eq!(auto.update(t0, Duration::from_millis(60), 9), None);
        // High RTT (>= 60 ms) with 2%..=4% loss -> engages 8+1.
        assert_eq!(
            auto.update(t0 + Duration::from_secs(1), Duration::from_millis(60), 3),
            Some(FecParams { k: 8, m: 1 })
        );
        // Loss rises to 5%..=8% -> adapts to 4+1.
        assert_eq!(
            auto.update(t0 + Duration::from_secs(2), Duration::from_millis(80), 6),
            Some(FecParams { k: 4, m: 1 })
        );
        // Severe congestion (> 15% loss) -> disengages IMMEDIATELY.
        assert_eq!(
            auto.update(t0 + Duration::from_secs(3), Duration::from_millis(80), 16),
            None
        );
        // Re-engage at 4% loss.
        assert_eq!(
            auto.update(t0 + Duration::from_secs(4), Duration::from_millis(90), 4),
            Some(FecParams { k: 8, m: 1 })
        );
        // Drop below 1% loss (0%): stays active for < 30s, then disengages at >= 30s.
        let t_low = t0 + Duration::from_secs(10);
        assert_eq!(
            auto.update(t_low, Duration::from_millis(90), 0),
            Some(FecParams { k: 8, m: 1 })
        );
        assert_eq!(
            auto.update(t_low + Duration::from_secs(29), Duration::from_millis(90), 0),
            Some(FecParams { k: 8, m: 1 })
        );
        assert_eq!(
            auto.update(t_low + Duration::from_secs(30), Duration::from_millis(90), 0),
            None
        );
    }

    #[test]
    fn fec_mode_parse_display_and_encoder_reconfigure_at_block_boundary() {
        for mode in [FecMode::Off, FecMode::Auto, FecMode::On] {
            assert_eq!(FecMode::from_str(mode.as_str()), Ok(mode));
            assert_eq!(FecMode::from_u8(mode.to_u8()), mode);
            assert_eq!(mode.to_string(), mode.as_str());
        }
        assert!(FecMode::from_str("bogus").is_err());

        // Reconfiguring mid-block completes the active 4+1 block, then switches to 2+1 cleanly.
        let mut enc = FecEncoder::new(4, 1).expect("valid");
        let mut frames = Vec::new();
        enc.encode(b"a", |f| frames.push(f.to_vec())).expect("ok");
        enc.reconfigure(2, 1).expect("valid reconfigure");
        assert_eq!(enc.params(), FecParams { k: 4, m: 1 });
        for p in [b"bb".as_slice(), b"ccc", b"dddd"] {
            enc.encode(p, |f| frames.push(f.to_vec())).expect("ok");
        }
        assert_eq!(frames.len(), 5, "first block completed as 4+1");
        assert_eq!(enc.params(), FecParams { k: 2, m: 1 });

        frames.clear();
        enc.encode(b"e", |f| frames.push(f.to_vec())).expect("ok");
        enc.encode(b"ff", |f| frames.push(f.to_vec())).expect("ok");
        assert_eq!(frames.len(), 3, "second block emitted as 2+1");
    }

    #[tokio::test]
    async fn magicsock_fec_v0912_peer_never_receives_fec_frames() {
        use std::sync::Arc;
        use ts_keys::{DiscoPrivateKey, NodePrivateKey};

        let disco_a = DiscoPrivateKey::random();
        let pub_a = disco_a.public_key();
        let node_a = NodePrivateKey::random().public_key();
        let disco_b = DiscoPrivateKey::random();
        let pub_b = disco_b.public_key();

        let allow_bind: crate::BindingVerifier = Arc::new(|_, _| true);
        let allow_mem: crate::MemberVerifier = Arc::new(|_| true);

        let sock_a = crate::MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_a, node_a)
            .await
            .unwrap()
            .with_binding_verifier(Arc::clone(&allow_bind))
            .with_member_verifier(Arc::clone(&allow_mem));

        // Raw UDP receiver acting as a v0.9.12 peer (no CAP_UDP_FEC).
        let raw_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let raw_b_addr = raw_b.local_addr().unwrap();

        // Enable FecMode::On locally, but do NOT mark pub_b as CAP_UDP_FEC capable!
        sock_a.set_fec_mode(FecMode::On);
        assert_eq!(sock_a.fec_mode(), FecMode::On);
        assert_eq!(sock_a.fec_peers_capable(), 0);

        sock_a.set_netmap_endpoints(pub_b, [raw_b_addr]);
        // Confirm direct path to raw_b by answering Disco Ping with a valid Disco Pong.
        sock_a.note_peer_activity(&pub_b, Instant::now());
        assert!(sock_a.send_pings().await.unwrap() >= 1);
        let mut ping_buf = [0u8; 2048];
        let (n, from_a) =
            tokio::time::timeout(Duration::from_secs(2), raw_b.recv_from(&mut ping_buf))
                .await
                .unwrap()
                .unwrap();
        let crate::Inbound::Ping { tx_id, .. } =
            crate::open(&disco_b, &mut ping_buf[..n]).expect("valid disco ping")
        else {
            panic!("expected disco ping");
        };
        let pong = crate::seal_pong(&disco_b, &pub_a, tx_id, from_a).unwrap();
        raw_b.send_to(&pong, from_a).await.unwrap();
        drop(tokio::time::timeout(Duration::from_millis(150), sock_a.recv_data()).await);
        assert_eq!(sock_a.best_addr(&pub_b), Some(raw_b_addr));

        // Send a WireGuard Type 4 packet; raw_b MUST see plain WG (no FEC_MAGIC prefix).
        let mut wg_pkt = vec![0u8; 96];
        wg_pkt[0] = 4;
        wg_pkt[16..32].fill(0x5A);
        sock_a.send_wireguard(&pub_b, &wg_pkt).await.unwrap();

        let mut rx_buf = [0u8; 2048];
        let (rn, _) = tokio::time::timeout(Duration::from_secs(2), raw_b.recv_from(&mut rx_buf))
            .await
            .unwrap()
            .unwrap();
        assert!(
            !looks_like_fec(&rx_buf[..rn]),
            "v0.9.12 peer without CAP_UDP_FEC must NEVER receive FEC-framed packets"
        );
        assert_eq!(&rx_buf[..rn], wg_pkt.as_slice());

        // Lifecycle hygiene: set_peer_udp_fec + retain_peers_with_inactive prunes stale peers.
        sock_a.set_peer_udp_fec(pub_b, true);
        assert_eq!(sock_a.fec_peers_capable(), 1);
        let empty = std::collections::HashSet::new();
        sock_a.retain_peers_with_inactive(&empty, &empty);
        assert_eq!(sock_a.fec_peers_capable(), 0);
    }

    async fn run_magicsock_fec_recovery_scenario(with_header_mask: bool) {
        use std::sync::Arc;
        use ts_keys::{DiscoPrivateKey, NodePrivateKey};

        let disco_a = DiscoPrivateKey::random();
        let pub_a = disco_a.public_key();
        let node_a = NodePrivateKey::random().public_key();
        let disco_b = DiscoPrivateKey::random();
        let pub_b = disco_b.public_key();
        let node_b = NodePrivateKey::random().public_key();

        let allow_bind: crate::BindingVerifier = Arc::new(|_, _| true);
        let allow_mem: crate::MemberVerifier = Arc::new(|_| true);

        let sock_a = crate::MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_a, node_a)
            .await
            .unwrap()
            .with_binding_verifier(Arc::clone(&allow_bind))
            .with_member_verifier(Arc::clone(&allow_mem));

        let sock_b = Arc::new(
            crate::MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_b, node_b)
                .await
                .unwrap()
                .with_binding_verifier(allow_bind)
                .with_member_verifier(allow_mem),
        );

        // Loss-injecting UDP proxy between sock_a and sock_b so we can deterministically drop
        // FEC data shard #1 while passing Disco pings/pongs and all other shards transparently.
        let proxy = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let proxy_addr = proxy.local_addr().unwrap();
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        if with_header_mask {
            sock_a.set_local_header_mask(true);
            sock_a.set_peer_header_mask(pub_b, true);
            sock_b.set_local_header_mask(true);
            sock_b.set_peer_header_mask(pub_a, true);
        }

        // Negotiate CAP_UDP_FEC: A enables FecMode::On; B enables FecMode::Auto (RX enabled).
        sock_a.set_fec_mode(FecMode::On);
        sock_b.set_fec_mode(FecMode::Auto);
        sock_a.set_peer_udp_fec(pub_b, true);
        sock_b.set_peer_udp_fec(pub_a, true);

        sock_a.set_netmap_endpoints(pub_b, [proxy_addr]);
        sock_b.set_netmap_endpoints(pub_a, [proxy_addr]);

        let proxy_c = Arc::clone(&proxy);
        let data_phase = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let data_phase_c = Arc::clone(&data_phase);
        let dropped_shard = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dropped_c = Arc::clone(&dropped_shard);
        let saw_cleartext_kf = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_kf_c = Arc::clone(&saw_cleartext_kf);
        let proxy_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut data_idx = 0usize;
            while let Ok((n, src)) = proxy_c.recv_from(&mut buf).await {
                if src == addr_a {
                    if data_phase_c.load(Ordering::SeqCst) {
                        if looks_like_fec(&buf[..n]) {
                            saw_kf_c.store(true, Ordering::SeqCst);
                        }
                        let cur = data_idx;
                        data_idx += 1;
                        // Drop FEC data shard #1 of block 0 exactly once.
                        if cur == 1 && !dropped_c.swap(true, Ordering::SeqCst) {
                            continue;
                        }
                    }
                    drop(proxy_c.send_to(&buf[..n], addr_b).await);
                } else if src == addr_b {
                    drop(proxy_c.send_to(&buf[..n], addr_a).await);
                }
            }
        });

        // Confirm direct path through proxy via Disco Ping/Pong.
        sock_a.note_peer_activity(&pub_b, Instant::now());
        assert!(sock_a.send_pings().await.unwrap() >= 1);
        let sb_c = Arc::clone(&sock_b);
        let b_ping = tokio::spawn(async move {
            drop(tokio::time::timeout(Duration::from_millis(200), sb_c.recv_data()).await);
        });
        drop(tokio::time::timeout(Duration::from_millis(200), sock_a.recv_data()).await);
        drop(b_ping.await);
        assert_eq!(sock_a.best_addr(&pub_b), Some(proxy_addr));
        data_phase.store(true, Ordering::SeqCst);

        // Send a 4-packet WG block (k=4, m=1): proxy drops shard #1, parity shard #4 recovers it!
        let mut expected = Vec::new();
        for idx in 0..4u8 {
            let mut pkt = vec![0u8; 64 + usize::from(idx) * 16];
            pkt[0] = 4; // WG Type 4 Data
            pkt[16..32].fill(0xA0 + idx);
            for (j, b) in pkt[32..].iter_mut().enumerate() {
                *b = idx.wrapping_mul(29).wrapping_add((j & 0xFF) as u8);
            }
            expected.push(pkt);
        }

        let before_recovered = fec_recovered_packets_total();
        for pkt in &expected {
            sock_a.send_wireguard(&pub_b, pkt).await.unwrap();
        }

        let mut received = Vec::new();
        for _ in 0..4 {
            let got = tokio::time::timeout(Duration::from_secs(2), sock_b.recv_data())
                .await
                .expect("timed out waiting for FEC-decoded WG packet")
                .unwrap()
                .unwrap();
            assert_eq!(got.from_disco, pub_a);
            received.push(got.data.as_ref().to_vec());
        }

        proxy_task.abort();
        assert!(
            dropped_shard.load(Ordering::SeqCst),
            "proxy must have intercepted and dropped FEC shard #1"
        );
        if with_header_mask {
            assert!(
                !saw_cleartext_kf.load(Ordering::SeqCst),
                "masked FEC wire frames must NEVER start with cleartext 0x4B, 0x46 ('KF')"
            );
        } else {
            assert!(
                saw_cleartext_kf.load(Ordering::SeqCst),
                "unmasked FEC wire frames start with 'KF'"
            );
        }
        assert_eq!(
            received, expected,
            "all 4 WG packets must arrive in exact order with shard #1 recovered (mask={with_header_mask})"
        );
        assert!(
            fec_recovered_packets_total() > before_recovered,
            "fec_recovered_packets_total must increment on recovery"
        );
    }

    #[tokio::test]
    async fn magicsock_fec_negotiated_recovers_dropped_wg_packet_plain_and_masked() {
        run_magicsock_fec_recovery_scenario(false).await;
        run_magicsock_fec_recovery_scenario(true).await;
    }

    #[tokio::test]
    async fn magicsock_fec_batch_recv_and_auto_mode_telemetry() {
        use std::sync::Arc;
        use ts_keys::{DiscoPrivateKey, NodePrivateKey};

        let disco_a = DiscoPrivateKey::random();
        let pub_a = disco_a.public_key();
        let node_a = NodePrivateKey::random().public_key();
        let disco_b = DiscoPrivateKey::random();
        let pub_b = disco_b.public_key();
        let node_b = NodePrivateKey::random().public_key();

        let allow_bind: crate::BindingVerifier = Arc::new(|_, _| true);
        let allow_mem: crate::MemberVerifier = Arc::new(|_| true);

        let sock_a = crate::MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_a, node_a)
            .await
            .unwrap()
            .with_binding_verifier(Arc::clone(&allow_bind))
            .with_member_verifier(Arc::clone(&allow_mem));

        let sock_b = Arc::new(
            crate::MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_b, node_b)
                .await
                .unwrap()
                .with_binding_verifier(allow_bind)
                .with_member_verifier(allow_mem),
        );

        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        sock_a.set_local_header_mask(true);
        sock_a.set_peer_header_mask(pub_b, true);
        sock_b.set_local_header_mask(true);
        sock_b.set_peer_header_mask(pub_a, true);

        sock_a.set_fec_mode(FecMode::Auto);
        sock_b.set_fec_mode(FecMode::Auto);
        sock_a.set_peer_udp_fec(pub_b, true);
        sock_b.set_peer_udp_fec(pub_a, true);

        // Auto mode stays disengaged at low RTT, then engages 4+1 at 80ms RTT & 6% loss.
        let now = Instant::now();
        assert_eq!(
            sock_a.update_peer_fec_telemetry(&pub_b, now, Duration::from_millis(20), 6),
            None
        );
        assert_eq!(
            sock_a.update_peer_fec_telemetry(&pub_b, now, Duration::from_millis(80), 6),
            Some(FecParams { k: 4, m: 1 })
        );

        sock_a.set_netmap_endpoints(pub_b, [addr_b]);
        sock_b.set_netmap_endpoints(pub_a, [addr_a]);
        sock_a.note_peer_activity(&pub_b, Instant::now());
        assert!(sock_a.send_pings().await.unwrap() >= 1);
        let sb_c = Arc::clone(&sock_b);
        let b_ping = tokio::spawn(async move {
            drop(tokio::time::timeout(Duration::from_millis(200), sb_c.recv_data()).await);
        });
        drop(tokio::time::timeout(Duration::from_millis(200), sock_a.recv_data()).await);
        drop(b_ping.await);
        assert_eq!(sock_a.best_addr(&pub_b), Some(addr_b));

        // Send a batch of 4 WG packets via send_wireguard_batch and receive via recv_data_batch_into.
        let mut expected = Vec::new();
        for idx in 0..4u8 {
            let mut pkt = vec![0u8; 80];
            pkt[0] = 4;
            pkt[16..32].fill(0xB0 + idx);
            expected.push(pkt);
        }
        sock_a.send_wireguard_batch(&pub_b, &expected).await.unwrap();

        let mut received = Vec::new();
        let mut batch = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while received.len() < 4 && Instant::now() < deadline {
            tokio::time::timeout(
                Duration::from_millis(500),
                sock_b.recv_data_batch_into(&mut batch),
            )
            .await
            .expect("batch recv timeout")
            .unwrap();
            for item in batch.drain(..) {
                assert_eq!(item.from_disco, pub_a);
                received.push(item.data.as_ref().to_vec());
            }
        }
        assert_eq!(received, expected);
    }

    #[tokio::test]
    async fn fec_spoofed_kf_rejected_before_alloc_and_off_mode_drops_buffers() {
        use std::sync::Arc;
        use ts_keys::{DiscoPrivateKey, NodePrivateKey};

        let disco_a = DiscoPrivateKey::random();
        let pub_a = disco_a.public_key();
        let node_a = NodePrivateKey::random().public_key();
        let disco_b = DiscoPrivateKey::random();
        let pub_b = disco_b.public_key();
        let node_b = NodePrivateKey::random().public_key();

        let allow_bind: crate::BindingVerifier = Arc::new(|_, _| true);
        let allow_mem: crate::MemberVerifier = Arc::new(|_| true);

        let sock_b = crate::MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_b, node_b)
            .await
            .unwrap()
            .with_binding_verifier(Arc::clone(&allow_bind))
            .with_member_verifier(Arc::clone(&allow_mem));
        let sock_a = crate::MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_a, node_a)
            .await
            .unwrap()
            .with_binding_verifier(allow_bind)
            .with_member_verifier(allow_mem);

        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();
        sock_b.set_netmap_endpoints(pub_a, [addr_a]);
        sock_b.set_peer_udp_fec(pub_a, true);

        // Build a forged "KF" envelope with an invalid 8-byte HMAC tag.
        let mut forged = vec![0x4B, 0x46, 0, 1, 0, 0x41, 0, 32];
        forged.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04]);
        forged.extend_from_slice(&[0x55; 32]);

        // 1) Under FecMode::Off, inbound "KF" allocates 0 decoder/reorder buffers.
        let dgram = crate::receive_batch::Datagram::new(
            ts_packet::PacketMut::from(forged.as_slice()),
            addr_a,
            None,
        );
        let got = sock_b.demux_datagram(dgram).await.unwrap().unwrap();
        assert_eq!(got.data.as_ref(), forged.as_slice());
        assert!(
            !sock_b.peer_fec_has_allocated_buffers(&pub_a),
            "FecMode::Off must allocate 0 decoder/reorder buffers"
        );

        // 2) Under FecMode::On, spoofed "KF" with wrong tag is rejected BEFORE allocating
        //    FecDecoder/JitterReorderBuffer and falls through untouched.
        sock_b.set_fec_mode(FecMode::On);
        let dgram2 = crate::receive_batch::Datagram::new(
            ts_packet::PacketMut::from(forged.as_slice()),
            addr_a,
            None,
        );
        let got2 = sock_b.demux_datagram(dgram2).await.unwrap().unwrap();
        assert_eq!(got2.data.as_ref(), forged.as_slice());
        assert!(
            !sock_b.peer_fec_has_allocated_buffers(&pub_a),
            "forged tag must be rejected BEFORE allocating FecDecoder/JitterReorderBuffer"
        );

        // 3) Valid authenticated FEC packet allocates decoder/reorder, and set_fec_mode(Off)
        //    immediately drops all buffers.
        sock_a.set_fec_mode(FecMode::On);
        sock_a.set_peer_udp_fec(pub_b, true);
        sock_a.set_netmap_endpoints(pub_b, [addr_b]);
        let mut wg = vec![0u8; 64];
        wg[0] = 4;
        wg[16..32].fill(0x77);
        let (mut shards, count) = sock_a.encode_peer_fec(&pub_b, &wg, None).unwrap();
        assert_eq!(count, 1);
        let valid_env = shards[0].take().unwrap();
        let dgram3 = crate::receive_batch::Datagram::new(valid_env, addr_a, None);
        let got3 = sock_b.demux_datagram(dgram3).await.unwrap().unwrap();
        assert_eq!(got3.data.as_ref(), wg.as_slice());
        assert!(sock_b.peer_fec_has_allocated_buffers(&pub_a));

        sock_b.set_fec_mode(FecMode::Off);
        assert!(
            !sock_b.peer_fec_has_allocated_buffers(&pub_a),
            "set_fec_mode(Off) must immediately drop encoder/decoder/reorder buffers"
        );
    }

    #[test]
    fn fec_seq_ring_exact_across_k_transitions() {
        let mut ring = FecSeqRing::default();
        // Block 0 has k=8 -> seq 0..=7.
        for s in 0..8u8 {
            assert_eq!(ring.map(0, s, 8), u32::from(s));
        }
        // Block 1 transitions to k=4 -> must start at exact seq 8 (NOT 4!).
        assert_eq!(ring.map(1, 0, 4), 8);
        assert_eq!(ring.map(1, 2, 4), 10);
        // Late out-of-order shard from block 0 still maps to its exact original seq 7.
        assert_eq!(ring.map(0, 7, 8), 7);
        // Block 2 transitions back to k=8 -> must start at exact seq 12 (= 8 + 4).
        assert_eq!(ring.map(2, 0, 8), 12);
        assert_eq!(ring.map(2, 3, 8), 15);
    }

    #[tokio::test]
    async fn fec_tail_out_of_order_flushes_automatically_within_12ms_without_further_rx() {
        use std::sync::Arc;
        use ts_keys::{DiscoPrivateKey, NodePrivateKey};

        let disco_a = DiscoPrivateKey::random();
        let pub_a = disco_a.public_key();
        let node_a = NodePrivateKey::random().public_key();
        let disco_b = DiscoPrivateKey::random();
        let pub_b = disco_b.public_key();
        let node_b = NodePrivateKey::random().public_key();

        let allow_bind: crate::BindingVerifier = Arc::new(|_, _| true);
        let allow_mem: crate::MemberVerifier = Arc::new(|_| true);

        let sock_a = crate::MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_a, node_a)
            .await
            .unwrap()
            .with_binding_verifier(Arc::clone(&allow_bind))
            .with_member_verifier(Arc::clone(&allow_mem));
        let sock_b = crate::MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_b, node_b)
            .await
            .unwrap()
            .with_binding_verifier(allow_bind)
            .with_member_verifier(allow_mem);

        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();
        sock_a.set_fec_mode(FecMode::On);
        sock_b.set_fec_mode(FecMode::Auto);
        sock_a.set_peer_udp_fec(pub_b, true);
        sock_b.set_peer_udp_fec(pub_a, true);
        sock_b.set_netmap_endpoints(pub_a, [addr_a]);

        // Encode 3 data shards of a 4+1 block (no parity yet). Deliver shard #0, drop shard #1,
        // deliver shard #2 over real UDP socket, then stop sending completely.
        let mut pkts = Vec::new();
        let mut env_shards = Vec::new();
        for i in 0..3u8 {
            let mut p = vec![0u8; 64];
            p[0] = 4;
            p[16..32].fill(0xC0 + i);
            let (mut shards, cnt) = sock_a.encode_peer_fec(&pub_b, &p, None).unwrap();
            assert_eq!(cnt, 1);
            env_shards.push(shards[0].take().unwrap());
            pkts.push(p);
        }

        // Send shard #0 and shard #2 (skipping shard #1) directly to sock_b's UDP port.
        let raw_tx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock_b.set_netmap_endpoints(pub_a, [raw_tx.local_addr().unwrap()]);
        raw_tx.send_to(env_shards[0].as_ref(), addr_b).await.unwrap();
        raw_tx.send_to(env_shards[2].as_ref(), addr_b).await.unwrap();

        // Shard #0 arrives immediately (0 ms delay).
        let got0 = tokio::time::timeout(Duration::from_millis(200), sock_b.recv_data())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(got0.data.as_ref(), pkts[0].as_slice());

        // Shard #2 is held in JitterReorderBuffer waiting for missing shard #1, and MUST flush
        // automatically within <= 12 ms (+ scheduling margin) with ZERO subsequent inbound packets!
        let t_wait = Instant::now();
        let got2 = tokio::time::timeout(Duration::from_millis(150), sock_b.recv_data())
            .await
            .expect("tail out-of-order shard #2 must flush automatically on 12ms timer")
            .unwrap()
            .unwrap();
        assert_eq!(got2.data.as_ref(), pkts[2].as_slice());
        assert!(
            t_wait.elapsed() < Duration::from_millis(120),
            "flush must occur promptly after 12ms hold, took {:?}",
            t_wait.elapsed()
        );
    }

    #[test]
    fn fec_directional_auth_keys_reject_reflected_outbound_packets() {
        let priv_a = ts_keys::DiscoPrivateKey::random();
        let pub_a = priv_a.public_key();
        let priv_b = ts_keys::DiscoPrivateKey::random();
        let pub_b = priv_b.public_key();

        let keys_a = FecAuthKey::derive_directional(&priv_a, &pub_b).unwrap();
        let keys_b = FecAuthKey::derive_directional(&priv_b, &pub_a).unwrap();

        let hdr = [b'K', b'F', 0, 42, 0, (4 << 4) | 1, 0, 16];
        let payload = [0xAAu8; 16];
        let tag_from_a = keys_a.tx.compute_tag8(&hdr, &payload);

        // Peer B accepts A's outbound packet under B's RX key.
        assert!(keys_b.rx.verify_tag8(&hdr, &payload, &tag_from_a));
        // Reflecting A's own outbound packet back to A MUST be rejected by A's RX key.
        assert!(!keys_a.rx.verify_tag8(&hdr, &payload, &tag_from_a));
    }

    #[test]
    fn fec_decoder_rejects_stale_replay_and_single_packet_far_jump() {
        let mut dec = FecDecoder::new();
        let mut seen: Vec<u16> = Vec::new();
        let mk_hdr = |block_id: u16, shard_idx: u8, len: usize| FecHeader {
            block_id,
            shard_idx,
            k: 2,
            m: 1,
            orig_len: len as u16,
        };

        // Advance active window across blocks 0..12.
        for b in 0..12u16 {
            let p = b"hello";
            dec.decode_parsed(mk_hdr(b, 0, p.len()), p, |m, _| seen.push(m.block_id))
                .unwrap();
        }
        assert_eq!(seen.len(), 12);
        seen.clear();

        // Stale replay (block 0, > 8 blocks behind max_block_id=11) must be ignored.
        let p = b"stale";
        dec.decode_parsed(mk_hdr(0, 1, p.len()), p, |m, _| seen.push(m.block_id))
            .unwrap();
        assert!(seen.is_empty());

        // Single far-future jump (block 5000) must NOT evict active window or emit.
        let p = b"spoof";
        dec.decode_parsed(mk_hdr(5000, 0, p.len()), p, |m, _| seen.push(m.block_id))
            .unwrap();
        assert!(seen.is_empty());

        // Active stream continues unaffected (block 12).
        let p = b"ok";
        dec.decode_parsed(mk_hdr(12, 0, p.len()), p, |m, _| seen.push(m.block_id))
            .unwrap();
        assert_eq!(seen, vec![12]);
        seen.clear();

        // Legitimate two-block consecutive epoch jump resyncs on the second block.
        let p0 = b"r0";
        let p1 = b"r1";
        dec.decode_parsed(mk_hdr(8000, 0, p0.len()), p0, |m, _| seen.push(m.block_id))
            .unwrap();
        assert!(seen.is_empty());
        dec.decode_parsed(mk_hdr(8001, 0, p1.len()), p1, |m, _| seen.push(m.block_id))
            .unwrap();
        assert_eq!(seen, vec![8001]);
    }
}
