use core::time::Duration;
use std::time::Instant;

use ts_packet::PacketMut;

use crate::{config::PeerId, messages::SessionId};

/// How many handshake initiations must arrive inside [`UNDER_LOAD_WINDOW`] before the endpoint
/// treats itself as under load and starts demanding cookies.
pub(super) const UNDER_LOAD_INITIATIONS: u32 = 128;

/// The window over which [`UNDER_LOAD_INITIATIONS`] is counted, and how long the under-load state
/// sticks once tripped — wireguard-go `UnderLoadAfterTime` (`device/constants.go`).
pub(super) const UNDER_LOAD_WINDOW: Duration = Duration::from_secs(1);

/// The arrival counter behind [`super::Endpoint::recv_from`]'s under-load decision.
#[derive(Default)]
pub(super) struct HandshakeLoad {
    /// Start of the current counting window and how many initiations have arrived in it.
    pub(super) window: Option<(Instant, u32)>,
    /// While set and in the future, the endpoint is under load (Go's `underLoadUntil`).
    pub(super) under_load_until: Option<Instant>,
}

impl HandshakeLoad {
    /// Record one arriving handshake initiation and report whether the endpoint is under load.
    pub(super) fn record_initiation(&mut self, now: Instant) -> bool {
        match &mut self.window {
            Some((start, count)) if now.saturating_duration_since(*start) < UNDER_LOAD_WINDOW => {
                *count += 1;
                if *count >= UNDER_LOAD_INITIATIONS {
                    self.under_load_until = Some(now + UNDER_LOAD_WINDOW);
                }
            }
            window => *window = Some((now, 1)),
        }
        self.under_load(now)
    }

    /// Whether the endpoint is (still) under load, without recording an arrival.
    pub(super) fn under_load(&self, now: Instant) -> bool {
        self.under_load_until.is_some_and(|until| until > now)
    }
}

/// The cookie's return-routability binding for a peer and transport origin class (`[H-06]`).
///
/// Unauthenticated UDP (`authenticated_origin == false`) and authenticated relay/DERP
/// (`authenticated_origin == true`) receive distinct bindings so a cookie issued on one transport
/// cannot be replayed on the other.
pub(super) fn cookie_binding(peer: PeerId, authenticated_origin: bool) -> [u8; 5] {
    let [b0, b1, b2, b3] = peer.0.to_le_bytes();
    [b0, b1, b2, b3, u8::from(authenticated_origin)]
}

pub(super) fn refill_mt(
    mt: &mut u32,
    last_refill: &mut Option<Instant>,
    now: Instant,
    burst_mt: u32,
    refill_per_sec: u64,
) {
    if let Some(last) = *last_refill {
        let raw_ms = now.saturating_duration_since(last).as_millis();
        let elapsed_ms = raw_ms.min(60_000) as u64;
        if elapsed_ms > 0 {
            let added = (elapsed_ms * refill_per_sec).min(u64::from(burst_mt)) as u32;
            *mt = mt.saturating_add(added).min(burst_mt);
            if *mt >= burst_mt || raw_ms >= 60_000 {
                *last_refill = Some(now);
            } else {
                *last_refill = Some(last + Duration::from_millis(elapsed_ms));
            }
        }
    } else {
        *last_refill = Some(now);
    }
}

/// Per-transport-origin pre-DH, `mac2`-verified, and `CookieReply` token buckets (`[H-06]`, `[M-04]`).
///
/// Index `0` tracks unauthenticated UDP origins; index `1` tracks authenticated relay/DERP origins
/// so spoofed UDP traffic (including with an observed UDP cookie) cannot exhaust the budgets
/// needed over DERP.
#[derive(Clone, Copy)]
pub(super) struct OriginPreDhBuckets {
    unverified_bad_init_mt: u32,
    last_unverified_bad_init_refill: Option<Instant>,
    unverified_replay_init_mt: u32,
    last_unverified_replay_init_refill: Option<Instant>,
    unverified_bad_resp_mt: u32,
    last_unverified_bad_resp_refill: Option<Instant>,
    mac2_bad_init_mt: u32,
    last_mac2_bad_init_refill: Option<Instant>,
    mac2_replay_init_mt: u32,
    last_mac2_replay_init_refill: Option<Instant>,
    mac2_bad_resp_mt: u32,
    last_mac2_bad_resp_refill: Option<Instant>,
    cookie_reply_mt: u32,
    last_cookie_reply_refill: Option<Instant>,
}

impl Default for OriginPreDhBuckets {
    fn default() -> Self {
        Self {
            unverified_bad_init_mt: 16_000,
            last_unverified_bad_init_refill: None,
            unverified_replay_init_mt: 8_000,
            last_unverified_replay_init_refill: None,
            unverified_bad_resp_mt: 16_000,
            last_unverified_bad_resp_refill: None,
            mac2_bad_init_mt: 8_000,
            last_mac2_bad_init_refill: None,
            mac2_replay_init_mt: 8_000,
            last_mac2_replay_init_refill: None,
            mac2_bad_resp_mt: 8_000,
            last_mac2_bad_resp_refill: None,
            cookie_reply_mt: 256_000,
            last_cookie_reply_refill: None,
        }
    }
}

impl OriginPreDhBuckets {
    pub(super) fn has_bad_init_token(&mut self, verified_mac2: bool, now: Instant) -> bool {
        if verified_mac2 {
            refill_mt(
                &mut self.mac2_bad_init_mt,
                &mut self.last_mac2_bad_init_refill,
                now,
                8_000,
                4,
            );
            self.mac2_bad_init_mt >= 1_000
        } else {
            refill_mt(
                &mut self.unverified_bad_init_mt,
                &mut self.last_unverified_bad_init_refill,
                now,
                16_000,
                8,
            );
            self.unverified_bad_init_mt >= 1_000
        }
    }

    pub(super) fn take_bad_init_token(&mut self, verified_mac2: bool) {
        if verified_mac2 {
            self.mac2_bad_init_mt = self.mac2_bad_init_mt.saturating_sub(1_000);
        } else {
            self.unverified_bad_init_mt = self.unverified_bad_init_mt.saturating_sub(1_000);
        }
    }

    pub(super) fn has_replay_init_token(&mut self, verified_mac2: bool, now: Instant) -> bool {
        if verified_mac2 {
            refill_mt(
                &mut self.mac2_replay_init_mt,
                &mut self.last_mac2_replay_init_refill,
                now,
                8_000,
                4,
            );
            self.mac2_replay_init_mt >= 1_000
        } else {
            refill_mt(
                &mut self.unverified_replay_init_mt,
                &mut self.last_unverified_replay_init_refill,
                now,
                8_000,
                4,
            );
            self.unverified_replay_init_mt >= 1_000
        }
    }

    pub(super) fn take_replay_init_token(&mut self, verified_mac2: bool) {
        if verified_mac2 {
            self.mac2_replay_init_mt = self.mac2_replay_init_mt.saturating_sub(1_000);
        } else {
            self.unverified_replay_init_mt = self.unverified_replay_init_mt.saturating_sub(1_000);
        }
    }

    pub(super) fn has_bad_resp_token(&mut self, verified_mac2: bool, now: Instant) -> bool {
        if verified_mac2 {
            refill_mt(
                &mut self.mac2_bad_resp_mt,
                &mut self.last_mac2_bad_resp_refill,
                now,
                8_000,
                4,
            );
            self.mac2_bad_resp_mt >= 1_000
        } else {
            refill_mt(
                &mut self.unverified_bad_resp_mt,
                &mut self.last_unverified_bad_resp_refill,
                now,
                16_000,
                8,
            );
            self.unverified_bad_resp_mt >= 1_000
        }
    }

    pub(super) fn take_bad_resp_token(&mut self, verified_mac2: bool) {
        if verified_mac2 {
            self.mac2_bad_resp_mt = self.mac2_bad_resp_mt.saturating_sub(1_000);
        } else {
            self.unverified_bad_resp_mt = self.unverified_bad_resp_mt.saturating_sub(1_000);
        }
    }

    pub(super) fn try_take_cookie_reply_token(&mut self, now: Instant) -> bool {
        refill_mt(
            &mut self.cookie_reply_mt,
            &mut self.last_cookie_reply_refill,
            now,
            256_000,
            32,
        );
        if self.cookie_reply_mt >= 1_000 {
            self.cookie_reply_mt -= 1_000;
            true
        } else {
            false
        }
    }
}

/// Fast-path single-session packet accumulator preserving wire order across rekeys (`[L-06]`).
pub(super) enum SessionBuckets {
    Empty,
    Single(SessionId, Vec<PacketMut>),
    Many(Vec<(SessionId, Vec<PacketMut>)>),
}

impl SessionBuckets {
    pub(super) fn push(&mut self, id: SessionId, packet: PacketMut) {
        match self {
            Self::Empty => {
                let mut v = ts_packet::pool::acquire_packet_vec(16);
                v.push(packet);
                *self = Self::Single(id, v);
            }
            Self::Single(existing, v) if *existing == id => {
                v.push(packet);
            }
            Self::Single(_, _) => {
                let Self::Single(existing, v) = std::mem::replace(self, Self::Empty) else {
                    unreachable!()
                };
                let mut list = Vec::with_capacity(4);
                list.push((existing, v));
                let mut next = ts_packet::pool::acquire_packet_vec(8);
                next.push(packet);
                list.push((id, next));
                *self = Self::Many(list);
            }
            Self::Many(list) => {
                if let Some((_, bucket)) = list.iter_mut().find(|(sid, _)| *sid == id) {
                    bucket.push(packet);
                } else {
                    let mut next = ts_packet::pool::acquire_packet_vec(8);
                    next.push(packet);
                    list.push((id, next));
                }
            }
        }
    }
}
