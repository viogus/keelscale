//! Rate-limiting constants, token-bucket helpers, and capacity bounds for the DERP server.

use std::{collections::HashMap, time::Duration};

pub(super) const DERP_DISCO_TX_BURST_MT: u64 = 16_000;
pub(super) const DERP_DISCO_TX_REFILL_PER_SEC: u64 = 16;
pub(super) const DERP_DISCO_S48_BURST_MT: u64 = 32_000;
pub(super) const DERP_DISCO_S48_REFILL_PER_SEC: u64 = 32;
pub(super) const DERP_CONN_PKT_BURST_MT: u64 = 2_048_000;
pub(super) const DERP_CONN_PKT_REFILL_PER_SEC: u64 = 2_048;
pub(super) const DERP_DATA_TX_BURST_BYTES: u64 = 4 * 1024 * 1024;
pub(super) const DERP_DATA_TX_BYTES_PER_SEC: u64 = 2 * 1024 * 1024;
pub(super) const DERP_DATA_MIN_FRAME_BYTES: u64 = 64;
pub(super) const MAX_DISCO_INFLIGHT_PER_SENDER: u8 = 8;
pub(super) const MAX_DATA_INFLIGHT_PER_SENDER: u8 = 16;
pub(super) const MAX_OPEN_ORIGIN_DISCO_INFLIGHT: u8 = 8;
pub(super) const MAX_OPEN_ORIGIN_DATA_INFLIGHT: u8 = 8;
pub(super) const MAX_OPEN_SESSIONS_PER_IP: usize = 32;
pub(super) const MAX_OPEN_SESSIONS_PER_V6_SLASH48: usize = 64;
pub(super) const MAX_DISCO_WRITE_STREAK: u8 = 4;
pub(super) const MAX_DISCO_RATE_ENTRIES: usize = 4_096;
pub(super) const MAX_PRIORITY_DISCO_BYTES: usize = 1_536;

pub(super) fn refill_bucket(
    state: &mut (u64, std::time::Instant),
    burst: u64,
    rate_per_sec: u64,
    now: std::time::Instant,
) {
    let raw_ms = now.saturating_duration_since(state.1).as_millis();
    let elapsed_ms = raw_ms.min(60_000) as u64;
    if elapsed_ms > 0 {
        let added = elapsed_ms
            .saturating_mul(rate_per_sec)
            .saturating_div(1_000);
        if added > 0 {
            state.0 = state.0.saturating_add(added).min(burst);
            if state.0 >= burst || raw_ms >= 60_000 {
                state.1 = now;
            } else {
                state.1 += Duration::from_millis(elapsed_ms);
            }
        } else if raw_ms >= 60_000 {
            state.1 = now;
        }
    }
}

pub(super) fn refill_and_take_disco_tx_rate(
    state: &mut (u64, std::time::Instant),
    burst_mt: u64,
    refill_per_sec: u64,
    now: std::time::Instant,
) -> bool {
    refill_disco_bucket_mt(state, burst_mt, refill_per_sec, now);
    if state.0 < 1_000 {
        return false;
    }
    state.0 -= 1_000;
    true
}

pub(super) fn refill_disco_bucket_mt(
    state: &mut (u64, std::time::Instant),
    burst_mt: u64,
    refill_per_sec: u64,
    now: std::time::Instant,
) {
    let raw_ms = now.saturating_duration_since(state.1).as_millis();
    let elapsed_ms = raw_ms.min(60_000) as u64;
    if elapsed_ms > 0 {
        let added = elapsed_ms.saturating_mul(refill_per_sec);
        state.0 = state.0.saturating_add(added).min(burst_mt);
        if state.0 >= burst_mt || raw_ms >= 60_000 {
            state.1 = now;
        } else {
            state.1 += Duration::from_millis(elapsed_ms);
        }
    }
}

#[cfg(test)]
pub(super) fn refill_and_take_disco_tx(
    state: &mut (u64, std::time::Instant),
    now: std::time::Instant,
) -> bool {
    refill_and_take_disco_tx_rate(
        state,
        DERP_DISCO_TX_BURST_MT,
        DERP_DISCO_TX_REFILL_PER_SEC,
        now,
    )
}

pub(super) fn prune_rate_map<K: Copy + Eq + std::hash::Hash>(
    map: &mut HashMap<K, (u64, std::time::Instant)>,
    key: &K,
) {
    if !map.contains_key(key)
        && map.len() >= MAX_DISCO_RATE_ENTRIES
        && let Some(oldest) = map
            .iter()
            .min_by_key(|(_, (_, last))| *last)
            .map(|(&k, _)| k)
    {
        map.remove(&oldest);
    }
}
