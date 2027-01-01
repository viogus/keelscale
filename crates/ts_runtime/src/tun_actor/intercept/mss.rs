//! Zero-allocation in-place IPv4/IPv6 TCP `SYN` / `SYN+ACK` MSS clamping with RFC 1624
//! incremental 16-bit 1's-complement checksum update for TUN ingress/egress packets.

/// Overhead subtracted from `tun_mtu` for IPv4 TCP `SYN` MSS clamping:
/// `20 B` IPv4 base header + `20 B` TCP base header + `8 B` dynamic Geneve `PeerRelay` headroom.
const IPV4_MSS_OVERHEAD: u16 = 48;

/// Overhead subtracted from `tun_mtu` for IPv6 TCP `SYN` MSS clamping:
/// `40 B` IPv6 fixed header + `20 B` TCP base header + `8 B` dynamic Geneve `PeerRelay` headroom.
const IPV6_MSS_OVERHEAD: u16 = 68;

/// RFC 9293 minimum safe IPv4 default MSS (`576 - 40 = 536`); degenerate `tun_mtu` inputs that
/// would compute a smaller target MSS are left untouched rather than writing bogus tiny/zero MSS.
const MIN_CLAMPED_MSS: u16 = 536;

/// Maximum number of IPv6 extension headers walked before giving up cleanly.
const MAX_IPV6_EXT_HEADERS: usize = 8;

/// Update an existing 16-bit TCP checksum `old_check` after replacing one even-aligned 16-bit
/// big-endian word `old_word` with `new_word` (RFC 1624 Equation 3: `HC' = ~(~HC + ~m + m')`).
#[inline]
fn rfc1624_update_word(old_check: u16, old_word: u16, new_word: u16) -> u16 {
    if old_word == new_word {
        return old_check;
    }
    let mut sum = u32::from(!old_check) + u32::from(!old_word) + u32::from(new_word);
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    !(sum as u16)
}

/// Fast-path inline filter for steady-state TUN batches: immediately skips non-TCP and non-`SYN`
/// packets in a handful of byte loads with zero heap allocations, delegating actual `SYN` /
/// `SYN+ACK` header & option validation to [`clamp_tcp_syn_mss_slow`].
///
/// Note on checksum offload: `AsyncTunTransport` finalizes any Linux `VIRTIO_NET_HDR_F_NEEDS_CSUM`
/// partial checksums and splits GSO frames on TUN read before packets reach `tun_actor`, and
/// `GroTable` coalesces only finalized non-`SYN` packets on TUN write, so every packet reaching
/// this function carries a finalized RFC 1071 TCP checksum.
#[inline]
pub(crate) fn clamp_tcp_syn_mss_in_place(pkt: &mut [u8], tun_mtu: u16) -> bool {
    if pkt.len() < 40 {
        return false;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt[9] != 6 {
                return false;
            }
            if (pkt[0] & 0x0F) == 5 && (pkt[33] & 0x02) == 0 {
                return false;
            }
            clamp_tcp_syn_mss_slow(pkt, tun_mtu)
        }
        6 => {
            if pkt.len() < 60 {
                return false;
            }
            // Only TCP (`6`) or a walkable extension header (Hop-by-Hop `0`, Routing `43`,
            // Fragment `44`, Destination Options `60`) can lead to a TCP `SYN`; reject UDP /
            // ICMPv6 / ESP etc. inline so steady-state IPv6 traffic never enters the cold path.
            if !matches!(pkt[6], 6 | 0 | 43 | 44 | 60) {
                return false;
            }
            if pkt[6] == 6 && (pkt[53] & 0x02) == 0 {
                return false;
            }
            clamp_tcp_syn_mss_slow(pkt, tun_mtu)
        }
        _ => false,
    }
}

#[cfg(test)]
thread_local! {
    /// Test-only count of [`clamp_tcp_syn_mss_slow`] entries on the current thread.
    static SLOW_PATH_ENTRIES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

#[cold]
fn clamp_tcp_syn_mss_slow(pkt: &mut [u8], tun_mtu: u16) -> bool {
    #[cfg(test)]
    SLOW_PATH_ENTRIES.with(|c| c.set(c.get() + 1));
    let (tcp, max_mss) = match pkt[0] >> 4 {
        4 => {
            let max_mss = tun_mtu.saturating_sub(IPV4_MSS_OVERHEAD);
            if max_mss < MIN_CLAMPED_MSS || pkt[9] != 6 {
                return false;
            }
            let ihl_words = usize::from(pkt[0] & 0x0F);
            if ihl_words < 5 {
                return false;
            }
            let ip_hdr_len = ihl_words * 4;
            let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            if total_len > pkt.len() || total_len < ip_hdr_len + 20 {
                return false;
            }
            // Reject ALL fragmented IPv4 packets: non-zero fragment offset (`0x1FFF`) OR `MF`
            // (`0x2000`), while permitting `DF` (`0x4000`).
            let frag_field = u16::from_be_bytes([pkt[6], pkt[7]]);
            if (frag_field & 0x3FFF) != 0 {
                return false;
            }
            (&mut pkt[ip_hdr_len..total_len], max_mss)
        }
        6 => {
            let max_mss = tun_mtu.saturating_sub(IPV6_MSS_OVERHEAD);
            if max_mss < MIN_CLAMPED_MSS || pkt.len() < 60 {
                return false;
            }
            let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
            let ip_total_len = 40usize.saturating_add(payload_len);
            if ip_total_len > pkt.len() {
                return false;
            }
            let mut next_hdr = pkt[6];
            let mut off = 40usize;
            for _ in 0..MAX_IPV6_EXT_HEADERS {
                if next_hdr == 6 {
                    break;
                }
                match next_hdr {
                    // Hop-by-Hop (0), Routing (43), Destination Options (60)
                    0 | 43 | 60 => {
                        if off + 8 > ip_total_len {
                            return false;
                        }
                        let ext_len = (usize::from(pkt[off + 1]) + 1) * 8;
                        if off + ext_len > ip_total_len {
                            return false;
                        }
                        next_hdr = pkt[off];
                        off += ext_len;
                    }
                    // IPv6 Fragment Header (44): permit only atomic (`offset == 0 && M == 0`)
                    44 => {
                        if off + 8 > ip_total_len {
                            return false;
                        }
                        let frag_off_m = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
                        if (frag_off_m & 0xFFF9) != 0 {
                            return false;
                        }
                        next_hdr = pkt[off];
                        off += 8;
                    }
                    _ => return false,
                }
            }
            if next_hdr != 6 || ip_total_len < off + 20 {
                return false;
            }
            (&mut pkt[off..ip_total_len], max_mss)
        }
        _ => return false,
    };

    let flags = tcp[13];
    // Require `SYN` (`0x02`) set and `RST` (`0x04`) clear.
    if (flags & 0x02) == 0 || (flags & 0x04) != 0 {
        return false;
    }
    let data_offset = usize::from(tcp[12] >> 4) * 4;
    if data_offset <= 20 || data_offset > tcp.len() {
        return false;
    }

    // Pass 1: Validate the ENTIRE TCP option chain `[20..data_offset]` up to `EOL` (`0`) or
    // `data_offset` before mutating a single byte so malformed segments remain byte-identical.
    let mut needs_clamp = false;
    let mut idx = 20usize;
    while idx < data_offset {
        let kind = tcp[idx];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            idx += 1;
            continue;
        }
        if idx + 1 >= data_offset {
            return false;
        }
        let opt_len = usize::from(tcp[idx + 1]);
        if opt_len < 2 || idx + opt_len > data_offset {
            return false;
        }
        if kind == 2 {
            if opt_len != 4 {
                return false;
            }
            let old_mss = u16::from_be_bytes([tcp[idx + 2], tcp[idx + 3]]);
            if old_mss > max_mss {
                needs_clamp = true;
            }
        }
        idx += opt_len;
    }

    if !needs_clamp {
        return false;
    }

    // Pass 2: Clamp every oversized MSS option (`kind == 2, len == 4`) and incrementally update
    // the 16-bit TCP checksum at `tcp[16..18]` across affected even-aligned 16-bit words.
    let mut cksum = u16::from_be_bytes([tcp[16], tcp[17]]);
    let new_mss_bytes = max_mss.to_be_bytes();
    let mut cur = 20usize;
    while cur < data_offset {
        let kind = tcp[cur];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            cur += 1;
            continue;
        }
        let opt_len = usize::from(tcp[cur + 1]);
        if kind == 2 {
            let val_off = cur + 2;
            let old_mss = u16::from_be_bytes([tcp[val_off], tcp[val_off + 1]]);
            if old_mss > max_mss {
                if (val_off & 1) == 0 {
                    tcp[val_off..val_off + 2].copy_from_slice(&new_mss_bytes);
                    cksum = rfc1624_update_word(cksum, old_mss, max_mss);
                } else {
                    // `val_off` is odd (`2*m + 1`), and `data_offset` is a multiple of 4 (`even`),
                    // so `val_off + 2 <= data_offset` guarantees `val_off + 3 <= data_offset`:
                    // both even-aligned words `w0_off = val_off - 1` and `w1_off = val_off + 1`
                    // lie strictly within `tcp[20..data_offset]`.
                    let w0_off = val_off - 1;
                    let w1_off = val_off + 1;
                    let old_w0 = u16::from_be_bytes([tcp[w0_off], tcp[w0_off + 1]]);
                    let old_w1 = u16::from_be_bytes([tcp[w1_off], tcp[w1_off + 1]]);
                    tcp[val_off..val_off + 2].copy_from_slice(&new_mss_bytes);
                    let new_w0 = u16::from_be_bytes([tcp[w0_off], tcp[w0_off + 1]]);
                    let new_w1 = u16::from_be_bytes([tcp[w1_off], tcp[w1_off + 1]]);
                    cksum = rfc1624_update_word(cksum, old_w0, new_w0);
                    cksum = rfc1624_update_word(cksum, old_w1, new_w1);
                }
            }
        }
        cur += opt_len;
    }
    tcp[16..18].copy_from_slice(&cksum.to_be_bytes());
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slow_path_entries() -> usize {
        SLOW_PATH_ENTRIES.with(core::cell::Cell::get)
    }

    /// 80-byte IPv6 packet (`payload_len = 40`) with `next_header = nh` and the byte at the
    /// would-be TCP flags offset (`pkt[53]`) carrying `SYN`.
    fn ipv6_pkt(nh: u8) -> [u8; 80] {
        let mut pkt = [0u8; 80];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&40u16.to_be_bytes());
        pkt[6] = nh;
        pkt[7] = 64;
        pkt[53] = 0x02;
        pkt
    }

    #[test]
    fn ipv6_non_tcp_next_header_skips_cold_slow_path() {
        // UDP, ICMPv6, ESP, No-Next-Header, AH, reserved: never TCP, never walkable ext headers.
        for nh in [17u8, 58, 50, 59, 51, 255] {
            let orig = ipv6_pkt(nh);
            let mut pkt = orig;
            let before = slow_path_entries();
            assert!(!clamp_tcp_syn_mss_in_place(&mut pkt, 1280), "nh={nh}");
            assert_eq!(
                slow_path_entries(),
                before,
                "IPv6 next_header={nh} must be rejected inline without entering the cold slow path"
            );
            assert_eq!(pkt, orig);
        }
        // TCP `SYN` and walkable extension headers (`0`, `43`, `44`, `60`) still reach it.
        for nh in [6u8, 0, 43, 44, 60] {
            let mut pkt = ipv6_pkt(nh);
            let before = slow_path_entries();
            let _ = clamp_tcp_syn_mss_in_place(&mut pkt, 1280);
            assert_eq!(slow_path_entries(), before + 1, "nh={nh}");
        }
        // IPv6 TCP non-`SYN` is still filtered inline.
        let mut ack = ipv6_pkt(6);
        ack[53] = 0x10;
        let before = slow_path_entries();
        assert!(!clamp_tcp_syn_mss_in_place(&mut ack, 1280));
        assert_eq!(slow_path_entries(), before);
    }
}
