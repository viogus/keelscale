//! Clean-room Linux `IFF_VNET_HDR` GSO segmentation and GRO coalescing for TUN frames.
//!
//! Implements the 10-byte Linux `<linux/virtio_net.h>` `struct virtio_net_hdr` ABI, RFC 1071
//! ones'-complement internet checksums, RX GSO splitting (TCPv4, TCPv6, UDP_L4, and `GSO_NONE`
//! `F_NEEDS_CSUM` completion), and TX GRO flow coalescing in userspace with zero external hash
//! dependencies.

use alloc::{format, vec::Vec};
use core::hash::{Hash, Hasher};
use std::io::{self, ErrorKind};

use bytes::BytesMut;
use ts_packet::PacketMut;

pub(crate) const VIRTIO_NET_HDR_LEN: usize = 10;
pub(crate) const IDEAL_BATCH_SIZE: usize = 128;

pub(crate) const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
pub(crate) const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
pub(crate) const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
pub(crate) const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
pub(crate) const VIRTIO_NET_HDR_GSO_UDP_L4: u8 = 5;
pub(crate) const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

const IPV4_MIN_LEN: usize = 20;
const IPV6_HDR_LEN: usize = 40;
const UDP_HDR_LEN: usize = 8;
const TCP_MIN_LEN: usize = 20;
const TCP_MAX_LEN: usize = 60;
const TCP_FLAGS_OFF: usize = 13;
const TCP_CSUM_OFF: usize = 16;
const UDP_CSUM_OFF: usize = 6;

const TCP_FIN: u8 = 0x01;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;
const TCP_CWR: u8 = 0x80;

const IPV4_MF: u8 = 0x20;
const IPV4_ADDR_OFF: usize = 12;
const IPV6_ADDR_OFF: usize = 8;
const GRO_TABLE_SLOTS: usize = IDEAL_BATCH_SIZE * 2;

/// Native-endianness `<linux/virtio_net.h>` `struct virtio_net_hdr` prefix (10 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VirtioNetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
}

const _: () = assert!(core::mem::size_of::<VirtioNetHdr>() == VIRTIO_NET_HDR_LEN);

impl VirtioNetHdr {
    #[inline]
    pub fn decode(buf: &[u8]) -> io::Result<Self> {
        if buf.len() < VIRTIO_NET_HDR_LEN {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "virtio_net_hdr truncated",
            ));
        }
        Ok(Self {
            flags: buf[0],
            gso_type: buf[1],
            hdr_len: u16::from_ne_bytes([buf[2], buf[3]]),
            gso_size: u16::from_ne_bytes([buf[4], buf[5]]),
            csum_start: u16::from_ne_bytes([buf[6], buf[7]]),
            csum_offset: u16::from_ne_bytes([buf[8], buf[9]]),
        })
    }

    #[inline]
    pub fn encode(&self, buf: &mut [u8]) -> io::Result<()> {
        if buf.len() < VIRTIO_NET_HDR_LEN {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "virtio_net_hdr output buffer too small",
            ));
        }
        buf[0] = self.flags;
        buf[1] = self.gso_type;
        buf[2..4].copy_from_slice(&self.hdr_len.to_ne_bytes());
        buf[4..6].copy_from_slice(&self.gso_size.to_ne_bytes());
        buf[6..8].copy_from_slice(&self.csum_start.to_ne_bytes());
        buf[8..10].copy_from_slice(&self.csum_offset.to_ne_bytes());
        Ok(())
    }
}

pub(crate) trait GroBuffer: AsRef<[u8]> + AsMut<[u8]> {
    type Pool;
    fn buf_capacity(&self) -> usize;
    fn buf_extend_from_slice(&mut self, src: &[u8], pool: &mut Self::Pool);
}

#[inline]
fn read_be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

#[inline]
fn read_be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

#[inline]
fn write_be16(b: &mut [u8], v: u16) {
    b[..2].copy_from_slice(&v.to_be_bytes());
}

#[inline]
fn write_be32(b: &mut [u8], v: u32) {
    b[..4].copy_from_slice(&v.to_be_bytes());
}

#[inline]
fn add_with_carry(acc: u64, v: u64) -> u64 {
    let (sum, carry) = acc.overflowing_add(v);
    // If `acc + v` overflowed 2^64, `sum <= u64::MAX - 1`, so adding 1 cannot overflow.
    sum.wrapping_add(u64::from(carry))
}

#[inline(always)]
fn u32_ne_at<const OFF: usize, const N: usize>(buf: &[u8; N]) -> u64 {
    const { assert!(OFF + 4 <= N) };
    u64::from(u32::from_ne_bytes([
        buf[OFF],
        buf[OFF + 1],
        buf[OFF + 2],
        buf[OFF + 3],
    ]))
}

#[inline(always)]
fn checksum_chunk_ne(chunk: &[u8]) -> u64 {
    let mut s0: u64 = 0;
    let mut s1: u64 = 0;
    let mut s2: u64 = 0;
    let mut s3: u64 = 0;

    let (blocks, rem) = chunk.as_chunks::<64>();
    for b in blocks {
        s0 += u32_ne_at::<0, 64>(b);
        s1 += u32_ne_at::<4, 64>(b);
        s2 += u32_ne_at::<8, 64>(b);
        s3 += u32_ne_at::<12, 64>(b);

        s0 += u32_ne_at::<16, 64>(b);
        s1 += u32_ne_at::<20, 64>(b);
        s2 += u32_ne_at::<24, 64>(b);
        s3 += u32_ne_at::<28, 64>(b);

        s0 += u32_ne_at::<32, 64>(b);
        s1 += u32_ne_at::<36, 64>(b);
        s2 += u32_ne_at::<40, 64>(b);
        s3 += u32_ne_at::<44, 64>(b);

        s0 += u32_ne_at::<48, 64>(b);
        s1 += u32_ne_at::<52, 64>(b);
        s2 += u32_ne_at::<56, 64>(b);
        s3 += u32_ne_at::<60, 64>(b);
    }

    let (blocks16, rem) = rem.as_chunks::<16>();
    for b16 in blocks16 {
        s0 += u32_ne_at::<0, 16>(b16);
        s1 += u32_ne_at::<4, 16>(b16);
        s2 += u32_ne_at::<8, 16>(b16);
        s3 += u32_ne_at::<12, 16>(b16);
    }

    let (blocks4, mut rem) = rem.as_chunks::<4>();
    for b4 in blocks4 {
        s0 += u64::from(u32::from_ne_bytes(*b4));
    }

    if let [a, b, rest @ ..] = rem {
        s1 += u64::from(u16::from_ne_bytes([*a, *b]));
        rem = rest;
    }
    if let Some(&last) = rem.first() {
        s2 += u64::from(u16::from_ne_bytes([last, 0]));
    }

    // For `chunk.len() <= 16 MiB`, `(s0 + s1) + (s2 + s3) <= 4M * u32::MAX < 2^54` (no overflow).
    (s0 + s1) + (s2 + s3)
}

#[inline]
fn checksum_no_fold(data: &[u8], mut acc: u64) -> u64 {
    // Process in <= 16 MiB chunks so 4-way `u32 -> u64` widening sums (<= 4M * u32::MAX < 2^54)
    // can never overflow `u64`, eliminating serial carry-chain dependencies and letting LLVM
    // auto-vectorize to AArch64 NEON / x86_64 SIMD over 64-byte cache-line blocks.
    const MAX_CHUNK: usize = 16 * 1024 * 1024;
    if data.len() <= MAX_CHUNK {
        let be_word = u16::from_be(fold_checksum(checksum_chunk_ne(data)));
        return add_with_carry(acc, u64::from(be_word));
    }
    for chunk in data.chunks(MAX_CHUNK) {
        let be_word = u16::from_be(fold_checksum(checksum_chunk_ne(chunk)));
        acc = add_with_carry(acc, u64::from(be_word));
    }
    acc
}

#[inline(always)]
fn fold_checksum(mut acc: u64) -> u16 {
    // Branchless exact ones'-complement fold for all `acc` in `0..=u64::MAX`:
    // step 1: `<= 0x1_FFFF_FFFE` (if bit 32 is 1, low32 <= 0xFFFF_FFFE);
    // step 2: `<= 0xFFFF_FFFF` (strictly 32-bit);
    // step 3: `<= 0x1_FFFE` (if bit 16 is 1, low16 <= 0xFFFE);
    // step 4: `<= 0xFFFF` (strictly 16-bit).
    acc = (acc >> 32) + (acc & 0xFFFF_FFFF);
    acc = (acc >> 32) + (acc & 0xFFFF_FFFF);
    acc = (acc >> 16) + (acc & 0xFFFF);
    acc = (acc >> 16) + (acc & 0xFFFF);
    acc as u16
}

#[inline]
fn checksum(data: &[u8], initial: u64) -> u16 {
    fold_checksum(checksum_no_fold(data, initial))
}

/// Unfolded big-endian 16-bit word sum of `(src, dst, proto)` (invariant across GSO segments).
#[inline(always)]
fn pseudo_header_base_sum(proto: u8, src: &[u8], dst: &[u8]) -> u64 {
    let mut sum = u64::from(proto);
    if src.len() == 4 && dst.len() == 4 {
        sum += u64::from(u16::from_be_bytes([src[0], src[1]]))
            + u64::from(u16::from_be_bytes([src[2], src[3]]))
            + u64::from(u16::from_be_bytes([dst[0], dst[1]]))
            + u64::from(u16::from_be_bytes([dst[2], dst[3]]));
    } else {
        let (src_pairs, _) = src.as_chunks::<2>();
        for p in src_pairs {
            sum += u64::from(u16::from_be_bytes(*p));
        }
        let (dst_pairs, _) = dst.as_chunks::<2>();
        for p in dst_pairs {
            sum += u64::from(u16::from_be_bytes(*p));
        }
    }
    sum
}

#[inline(always)]
fn pseudo_header_no_fold(proto: u8, src: &[u8], dst: &[u8], transport_len: u16) -> u64 {
    pseudo_header_base_sum(proto, src, dst) + u64::from(transport_len)
}

/// Fast unfolded big-endian 16-bit word sum of an IPv4 header slice (`len >= 20`).
#[inline(always)]
fn ipv4_header_word_sum(hdr: &[u8]) -> u64 {
    if hdr.len() == IPV4_MIN_LEN {
        u64::from(u16::from_be_bytes([hdr[0], hdr[1]]))
            + u64::from(u16::from_be_bytes([hdr[2], hdr[3]]))
            + u64::from(u16::from_be_bytes([hdr[4], hdr[5]]))
            + u64::from(u16::from_be_bytes([hdr[6], hdr[7]]))
            + u64::from(u16::from_be_bytes([hdr[8], hdr[9]]))
            + u64::from(u16::from_be_bytes([hdr[10], hdr[11]]))
            + u64::from(u16::from_be_bytes([hdr[12], hdr[13]]))
            + u64::from(u16::from_be_bytes([hdr[14], hdr[15]]))
            + u64::from(u16::from_be_bytes([hdr[16], hdr[17]]))
            + u64::from(u16::from_be_bytes([hdr[18], hdr[19]]))
    } else {
        let mut sum = 0u64;
        let (pairs, rem) = hdr.as_chunks::<2>();
        for pair in pairs {
            sum += u64::from(u16::from_be_bytes(*pair));
        }
        if let Some(&last) = rem.first() {
            sum += u64::from(last) << 8;
        }
        sum
    }
}

#[inline]
fn is_udp_csum_target(pkt: &[u8], csum_start: usize, csum_offset: u16) -> bool {
    if csum_offset != 6 || pkt.len() < csum_start.saturating_add(UDP_HDR_LEN) {
        return false;
    }
    match pkt.first().map(|b| b >> 4) {
        Some(4) if pkt.len() >= IPV4_MIN_LEN => {
            let ihl = usize::from(pkt[0] & 0x0F) * 4;
            ihl >= IPV4_MIN_LEN
                && csum_start == ihl
                && (pkt[6] & 0x1F) == 0
                && pkt[7] == 0
                && pkt[9] == PROTO_UDP
        }
        Some(6) if pkt.len() >= IPV6_HDR_LEN => {
            let mut off = IPV6_HDR_LEN;
            let mut next_hdr = pkt[6];
            while off < csum_start {
                match next_hdr {
                    // Hop-by-Hop (0), Routing (43), Destination Options (60)
                    0 | 43 | 60 => {
                        if off + 2 > pkt.len() {
                            return false;
                        }
                        next_hdr = pkt[off];
                        off += (usize::from(pkt[off + 1]) + 1) * 8;
                    }
                    // Fragment (44): only first fragment carries L4 header checksum
                    44 => {
                        if off + 8 > pkt.len() || (read_be16(&pkt[off + 2..]) & 0xFFF8) != 0 {
                            return false;
                        }
                        next_hdr = pkt[off];
                        off += 8;
                    }
                    // Authentication Header (51)
                    51 => {
                        if off + 2 > pkt.len() {
                            return false;
                        }
                        next_hdr = pkt[off];
                        off += (usize::from(pkt[off + 1]) + 2) * 4;
                    }
                    _ => return false,
                }
            }
            off == csum_start && next_hdr == PROTO_UDP
        }
        _ => false,
    }
}

#[inline]
fn gso_none_checksum(pkt: &mut [u8], csum_start: u16, csum_offset: u16) -> io::Result<()> {
    let start = usize::from(csum_start);
    let at = start
        .checked_add(usize::from(csum_offset))
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "checksum offset overflow"))?;
    let end = at
        .checked_add(2)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "checksum end overflow"))?;
    if end > pkt.len() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "virtio partial checksum out of bounds",
        ));
    }
    let partial = read_be16(&pkt[at..]);
    pkt[at] = 0;
    pkt[at + 1] = 0;
    let mut folded = !checksum(&pkt[start..], u64::from(partial));
    if folded == 0 && is_udp_csum_target(pkt, start, csum_offset) {
        folded = u16::MAX;
    }
    write_be16(&mut pkt[at..], folded);
    Ok(())
}

fn transport_proto_for_gso(gso_type: u8, is_v6: bool) -> io::Result<u8> {
    let has_ecn = (gso_type & VIRTIO_NET_HDR_GSO_ECN) != 0;
    match gso_type & !VIRTIO_NET_HDR_GSO_ECN {
        VIRTIO_NET_HDR_GSO_TCPV4 if !is_v6 => Ok(PROTO_TCP),
        VIRTIO_NET_HDR_GSO_TCPV6 if is_v6 => Ok(PROTO_TCP),
        VIRTIO_NET_HDR_GSO_UDP_L4 if !has_ecn => Ok(PROTO_UDP),
        VIRTIO_NET_HDR_GSO_UDP_L4 => Err(io::Error::new(
            ErrorKind::InvalidInput,
            "ECN flag invalid on UDP L4 GSO frame",
        )),
        _ => Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("unsupported virtio GSO type {gso_type}"),
        )),
    }
}

#[inline]
fn segment_wire_lengths(
    hdr_len: usize,
    csum_start: usize,
    seg_payload: usize,
    is_v6: bool,
) -> io::Result<(usize, u16, u16)> {
    let trans_hdr_len = hdr_len
        .checked_sub(csum_start)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "hdr_len < csum_start"))?;
    let trans_len = u16::try_from(
        trans_hdr_len
            .checked_add(seg_payload)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "transport len overflow"))?,
    )
    .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "transport len exceeds u16"))?;
    let total_len = hdr_len
        .checked_add(seg_payload)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "segment total len overflow"))?;
    let ip_len_raw = if is_v6 {
        total_len
            .checked_sub(IPV6_HDR_LEN)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "IPv6 packet truncated"))?
    } else {
        total_len
    };
    let ip_len = u16::try_from(ip_len_raw)
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "segment IP len exceeds u16"))?;
    Ok((total_len, trans_len, ip_len))
}

/// Estimate an upper bound on how many RX output slots `handle_virtio_read` will need for `raw`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn estimate_rx_slots(raw: &[u8], max_slots: usize) -> usize {
    if max_slots == 0 {
        return 0;
    }
    if raw.len() <= VIRTIO_NET_HDR_LEN {
        return 1;
    }
    let Ok(hdr) = VirtioNetHdr::decode(&raw[..VIRTIO_NET_HDR_LEN]) else {
        return 1;
    };
    if hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE || hdr.gso_size == 0 {
        return 1;
    }
    let payload_upper = raw.len() - VIRTIO_NET_HDR_LEN;
    let gso_size = usize::from(hdr.gso_size);
    ((payload_upper - 1) / gso_size + 1).clamp(1, max_slots)
}

/// Decodes a single RX virtio GSO/plain frame in `raw` and writes segmented IP packets into `out[i][out_offset..]`.
#[cfg(test)]
pub(crate) fn handle_virtio_read<B: AsRef<[u8]> + AsMut<[u8]>>(
    raw: &mut [u8],
    out: &mut [B],
    sizes: &mut [usize],
    out_offset: usize,
) -> io::Result<usize> {
    if raw.len() <= VIRTIO_NET_HDR_LEN {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "TUN frame length ({}) <= VIRTIO_NET_HDR_LEN ({VIRTIO_NET_HDR_LEN})",
                raw.len()
            ),
        ));
    }
    if out.is_empty() || sizes.len() < out.len() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid RX offload buffer slices",
        ));
    }

    let mut hdr = VirtioNetHdr::decode(&raw[..VIRTIO_NET_HDR_LEN])?;
    let pkt = &mut raw[VIRTIO_NET_HDR_LEN..];

    if hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE {
        if out_offset > out[0].as_ref().len() {
            return Err(io::Error::new(ErrorKind::InvalidInput, "invalid offset"));
        }
        if (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0 {
            gso_none_checksum(pkt, hdr.csum_start, hdr.csum_offset)?;
        }
        let dst = out[0].as_mut();
        if dst[out_offset..].len() < pkt.len() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "RX slot too small for non-GSO packet",
            ));
        }
        dst[out_offset..out_offset + pkt.len()].copy_from_slice(pkt);
        sizes[0] = pkt.len();
        return Ok(1);
    }

    if hdr.gso_size == 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "virtio gso_size must be non-zero",
        ));
    }
    let ip_ver = pkt[0] >> 4;
    let is_v6 = match ip_ver {
        4 => false,
        6 => true,
        _ => {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("invalid IP version {ip_ver} in GSO frame"),
            ));
        }
    };
    let proto = transport_proto_for_gso(hdr.gso_type, is_v6)?;
    let expected_csum_off = if proto == PROTO_TCP {
        TCP_CSUM_OFF as u16
    } else {
        UDP_CSUM_OFF as u16
    };
    if hdr.csum_offset != expected_csum_off {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "virtio csum_offset mismatch for transport protocol",
        ));
    }

    let csum_start = usize::from(hdr.csum_start);
    let min_ip = if is_v6 { IPV6_HDR_LEN } else { IPV4_MIN_LEN };
    if csum_start < min_ip || pkt.len() < csum_start {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "virtio csum_start invalid for IP header",
        ));
    }
    if !is_v6 {
        let ihl = usize::from(pkt[0] & 0x0F) * 4;
        if ihl < IPV4_MIN_LEN || csum_start != ihl {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "virtio csum_start does not match IPv4 IHL",
            ));
        }
    }

    // Recompute transport header end cleanly rather than trusting kernel `hdr_len`.
    hdr.hdr_len = if proto == PROTO_UDP {
        hdr.csum_start
            .checked_add(UDP_HDR_LEN as u16)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "UDP hdr_len overflow"))?
    } else {
        let doff_idx = csum_start + 12;
        if doff_idx >= pkt.len() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "TCP GSO frame shorter than data offset byte",
            ));
        }
        let tcp_hlen = u16::from(pkt[doff_idx] >> 4) * 4;
        if !(TCP_MIN_LEN as u16..=TCP_MAX_LEN as u16).contains(&tcp_hlen) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("invalid TCP header length {tcp_hlen}"),
            ));
        }
        hdr.csum_start
            .checked_add(tcp_hlen)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "TCP hdr_len overflow"))?
    };

    let hdr_len = usize::from(hdr.hdr_len);
    if pkt.len() < hdr_len {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "GSO packet shorter than computed header length",
        ));
    }
    let csum_at = csum_start + usize::from(hdr.csum_offset);
    if csum_at + 2 > hdr_len {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "checksum field outside transport header",
        ));
    }

    let (addr_off, addr_len) = if is_v6 {
        (IPV6_ADDR_OFF, 16)
    } else {
        (IPV4_ADDR_OFF, 4)
    };
    if csum_start < addr_off + 2 * addr_len {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "IP header shorter than address fields",
        ));
    }
    let src_addr = &pkt[addr_off..addr_off + addr_len];
    let dst_addr = &pkt[addr_off + addr_len..addr_off + 2 * addr_len];

    let first_seq = if proto == PROTO_TCP {
        if csum_start + TCP_FLAGS_OFF + 1 > hdr_len {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "TCP header missing flags/seq",
            ));
        }
        read_be32(&pkt[csum_start + 4..])
    } else {
        0
    };

    let payload_len = pkt.len() - hdr_len;
    if payload_len == 0 {
        return Ok(0);
    }
    let gso_size = usize::from(hdr.gso_size);
    let seg_count = (payload_len - 1) / gso_size + 1;
    if seg_count > out.len() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "GSO segment count {seg_count} exceeds RX slots ({})",
                out.len()
            ),
        ));
    }

    let max_seg_payload = payload_len.min(gso_size);
    let (max_seg_len, _, _) = segment_wire_lengths(hdr_len, csum_start, max_seg_payload, is_v6)?;
    for buf in &out[..seg_count] {
        let cap = buf.as_ref().len();
        if out_offset > cap {
            return Err(io::Error::new(ErrorKind::InvalidInput, "invalid offset"));
        }
        if cap - out_offset < max_seg_len {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "RX output slot smaller than segmented MTU",
            ));
        }
    }

    let pseudo_base = pseudo_header_base_sum(proto, src_addr, dst_addr);
    let (v4_base_id, v4_base_ip_sum) = if !is_v6 {
        let base_id = read_be16(&pkt[4..6]);
        let orig_tot_len = read_be16(&pkt[2..4]);
        let orig_csum = read_be16(&pkt[10..12]);
        let full_sum = ipv4_header_word_sum(&pkt[..csum_start]);
        let invariant_sum =
            full_sum - u64::from(orig_tot_len) - u64::from(base_id) - u64::from(orig_csum);
        (base_id, invariant_sum)
    } else {
        (0, 0)
    };

    let mut data_off = hdr_len;
    let mut i = 0usize;
    while data_off < pkt.len() {
        let seg_end = data_off.saturating_add(gso_size).min(pkt.len());
        let seg_payload = seg_end - data_off;
        let (total_len, pseudo_len, ip_len) =
            segment_wire_lengths(hdr_len, csum_start, seg_payload, is_v6)?;
        let pseudo_sum = pseudo_base + u64::from(pseudo_len);

        sizes[i] = total_len;
        let seg = &mut out[i].as_mut()[out_offset..];

        seg[..hdr_len].copy_from_slice(&pkt[..hdr_len]);
        if !is_v6 {
            let seg_id = v4_base_id.wrapping_add(i as u16);
            if i > 0 {
                write_be16(&mut seg[4..6], seg_id);
            }
            write_be16(&mut seg[2..4], ip_len);
            let ip_csum = !fold_checksum(v4_base_ip_sum + u64::from(ip_len) + u64::from(seg_id));
            write_be16(&mut seg[10..12], ip_csum);
        } else {
            write_be16(&mut seg[4..6], ip_len);
        }

        seg[csum_at] = 0;
        seg[csum_at + 1] = 0;

        if proto == PROTO_TCP {
            let seq = first_seq.wrapping_add((gso_size as u32).wrapping_mul(i as u32));
            write_be32(&mut seg[csum_start + 4..], seq);
            let flags = &mut seg[csum_start + TCP_FLAGS_OFF];
            if i > 0 {
                *flags &= !TCP_CWR;
            }
            if seg_end < pkt.len() {
                *flags &= !(TCP_FIN | TCP_PSH);
            }
        } else {
            write_be16(&mut seg[csum_start + 4..], pseudo_len);
        }

        seg[hdr_len..total_len].copy_from_slice(&pkt[data_off..seg_end]);
        let mut trans_csum = !checksum(&seg[csum_start..total_len], pseudo_sum);
        if proto == PROTO_UDP && trans_csum == 0 {
            trans_csum = u16::MAX;
        }
        write_be16(&mut seg[csum_at..], trans_csum);

        data_off = seg_end;
        i += 1;
    }

    Ok(i)
}

/// Zero-waste RX virtio GSO/plain decoder that appends segmented [`PacketMut`]s directly into
/// `out` using raw uninitialized-tail [`BytesMut`] slots (zeroing only `headroom` bytes instead
/// of `1632 B` per slot, and routing `<= 256 B` non-GSO frames into the small-packet pool).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn handle_virtio_read_packets(
    raw: &mut [u8],
    raw_slots: &mut Vec<BytesMut>,
    max_seg_cap: usize,
    headroom: usize,
    tailroom: usize,
    out: &mut Vec<PacketMut>,
) -> io::Result<usize> {
    if raw.len() <= VIRTIO_NET_HDR_LEN {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "TUN frame length ({}) <= VIRTIO_NET_HDR_LEN ({VIRTIO_NET_HDR_LEN})",
                raw.len()
            ),
        ));
    }

    let mut hdr = VirtioNetHdr::decode(&raw[..VIRTIO_NET_HDR_LEN])?;
    let pkt = &mut raw[VIRTIO_NET_HDR_LEN..];

    if hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE {
        if pkt.len() > max_seg_cap {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "RX slot too small for non-GSO packet",
            ));
        }
        if (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0 {
            gso_none_checksum(pkt, hdr.csum_start, hdr.csum_offset)?;
        }
        let packet = ts_packet::pool::acquire_with_headroom_from_slice(headroom, pkt, tailroom);
        out.push(packet);
        return Ok(1);
    }

    if hdr.gso_size == 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "virtio gso_size must be non-zero",
        ));
    }
    let ip_ver = pkt[0] >> 4;
    let is_v6 = match ip_ver {
        4 => false,
        6 => true,
        _ => {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("invalid IP version {ip_ver} in GSO frame"),
            ));
        }
    };
    let proto = transport_proto_for_gso(hdr.gso_type, is_v6)?;
    let expected_csum_off = if proto == PROTO_TCP {
        TCP_CSUM_OFF as u16
    } else {
        UDP_CSUM_OFF as u16
    };
    if hdr.csum_offset != expected_csum_off {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "virtio csum_offset mismatch for transport protocol",
        ));
    }

    let csum_start = usize::from(hdr.csum_start);
    let min_ip = if is_v6 { IPV6_HDR_LEN } else { IPV4_MIN_LEN };
    if csum_start < min_ip || pkt.len() < csum_start {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "virtio csum_start invalid for IP header",
        ));
    }
    if !is_v6 {
        let ihl = usize::from(pkt[0] & 0x0F) * 4;
        if ihl < IPV4_MIN_LEN || csum_start != ihl {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "virtio csum_start does not match IPv4 IHL",
            ));
        }
    }

    hdr.hdr_len = if proto == PROTO_UDP {
        hdr.csum_start
            .checked_add(UDP_HDR_LEN as u16)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "UDP hdr_len overflow"))?
    } else {
        let doff_idx = csum_start + 12;
        if doff_idx >= pkt.len() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "TCP GSO frame shorter than data offset byte",
            ));
        }
        let tcp_hlen = u16::from(pkt[doff_idx] >> 4) * 4;
        if !(TCP_MIN_LEN as u16..=TCP_MAX_LEN as u16).contains(&tcp_hlen) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("invalid TCP header length {tcp_hlen}"),
            ));
        }
        hdr.csum_start
            .checked_add(tcp_hlen)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "TCP hdr_len overflow"))?
    };

    let hdr_len = usize::from(hdr.hdr_len);
    if pkt.len() < hdr_len {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "GSO packet shorter than computed header length",
        ));
    }
    let csum_at = csum_start + usize::from(hdr.csum_offset);
    if csum_at + 2 > hdr_len {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "checksum field outside transport header",
        ));
    }

    let (addr_off, addr_len) = if is_v6 {
        (IPV6_ADDR_OFF, 16)
    } else {
        (IPV4_ADDR_OFF, 4)
    };
    if csum_start < addr_off + 2 * addr_len {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "IP header shorter than address fields",
        ));
    }
    let src_addr = &pkt[addr_off..addr_off + addr_len];
    let dst_addr = &pkt[addr_off + addr_len..addr_off + 2 * addr_len];

    let first_seq = if proto == PROTO_TCP {
        if csum_start + TCP_FLAGS_OFF + 1 > hdr_len {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "TCP header missing flags/seq",
            ));
        }
        read_be32(&pkt[csum_start + 4..])
    } else {
        0
    };

    let payload_len = pkt.len() - hdr_len;
    if payload_len == 0 {
        return Ok(0);
    }
    let gso_size = usize::from(hdr.gso_size);
    let seg_count = (payload_len - 1) / gso_size + 1;

    let max_seg_payload = payload_len.min(gso_size);
    let (max_seg_len, _, _) = segment_wire_lengths(hdr_len, csum_start, max_seg_payload, is_v6)?;
    if max_seg_len > max_seg_cap {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "RX output slot smaller than segmented MTU",
        ));
    }
    if seg_count == 1 && raw_slots.is_empty() {
        // `LinuxRxOffload::prepare_raw_slots` skips pre-popping when `estimate_rx_slots == 1`,
        // which also covers 1-segment GSO frames (`payload_len <= gso_size`).
        ts_packet::pool::acquire_raw_batch(raw_slots, 1, headroom + max_seg_len + tailroom);
    }
    if seg_count > raw_slots.len() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "GSO segment count {seg_count} exceeds RX slots ({})",
                raw_slots.len()
            ),
        ));
    }

    let pseudo_base = pseudo_header_base_sum(proto, src_addr, dst_addr);
    let (v4_base_id, v4_base_ip_sum) = if !is_v6 {
        let base_id = read_be16(&pkt[4..6]);
        let orig_tot_len = read_be16(&pkt[2..4]);
        let orig_csum = read_be16(&pkt[10..12]);
        let full_sum = ipv4_header_word_sum(&pkt[..csum_start]);
        let invariant_sum =
            full_sum - u64::from(orig_tot_len) - u64::from(base_id) - u64::from(orig_csum);
        (base_id, invariant_sum)
    } else {
        (0, 0)
    };

    out.reserve(seg_count);
    let mut data_off = hdr_len;
    let mut i = 0usize;
    for mut buf in raw_slots.drain(..seg_count) {
        let seg_end = data_off.saturating_add(gso_size).min(pkt.len());
        let seg_payload = seg_end - data_off;
        let (total_len, pseudo_len, ip_len) =
            segment_wire_lengths(hdr_len, csum_start, seg_payload, is_v6)
                .expect("validated by max_seg_payload segment_wire_lengths above");
        let pseudo_sum = pseudo_base + u64::from(pseudo_len);

        buf.clear();
        let min_buf_cap = headroom + total_len + tailroom;
        if buf.capacity() < min_buf_cap {
            buf.reserve(min_buf_cap);
        }
        if headroom > 0 {
            buf.resize(headroom, 0);
        }
        buf.extend_from_slice(&pkt[..hdr_len]);
        buf.extend_from_slice(&pkt[data_off..seg_end]);

        {
            let seg = &mut buf[headroom..headroom + total_len];
            if !is_v6 {
                let seg_id = v4_base_id.wrapping_add(i as u16);
                if i > 0 {
                    write_be16(&mut seg[4..6], seg_id);
                }
                write_be16(&mut seg[2..4], ip_len);
                let ip_csum =
                    !fold_checksum(v4_base_ip_sum + u64::from(ip_len) + u64::from(seg_id));
                write_be16(&mut seg[10..12], ip_csum);
            } else {
                write_be16(&mut seg[4..6], ip_len);
            }

            seg[csum_at] = 0;
            seg[csum_at + 1] = 0;

            if proto == PROTO_TCP {
                let seq = first_seq.wrapping_add((gso_size as u32).wrapping_mul(i as u32));
                write_be32(&mut seg[csum_start + 4..], seq);
                let flags = &mut seg[csum_start + TCP_FLAGS_OFF];
                if i > 0 {
                    *flags &= !TCP_CWR;
                }
                if seg_end < pkt.len() {
                    *flags &= !(TCP_FIN | TCP_PSH);
                }
            } else {
                write_be16(&mut seg[csum_start + 4..], pseudo_len);
            }

            let mut trans_csum = !checksum(&seg[csum_start..total_len], pseudo_sum);
            if proto == PROTO_UDP && trans_csum == 0 {
                trans_csum = u16::MAX;
            }
            write_be16(&mut seg[csum_at..], trans_csum);
        }

        out.push(PacketMut::from_bytes_mut_with_headroom(buf, headroom));
        data_off = seg_end;
        i += 1;
    }

    Ok(i)
}

const FX_K: u64 = 0x517c_c1b7_2722_0a95;

#[inline(always)]
fn fx_mix(h: u64, word: u64) -> u64 {
    (h.rotate_left(5) ^ word).wrapping_mul(FX_K)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct TcpFlowKey {
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    ack: u32,
    is_v6: bool,
}

impl TcpFlowKey {
    fn from_pkt(pkt: &[u8], addr_off: usize, addr_len: usize, l4_off: usize) -> Self {
        let mut src = [0u8; 16];
        let mut dst = [0u8; 16];
        src[..addr_len].copy_from_slice(&pkt[addr_off..addr_off + addr_len]);
        dst[..addr_len].copy_from_slice(&pkt[addr_off + addr_len..addr_off + 2 * addr_len]);
        Self {
            src,
            dst,
            sport: read_be16(&pkt[l4_off..]),
            dport: read_be16(&pkt[l4_off + 2..]),
            ack: read_be32(&pkt[l4_off + 8..]),
            is_v6: addr_len == 16,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct UdpFlowKey {
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    is_v6: bool,
}

impl UdpFlowKey {
    fn from_pkt(pkt: &[u8], addr_off: usize, addr_len: usize, l4_off: usize) -> Self {
        let mut src = [0u8; 16];
        let mut dst = [0u8; 16];
        src[..addr_len].copy_from_slice(&pkt[addr_off..addr_off + addr_len]);
        dst[..addr_len].copy_from_slice(&pkt[addr_off + addr_len..addr_off + 2 * addr_len]);
        Self {
            src,
            dst,
            sport: read_be16(&pkt[l4_off..]),
            dport: read_be16(&pkt[l4_off + 2..]),
            is_v6: addr_len == 16,
        }
    }
}

struct FastHasher(u64);

impl Hasher for FastHasher {
    #[inline(always)]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks, rem) = bytes.as_chunks::<8>();
        let mut h = self.0;
        for c in chunks {
            h = fx_mix(h, u64::from_ne_bytes(*c));
        }
        let mut rem = rem;
        if let [a, b, c, d, rest @ ..] = rem {
            h = fx_mix(h, u64::from(u32::from_ne_bytes([*a, *b, *c, *d])));
            rem = rest;
        }
        if let [a, b, rest @ ..] = rem {
            h = fx_mix(h, u64::from(u16::from_ne_bytes([*a, *b])));
            rem = rest;
        }
        if let Some(&last) = rem.first() {
            h = fx_mix(h, u64::from(last));
        }
        self.0 = h;
    }

    #[inline(always)]
    fn write_u8(&mut self, i: u8) {
        self.0 = fx_mix(self.0, u64::from(i));
    }

    #[inline(always)]
    fn write_u16(&mut self, i: u16) {
        self.0 = fx_mix(self.0, u64::from(i));
    }

    #[inline(always)]
    fn write_u32(&mut self, i: u32) {
        self.0 = fx_mix(self.0, u64::from(i));
    }

    #[inline(always)]
    fn write_u64(&mut self, i: u64) {
        self.0 = fx_mix(self.0, i);
    }
}

#[inline(always)]
fn hash_key<K: Hash>(key: K) -> usize {
    let mut h = FastHasher(0xcbf2_9ce4_8422_2325);
    key.hash(&mut h);
    let v = h.finish();
    (v ^ (v >> 32)) as usize
}

struct FlowSlot<K, I> {
    key: Option<K>,
    items: Vec<I>,
}

impl<K, I> FlowSlot<K, I> {
    const fn empty() -> Self {
        Self {
            key: None,
            items: Vec::new(),
        }
    }
}

struct FlowTable<K, I> {
    slots: Vec<FlowSlot<K, I>>,
    occupied: Vec<usize>,
    pool: Vec<Vec<I>>,
}

impl<K: Copy + Eq + Hash, I> FlowTable<K, I> {
    fn new() -> Self {
        let mut slots = Vec::with_capacity(GRO_TABLE_SLOTS);
        slots.resize_with(GRO_TABLE_SLOTS, FlowSlot::empty);
        let mut pool = Vec::with_capacity(IDEAL_BATCH_SIZE);
        for _ in 0..IDEAL_BATCH_SIZE {
            pool.push(Vec::with_capacity(8));
        }
        Self {
            slots,
            occupied: Vec::with_capacity(IDEAL_BATCH_SIZE),
            pool,
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn reset(&mut self) {
        for idx in self.occupied.drain(..) {
            let slot = &mut self.slots[idx];
            slot.key = None;
            let mut items = core::mem::take(&mut slot.items);
            items.clear();
            self.pool.push(items);
        }
    }

    fn find(&self, key: K) -> Result<usize, usize> {
        let mask = self.slots.len() - 1;
        let start = hash_key(key) & mask;
        for probe in 0..self.slots.len() {
            let idx = (start + probe) & mask;
            match self.slots[idx].key {
                Some(k) if k == key => return Ok(idx),
                Some(_) => {}
                None => return Err(idx),
            }
        }
        unreachable!("open-addressed table below 75% load always has an empty slot")
    }

    fn grow(&mut self) {
        let new_len = self.slots.len() * 2;
        let mut new_slots = Vec::with_capacity(new_len);
        new_slots.resize_with(new_len, FlowSlot::empty);
        let old = core::mem::replace(&mut self.slots, new_slots);
        self.occupied.clear();
        for slot in old {
            if let Some(k) = slot.key {
                let idx = self.find(k).expect_err("fresh slot must be vacant");
                self.slots[idx] = FlowSlot {
                    key: Some(k),
                    items: slot.items,
                };
                self.occupied.push(idx);
            }
        }
    }

    fn lookup_or_insert(&mut self, key: K, first: impl FnOnce() -> I) -> Option<&mut Vec<I>> {
        loop {
            match self.find(key) {
                Ok(idx) => return Some(&mut self.slots[idx].items),
                Err(idx) if self.occupied.len() * 4 < self.slots.len() * 3 => {
                    let mut items = self.pool.pop().unwrap_or_default();
                    items.push(first());
                    self.slots[idx] = FlowSlot {
                        key: Some(key),
                        items,
                    };
                    self.occupied.push(idx);
                    return None;
                }
                Err(_) => self.grow(),
            }
        }
    }

    fn insert(&mut self, key: K, item: I) {
        loop {
            match self.find(key) {
                Ok(idx) => {
                    self.slots[idx].items.push(item);
                    return;
                }
                Err(idx) if self.occupied.len() * 4 < self.slots.len() * 3 => {
                    let mut items = self.pool.pop().unwrap_or_default();
                    items.push(item);
                    self.slots[idx] = FlowSlot {
                        key: Some(key),
                        items,
                    };
                    self.occupied.push(idx);
                    return;
                }
                Err(_) => self.grow(),
            }
        }
    }

    fn values(&self) -> impl Iterator<Item = &Vec<I>> {
        self.occupied.iter().map(|&idx| &self.slots[idx].items)
    }
}

#[derive(Clone, Copy)]
struct TcpGroItem {
    key: TcpFlowKey,
    buf_idx: u16,
    num_merged: u16,
    seq: u32,
    gso_size: u16,
    iph_len: u8,
    tcph_len: u8,
    psh_set: bool,
}

#[derive(Clone, Copy)]
struct UdpGroItem {
    key: UdpFlowKey,
    buf_idx: u16,
    num_merged: u16,
    gso_size: u16,
    iph_len: u8,
    first_csum_bad: bool,
}

pub(crate) struct GroTable {
    tcp: FlowTable<TcpFlowKey, TcpGroItem>,
    udp: FlowTable<UdpFlowKey, UdpGroItem>,
    pub(crate) to_write: Vec<usize>,
}

impl Default for GroTable {
    fn default() -> Self {
        Self::new()
    }
}

impl GroTable {
    pub(crate) fn new() -> Self {
        Self {
            tcp: FlowTable::new(),
            udp: FlowTable::new(),
            to_write: Vec::with_capacity(IDEAL_BATCH_SIZE),
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn reset(&mut self) {
        self.tcp.reset();
        self.udp.reset();
        self.to_write.clear();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GroMatch {
    None,
    Append,
    Prepend,
}

fn ip_headers_match(a: &[u8], b: &[u8]) -> bool {
    if a.len() < 9 || b.len() < 9 {
        return false;
    }
    if (a[0] >> 4) == 6 {
        a[0] == b[0] && (a[1] >> 4) == (b[1] >> 4) && a[7] == b[7]
    } else {
        a[1] == b[1] && (a[6] >> 5) == (b[6] >> 5) && a[8] == b[8]
    }
}

#[inline]
fn ipv4_header_checksum_valid(pkt: &[u8], iph_len: usize) -> bool {
    if iph_len < IPV4_MIN_LEN || iph_len > pkt.len() {
        return false;
    }
    !fold_checksum(ipv4_header_word_sum(&pkt[..iph_len])) == 0
}

fn gro_wire_lengths(pkt_len: usize, iph_len: usize, is_v6: bool) -> Option<(u16, u16)> {
    let trans_len = u16::try_from(pkt_len.checked_sub(iph_len)?).ok()?;
    let ip_len = if is_v6 {
        trans_len
    } else {
        u16::try_from(pkt_len).ok()?
    };
    Some((ip_len, trans_len))
}

fn transport_checksum_valid(pkt: &[u8], iph_len: usize, proto: u8, is_v6: bool) -> bool {
    let (addr_off, addr_len) = if is_v6 {
        (IPV6_ADDR_OFF, 16)
    } else {
        (IPV4_ADDR_OFF, 4)
    };
    if iph_len > pkt.len() || addr_off + 2 * addr_len > iph_len {
        return false;
    }
    let Some((_, trans_len)) = gro_wire_lengths(pkt.len(), iph_len, is_v6) else {
        return false;
    };
    if proto == PROTO_UDP
        && (pkt.len() < iph_len + UDP_HDR_LEN
            || read_be16(&pkt[iph_len + UDP_CSUM_OFF..iph_len + UDP_CSUM_OFF + 2]) == 0)
    {
        return false;
    }
    let psum = pseudo_header_no_fold(
        proto,
        &pkt[addr_off..addr_off + addr_len],
        &pkt[addr_off + addr_len..addr_off + 2 * addr_len],
        trans_len,
    );
    !checksum(&pkt[iph_len..], psum) == 0
}

#[expect(clippy::too_many_arguments)]
fn evaluate_tcp_coalesce<B: GroBuffer>(
    pkt: &[u8],
    iph_len: usize,
    tcph_len: usize,
    seq: u32,
    psh: bool,
    gso_size: u16,
    item: &TcpGroItem,
    bufs: &[B],
    offset: usize,
) -> GroMatch {
    let existing = &bufs[usize::from(item.buf_idx)].as_ref()[offset..];
    if tcph_len != usize::from(item.tcph_len) || iph_len != usize::from(item.iph_len) {
        return GroMatch::None;
    }
    // Require matching reserved/NS nibble (offset 12 low 4 bits), TCP window (14..16), and zero
    // urgent pointer (18..20) before coalescing TCP segments (`[L-06]`).
    if (pkt[iph_len + 12] & 0x0F) != (existing[iph_len + 12] & 0x0F)
        || pkt[iph_len + 14..iph_len + 16] != existing[iph_len + 14..iph_len + 16]
        || pkt[iph_len + 18..iph_len + 20] != [0, 0]
        || existing[iph_len + 18..iph_len + 20] != [0, 0]
    {
        return GroMatch::None;
    }
    if tcph_len > TCP_MIN_LEN
        && pkt[iph_len + TCP_MIN_LEN..iph_len + tcph_len]
            != existing[iph_len + TCP_MIN_LEN..iph_len + tcph_len]
    {
        return GroMatch::None;
    }
    if !ip_headers_match(pkt, existing) {
        return GroMatch::None;
    }

    let existing_payload = existing.len() - (iph_len + tcph_len);
    if seq == item.seq.wrapping_add(existing_payload as u32) {
        if item.psh_set
            || !existing_payload.is_multiple_of(usize::from(item.gso_size))
            || gso_size > item.gso_size
        {
            return GroMatch::None;
        }
        return GroMatch::Append;
    }
    if seq.wrapping_add(u32::from(gso_size)) == item.seq {
        if psh || gso_size < item.gso_size || (gso_size > item.gso_size && item.num_merged > 0) {
            return GroMatch::None;
        }
        return GroMatch::Prepend;
    }
    GroMatch::None
}

fn zero_virtio_hdr<B: GroBuffer>(slot: &mut B, offset: usize) {
    slot.as_mut()[offset - VIRTIO_NET_HDR_LEN..offset].fill(0);
}

#[inline]
fn split_two_mut<T>(slice: &mut [T], a: usize, b: usize) -> (&mut T, &mut T) {
    assert_ne!(a, b, "split_two_mut requires distinct indices");
    if a < b {
        let (left, right) = slice.split_at_mut(b);
        (&mut left[a], &mut right[0])
    } else {
        let (left, right) = slice.split_at_mut(a);
        (&mut right[0], &mut left[b])
    }
}

fn try_coalesce_tcp<B: GroBuffer>(
    table: &mut FlowTable<TcpFlowKey, TcpGroItem>,
    bufs: &mut [B],
    offset: usize,
    pkt_idx: usize,
    to_write: &mut Vec<usize>,
    is_v6: bool,
    pool: &mut B::Pool,
) {
    let (iph_len, pkt_len, tcph_len, tcp_flags, seq, key) = {
        let pkt = &bufs[pkt_idx].as_ref()[offset..];
        let iph_len = if is_v6 {
            IPV6_HDR_LEN
        } else {
            usize::from(pkt[0] & 0x0F) * 4
        };
        let expected_len = if is_v6 {
            IPV6_HDR_LEN + usize::from(read_be16(&pkt[4..]))
        } else {
            usize::from(read_be16(&pkt[2..]))
        };
        if pkt.len() != expected_len || pkt.len() < iph_len + TCP_FLAGS_OFF + 1 {
            (iph_len, pkt.len(), 0, 0, 0, None)
        } else {
            let tcph_len = usize::from(pkt[iph_len + 12] >> 4) * 4;
            let is_v4_frag =
                !is_v6 && ((pkt[6] & IPV4_MF) != 0 || (pkt[6] & 0x1F) != 0 || pkt[7] != 0);
            let tcp_flags = pkt[iph_len + TCP_FLAGS_OFF];
            let seq = read_be32(&pkt[iph_len + 4..]);
            let (addr_off, addr_len) = if is_v6 {
                (IPV6_ADDR_OFF, 16)
            } else {
                (IPV4_ADDR_OFF, 4)
            };
            let key = if is_v4_frag
                || (!is_v6 && !ipv4_header_checksum_valid(pkt, iph_len))
                || !(TCP_MIN_LEN..=TCP_MAX_LEN).contains(&tcph_len)
                || pkt.len() <= iph_len + tcph_len
                || (tcp_flags != TCP_ACK && tcp_flags != (TCP_ACK | TCP_PSH))
            {
                None
            } else {
                Some(TcpFlowKey::from_pkt(pkt, addr_off, addr_len, iph_len))
            };
            (iph_len, pkt.len(), tcph_len, tcp_flags, seq, key)
        }
    };
    let Some(key) = key else {
        zero_virtio_hdr(&mut bufs[pkt_idx], offset);
        to_write.push(pkt_idx);
        return;
    };

    let psh = (tcp_flags & TCP_PSH) != 0;
    let payload_len = pkt_len - iph_len - tcph_len;
    let Ok(gso_size) = u16::try_from(payload_len) else {
        zero_virtio_hdr(&mut bufs[pkt_idx], offset);
        to_write.push(pkt_idx);
        return;
    };
    let new_item = TcpGroItem {
        key,
        buf_idx: pkt_idx as u16,
        num_merged: 0,
        seq,
        gso_size,
        iph_len: iph_len as u8,
        tcph_len: tcph_len as u8,
        psh_set: psh,
    };

    let Some(items) = table.lookup_or_insert(key, || new_item) else {
        to_write.push(pkt_idx);
        return;
    };

    let hdrs_len = iph_len + tcph_len;
    for i in (0..items.len()).rev() {
        let can = evaluate_tcp_coalesce(
            &bufs[pkt_idx].as_ref()[offset..],
            iph_len,
            tcph_len,
            seq,
            psh,
            gso_size,
            &items[i],
            bufs,
            offset,
        );
        if can == GroMatch::None {
            continue;
        }
        let target_idx = usize::from(items[i].buf_idx);
        let coalesced_len = bufs[target_idx].as_ref()[offset..].len() + pkt_len - hdrs_len;
        if gro_wire_lengths(coalesced_len, iph_len, is_v6).is_none() {
            continue;
        }

        let check_cap = match can {
            GroMatch::Append => bufs[target_idx].buf_capacity(),
            GroMatch::Prepend => bufs[pkt_idx].buf_capacity(),
            GroMatch::None => unreachable!(),
        };
        if check_cap < 2 * offset + coalesced_len {
            continue;
        }

        if items[i].num_merged == 0
            && !transport_checksum_valid(
                &bufs[target_idx].as_ref()[offset..],
                iph_len,
                PROTO_TCP,
                is_v6,
            )
        {
            zero_virtio_hdr(&mut bufs[target_idx], offset);
            items.remove(i);
            continue;
        }
        if !transport_checksum_valid(&bufs[pkt_idx].as_ref()[offset..], iph_len, PROTO_TCP, is_v6) {
            zero_virtio_hdr(&mut bufs[pkt_idx], offset);
            to_write.push(pkt_idx);
            return;
        }

        let (target_buf, pkt_buf) = split_two_mut(bufs, target_idx, pkt_idx);
        match can {
            GroMatch::Append => {
                if psh {
                    items[i].psh_set = true;
                    target_buf.as_mut()[offset + iph_len + TCP_FLAGS_OFF] |= TCP_PSH;
                }
                target_buf.buf_extend_from_slice(&pkt_buf.as_ref()[offset + hdrs_len..], pool);
            }
            GroMatch::Prepend => {
                items[i].seq = seq;
                pkt_buf.buf_extend_from_slice(&target_buf.as_ref()[offset + hdrs_len..], pool);
                core::mem::swap(target_buf, pkt_buf);
                if items[i].psh_set {
                    target_buf.as_mut()[offset + iph_len + TCP_FLAGS_OFF] |= TCP_PSH;
                }
            }
            GroMatch::None => unreachable!(),
        }
        if gso_size > items[i].gso_size {
            items[i].gso_size = gso_size;
        }
        items[i].num_merged += 1;
        return;
    }

    table.insert(key, new_item);
    to_write.push(pkt_idx);
}

fn try_coalesce_udp<B: GroBuffer>(
    table: &mut FlowTable<UdpFlowKey, UdpGroItem>,
    bufs: &mut [B],
    offset: usize,
    pkt_idx: usize,
    to_write: &mut Vec<usize>,
    is_v6: bool,
    pool: &mut B::Pool,
) {
    let (iph_len, pkt_len, key) = {
        let pkt = &bufs[pkt_idx].as_ref()[offset..];
        let iph_len = if is_v6 {
            IPV6_HDR_LEN
        } else {
            usize::from(pkt[0] & 0x0F) * 4
        };
        let expected_len = if is_v6 {
            IPV6_HDR_LEN + usize::from(read_be16(&pkt[4..]))
        } else {
            usize::from(read_be16(&pkt[2..]))
        };
        let is_v4_frag = !is_v6 && ((pkt[6] & IPV4_MF) != 0 || (pkt[6] & 0x1F) != 0 || pkt[7] != 0);
        if pkt.len() != expected_len
            || pkt.len() <= iph_len + UDP_HDR_LEN
            || is_v4_frag
            || (!is_v6 && !ipv4_header_checksum_valid(pkt, iph_len))
        {
            (iph_len, pkt.len(), None)
        } else {
            let udp_len = usize::from(read_be16(&pkt[iph_len + 4..]));
            if udp_len != pkt.len() - iph_len {
                (iph_len, pkt.len(), None)
            } else {
                let (addr_off, addr_len) = if is_v6 {
                    (IPV6_ADDR_OFF, 16)
                } else {
                    (IPV4_ADDR_OFF, 4)
                };
                (
                    iph_len,
                    pkt.len(),
                    Some(UdpFlowKey::from_pkt(pkt, addr_off, addr_len, iph_len)),
                )
            }
        }
    };
    let Some(key) = key else {
        zero_virtio_hdr(&mut bufs[pkt_idx], offset);
        to_write.push(pkt_idx);
        return;
    };

    let payload_len = pkt_len - iph_len - UDP_HDR_LEN;
    let Ok(gso_size) = u16::try_from(payload_len) else {
        zero_virtio_hdr(&mut bufs[pkt_idx], offset);
        to_write.push(pkt_idx);
        return;
    };
    let make_item = |bad: bool| UdpGroItem {
        key,
        buf_idx: pkt_idx as u16,
        num_merged: 0,
        gso_size,
        iph_len: iph_len as u8,
        first_csum_bad: bad,
    };

    let Some(items) = table.lookup_or_insert(key, || make_item(false)) else {
        to_write.push(pkt_idx);
        return;
    };

    let last = items.last_mut().expect("non-empty item list");
    let target_idx = usize::from(last.buf_idx);
    let hdrs_len = iph_len + UDP_HDR_LEN;
    let can_append = {
        let existing = &bufs[target_idx].as_ref()[offset..];
        let pkt = &bufs[pkt_idx].as_ref()[offset..];
        let coalesced_len = existing.len() + pkt_len - hdrs_len;
        ip_headers_match(pkt, existing)
            && (existing.len() - hdrs_len).is_multiple_of(usize::from(last.gso_size))
            && gso_size <= last.gso_size
            && gro_wire_lengths(coalesced_len, iph_len, is_v6).is_some()
            && bufs[target_idx].buf_capacity() >= 2 * offset + coalesced_len
    };

    let mut pkt_bad = false;
    if can_append {
        if last.num_merged == 0
            && (last.first_csum_bad
                || !transport_checksum_valid(
                    &bufs[target_idx].as_ref()[offset..],
                    iph_len,
                    PROTO_UDP,
                    is_v6,
                ))
        {
            // Keep existing slot untouched; avoid re-checking it below by pushing fresh item.
        } else if !transport_checksum_valid(
            &bufs[pkt_idx].as_ref()[offset..],
            iph_len,
            PROTO_UDP,
            is_v6,
        ) {
            pkt_bad = true;
        } else {
            let (target_buf, pkt_buf) = split_two_mut(bufs, target_idx, pkt_idx);
            target_buf.buf_extend_from_slice(&pkt_buf.as_ref()[offset + hdrs_len..], pool);
            last.num_merged += 1;
            return;
        }
    }

    table.insert(key, make_item(pkt_bad));
    to_write.push(pkt_idx);
}

fn finish_tcp_accounting<B: GroBuffer>(
    bufs: &mut [B],
    offset: usize,
    table: &FlowTable<TcpFlowKey, TcpGroItem>,
) -> io::Result<()> {
    for items in table.values() {
        for item in items {
            let slot = bufs[usize::from(item.buf_idx)].as_mut();
            if item.num_merged == 0 {
                VirtioNetHdr::default().encode(&mut slot[offset - VIRTIO_NET_HDR_LEN..])?;
                continue;
            }
            let iph_len = usize::from(item.iph_len);
            let pkt = &mut slot[offset..];
            let (ip_len, trans_len) = gro_wire_lengths(pkt.len(), iph_len, item.key.is_v6)
                .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "TCP GRO length overflow"))?;
            let (addr_off, addr_len) = if item.key.is_v6 {
                (IPV6_ADDR_OFF, 16)
            } else {
                (IPV4_ADDR_OFF, 4)
            };
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src[..addr_len].copy_from_slice(&pkt[addr_off..addr_off + addr_len]);
            dst[..addr_len].copy_from_slice(&pkt[addr_off + addr_len..addr_off + 2 * addr_len]);

            let gso_type = if item.key.is_v6 {
                write_be16(&mut pkt[4..6], ip_len);
                VIRTIO_NET_HDR_GSO_TCPV6
            } else {
                write_be16(&mut pkt[2..4], ip_len);
                pkt[10] = 0;
                pkt[11] = 0;
                let ip_csum = !fold_checksum(ipv4_header_word_sum(&pkt[..iph_len]));
                write_be16(&mut pkt[10..12], ip_csum);
                VIRTIO_NET_HDR_GSO_TCPV4
            };
            let psum =
                pseudo_header_no_fold(PROTO_TCP, &src[..addr_len], &dst[..addr_len], trans_len);
            let partial = fold_checksum(psum);
            write_be16(&mut pkt[iph_len + TCP_CSUM_OFF..], partial);

            let hdr = VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type,
                hdr_len: u16::from(item.iph_len) + u16::from(item.tcph_len),
                gso_size: item.gso_size,
                csum_start: u16::from(item.iph_len),
                csum_offset: TCP_CSUM_OFF as u16,
            };
            hdr.encode(&mut slot[offset - VIRTIO_NET_HDR_LEN..])?;
        }
    }
    Ok(())
}

fn finish_udp_accounting<B: GroBuffer>(
    bufs: &mut [B],
    offset: usize,
    table: &FlowTable<UdpFlowKey, UdpGroItem>,
) -> io::Result<()> {
    for items in table.values() {
        for item in items {
            let slot = bufs[usize::from(item.buf_idx)].as_mut();
            if item.num_merged == 0 {
                VirtioNetHdr::default().encode(&mut slot[offset - VIRTIO_NET_HDR_LEN..])?;
                continue;
            }
            let iph_len = usize::from(item.iph_len);
            let pkt = &mut slot[offset..];
            let (ip_len, trans_len) = gro_wire_lengths(pkt.len(), iph_len, item.key.is_v6)
                .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "UDP GRO length overflow"))?;
            let (addr_off, addr_len) = if item.key.is_v6 {
                (IPV6_ADDR_OFF, 16)
            } else {
                (IPV4_ADDR_OFF, 4)
            };
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src[..addr_len].copy_from_slice(&pkt[addr_off..addr_off + addr_len]);
            dst[..addr_len].copy_from_slice(&pkt[addr_off + addr_len..addr_off + 2 * addr_len]);

            if item.key.is_v6 {
                write_be16(&mut pkt[4..6], ip_len);
            } else {
                write_be16(&mut pkt[2..4], ip_len);
                pkt[10] = 0;
                pkt[11] = 0;
                let ip_csum = !fold_checksum(ipv4_header_word_sum(&pkt[..iph_len]));
                write_be16(&mut pkt[10..12], ip_csum);
            }
            write_be16(&mut pkt[iph_len + 4..], trans_len);
            let psum =
                pseudo_header_no_fold(PROTO_UDP, &src[..addr_len], &dst[..addr_len], trans_len);
            let partial = fold_checksum(psum);
            write_be16(&mut pkt[iph_len + UDP_CSUM_OFF..], partial);

            let hdr = VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_UDP_L4,
                hdr_len: u16::from(item.iph_len) + UDP_HDR_LEN as u16,
                gso_size: item.gso_size,
                csum_start: u16::from(item.iph_len),
                csum_offset: UDP_CSUM_OFF as u16,
            };
            hdr.encode(&mut slot[offset - VIRTIO_NET_HDR_LEN..])?;
        }
    }
    Ok(())
}

/// Coalesces a batch of IP packets at `bufs[i][offset..]` into `VIRTIO_NET_HDR_LEN`-prefixed
/// super-packets, recording the indices to write into `table.to_write`.
pub(crate) fn handle_gro<B: GroBuffer>(
    bufs: &mut [B],
    offset: usize,
    table: &mut GroTable,
    can_udp_gro: bool,
    pool: &mut B::Pool,
) -> io::Result<()> {
    if bufs.len() > usize::from(u16::MAX) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "GRO batch exceeds u16::MAX packets",
        ));
    }
    for i in 0..bufs.len() {
        if offset < VIRTIO_NET_HDR_LEN || offset >= bufs[i].as_ref().len() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid GRO offset",
            ));
        }
        let pkt = &bufs[i].as_ref()[offset..];
        enum Cand {
            None,
            Tcp4,
            Tcp6,
            Udp4,
            Udp6,
        }
        let cand = if pkt.len() < 28 {
            Cand::None
        } else if (pkt[0] >> 4) == 4 && (pkt[0] & 0x0F) == 5 {
            match pkt[9] {
                PROTO_TCP if pkt.len() >= 40 => Cand::Tcp4,
                PROTO_UDP if can_udp_gro => Cand::Udp4,
                _ => Cand::None,
            }
        } else if (pkt[0] >> 4) == 6 {
            match pkt[6] {
                PROTO_TCP if pkt.len() >= 60 => Cand::Tcp6,
                PROTO_UDP if pkt.len() >= 48 && can_udp_gro => Cand::Udp6,
                _ => Cand::None,
            }
        } else {
            Cand::None
        };

        match cand {
            Cand::Tcp4 => {
                try_coalesce_tcp(
                    &mut table.tcp,
                    bufs,
                    offset,
                    i,
                    &mut table.to_write,
                    false,
                    pool,
                );
            }
            Cand::Tcp6 => {
                try_coalesce_tcp(
                    &mut table.tcp,
                    bufs,
                    offset,
                    i,
                    &mut table.to_write,
                    true,
                    pool,
                );
            }
            Cand::Udp4 => {
                try_coalesce_udp(
                    &mut table.udp,
                    bufs,
                    offset,
                    i,
                    &mut table.to_write,
                    false,
                    pool,
                );
            }
            Cand::Udp6 => {
                try_coalesce_udp(
                    &mut table.udp,
                    bufs,
                    offset,
                    i,
                    &mut table.to_write,
                    true,
                    pool,
                );
            }
            Cand::None => {
                VirtioNetHdr::default()
                    .encode(&mut bufs[i].as_mut()[offset - VIRTIO_NET_HDR_LEN..offset])?;
                table.to_write.push(i);
            }
        }
    }

    finish_tcp_accounting(bufs, offset, &table.tcp)?;
    finish_udp_accounting(bufs, offset, &table.udp)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    struct VecGroBuf(Vec<u8>, usize);

    impl AsRef<[u8]> for VecGroBuf {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }

    impl AsMut<[u8]> for VecGroBuf {
        fn as_mut(&mut self) -> &mut [u8] {
            &mut self.0
        }
    }

    impl GroBuffer for VecGroBuf {
        type Pool = ();

        fn buf_capacity(&self) -> usize {
            self.1
        }

        fn buf_extend_from_slice(&mut self, src: &[u8], _pool: &mut ()) {
            self.0.extend_from_slice(src);
        }
    }

    fn build_ipv4_tcp_seg(seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        build_ipv4_tcp_seg_id(0x1234, seq, flags, payload)
    }

    fn build_ipv4_tcp_seg_id(ip_id: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let total_len = (IPV4_MIN_LEN + TCP_MIN_LEN + payload.len()) as u16;
        let mut pkt = vec![0u8; usize::from(total_len)];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
        pkt[6] = 0x40; // DF
        pkt[8] = 64;
        pkt[9] = PROTO_TCP;
        pkt[12..16].copy_from_slice(&[100, 64, 0, 1]);
        pkt[16..20].copy_from_slice(&[100, 64, 0, 2]);
        let ip_csum = !checksum(&pkt[..20], 0);
        write_be16(&mut pkt[10..12], ip_csum);

        write_be16(&mut pkt[20..22], 12345);
        write_be16(&mut pkt[22..24], 443);
        write_be32(&mut pkt[24..28], seq);
        write_be32(&mut pkt[28..32], 1);
        pkt[32] = 0x50;
        pkt[33] = flags;
        write_be16(&mut pkt[34..36], 65535);
        pkt[40..].copy_from_slice(payload);

        let trans_len = (TCP_MIN_LEN + payload.len()) as u16;
        let psum = pseudo_header_no_fold(PROTO_TCP, &pkt[12..16], &pkt[16..20], trans_len);
        let tcp_csum = !checksum(&pkt[20..], psum);
        write_be16(&mut pkt[36..38], tcp_csum);
        pkt
    }

    fn build_ipv6_udp_pkt(payload: &[u8]) -> Vec<u8> {
        let udp_len = (UDP_HDR_LEN + payload.len()) as u16;
        let mut pkt = vec![0u8; IPV6_HDR_LEN + usize::from(udp_len)];
        pkt[0] = 0x60;
        write_be16(&mut pkt[4..6], udp_len);
        pkt[6] = PROTO_UDP;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&[0xfd, 0x7a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        pkt[24..40].copy_from_slice(&[0xfd, 0x7a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        write_be16(&mut pkt[40..42], 5000);
        write_be16(&mut pkt[42..44], 5001);
        write_be16(&mut pkt[44..46], udp_len);
        pkt[48..].copy_from_slice(payload);

        let psum = pseudo_header_no_fold(PROTO_UDP, &pkt[8..24], &pkt[24..40], udp_len);
        let mut csum = !checksum(&pkt[40..], psum);
        if csum == 0 {
            csum = u16::MAX;
        }
        write_be16(&mut pkt[46..48], csum);
        pkt
    }

    #[test]
    fn tcp_v4_gro_then_gso_roundtrip_preserves_segments_and_flags() {
        let seg1 = build_ipv4_tcp_seg_id(0x1234, 1000, TCP_ACK, &[0xAA; 100]);
        let seg2 = build_ipv4_tcp_seg_id(0x1235, 1100, TCP_ACK, &[0xBB; 100]);
        let seg3 = build_ipv4_tcp_seg_id(0x1236, 1200, TCP_ACK | TCP_PSH, &[0xCC; 40]);

        let mut bufs: Vec<VecGroBuf> = [&seg1, &seg2, &seg3]
            .into_iter()
            .map(|p| {
                let mut v = vec![0u8; VIRTIO_NET_HDR_LEN];
                v.extend_from_slice(p);
                VecGroBuf(v, 4096)
            })
            .collect();

        let mut gro = GroTable::new();
        handle_gro(&mut bufs, VIRTIO_NET_HDR_LEN, &mut gro, true, &mut ()).unwrap();
        assert_eq!(gro.to_write, vec![0]);

        let coalesced_hdr = VirtioNetHdr::decode(&bufs[0].as_ref()[..VIRTIO_NET_HDR_LEN]).unwrap();
        assert_eq!(coalesced_hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(coalesced_hdr.gso_size, 100);
        assert_eq!(bufs[0].as_ref().len(), VIRTIO_NET_HDR_LEN + 40 + 240);

        let mut split_slots = vec![vec![0u8; 2048]; 8];
        let mut sizes = vec![0usize; 8];
        let n = handle_virtio_read(&mut bufs[0].0, &mut split_slots, &mut sizes, 4).unwrap();
        assert_eq!(n, 3);
        assert_eq!(&sizes[..3], &[140, 140, 80]);
        assert_eq!(&split_slots[0][4..4 + sizes[0]], &seg1[..]);
        assert_eq!(&split_slots[1][4..4 + sizes[1]], &seg2[..]);
        assert_eq!(&split_slots[2][4..4 + sizes[2]], &seg3[..]);
    }

    #[test]
    fn udp_v6_gro_then_gso_roundtrip() {
        let p1 = build_ipv6_udp_pkt(&[0x11; 200]);
        let p2 = build_ipv6_udp_pkt(&[0x22; 120]);
        let mut bufs: Vec<VecGroBuf> = [&p1, &p2]
            .into_iter()
            .map(|p| {
                let mut v = vec![0u8; VIRTIO_NET_HDR_LEN];
                v.extend_from_slice(p);
                VecGroBuf(v, 4096)
            })
            .collect();

        let mut gro = GroTable::new();
        handle_gro(&mut bufs, VIRTIO_NET_HDR_LEN, &mut gro, true, &mut ()).unwrap();
        assert_eq!(gro.to_write, vec![0]);

        let mut split_slots = vec![vec![0u8; 2048]; 4];
        let mut sizes = vec![0usize; 4];
        let n = handle_virtio_read(&mut bufs[0].0, &mut split_slots, &mut sizes, 0).unwrap();
        assert_eq!(n, 2);
        assert_eq!(&split_slots[0][..sizes[0]], &p1[..]);
        assert_eq!(&split_slots[1][..sizes[1]], &p2[..]);
    }

    #[test]
    fn gso_split_clears_cwr_after_first_and_fin_psh_before_last() {
        let mut pkt = build_ipv4_tcp_seg(500, TCP_ACK | TCP_CWR | TCP_PSH | TCP_FIN, &[0x5A; 200]);
        // Rewrite into a GSO_TCPV4 super-frame with gso_size = 100 and F_NEEDS_CSUM.
        let trans_len = (TCP_MIN_LEN + 200) as u16;
        let psum = fold_checksum(pseudo_header_no_fold(
            PROTO_TCP,
            &pkt[12..16],
            &pkt[16..20],
            trans_len,
        ));
        write_be16(&mut pkt[36..38], psum);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_ECN,
            hdr_len: 40,
            gso_size: 100,
            csum_start: 20,
            csum_offset: 16,
        };
        let mut raw = vec![0u8; VIRTIO_NET_HDR_LEN];
        hdr.encode(&mut raw).unwrap();
        raw.extend_from_slice(&pkt);

        let mut out = vec![vec![0u8; 512]; 4];
        let mut sizes = vec![0usize; 4];
        let n = handle_virtio_read(&mut raw, &mut out, &mut sizes, 0).unwrap();
        assert_eq!(n, 2);
        assert_eq!(out[0][33], TCP_ACK | TCP_CWR);
        assert_eq!(out[1][33], TCP_ACK | TCP_PSH | TCP_FIN);
    }

    #[test]
    fn gso_none_checksum_completes_partial_and_rejects_oob() {
        let mut pkt = build_ipv4_tcp_seg(1, TCP_ACK, b"hello");
        let psum = fold_checksum(pseudo_header_no_fold(
            PROTO_TCP,
            &pkt[12..16],
            &pkt[16..20],
            (TCP_MIN_LEN + 5) as u16,
        ));
        let expected = read_be16(&pkt[36..38]);
        write_be16(&mut pkt[36..38], psum);
        gso_none_checksum(&mut pkt, 20, 16).unwrap();
        assert_eq!(read_be16(&pkt[36..38]), expected);

        let mut tiny = [0u8; 4];
        assert!(gso_none_checksum(&mut tiny, 10, 16).is_err());
    }

    #[test]
    fn tcp_gro_prepend_out_of_order_and_table_reset() {
        let seg1 = build_ipv4_tcp_seg_id(0x1234, 1000, TCP_ACK, &[0xAA; 100]);
        let seg2 = build_ipv4_tcp_seg_id(0x1235, 1100, TCP_ACK | TCP_PSH, &[0xBB; 60]);
        // Deliver out-of-order: ACK|PSH arrives first, then preceding ACK segment prepends.
        let mut bufs: Vec<VecGroBuf> = [&seg2, &seg1]
            .into_iter()
            .map(|p| {
                let mut v = vec![0u8; VIRTIO_NET_HDR_LEN];
                v.extend_from_slice(p);
                VecGroBuf(v, 4096)
            })
            .collect();

        let mut gro = GroTable::new();
        handle_gro(&mut bufs, VIRTIO_NET_HDR_LEN, &mut gro, true, &mut ()).unwrap();
        assert_eq!(gro.to_write, vec![0]);

        let mut split_slots = vec![vec![0u8; 2048]; 4];
        let mut sizes = vec![0usize; 4];
        let n = handle_virtio_read(&mut bufs[0].0, &mut split_slots, &mut sizes, 0).unwrap();
        assert_eq!(n, 2);
        // Combined frame starts at seq 1000 (`seg1` then `seg2` with PSH preserved on tail).
        assert_eq!(&split_slots[0][..sizes[0]], &seg1[..]);
        assert_eq!(&split_slots[1][..sizes[1]], &seg2[..]);

        gro.reset();
        assert!(gro.to_write.is_empty());
        assert!(gro.tcp.occupied.is_empty());
        assert!(gro.udp.occupied.is_empty());
    }

    #[test]
    fn gso_none_checksum_maps_udp_zero_to_ffff_for_v4_and_v6_only() {
        // UDPv4 payload chosen so 16-bit ones'-complement sum folds to 0xFFFF (`!sum == 0`).
        let mut v4_udp = vec![0u8; IPV4_MIN_LEN + UDP_HDR_LEN + 2];
        v4_udp[0] = 0x45;
        let v4_len = (IPV4_MIN_LEN + UDP_HDR_LEN + 2) as u16;
        write_be16(&mut v4_udp[2..4], v4_len);
        v4_udp[8] = 64;
        v4_udp[9] = PROTO_UDP;
        v4_udp[12..16].copy_from_slice(&[100, 64, 0, 1]);
        v4_udp[16..20].copy_from_slice(&[100, 64, 0, 2]);
        write_be16(&mut v4_udp[20..22], 1000);
        write_be16(&mut v4_udp[22..24], 2000);
        write_be16(&mut v4_udp[24..26], (UDP_HDR_LEN + 2) as u16);
        // Set payload so full UDP + pseudo-header sum is 0xFFFF.
        let psum4 = fold_checksum(pseudo_header_no_fold(
            PROTO_UDP,
            &v4_udp[12..16],
            &v4_udp[16..20],
            (UDP_HDR_LEN + 2) as u16,
        ));
        let partial_body = checksum(&v4_udp[20..28], u64::from(psum4));
        write_be16(&mut v4_udp[28..30], !partial_body);
        write_be16(&mut v4_udp[26..28], psum4);
        gso_none_checksum(&mut v4_udp, 20, 6).unwrap();
        assert_eq!(read_be16(&v4_udp[26..28]), u16::MAX);

        // UDPv6 packet whose checksum also folds to 0xFFFF -> converted to 0xFFFF.
        let mut v6_udp = build_ipv6_udp_pkt(&[0, 0]);
        let psum6 = fold_checksum(pseudo_header_no_fold(
            PROTO_UDP,
            &v6_udp[8..24],
            &v6_udp[24..40],
            (UDP_HDR_LEN + 2) as u16,
        ));
        v6_udp[46] = 0;
        v6_udp[47] = 0;
        let partial_v6 = checksum(&v6_udp[40..48], u64::from(psum6));
        write_be16(&mut v6_udp[48..50], !partial_v6);
        write_be16(&mut v6_udp[46..48], psum6);
        gso_none_checksum(&mut v6_udp, 40, 6).unwrap();
        assert_eq!(read_be16(&v6_udp[46..48]), u16::MAX);

        // TCP packet folding to 0xFFFF must remain 0x0000 (0xFFFF normalization is UDP-only).
        let mut tcp = build_ipv4_tcp_seg(1, TCP_ACK, &[0, 0]);
        let psum_tcp = fold_checksum(pseudo_header_no_fold(
            PROTO_TCP,
            &tcp[12..16],
            &tcp[16..20],
            (TCP_MIN_LEN + 2) as u16,
        ));
        tcp[36] = 0;
        tcp[37] = 0;
        let partial_tcp = checksum(&tcp[20..40], u64::from(psum_tcp));
        write_be16(&mut tcp[40..42], !partial_tcp);
        write_be16(&mut tcp[36..38], psum_tcp);
        gso_none_checksum(&mut tcp, 20, 16).unwrap();
        assert_eq!(read_be16(&tcp[36..38]), 0);
    }

    #[test]
    fn checksum_64bit_matches_reference_across_lengths_and_carry_boundaries() {
        fn ref_checksum(data: &[u8], mut acc: u64) -> u16 {
            let mut i = 0;
            while i + 2 <= data.len() {
                acc += u64::from(u16::from_be_bytes([data[i], data[i + 1]]));
                i += 2;
            }
            if i < data.len() {
                acc += u64::from(data[i]) << 8;
            }
            fold_checksum(acc)
        }

        // All lengths 0..=160 plus typical MTU/jumbo sizes with deterministic pseudo-random bytes.
        let mut buf = vec![0u8; 2048];
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        for b in &mut buf {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state & 0xFF) as u8;
        }
        for len in (0..=160).chain([255, 256, 511, 512, 1280, 1499, 1500, 2047, 2048]) {
            for init in [0u64, 1, 0xFFFF, 0x1_0000, 0x1234_5678] {
                assert_eq!(
                    checksum(&buf[..len], init),
                    ref_checksum(&buf[..len], init),
                    "mismatch at len={len}, init={init:#x}"
                );
            }
        }

        // All-0xFF and carry-wrap edge cases.
        for len in [1, 2, 3, 4, 7, 8, 9, 16, 31, 32, 33, 63, 64, 65, 128, 129] {
            let ones = vec![0xFFu8; len];
            for init in [0u64, 1, 0xFFFF, 0x1_FFFF] {
                assert_eq!(
                    checksum(&ones, init),
                    ref_checksum(&ones, init),
                    "all-0xFF mismatch at len={len}, init={init:#x}"
                );
            }
            let zeros = vec![0u8; len];
            assert_eq!(checksum(&zeros, 0), ref_checksum(&zeros, 0));
        }
    }

    #[test]
    fn estimate_rx_slots_handles_plain_normal_and_tiny_mss_frames() {
        // Too short or GSO_NONE -> 1 slot.
        assert_eq!(estimate_rx_slots(&[0u8; 4], 1408), 1);
        let mut plain = vec![0u8; VIRTIO_NET_HDR_LEN + 1280];
        VirtioNetHdr::default().encode(&mut plain).unwrap();
        assert_eq!(estimate_rx_slots(&plain, 1408), 1);

        // 64 KiB TCP GSO with 1220B MSS -> ~54 slots (far below 1408 eager allocation).
        let mut gso = vec![0u8; VIRTIO_NET_HDR_LEN + 65535];
        VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1220,
            csum_start: 20,
            csum_offset: 16,
        }
        .encode(&mut gso)
        .unwrap();
        let est = estimate_rx_slots(&gso, 1408);
        assert_eq!(est, 54);

        // Tiny MSS (48B) caps cleanly at max_slots; max_slots == 0 returns 0 without panicking.
        assert_eq!(estimate_rx_slots(&gso, 0), 0);
        VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 48,
            csum_start: 20,
            csum_offset: 16,
        }
        .encode(&mut gso)
        .unwrap();
        assert_eq!(estimate_rx_slots(&gso, 1408), 1366);
    }

    #[test]
    fn l09_transport_checksum_valid_rejects_zero_udp_checksum() {
        // IPv4 UDP packet with checksum == 0x0000 (invalid for GRO coalescing).
        let mut v4_udp = vec![0u8; 20 + 8];
        v4_udp[0] = 0x45;
        v4_udp[2..4].copy_from_slice(&(28u16).to_be_bytes());
        v4_udp[9] = PROTO_UDP;
        v4_udp[12..16].copy_from_slice(&[100, 64, 0, 1]);
        v4_udp[16..20].copy_from_slice(&[100, 64, 0, 2]);
        v4_udp[20..22].copy_from_slice(&40000u16.to_be_bytes());
        v4_udp[22..24].copy_from_slice(&53u16.to_be_bytes());
        v4_udp[24..26].copy_from_slice(&8u16.to_be_bytes());
        v4_udp[26..28].copy_from_slice(&0u16.to_be_bytes());
        assert!(!transport_checksum_valid(&v4_udp, 20, PROTO_UDP, false));

        // IPv6 UDP packet with checksum == 0x0000 (RFC 8200 mandatory checksum).
        let mut v6_udp = vec![0u8; 40 + 8];
        v6_udp[0] = 0x60;
        v6_udp[4..6].copy_from_slice(&8u16.to_be_bytes());
        v6_udp[6] = PROTO_UDP;
        v6_udp[8..24].copy_from_slice(&[0xfd, 0x7a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        v6_udp[24..40].copy_from_slice(&[0xfd, 0x7a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        v6_udp[40..42].copy_from_slice(&40000u16.to_be_bytes());
        v6_udp[42..44].copy_from_slice(&53u16.to_be_bytes());
        v6_udp[44..46].copy_from_slice(&8u16.to_be_bytes());
        v6_udp[46..48].copy_from_slice(&0u16.to_be_bytes());
        assert!(!transport_checksum_valid(&v6_udp, 40, PROTO_UDP, true));

        // Branchless `fold_checksum` boundary cases across `0..=u64::MAX`.
        assert_eq!(fold_checksum(u64::MAX), 0xFFFF);
        assert_eq!(fold_checksum(0x1_0000_FFFF), 0x0001);
        assert_eq!(fold_checksum(0xFFFF_FFFF_0000_0000), 0xFFFF);
        assert_eq!(fold_checksum(0xFFFF_FFFE_FFFF_FFFF), 0xFFFE);
    }

    #[test]
    fn handle_virtio_read_packets_matches_slice_decoder_for_gso_and_plain() {
        // 1) GSO TCPv4 with id wraparound across 0xFFFF -> 0x0000.
        let mut pkt = build_ipv4_tcp_seg_id(
            0xFFFE,
            9000,
            TCP_ACK | TCP_CWR | TCP_PSH | TCP_FIN,
            &[0x3C; 250],
        );
        let psum = fold_checksum(pseudo_header_no_fold(
            PROTO_TCP,
            &pkt[12..16],
            &pkt[16..20],
            (TCP_MIN_LEN + 250) as u16,
        ));
        write_be16(&mut pkt[36..38], psum);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_ECN,
            hdr_len: 40,
            gso_size: 100,
            csum_start: 20,
            csum_offset: 16,
        };
        let mut raw_a = vec![0u8; VIRTIO_NET_HDR_LEN];
        hdr.encode(&mut raw_a).unwrap();
        raw_a.extend_from_slice(&pkt);
        let mut raw_b = raw_a.clone();

        let mut slice_out = vec![vec![0u8; 512]; 4];
        let mut sizes = vec![0usize; 4];
        let n_slice = handle_virtio_read(&mut raw_a, &mut slice_out, &mut sizes, 32).unwrap();

        let mut raw_slots: Vec<BytesMut> = (0..4).map(|_| BytesMut::with_capacity(1664)).collect();
        let mut pkt_out: Vec<PacketMut> = Vec::new();
        let n_pkt =
            handle_virtio_read_packets(&mut raw_b, &mut raw_slots, 1600, 32, 32, &mut pkt_out)
                .unwrap();

        assert_eq!(n_slice, 3);
        assert_eq!(n_pkt, 3);
        for i in 0..3 {
            assert_eq!(pkt_out[i].headroom(), 32);
            assert_eq!(pkt_out[i].as_ref(), &slice_out[i][32..32 + sizes[i]]);
        }

        // 2) Non-GSO small ACK with F_NEEDS_CSUM routes cleanly with 32B headroom.
        let mut ack = build_ipv4_tcp_seg(42, TCP_ACK, &[]);
        let ack_psum = fold_checksum(pseudo_header_no_fold(
            PROTO_TCP,
            &ack[12..16],
            &ack[16..20],
            TCP_MIN_LEN as u16,
        ));
        let expected_ack = ack.clone();
        write_be16(&mut ack[36..38], ack_psum);
        let mut plain_raw = vec![0u8; VIRTIO_NET_HDR_LEN];
        VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 20,
            csum_offset: 16,
        }
        .encode(&mut plain_raw)
        .unwrap();
        plain_raw.extend_from_slice(&ack);

        let mut plain_out = Vec::new();
        let n_plain = handle_virtio_read_packets(
            &mut plain_raw,
            &mut raw_slots,
            1600,
            32,
            32,
            &mut plain_out,
        )
        .unwrap();
        assert_eq!(n_plain, 1);
        assert_eq!(plain_out[0].headroom(), 32);
        assert_eq!(plain_out[0].as_ref(), &expected_ack[..]);
    }

    #[test]
    fn gso_ipv4_with_options_64k_produces_valid_header_and_tcp_checksums() {
        let ip_hlen = 24usize; // IHL = 6 (4-byte NOP/EOL options)
        let tcp_hlen = 20usize;
        let payload_len = 59_956usize;
        let total_len = ip_hlen + tcp_hlen + payload_len; // 60,000 B
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x46;
        write_be16(&mut pkt[2..4], total_len as u16);
        write_be16(&mut pkt[4..6], 0xBEEF);
        pkt[8] = 64;
        pkt[9] = PROTO_TCP;
        pkt[12..16].copy_from_slice(&[100, 64, 0, 1]);
        pkt[16..20].copy_from_slice(&[100, 64, 0, 2]);
        pkt[20..24].copy_from_slice(&[1, 1, 1, 0]);
        let ip_csum = !checksum(&pkt[..ip_hlen], 0);
        write_be16(&mut pkt[10..12], ip_csum);

        write_be16(&mut pkt[ip_hlen..ip_hlen + 2], 44_321);
        write_be16(&mut pkt[ip_hlen + 2..ip_hlen + 4], 443);
        pkt[ip_hlen + 4..ip_hlen + 8].copy_from_slice(&10_000u32.to_be_bytes());
        pkt[ip_hlen + 12] = 0x50;
        pkt[ip_hlen + 13] = TCP_ACK | TCP_PSH;
        write_be16(&mut pkt[ip_hlen + 14..ip_hlen + 16], 65_535);
        for (idx, b) in pkt[ip_hlen + tcp_hlen..].iter_mut().enumerate() {
            *b = (idx.wrapping_mul(31) ^ 0x5A) as u8;
        }
        let psum = fold_checksum(pseudo_header_no_fold(
            PROTO_TCP,
            &pkt[12..16],
            &pkt[16..20],
            (tcp_hlen + payload_len) as u16,
        ));
        write_be16(&mut pkt[ip_hlen + 16..ip_hlen + 18], psum);

        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: (ip_hlen + tcp_hlen) as u16,
            gso_size: 1400,
            csum_start: ip_hlen as u16,
            csum_offset: 16,
        };
        let mut raw_a = vec![0u8; VIRTIO_NET_HDR_LEN];
        hdr.encode(&mut raw_a).unwrap();
        raw_a.extend_from_slice(&pkt);
        let mut raw_b = raw_a.clone();

        let expected_segs = payload_len.div_ceil(1400);
        let mut slice_out = vec![vec![0u8; 1600]; expected_segs];
        let mut sizes = vec![0usize; expected_segs];
        let n_slice = handle_virtio_read(&mut raw_a, &mut slice_out, &mut sizes, 0).unwrap();
        assert_eq!(n_slice, expected_segs);

        let mut raw_slots: Vec<BytesMut> = (0..expected_segs)
            .map(|_| BytesMut::with_capacity(1664))
            .collect();
        let mut pkt_out: Vec<PacketMut> = Vec::new();
        let n_pkt =
            handle_virtio_read_packets(&mut raw_b, &mut raw_slots, 1600, 32, 32, &mut pkt_out)
                .unwrap();
        assert_eq!(n_pkt, expected_segs);

        for i in 0..expected_segs {
            let seg = pkt_out[i].as_ref();
            assert_eq!(seg, &slice_out[i][..sizes[i]]);
            assert_eq!(!checksum(&seg[..ip_hlen], 0), 0, "segment {i} IPv4 csum");
            assert!(
                transport_checksum_valid(seg, ip_hlen, PROTO_TCP, false),
                "segment {i} TCP csum"
            );
        }

        // Mismatched `csum_start != ihl` (`ihl = 20`, `csum_start = 24`) must be rejected.
        let mut bad = raw_a;
        bad[VIRTIO_NET_HDR_LEN] = 0x45;
        let mut bad_out = Vec::new();
        let mut bad_slots: Vec<BytesMut> = (0..expected_segs)
            .map(|_| BytesMut::with_capacity(1664))
            .collect();
        let err =
            handle_virtio_read_packets(&mut bad, &mut bad_slots, 1600, 32, 32, &mut bad_out)
                .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn single_segment_gso_frame_succeeds_with_empty_raw_slots() {
        let mut pkt = build_ipv4_tcp_seg(1234, TCP_ACK | TCP_PSH, &[0xAB; 500]);
        let psum = fold_checksum(pseudo_header_no_fold(
            PROTO_TCP,
            &pkt[12..16],
            &pkt[16..20],
            (TCP_MIN_LEN + 500) as u16,
        ));
        write_be16(&mut pkt[36..38], psum);
        let mut raw = vec![0u8; VIRTIO_NET_HDR_LEN];
        VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1460,
            csum_start: 20,
            csum_offset: 16,
        }
        .encode(&mut raw)
        .unwrap();
        raw.extend_from_slice(&pkt);

        let mut empty_slots: Vec<BytesMut> = Vec::new();
        let mut pkt_out: Vec<PacketMut> = Vec::new();
        let n = handle_virtio_read_packets(&mut raw, &mut empty_slots, 1600, 32, 32, &mut pkt_out)
            .unwrap();
        assert_eq!(n, 1);
        let seg = pkt_out[0].as_ref();
        assert_eq!(!checksum(&seg[..20], 0), 0);
        assert!(transport_checksum_valid(seg, 20, PROTO_TCP, false));
    }
}
