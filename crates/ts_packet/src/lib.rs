#![doc = include_str!("../README.md")]
#![no_std]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

/// Geneve (RFC 8926) fixed-header codec for Tailscale peer-relay framing.
pub mod geneve;
/// Hexdump formatting utilities for byte iterators.
#[forbid(unsafe_code)]
pub mod hexdump;
/// Bounded recycle pool for standard MTU-sized [`PacketMut`] buffers (`std` feature).
#[cfg(feature = "std")]
#[forbid(unsafe_code)]
pub mod pool;
/// TSMP (Tailscale Message Protocol, IP proto 99) message parsing.
pub mod tsmp;

use alloc::{borrow::ToOwned, boxed::Box, string::String, vec::Vec};
use core::{
    fmt::{self, LowerHex, UpperHex},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    ops::{Index, IndexMut},
    slice::{Iter, IterMut, SliceIndex},
};

use bytes::{Buf, BufMut, Bytes, BytesMut, buf::UninitSlice};
use hexdump::{AsHexExt, Case, hex_fmt};

/// An immutable, contiguous sequence of bytes, specialized for networking applications.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub struct Packet {
    contents: Bytes,
}

impl Packet {
    /// The empty packet.
    pub const EMPTY: Packet = Packet {
        contents: Bytes::from_static(&[]),
    };

    /// Returns `true` if this [`Packet`] has a length of 0.
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::Packet;
    /// let pkt = Packet::from(vec![]);
    /// assert!(pkt.is_empty());
    /// ```
    pub fn is_empty(&self) -> bool {
        self.contents.is_empty()
    }

    /// Returns an iterator over the bytes in this [`Packet`]. The iterator yields all bytes in
    /// order from start to end.
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::Packet;
    /// let pkt = Packet::from(vec![0xAA, 0xBB, 0xCC]);
    /// let mut iter = pkt.iter();
    /// assert_eq!(iter.next(), Some(&0xAA));
    /// assert_eq!(iter.next(), Some(&0xBB));
    /// assert_eq!(iter.next(), Some(&0xCC));
    /// assert_eq!(iter.next(), None);
    /// ```
    pub fn iter(&'_ self) -> Iter<'_, u8> {
        self.contents.iter()
    }

    /// Returns the number of bytes contained in this [`Packet`].
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::Packet;
    /// let pkt = Packet::from(vec![1, 2, 3]);
    /// assert_eq!(pkt.len(), 3);
    /// ```
    pub fn len(&self) -> usize {
        self.contents.len()
    }
}

impl fmt::Debug for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:X}")
    }
}

impl AsRef<[u8]> for Packet {
    fn as_ref(&self) -> &[u8] {
        self.contents.as_ref()
    }
}

impl Buf for Packet {
    fn remaining(&self) -> usize {
        self.contents.remaining()
    }

    fn chunk(&self) -> &[u8] {
        &self.contents
    }

    fn advance(&mut self, cnt: usize) {
        self.contents.advance(cnt);
    }
}

impl From<&[u8]> for Packet {
    fn from(value: &[u8]) -> Self {
        Self {
            contents: Bytes::from(value.to_owned()),
        }
    }
}
impl From<Bytes> for Packet {
    fn from(value: Bytes) -> Self {
        Self { contents: value }
    }
}

impl From<BytesMut> for Packet {
    fn from(value: BytesMut) -> Self {
        Self {
            contents: value.freeze(),
        }
    }
}

impl From<PacketMut> for Packet {
    fn from(value: PacketMut) -> Self {
        value.freeze()
    }
}

impl From<Vec<u8>> for Packet {
    fn from(value: Vec<u8>) -> Self {
        Self {
            contents: value.into(),
        }
    }
}

impl<T> Index<T> for Packet
where
    // This instance is provided by implicit deref to [u8] on Bytes
    [u8]: Index<T>,
{
    type Output = <[u8] as Index<T>>::Output;

    #[inline]
    fn index(&self, index: T) -> &Self::Output {
        self.contents.index(index)
    }
}

impl LowerHex for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}",
            self.iter().hex(Case::Lower).flatten().collect::<String>()
        )
    }
}

impl UpperHex for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}",
            self.iter().hex(Case::Upper).flatten().collect::<String>()
        )
    }
}

const RX_FLAG_IS_RELAY: u8 = 1 << 0;
const RX_FLAG_HAS_LOCAL_V4: u8 = 1 << 1;
const RX_FLOWINFO_HI_SHIFT: u8 = 4;
const MAX_INLINE_V6_FLOWINFO: u32 = 0x0FFF_FFFF;

#[derive(Clone)]
enum PackedUdpRx {
    None,
    V4 {
        src_ip: [u8; 4],
        local_ip: [u8; 4],
    },
    V6NoLocal {
        src_ip: [u8; 16],
        scope_id: [u8; 4],
        flowinfo_lo: [u8; 3],
    },
    Boxed(Box<(SocketAddr, Option<IpAddr>, bool)>),
}

/// A mutable, contiguous, growable sequence of bytes, specialized for networking applications.
///
/// Maintains a leading `headroom` offset inside `contents` so outer headers (WireGuard, Geneve)
/// can be prepended via [`Self::grow_front`] in O(1) without shifting payload bytes or reallocating
/// when sufficient headroom was reserved up front (or reclaimed via [`Self::truncate_front`]).
#[derive(Clone)]
pub struct PacketMut {
    /// The backing buffer for this packet: `[0..headroom]` holds reserved leading space and
    /// `[headroom..]` holds the active payload bytes.
    contents: BytesMut,
    udp_rx: PackedUdpRx,
    headroom: u32,
    rx_port: u16,
    rx_flags: u8,
}

#[cfg(target_pointer_width = "64")]
const _: [(); 64] = [(); core::mem::size_of::<PacketMut>()];

impl PacketMut {
    #[inline]
    const fn hr(&self) -> usize {
        self.headroom as usize
    }

    #[inline]
    fn to_hr(headroom: usize) -> u32 {
        u32::try_from(headroom).expect("PacketMut headroom exceeds u32::MAX")
    }

    #[inline]
    const fn from_raw_parts(contents: BytesMut, headroom: u32) -> Self {
        Self {
            contents,
            udp_rx: PackedUdpRx::None,
            headroom,
            rx_port: 0,
            rx_flags: 0,
        }
    }

    /// Constructs a new [PacketMut] and allocates an underlying buffer of the given `size` on the
    /// heap. The newly-allocated underlying buffer is filled with zero bytes (`0u8`).
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt = PacketMut::new(5);
    /// assert_eq!(pkt.len(), 5);
    /// assert_eq!(pkt.as_ref(), &[0, 0, 0, 0, 0]);
    /// pkt[4] = 42;
    /// assert_eq!(pkt.as_ref(), &[0, 0, 0, 0, 42]);
    /// ```
    pub fn new(size: usize) -> Self {
        Self::from_raw_parts(BytesMut::zeroed(size), 0)
    }

    /// Constructs a [PacketMut] of active `len` bytes with at least `headroom` leading bytes and
    /// `tailroom` trailing capacity reserved in a single allocation.
    pub fn with_space(headroom: usize, len: usize, tailroom: usize) -> Self {
        let hr32 = Self::to_hr(headroom);
        let mut contents = BytesMut::with_capacity(headroom + len + tailroom);
        contents.resize(headroom + len, 0);
        Self::from_raw_parts(contents, hr32)
    }

    /// Wraps an already-populated [`BytesMut`] with zero leading headroom.
    pub fn from_bytes_mut(contents: BytesMut) -> Self {
        Self::from_raw_parts(contents, 0)
    }

    /// Wraps an already-populated [`BytesMut`] whose leading `headroom` bytes are reserved ahead
    /// of the active payload slice.
    ///
    /// # Panics
    ///
    /// Panics if `headroom > contents.len()`.
    pub fn from_bytes_mut_with_headroom(contents: BytesMut, headroom: usize) -> Self {
        assert!(
            headroom <= contents.len(),
            "headroom {headroom} exceeds buffer len {}",
            contents.len()
        );
        Self::from_raw_parts(contents, Self::to_hr(headroom))
    }

    /// Returns the underlay UDP `(source, local_ip, is_relay)` tagged on inbound packets, if any.
    #[inline]
    pub fn udp_rx_src(&self) -> Option<(SocketAddr, Option<IpAddr>, bool)> {
        let is_relay = (self.rx_flags & RX_FLAG_IS_RELAY) != 0;
        match &self.udp_rx {
            PackedUdpRx::None => None,
            PackedUdpRx::V4 { src_ip, local_ip } => {
                let src = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(*src_ip), self.rx_port));
                let lip = ((self.rx_flags & RX_FLAG_HAS_LOCAL_V4) != 0)
                    .then(|| IpAddr::V4(Ipv4Addr::from(*local_ip)));
                Some((src, lip, is_relay))
            }
            PackedUdpRx::V6NoLocal {
                src_ip,
                scope_id,
                flowinfo_lo,
            } => {
                let flow_hi = u32::from(self.rx_flags >> RX_FLOWINFO_HI_SHIFT);
                let flowinfo = u32::from_le_bytes([
                    flowinfo_lo[0],
                    flowinfo_lo[1],
                    flowinfo_lo[2],
                    0,
                ]) | (flow_hi << 24);
                let src = SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(*src_ip),
                    self.rx_port,
                    flowinfo,
                    u32::from_le_bytes(*scope_id),
                ));
                Some((src, None, is_relay))
            }
            PackedUdpRx::Boxed(boxed) => Some(**boxed),
        }
    }

    /// Tags (or clears) the underlay UDP `(source, local_ip, is_relay)` for post-AEAD confirmation.
    #[inline]
    pub fn set_udp_rx_src(&mut self, src: Option<(SocketAddr, Option<IpAddr>, bool)>) {
        let Some((addr, local_ip, is_relay)) = src else {
            self.rx_port = 0;
            self.rx_flags = 0;
            self.udp_rx = PackedUdpRx::None;
            return;
        };
        let relay_bit = if is_relay { RX_FLAG_IS_RELAY } else { 0 };
        match (addr, local_ip) {
            (SocketAddr::V4(s4), None) => {
                self.rx_port = s4.port();
                self.rx_flags = relay_bit;
                self.udp_rx = PackedUdpRx::V4 {
                    src_ip: s4.ip().octets(),
                    local_ip: [0; 4],
                };
            }
            (SocketAddr::V4(s4), Some(IpAddr::V4(l4))) => {
                self.rx_port = s4.port();
                self.rx_flags = relay_bit | RX_FLAG_HAS_LOCAL_V4;
                self.udp_rx = PackedUdpRx::V4 {
                    src_ip: s4.ip().octets(),
                    local_ip: l4.octets(),
                };
            }
            (SocketAddr::V6(s6), None) if s6.flowinfo() <= MAX_INLINE_V6_FLOWINFO => {
                let fb = s6.flowinfo().to_le_bytes();
                self.rx_port = s6.port();
                self.rx_flags = relay_bit | ((fb[3] & 0x0F) << RX_FLOWINFO_HI_SHIFT);
                self.udp_rx = PackedUdpRx::V6NoLocal {
                    src_ip: s6.ip().octets(),
                    scope_id: s6.scope_id().to_le_bytes(),
                    flowinfo_lo: [fb[0], fb[1], fb[2]],
                };
            }
            (a, lip) => {
                self.rx_port = 0;
                self.rx_flags = 0;
                self.udp_rx = PackedUdpRx::Boxed(Box::new((a, lip, is_relay)));
            }
        }
    }

    /// Returns the direct-UDP `(source, local_ip)` tagged on inbound `silent_disco` packets, if any.
    #[inline]
    pub fn direct_udp_src(&self) -> Option<(SocketAddr, Option<IpAddr>)> {
        self.udp_rx_src()
            .filter(|&(_, _, is_relay)| !is_relay)
            .map(|(src, lip, _)| (src, lip))
    }

    /// Tags (or clears) the direct-UDP `(source, local_ip)` for inbound `silent_disco` confirmation.
    #[inline]
    pub fn set_direct_udp_src(&mut self, src: Option<(SocketAddr, Option<IpAddr>)>) {
        self.set_udp_rx_src(src.map(|(s, l)| (s, l, false)));
    }

    /// Returns the number of reserved leading headroom bytes currently available ahead of the
    /// active payload.
    pub fn headroom(&self) -> usize {
        self.hr()
    }

    #[cfg(test)]
    fn is_udp_rx_boxed_for_test(&self) -> bool {
        matches!(self.udp_rx, PackedUdpRx::Boxed(_))
    }

    /// Unwraps the full backing [`BytesMut`] (including any leading headroom) for buffer reuse.
    pub fn into_bytes_mut(self) -> BytesMut {
        self.contents
    }

    /// Constructs a new [PacketMut] with at least the specified capacity. The packet will be able
    /// to hold at least `size` bytes without reallocating.
    ///
    /// Note that the packet will have at least the given *capacity*, but will have a *length* of
    /// zero until bytes are added to it.
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt = PacketMut::with_capacity(5);
    /// assert_eq!(pkt.len(), 0);
    /// assert_eq!(pkt.capacity(), 5);
    /// ```
    pub fn with_capacity(size: usize) -> Self {
        Self::from_raw_parts(BytesMut::with_capacity(size), 0)
    }

    /// Returns the number of contiguous bytes the underlying buffer can hold without reallocating.
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt = PacketMut::with_capacity(3);
    /// assert_eq!(pkt.len(), 0);
    /// assert_eq!(pkt.capacity(), 3);
    /// ```
    pub fn capacity(&self) -> usize {
        self.contents.capacity().saturating_sub(self.hr())
    }

    /// Appends the given bytes to the end of this [`PacketMut`]. The underlying buffer is
    /// resized if it does not have enough capacity.
    ///
    /// # Examples
    /// Extending within the underlying buffer's capacity increases the length, but not the
    /// capacity:
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt = PacketMut::with_capacity(3);
    /// pkt.extend_from_slice(&[1, 2, 3]);
    /// assert_eq!(pkt.len(), 3);
    /// assert_eq!(pkt.capacity(), 3);
    /// ```
    ///
    /// Extending *beyond* the backing buffer's capacity triggers a reallocation, changing both the
    /// length and the capacity:
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt = PacketMut::with_capacity(3);
    /// pkt.extend_from_slice(&[1, 2, 3, 4]);
    /// assert_eq!(pkt.len(), 4);
    /// assert_eq!(pkt.capacity(), 8);
    /// ```
    pub fn extend_from_slice(&mut self, slice: &[u8]) {
        self.contents.extend_from_slice(slice);
    }

    /// Add the given number of zero bytes to the front of this `[PacketMut]`. Uses reserved
    /// headroom in O(1) when available, otherwise shifts and grows the underlying buffer.
    pub fn grow_front(&mut self, len: usize) {
        let hr = self.hr();
        if len <= hr {
            let new_hr = hr - len;
            self.headroom = Self::to_hr(new_hr);
            self.contents[new_hr..new_hr + len].fill(0);
            return;
        }
        let shift = len - hr;
        let active_len = self.len();
        self.contents.resize(self.contents.len() + shift, 0);
        self.contents.copy_within(hr..hr + active_len, len);
        self.headroom = 0;
        self.contents[..len].fill(0);
    }

    /// Prepends the given bytes to this [`PacketMut`]. The underlying buffer is resized if it
    /// does not have enough capacity.
    #[inline]
    pub fn extend_front_from_slice(&mut self, slice: &[u8]) {
        let len = slice.len();
        let hr = self.hr();
        if len <= hr {
            let new_hr = hr - len;
            self.headroom = Self::to_hr(new_hr);
            self.contents[new_hr..new_hr + len].copy_from_slice(slice);
            return;
        }
        let shift = len - hr;
        let active_len = self.len();
        self.contents.resize(self.contents.len() + shift, 0);
        self.contents.copy_within(hr..hr + active_len, len);
        self.headroom = 0;
        self.contents[..len].copy_from_slice(slice);
    }

    /// Returns a reference to an element or subslice depending on the type of index.
    ///
    /// If given a position, returns a reference to the element at that position or None if out of bounds.
    /// If given a range, returns the subslice corresponding to that range, or None if out of bounds.
    pub fn get<I>(&self, index: I) -> Option<&<I as SliceIndex<[u8]>>::Output>
    where
        I: SliceIndex<[u8]>,
    {
        self.as_ref().get(index)
    }

    /// Returns a mutable reference to an element or subslice depending on the type of index.
    ///
    /// If given a position, returns a reference to the element at that position or None if out of bounds.
    /// If given a range, returns the subslice corresponding to that range, or None if out of bounds.
    pub fn get_mut<I>(&mut self, index: I) -> Option<&mut <I as SliceIndex<[u8]>>::Output>
    where
        I: SliceIndex<[u8]>,
    {
        self.as_mut().get_mut(index)
    }

    /// Converts `self` into an immutable [`Packet`]. This is a zero-cost type conversion simply to
    /// indicate the returned packet won't be mutated anymore, allowing the packet to be cheaply
    /// cloned and moved between execution contexts (threads/async tasks).
    ///
    /// # Examples
    ///  ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt_mut = PacketMut::with_capacity(4);
    /// pkt_mut.extend_from_slice(b"hello world");
    /// let pkt1 = pkt_mut.freeze();
    /// let pkt2 = pkt1.clone();
    /// assert_eq!(pkt1, pkt2);
    /// let th = std::thread::spawn(move || {
    ///     assert_eq!(&pkt1[..], b"hello world");
    /// });
    /// assert_eq!(&pkt2[..], b"hello world");
    /// th.join().unwrap();
    /// ```
    pub fn freeze(mut self) -> Packet {
        let hr = self.hr();
        if hr > 0 {
            self.contents.advance(hr);
        }
        Packet {
            contents: self.contents.freeze(),
        }
    }

    /// Returns `true` if this [`PacketMut`] has a length of 0.
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::PacketMut;
    /// let pkt = PacketMut::from(&[]);
    /// assert!(pkt.is_empty());
    /// ```
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns an iterator over the bytes in this [`PacketMut`]. The iterator yields all bytes in
    /// order from start to end.
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::PacketMut;
    /// let pkt = PacketMut::from(&[0xAA, 0xBB, 0xCC]);
    /// let mut iter = pkt.iter();
    /// assert_eq!(iter.next(), Some(&0xAA));
    /// assert_eq!(iter.next(), Some(&0xBB));
    /// assert_eq!(iter.next(), Some(&0xCC));
    /// assert_eq!(iter.next(), None);
    /// ```
    pub fn iter(&'_ self) -> Iter<'_, u8> {
        self.as_ref().iter()
    }

    /// Returns an iterator over the bytes in this [`PacketMut`] that allows modifying each value.
    /// The iterator yields all bytes in order from start to end.
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt = PacketMut::from(&[0xAA, 0xBB, 0xCC]);
    /// for byte in pkt.iter_mut() {
    ///     *byte += 1;
    /// }
    /// assert_eq!(pkt.as_ref(), &[0xAB, 0xBC, 0xCD]);
    /// ```
    pub fn iter_mut(&'_ mut self) -> IterMut<'_, u8> {
        self.as_mut().iter_mut()
    }

    /// Returns the number of bytes contained in this [`PacketMut`].
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::PacketMut;
    /// let pkt = PacketMut::from(&[1, 2, 3]);
    /// assert_eq!(pkt.len(), 3);
    /// ```
    pub fn len(&self) -> usize {
        self.contents.len() - self.hr()
    }

    /// Removes the last `count` bytes from the end of this [`PacketMut`], leaving
    /// `self.len() - count` bytes in the packet. Existing capacity is preserved and the backing
    /// buffer is not changed.
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt = PacketMut::from(&[1, 2, 3, 4, 5]);
    /// pkt.truncate(3);
    /// assert_eq!(pkt, PacketMut::from(&[1, 2, 3]));
    /// ```
    pub fn truncate(&mut self, count: usize) {
        if count < self.len() {
            self.contents.truncate(self.hr() + count);
        }
    }

    /// Removes the first `count` bytes from the front of this [`PacketMut`], leaving
    /// `self.len() - count` bytes in the packet. Existing capacity is preserved as leading headroom.
    ///
    /// # Panics
    ///
    /// Panics if `count > self.len()`.
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt = PacketMut::from(&[1, 2, 3, 4, 5]);
    /// pkt.truncate_front(2);
    /// assert_eq!(pkt, PacketMut::from(&[3, 4, 5]));
    /// ```
    pub fn truncate_front(&mut self, count: usize) {
        assert!(
            count <= self.len(),
            "truncate_front count {count} out of bounds for len {}",
            self.len()
        );
        self.headroom = Self::to_hr(self.hr() + count);
    }

    /// Splits the [`PacketMut`] into two at the given index.
    ///
    /// After the call, `self` will contain the bytes `[0, at)`, and the returned [`PacketMut`]
    /// will contain the bytes `[at, len)`.
    ///
    /// # Panics
    ///
    /// Panics if `at > len`.
    ///
    /// # Examples
    ///
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt1 = PacketMut::from(&[1, 2, 3, 4, 5]);
    /// let pkt2 = pkt1.split_off(2);
    /// assert_eq!(pkt1, PacketMut::from(&[1, 2]));
    /// assert_eq!(pkt2, PacketMut::from(&[3, 4, 5]));
    /// ```
    pub fn split_off(&mut self, at: usize) -> PacketMut {
        assert!(
            at <= self.len(),
            "split_off index {at} out of bounds for len {}",
            self.len()
        );
        Self::from_raw_parts(self.contents.split_off(self.hr() + at), 0)
    }

    /// Splits the [`PacketMut`] into two at the given index.
    ///
    /// After the call, `self` will contain the bytes `[at, len)`, and the returned [`PacketMut`]
    /// will contain the bytes `[0, at)`.
    ///
    /// # Panics
    ///
    /// Panics if `at > len`.
    ///
    /// # Examples
    ///
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt1 = PacketMut::from(&[1, 2, 3, 4, 5]);
    /// let pkt2 = pkt1.split_to(2);
    /// assert_eq!(pkt1, PacketMut::from(&[3, 4, 5]));
    /// assert_eq!(pkt2, PacketMut::from(&[1, 2]));
    /// ```
    pub fn split_to(&mut self, at: usize) -> PacketMut {
        assert!(
            at <= self.len(),
            "split_to index {at} out of bounds for len {}",
            self.len()
        );
        let hr = self.hr();
        if hr > 0 {
            self.contents.advance(hr);
            self.headroom = 0;
        }
        Self::from_raw_parts(self.contents.split_to(at), 0)
    }

    fn get_ip_family(&self) -> Option<u8> {
        match self.get(0)? >> 4 {
            4 => Some(4),
            6 => Some(6),
            _ => None,
        }
    }

    /// Returns the bytes at idx..idx+4 interpreted as a network-endian IPv4 address.
    fn ipv4_at(&self, idx: usize) -> Option<IpAddr> {
        let octets: &[u8; 4] = self.get(idx..)?.first_chunk::<4>()?;
        Some(IpAddr::from(*octets))
    }

    /// Returns the bytes at idx..idx+16 interpreted as a network-endian IPv6 address.
    fn ipv6_at(&self, idx: usize) -> Option<IpAddr> {
        let octets: &[u8; 16] = self.get(idx..)?.first_chunk::<16>()?;
        Some(IpAddr::from(*octets))
    }

    /// Returns the source IP address of the packet.
    ///
    /// Returns None if the packet structure doesn't match an IPv4 or IPv6 datagram.
    pub fn get_src_addr(&self) -> Option<IpAddr> {
        match self.get_ip_family() {
            Some(4) => self.ipv4_at(12),
            Some(6) => self.ipv6_at(8),
            _ => None,
        }
    }

    /// Returns the destination IP address of the packet.
    ///
    /// Returns None if the packet structure doesn't match an IPv4 or IPv6 datagram.
    pub fn get_dst_addr(&self) -> Option<IpAddr> {
        match self.get_ip_family() {
            Some(4) => self.ipv4_at(16),
            Some(6) => self.ipv6_at(24),
            _ => None,
        }
    }
}

impl fmt::Debug for PacketMut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:X}")
    }
}

impl PartialEq for PacketMut {
    fn eq(&self, other: &Self) -> bool {
        self.as_ref() == other.as_ref()
    }
}

impl Eq for PacketMut {}

impl PartialOrd for PacketMut {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PacketMut {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_ref().cmp(other.as_ref())
    }
}

impl AsMut<[u8]> for PacketMut {
    fn as_mut(&mut self) -> &mut [u8] {
        let hr = self.hr();
        &mut self.contents[hr..]
    }
}

impl AsRef<[u8]> for PacketMut {
    fn as_ref(&self) -> &[u8] {
        &self.contents[self.hr()..]
    }
}

impl Buf for PacketMut {
    fn remaining(&self) -> usize {
        self.len()
    }

    fn chunk(&self) -> &[u8] {
        self.as_ref()
    }

    fn advance(&mut self, cnt: usize) {
        self.truncate_front(cnt);
    }
}

// SAFETY: `bytes::BufMut` is an `unsafe trait`, so `unsafe impl` is required by the language
// regardless of body. Every method forwards verbatim to `self.contents: BytesMut`, whose own
// `unsafe impl BufMut` upholds all trait invariants; we add no behavior, so those guarantees
// carry through unchanged.
unsafe impl BufMut for PacketMut {
    fn remaining_mut(&self) -> usize {
        self.contents.remaining_mut()
    }

    unsafe fn advance_mut(&mut self, cnt: usize) {
        // SAFETY: the caller guarantees `cnt` bytes returned by `chunk_mut` were initialized; we forward
        // that identical precondition to `BytesMut::advance_mut`, which requires exactly the same thing.
        unsafe {
            self.contents.advance_mut(cnt);
        }
    }

    fn chunk_mut(&mut self) -> &mut UninitSlice {
        self.contents.chunk_mut()
    }
}

impl crypto_box::aead::Buffer for PacketMut {
    fn extend_from_slice(&mut self, other: &[u8]) -> crypto_box::aead::Result<()> {
        self.contents.extend_from_slice(other);
        Ok(())
    }

    fn truncate(&mut self, len: usize) {
        self.truncate(len);
    }
}

impl From<&[u8]> for PacketMut {
    fn from(value: &[u8]) -> Self {
        Self::from_raw_parts(BytesMut::from(value), 0)
    }
}

impl<const N: usize> From<&[u8; N]> for PacketMut {
    fn from(value: &[u8; N]) -> Self {
        Self::from_raw_parts(BytesMut::from(value.as_ref()), 0)
    }
}

impl From<Vec<u8>> for PacketMut {
    fn from(value: Vec<u8>) -> Self {
        Self::from_raw_parts(BytesMut::from(value.as_slice()), 0)
    }
}

impl From<BytesMut> for PacketMut {
    fn from(value: BytesMut) -> Self {
        Self::from_raw_parts(value, 0)
    }
}

impl<T> Index<T> for PacketMut
where
    // Indexing applies strictly to the active slice beyond leading headroom.
    [u8]: Index<T>,
{
    type Output = <[u8] as Index<T>>::Output;

    #[inline]
    fn index(&self, index: T) -> &Self::Output {
        self.as_ref().index(index)
    }
}

impl<T> IndexMut<T> for PacketMut
where
    [u8]: IndexMut<T>,
{
    #[inline]
    fn index_mut(&mut self, index: T) -> &mut Self::Output {
        self.as_mut().index_mut(index)
    }
}

impl LowerHex for PacketMut {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex_fmt(self.iter(), Case::Lower, f)
    }
}

impl UpperHex for PacketMut {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex_fmt(self.iter(), Case::Upper, f)
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use core::fmt::Write;

    use super::*;

    /// Simple byte sequence for testing hexdumps, etc.
    const BYTE_SEQUENCE_1: &[u8] = &[
        0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
        0x0F, 0x10, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
    ];

    /// Resembles a 5-byte DERP KeepAlive frame; the 4-byte length field doesn't include the type/
    /// length fields themselves, so is zero.
    const BYTE_SEQUENCE_2: &[u8] = &[0x06, 0x00, 0x00, 0x00, 0x00];

    #[test]
    fn test_packet_mut_hexdump() {
        let pkt = PacketMut::from(BYTE_SEQUENCE_1);

        let mut buf = String::new();
        write!(
            buf,
            "{}",
            pkt.iter()
                .hexdump(Case::Lower)
                .flatten()
                .collect::<String>()
        )
        .unwrap();
        assert_eq!(
            buf,
            "00 01 02 03 04 05 06 07   08 09 0a 0b 0c 0d 0e 0f   ................\n10 aa bb cc dd ee ff                                .......\n"
        );

        buf.clear();
        write!(
            buf,
            "{}",
            pkt.iter()
                .hexdump(Case::Upper)
                .flatten()
                .collect::<String>()
        )
        .unwrap();
        assert_eq!(
            buf,
            "00 01 02 03 04 05 06 07   08 09 0A 0B 0C 0D 0E 0F   ................\n10 AA BB CC DD EE FF                                .......\n"
        );
    }

    #[test]
    fn test_packet_mut_iter() {
        let pkt = PacketMut::from(BYTE_SEQUENCE_1);
        for (idx, byte) in pkt.iter().enumerate() {
            assert_eq!(
                *byte, BYTE_SEQUENCE_1[idx],
                "packet and original bytes should have identical values in same order"
            );
        }
    }

    #[test]
    fn test_packet_mut_iter_mut() {
        let mut pkt1 = PacketMut::from(BYTE_SEQUENCE_1);
        let pkt2 = PacketMut::from(BYTE_SEQUENCE_1);
        for byte in pkt1.iter_mut() {
            *byte = byte.wrapping_sub(0xFF);
        }

        for (idx, byte) in pkt1.iter().enumerate() {
            assert_eq!(
                *byte,
                BYTE_SEQUENCE_1[idx].wrapping_sub(0xFF),
                "pkt1 and original bytes should have values offset by 0xFF"
            );
            assert_eq!(
                pkt2[idx], BYTE_SEQUENCE_1[idx],
                "pkt2 and original bytes should have identical values in same order"
            );
            assert_eq!(
                pkt1[idx],
                pkt2[idx].wrapping_sub(0xFF),
                "pkt1 and pkt2 should have values offset by 0xFF"
            );
        }
    }

    #[test]
    fn test_packet_mut_prepend() {
        let mut pkt = PacketMut::from(BYTE_SEQUENCE_1);
        pkt.grow_front(5);
        assert_eq!(pkt.len(), BYTE_SEQUENCE_1.len() + 5);
        assert_eq!(pkt[..5], [0; 5]);
        assert_eq!(&pkt[5..], BYTE_SEQUENCE_1);

        let mut pkt = PacketMut::from(BYTE_SEQUENCE_1);
        pkt.extend_front_from_slice(BYTE_SEQUENCE_2);
        assert_eq!(pkt.len(), BYTE_SEQUENCE_1.len() + BYTE_SEQUENCE_2.len());
        assert_eq!(&pkt[..BYTE_SEQUENCE_2.len()], BYTE_SEQUENCE_2);
        assert_eq!(&pkt[BYTE_SEQUENCE_2.len()..], BYTE_SEQUENCE_1);
    }

    #[test]
    fn test_packet_mut_headroom_zero_copy_and_equality() {
        let mut pkt = PacketMut::with_space(32, 6, 32);
        assert_eq!(pkt.len(), 6);
        assert!(pkt.capacity() >= 6 + 32);
        pkt.as_mut().copy_from_slice(b"foobar");
        let ptr_before = pkt.as_ref().as_ptr() as usize;
        let cap_before = pkt.contents.capacity();

        // Pad + append AEAD tag within tailroom, then prepend 16B header within headroom.
        pkt.extend_from_slice(&[0u8; 10]);
        pkt.extend_from_slice(&[0xAA; 16]);
        pkt.grow_front(16);
        pkt[..16].copy_from_slice(&[0x55; 16]);

        assert_eq!(pkt.contents.capacity(), cap_before);
        assert_eq!(&pkt[16..22], b"foobar");
        assert_eq!(&pkt[22..32], &[0u8; 10]);
        assert_eq!(&pkt[32..48], &[0xAA; 16]);
        assert_eq!(pkt.as_ref().as_ptr() as usize, ptr_before - 16);

        // Equality compares active payload regardless of headroom offset.
        let flat = PacketMut::from(pkt.as_ref());
        assert_eq!(pkt, flat);

        // Decapsulation via truncate_front reclaims headroom, and exceeding headroom shifts cleanly.
        pkt.truncate_front(16);
        assert_eq!(&pkt[..6], b"foobar");
        pkt.truncate(6);
        assert_eq!(pkt, PacketMut::from(&b"foobar"[..]));

        pkt.grow_front(40);
        assert_eq!(pkt.len(), 46);
        assert_eq!(&pkt[40..], b"foobar");

        let mut split_base = PacketMut::with_space(8, 5, 8);
        split_base.as_mut().copy_from_slice(b"abcde");
        let right = split_base.split_off(2);
        assert_eq!(split_base.as_ref(), b"ab");
        assert_eq!(right.as_ref(), b"cde");
        let left = split_base.split_to(1);
        assert_eq!(left.as_ref(), b"a");
        assert_eq!(split_base.as_ref(), b"b");
        assert_eq!(split_base.freeze().as_ref(), b"b");
    }

    #[test]
    fn packet_mut_fits_64b_cache_line_handles_large_headroom_and_preserves_v6_scope_id() {
        use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            core::mem::size_of::<PacketMut>(),
            64,
            "PacketMut must fit in one 64-byte cache line on 64-bit targets"
        );

        // Headroom > u16::MAX (`66_000 > 65_535`) must never overflow or panic.
        let mut big = PacketMut::new(70_000);
        big[66_000] = 0x5A;
        bytes::Buf::advance(&mut big, 66_000);
        assert_eq!(big.headroom(), 66_000);
        assert_eq!(big.len(), 4_000);
        assert_eq!(big[0], 0x5A);

        // IPv4 with local_ip + relay flag.
        let v4_src = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(100, 64, 0, 1), 41641));
        let v4_lip = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)));
        big.set_udp_rx_src(Some((v4_src, v4_lip, true)));
        assert_eq!(big.udp_rx_src(), Some((v4_src, v4_lip, true)));
        assert_eq!(big.direct_udp_src(), None);

        // IPv6 link-local with flowinfo == 0 and non-zero `scope_id` (`local_ip = None`, inline).
        let v6_zero_flow = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            41641,
            0,
            7,
        ));
        big.set_udp_rx_src(Some((v6_zero_flow, None, false)));
        assert!(!big.is_udp_rx_boxed_for_test());
        assert_eq!(big.udp_rx_src(), Some((v6_zero_flow, None, false)));

        // IPv6 link-local with non-zero RFC 8200 / RFC 6437 `flowinfo` and `scope_id`
        // (`local_ip = None`, MUST remain inline without `Boxed` heap allocation).
        let v6_ll = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            41641,
            0x000F_2345,
            7,
        ));
        big.set_udp_rx_src(Some((v6_ll, None, false)));
        assert!(
            !big.is_udp_rx_boxed_for_test(),
            "IPv6 UDP RX with 20..28-bit flowinfo and local_ip=None must stay inline (0 heap allocs)"
        );
        let (got_src, got_lip, got_relay) = big.udp_rx_src().expect("v6 link-local rx_src");
        assert_eq!(got_src, v6_ll);
        assert_eq!(got_lip, None);
        assert!(!got_relay);
        if let SocketAddr::V6(s6) = got_src {
            assert_eq!(s6.scope_id(), 7);
            assert_eq!(s6.flowinfo(), 0x000F_2345);
        } else {
            panic!("expected SocketAddr::V6");
        }
        assert_eq!(big.direct_udp_src(), Some((v6_ll, None)));

        // Synthetic >28-bit `flowinfo` and `Some(local_ip)` fall back cleanly to `Boxed`.
        let v6_high_flow = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 9),
            41641,
            0xF123_4567,
            7,
        ));
        big.set_udp_rx_src(Some((v6_high_flow, None, true)));
        assert!(big.is_udp_rx_boxed_for_test());
        assert_eq!(big.udp_rx_src(), Some((v6_high_flow, None, true)));

        // IPv6 with `Some(local_ip)` (boxed fallback) + Clone fidelity.
        let v6_lip = Some(IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 2)));
        big.set_udp_rx_src(Some((v6_ll, v6_lip, true)));
        let cloned = big.clone();
        assert_eq!(cloned.udp_rx_src(), Some((v6_ll, v6_lip, true)));
        big.set_udp_rx_src(None);
        assert_eq!(big.udp_rx_src(), None);
    }
}
