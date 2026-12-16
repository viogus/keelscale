//! FreeBSD default routes from the routing-socket dump
//! `sysctl(CTL_NET, PF_ROUTE, 0, AF_UNSPEC, NET_RT_DUMP, 0)`.
//!
//! Pure bounds-checked wire parser compiled on every target so unit tests execute on Linux, macOS,
//! and FreeBSD CI alike; only the two `libc::sysctl` calls are gated on `target_os = "freebsd"`.

use std::net::Ipv4Addr;

use super::{DefaultRoute, DefaultRoutes, LookupError};

/// Largest routing table dump accepted (`4 MiB`).
pub const MAX_DUMP: usize = 4 << 20;

/// `RTM_VERSION` on FreeBSD (`<net/route.h>`).
const RTM_VERSION: u8 = 5;
/// `RTM_GET` message type emitted by `NET_RT_DUMP` on FreeBSD.
const RTM_GET: u8 = 0x04;

/// `sizeof(struct rt_msghdr)` on 64-bit FreeBSD (`32 + 15 * 8 = 152` bytes).
pub const HDR_LEN_64: usize = 152;
/// `sizeof(struct rt_msghdr)` on 32-bit FreeBSD (`32 + 15 * 4 = 92` bytes).
pub const HDR_LEN_32: usize = 92;

const OFF_VERSION: usize = 2;
const OFF_TYPE: usize = 3;
const OFF_INDEX: usize = 4;
const OFF_FLAGS: usize = 8;
const OFF_ADDRS: usize = 12;

const RTF_UP: u32 = 0x1;
const RTF_GATEWAY: u32 = 0x2;

const RTAX_DST: usize = 0;
const RTAX_GATEWAY: usize = 1;
const RTAX_NETMASK: usize = 2;
const RTAX_IFA: usize = 5;
const RTAX_MAX: usize = 8;

const AF_INET: u8 = 2;
const AF_LINK: u8 = 18;
/// FreeBSD `AF_INET6` (`28`, distinct from Darwin's `30`).
const AF_INET6: u8 = 28;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sa {
    V4(Ipv4Addr),
    V6([u8; 16]),
    Link,
    Mask { zero: bool },
    Other,
}

fn parse_err(offset: usize, what: &'static str) -> LookupError {
    LookupError::Parse { offset, what }
}

fn ne_u16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at + 2).map(|s| u16::from_ne_bytes([s[0], s[1]]))
}

fn ne_u32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4)
        .map(|s| u32::from_ne_bytes([s[0], s[1], s[2], s[3]]))
}

/// FreeBSD `<net/route.h>` `SA_SIZE(sa)`: rounds up to `align` (`sizeof(long)` = 8 on LP64, 4 on ILP32).
const fn roundup(sa_len: usize, align: usize) -> usize {
    if sa_len == 0 {
        align
    } else {
        1 + ((sa_len - 1) | (align - 1))
    }
}

fn decode_sa(rtax: usize, sa: &[u8]) -> Sa {
    let family = sa.get(1).copied().unwrap_or(0);
    if rtax == RTAX_NETMASK {
        return Sa::Mask {
            zero: sa.iter().skip(2).all(|&b| b == 0),
        };
    }
    match family {
        AF_INET => match sa.get(4..8) {
            Some(a) => Sa::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3])),
            None => Sa::Other,
        },
        AF_INET6 => match sa.get(8..24) {
            Some(a) => {
                let mut v = [0u8; 16];
                v.copy_from_slice(a);
                Sa::V6(v)
            }
            None => Sa::Other,
        },
        AF_LINK => Sa::Link,
        _ => Sa::Other,
    }
}

/// Parse a FreeBSD `NET_RT_DUMP` buffer with explicit pointer-width parameters (`hdr_len`, `align`).
pub fn parse_rt_dump_with(
    b: &[u8],
    hdr_len: usize,
    align: usize,
) -> Result<DefaultRoutes, LookupError> {
    debug_assert!(align.is_power_of_two() && align >= 4);
    let mut out = DefaultRoutes::default();
    let mut off = 0;
    while off < b.len() {
        let msg = &b[off..];
        let msglen = usize::from(ne_u16(msg, 0).ok_or(parse_err(off, "truncated header"))?);
        if msglen < 4 || msglen > msg.len() {
            return Err(parse_err(off, "bad message length"));
        }
        let msg = &msg[..msglen];
        if msg[OFF_VERSION] != RTM_VERSION {
            return Err(parse_err(off, "unexpected rtm_version"));
        }
        if msg[OFF_TYPE] == RTM_GET {
            if msglen < hdr_len {
                return Err(parse_err(off, "message shorter than rt_msghdr"));
            }
            parse_route(msg, off, hdr_len, align, &mut out)?;
        }
        off += msglen;
    }
    Ok(out)
}

/// Parse a FreeBSD `NET_RT_DUMP` buffer using the target's native `sizeof(long)` ABI.
pub fn parse_rt_dump(b: &[u8]) -> Result<DefaultRoutes, LookupError> {
    let word = core::mem::size_of::<usize>();
    parse_rt_dump_with(b, 32 + 15 * word, word)
}

fn parse_route(
    msg: &[u8],
    base: usize,
    hdr_len: usize,
    align: usize,
    out: &mut DefaultRoutes,
) -> Result<(), LookupError> {
    let index = ne_u16(msg, OFF_INDEX).unwrap_or(0);
    let flags = ne_u32(msg, OFF_FLAGS).unwrap_or(0);
    let present = ne_u32(msg, OFF_ADDRS).unwrap_or(0);

    let mut addrs: [Option<Sa>; RTAX_MAX] = [None; RTAX_MAX];
    let mut at = hdr_len;
    for (rtax, slot) in addrs.iter_mut().enumerate() {
        if present & (1 << rtax) == 0 {
            continue;
        }
        let Some(&sa_len) = msg.get(at) else {
            return Err(parse_err(base + at, "sockaddr past message end"));
        };
        let sa_len = usize::from(sa_len);
        if sa_len > msg.len() - at {
            return Err(parse_err(base + at, "sockaddr overruns message"));
        }
        *slot = Some(decode_sa(rtax, &msg[at..at + sa_len]));
        at += roundup(sa_len, align).min(msg.len() - at);
    }

    let usable = flags & RTF_UP != 0 && flags & RTF_GATEWAY != 0;
    if !usable || addrs[RTAX_NETMASK] != Some(Sa::Mask { zero: true }) {
        return Ok(());
    }
    match (addrs[RTAX_DST], addrs[RTAX_GATEWAY]) {
        (Some(Sa::V4(dst)), Some(Sa::V4(gw))) if dst.is_unspecified() && !gw.is_unspecified() => {
            let ifa = match addrs[RTAX_IFA] {
                Some(Sa::V4(a)) if !a.is_unspecified() => Some(a),
                _ => None,
            };
            out.v4.push(DefaultRoute {
                gw,
                if_index: Some(u32::from(index)),
                if_name: None,
                metric: 0,
                ifa,
            });
        }
        (Some(Sa::V6(dst)), Some(Sa::V6(_))) if dst == [0; 16] => out.has_v6_default = true,
        _ => {}
    }
    Ok(())
}

/// Fetch the raw FreeBSD `NET_RT_DUMP` routing table buffer via `sysctl`.
#[cfg(target_os = "freebsd")]
pub fn fetch_rt_dump() -> Result<Vec<u8>, LookupError> {
    use std::{io, ptr};

    let os_err = |e: io::Error| match e.raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => LookupError::Permission(e),
        _ => LookupError::Os(e),
    };
    let underlay_fib = std::env::var("KEEL_UNDERLAY_FIB")
        .ok()
        .and_then(|v| v.trim().parse::<libc::c_int>().ok())
        .filter(|&f| f > 0);
    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        libc::AF_UNSPEC,
        libc::NET_RT_DUMP,
        0,
        underlay_fib.unwrap_or(0),
    ];
    let mut miblen: libc::c_uint = if underlay_fib.is_some() { 7 } else { 6 };
    for _ in 0..3 {
        let mut need: libc::size_t = 0;
        // SAFETY: size query on `CTL_NET.PF_ROUTE.NET_RT_DUMP` with null output buffer.
        let mut r = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                miblen,
                ptr::null_mut(),
                &mut need,
                ptr::null_mut(),
                0,
            )
        };
        if r != 0 && miblen == 7 {
            miblen = 6;
            // SAFETY: fallback to 6-element default-FIB `NET_RT_DUMP` if kernel rejects 7th FIB element.
            r = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    miblen,
                    ptr::null_mut(),
                    &mut need,
                    ptr::null_mut(),
                    0,
                )
            };
        }
        if r != 0 {
            return Err(os_err(io::Error::last_os_error()));
        }
        if need > MAX_DUMP {
            return Err(LookupError::TooLarge);
        }
        let cap = (need + need / 4).clamp(512, MAX_DUMP);
        let mut buf = vec![0u8; cap];
        let mut got: libc::size_t = cap;
        // SAFETY: `buf` is valid for writes of `got` bytes; `got` is updated with actual length.
        let r = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                miblen,
                buf.as_mut_ptr().cast(),
                &mut got,
                ptr::null_mut(),
                0,
            )
        };
        if r != 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOMEM) {
                continue;
            }
            return Err(os_err(e));
        }
        buf.truncate(got.min(cap));
        return Ok(buf);
    }
    Err(LookupError::TooLarge)
}

#[cfg(target_os = "freebsd")]
pub(super) fn default_routes() -> Result<DefaultRoutes, LookupError> {
    parse_rt_dump(&fetch_rt_dump()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sin_64(ip: [u8; 4]) -> Vec<u8> {
        let mut s = vec![16, AF_INET, 0, 0];
        s.extend_from_slice(&ip);
        s.extend_from_slice(&[0; 8]);
        s
    }

    fn sin6_64(ip: [u8; 16]) -> Vec<u8> {
        // 28-byte `sockaddr_in6` padded up to 32 bytes by FreeBSD LP64 `SA_SIZE` (`sizeof(long) == 8`).
        let mut s = vec![28, AF_INET6, 0, 0, 0, 0, 0, 0];
        s.extend_from_slice(&ip);
        s.extend_from_slice(&[0; 4]);
        s.extend_from_slice(&[0; 4]);
        s
    }

    fn zero_mask_64() -> Vec<u8> {
        // Compact 0-length netmask occupies `sizeof(long) == 8` bytes in FreeBSD LP64 `NET_RT_DUMP`.
        vec![0; 8]
    }

    fn build_rtm_get_64(index: u16, flags: u32, addrs_mask: u32, payload: &[u8]) -> Vec<u8> {
        let total = HDR_LEN_64 + payload.len();
        let mut msg = vec![0u8; total];
        msg[0..2].copy_from_slice(&(total as u16).to_ne_bytes());
        msg[OFF_VERSION] = RTM_VERSION;
        msg[OFF_TYPE] = RTM_GET;
        msg[OFF_INDEX..OFF_INDEX + 2].copy_from_slice(&index.to_ne_bytes());
        msg[OFF_FLAGS..OFF_FLAGS + 4].copy_from_slice(&flags.to_ne_bytes());
        msg[OFF_ADDRS..OFF_ADDRS + 4].copy_from_slice(&addrs_mask.to_ne_bytes());
        msg[HDR_LEN_64..].copy_from_slice(payload);
        msg
    }

    #[test]
    fn parses_freebsd_lp64_v4_and_v6_default_routes() {
        let mut v4_payload = Vec::new();
        v4_payload.extend_from_slice(&sin_64([0, 0, 0, 0]));
        v4_payload.extend_from_slice(&sin_64([192, 168, 1, 1]));
        v4_payload.extend_from_slice(&zero_mask_64());
        v4_payload.extend_from_slice(&sin_64([192, 168, 1, 42]));
        let mask_v4 = (1 << RTAX_DST) | (1 << RTAX_GATEWAY) | (1 << RTAX_NETMASK) | (1 << RTAX_IFA);
        let mut dump = build_rtm_get_64(3, RTF_UP | RTF_GATEWAY, mask_v4, &v4_payload);

        let mut v6_payload = Vec::new();
        v6_payload.extend_from_slice(&sin6_64([0; 16]));
        v6_payload.extend_from_slice(&sin6_64([
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]));
        v6_payload.extend_from_slice(&zero_mask_64());
        let mask_v6 = (1 << RTAX_DST) | (1 << RTAX_GATEWAY) | (1 << RTAX_NETMASK);
        dump.extend_from_slice(&build_rtm_get_64(
            3,
            RTF_UP | RTF_GATEWAY,
            mask_v6,
            &v6_payload,
        ));

        let parsed = parse_rt_dump_with(&dump, HDR_LEN_64, 8).unwrap();
        assert!(parsed.has_v6_default);
        assert_eq!(
            parsed.v4,
            vec![DefaultRoute {
                gw: Ipv4Addr::new(192, 168, 1, 1),
                if_index: Some(3),
                if_name: None,
                metric: 0,
                ifa: Some(Ipv4Addr::new(192, 168, 1, 42)),
            }]
        );
    }

    #[test]
    fn rejects_truncated_or_wrong_version_messages() {
        assert!(matches!(
            parse_rt_dump_with(&[2, 0], HDR_LEN_64, 8),
            Err(LookupError::Parse { .. })
        ));
        let mut bad_ver = build_rtm_get_64(1, RTF_UP | RTF_GATEWAY, 0, &[]);
        bad_ver[OFF_VERSION] = 99;
        assert!(matches!(
            parse_rt_dump_with(&bad_ver, HDR_LEN_64, 8),
            Err(LookupError::Parse { .. })
        ));
    }
}
