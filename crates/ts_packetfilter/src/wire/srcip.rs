use core::{
    fmt::{Display, Formatter},
    net::IpAddr,
};

use ipnet::IpNet;

use crate::wire::{IpRange, WireParseError};

/// A traffic source for a [`FilterRule`][crate::wire::FilterRule].
///
/// The type name is a misnomer: the source may not be an IP at all, it might be a
/// [`NodeCap`][ts_capability::node::NodeCap]. The name is maintained as it is for conceptual
/// parity with the Go codebase, in which these values are a single string field.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SrcIp<'a> {
    /// Satisfied if the incoming traffic is in the given range of IP addresses.
    IpRange(IpRange),
    /// Satisfied if the peer associated with the incoming traffic (discovered via
    /// `Node::capabilities` in the netmap) has the specified capability.
    NodeCap(ts_capability::node::NodeCap<'a>),
}

impl<'a> SrcIp<'a> {
    /// Construct a new `SrcIp` from the given capability string.
    #[inline]
    pub const fn from_cap(cap: &'a str) -> Self {
        Self::NodeCap(cap)
    }
}

impl Display for SrcIp<'_> {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::IpRange(r) => Display::fmt(r, f),
            SrcIp::NodeCap(cap) => write!(f, "cap:{cap}"),
        }
    }
}

impl From<IpRange> for SrcIp<'_> {
    #[inline]
    fn from(value: IpRange) -> Self {
        Self::IpRange(value)
    }
}

impl From<IpAddr> for SrcIp<'_> {
    #[inline]
    fn from(value: IpAddr) -> Self {
        IpRange::from(value).into()
    }
}

impl From<IpNet> for SrcIp<'_> {
    #[inline]
    fn from(value: IpNet) -> Self {
        IpRange::from(value).into()
    }
}

/// Maximum permitted length in bytes for a `cap:<name>` node-capability source selector.
pub const MAX_NODE_CAP_LEN: usize = 256;

impl<'a> TryFrom<&'a str> for SrcIp<'a> {
    type Error = WireParseError;

    #[inline]
    fn try_from(s: &'a str) -> Result<Self, Self::Error> {
        if let Ok(range) = IpRange::try_from(s) {
            return Ok(Self::IpRange(range));
        }
        if let Some(cap) = s.strip_prefix("cap:")
            && !cap.is_empty()
            && cap.len() <= MAX_NODE_CAP_LEN
        {
            return Ok(Self::NodeCap(cap));
        }
        Err(WireParseError)
    }
}

impl serde::Serialize for SrcIp<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use alloc::string::ToString;
        self.to_string().serialize(serializer)
    }
}

impl<'de, 'a> serde::Deserialize<'de> for SrcIp<'a>
where
    'de: 'a,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;

        <&'de str>::deserialize(deserializer)
            .and_then(|s| SrcIp::try_from(s).map_err(Error::custom))
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn valid_cap() {
        assert_eq!(SrcIp::NodeCap("abc"), SrcIp::try_from("cap:abc").unwrap());
    }

    #[should_panic]
    #[test]
    fn invalid_src_ip() {
        SrcIp::try_from("abcdef").unwrap();
    }

    #[test]
    fn wildcard_with_trailing_chars_is_rejected() {
        assert!(SrcIp::try_from("*apGrant").is_err());
        assert!(SrcIp::try_from("*:443").is_err());
    }

    #[test]
    fn cap_enforces_non_empty_and_max_len_without_nom() {
        let _: Option<crate::wire::ip_range::WireParseError> = None;
        assert!(SrcIp::try_from("cap:").is_err());
        let max_cap = alloc::format!("cap:{}", "a".repeat(MAX_NODE_CAP_LEN));
        assert_eq!(
            SrcIp::try_from(max_cap.as_str()).unwrap(),
            SrcIp::NodeCap(&max_cap[4..])
        );
        let over_cap = alloc::format!("cap:{}", "a".repeat(MAX_NODE_CAP_LEN + 1));
        assert!(SrcIp::try_from(over_cap.as_str()).is_err());
    }
}
