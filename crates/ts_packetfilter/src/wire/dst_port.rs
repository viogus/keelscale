use core::ops::RangeInclusive;

use crate::wire::IpRange;

/// A range of ports allowed for one or more IPs.
///
/// The IP protocols the permission applies to are specified in
/// [`NetworkRule`][crate::wire::NetworkRule].
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DstPort {
    /// IPs on which access to `ports` is permitted.
    #[serde(rename = "IP")]
    pub ip: IpRange,

    /// Ports that may be accessed on the given `ip`s.
    #[serde(with = "port_range")]
    pub ports: RangeInclusive<u16>,
}

mod port_range {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::*;

    #[derive(serde::Serialize, serde::Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct PortRange {
        first: u16,
        last: u16,
    }

    #[inline]
    pub fn serialize<S>(t: &RangeInclusive<u16>, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        PortRange {
            first: *t.start(),
            last: *t.end(),
        }
        .serialize(s)
    }

    #[inline]
    pub fn deserialize<'de, D>(de: D) -> Result<RangeInclusive<u16>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let r = PortRange::deserialize(de)?;
        if r.first > r.last {
            return Err(serde::de::Error::custom(
                "invalid DstPort range: First > Last",
            ));
        }
        Ok(r.first..=r.last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_reversed_port_range() {
        let bad = r#"{"IP":"10.0.0.1/32","Ports":{"First":443,"Last":80}}"#;
        assert!(serde_json::from_str::<DstPort>(bad).is_err());
    }
}
