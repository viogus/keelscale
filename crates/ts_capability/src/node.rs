use alloc::{collections::BTreeMap, vec::Vec};

/// A map of node capabilities to their optional values. It is valid for a capability to have
/// `None` as a value; such capabilities can be tested for by using the
/// [`Map::contains_key`] method.
///
/// See [`NodeCap`] for more information on keys.
pub type Map<'a> = BTreeMap<NodeCap<'a>, Values<'a>>;

/// Represents a capability granted to a node.
///
/// All capabilities must be a URL like `https://tailscale.com/cap/file-sharing`, or a
/// well-known capability name like `funnel`. The latter is only allowed for
/// Tailscale-defined capabilities.
///
/// Unlike `PeerCapability` (`crate::peer`), [`NodeCap`] is not in context of a peer
/// and is granted to the node itself. These are also referred to as "Node Attributes" in
/// the ACL policy file.
pub type NodeCap<'a> = &'a str;

/// Node capability advertised by `keelscaled` `v0.9.13+` peers supporting negotiated lightweight
/// UDP header masking (WireGuard Type 1–4 leading 16 bytes + bounded handshake padding,
/// Geneve 8-byte outer header, and Disco 6-byte `TS💬` magic prefix).
pub const CAP_UDP_HEADER_MASK: &str = "keelscale.io/cap/udp-header-mask";

/// Node capability advertised by `keelscaled` `v0.9.14+` peers supporting DH-keyed directional
/// UDP header masking (`HeaderMaskKeyPair` with per-direction TX/RX keys).
pub const CAP_UDP_HEADER_MASK_V2: &str = "keelscale.io/cap/udp-header-mask-v2";

/// Node capability advertised by `keelscaled` `v0.9.13+` peers supporting capability-negotiated
/// GF(256) micro-window UDP Forward Error Correction (`--udp-fec off|auto|on`).
pub const CAP_UDP_FEC: &str = "keelscale.io/cap/udp-fec";

// TODO(npry): NodeCapability -> enum covering special caps w/ catchall, associated consts
//              for well-known URL caps

/// The type of the entry in a [`Values`].
pub type Value<'a> = &'a serde_json::value::RawValue;

/// The types of values that can be associated with a single [`NodeCap`] in a
/// [`Map`].
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Values<'a>(
    #[serde(borrow, deserialize_with = "deserialize_nodecap")] pub Vec<Value<'a>>,
);

const MAX_NODECAP_VALUES: usize = 256;

fn deserialize_nodecap<'a, 'de, D>(
    deserializer: D,
) -> Result<Vec<&'a serde_json::value::RawValue>, D::Error>
where
    'de: 'a,
    D: serde::Deserializer<'de>,
{
    struct ValuesVisitor<'a>(core::marker::PhantomData<&'a ()>);

    impl<'de: 'a, 'a> serde::de::Visitor<'de> for ValuesVisitor<'a> {
        type Value = Vec<&'a serde_json::value::RawValue>;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("null or a bounded sequence of raw capability JSON values")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_some<D2>(self, d: D2) -> Result<Self::Value, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            d.deserialize_seq(self)
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let cap = seq.size_hint().unwrap_or(0).min(MAX_NODECAP_VALUES).min(64);
            let mut out = Vec::with_capacity(cap);
            while let Some(elem) = seq.next_element::<&'a serde_json::value::RawValue>()? {
                if out.len() >= MAX_NODECAP_VALUES {
                    return Err(serde::de::Error::custom(
                        "node capability values exceed maximum permitted length",
                    ));
                }
                out.push(elem);
            }
            Ok(out)
        }
    }

    deserializer.deserialize_option(ValuesVisitor(core::marker::PhantomData))
}
