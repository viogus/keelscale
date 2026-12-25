use alloc::{borrow::Cow, collections::BTreeMap, vec::Vec};
use core::net::SocketAddr;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use ts_capability::CapabilityVersion;
use ts_keys::{DiscoPublicKey, NodePublicKey};

use crate::{
    DerpRegionId, DnsConfig, MarshaledSignature,
    client_version::ClientVersion,
    debug::Debug,
    derp_map::DerpMap,
    dial_plan::ControlDialPlan,
    host_info::HostInfo,
    node::{Node, NodeId},
    ping::PingRequest,
    user::UserProfile,
};

/// Sent by a Tailscale node to the control server to either update the control plane about its
/// current state, or to start a long-poll of network map updates. Includes a copy of the node's
/// current set of WireGuard endpoints and general host information.
///
/// The request is JSON-encoded and sent to the control server via an HTTP POST to
/// `https://<control-server>/machine/map`.
#[serde_with::apply(
    bool => #[serde(skip_serializing_if = "crate::util::is_default")],
    &str => #[serde(borrow)] #[serde(skip_serializing_if = "str::is_empty")],
    Option => #[serde(skip_serializing_if = "Option::is_none")],
    Vec => #[serde(skip_serializing_if = "Vec::is_empty")],
     _ => #[serde(default)],
)]
#[derive(Debug, Default, Clone, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct MapRequest<'a> {
    /// The capability version of this Tailscale node. Incremented whenever the client code
    /// (in any client, Go/Rust/etc) changes enough that we want to signal to the control server
    /// that we're capable of something different.
    ///
    /// See the [`CapabilityVersion`] enum for info the changes introduced with each version.
    pub version: CapabilityVersion,

    /// Either "zstd" to receive [`MapResponse`]s compressed with `zstd`, or "" to receive
    /// [`MapResponse`]s with no compression.
    pub compress: &'a str,
    /// Whether the control server should periodically send application-level keep-alives back to
    /// this Tailscale node.
    pub keep_alive: bool,

    /// The public key of this Tailscale node.
    pub node_key: NodePublicKey,
    /// The public key this Tailscale node will use with the Disco protocol to establish direct
    /// connections with peer nodes in the Tailnet.
    pub disco_key: DiscoPublicKey,

    /// If populated, the public key of the node's hardware-backed identity attestation key.
    pub hardware_attestation_key: Option<Vec<u8>>,
    /// If populated, the signature of "$UNIX_TIMESTAMP|$NODE_PUBLIC_KEY" as signed by the
    /// hardware attestation key.
    pub hardware_attestation_key_signature: Option<Vec<u8>>,
    /// If populated, the time at which the [`MapRequest::hardware_attestation_key_signature`] was
    /// created.
    #[serde_as(as = "serde_with::TimestampSeconds<i64>")]
    pub hardware_attestation_key_signature_timestamp: Option<DateTime<Utc>>,

    /// Whether or not this Tailscale node wants to receive multiple [`MapResponse`]s over the same
    /// HTTP connection, referred to as "long-polling" or a "map poll".
    ///
    /// If `false`, the control server will send a single [`MapResponse`] and then close the
    /// connection. If `true` and [`MapRequest::version`] >= 68, the server will treat this as a
    /// read-only request and ignore [`MapRequest::host_info`] and any other fields that might be
    /// set.
    pub stream: bool,

    /// Current information about this Tailscale node's host. Although it is always included in a
    /// [`MapRequest`], a control server may choose to ignore it when [`MapRequest::stream`] is
    /// `true` and [`MapRequest::version`] >= 68.
    ///
    /// Wire key `Hostinfo` — Go names the field `Hostinfo` (lowercase `i`), so serde `PascalCase` of
    /// `host_info` (`HostInfo`, capital `I`) is wrong and a strict Go decoder drops it. Not an acronym
    /// case, an exact-casing one, but the same silent-drop consequence.
    #[serde(rename = "Hostinfo")]
    #[serde(borrow)]
    pub host_info: Option<HostInfo<'a>>,

    /// If non-empty, indicates a request to reattach to a previous map session after a previous
    /// map session was interrupted for whatever reason. Its value is an opaque string.
    ///
    /// When set, the Tailscale node must also send [`MapRequest::map_session_seq`] to specify the
    /// last processed message in that prior session. The control server may choose to ignore the
    /// request for any reason and start a new map session. This is only applicable when
    /// [`MapRequest::stream`] is `true`.
    pub map_session_handle: &'a str,
    /// The sequence number in the map session (identified by [`MapRequest::map_session_handle`]
    /// that was most recently processed by this Tailscale node. It is only applicable when
    /// [`MapRequest::map_session_handle`] is specified. If the control server chooses to honor the
    /// [`MapRequest::map_session_handle`] request, only sequence numbers greater than this value
    /// will be returned.
    #[serde(skip_serializing_if = "crate::util::is_default")]
    pub map_session_seq: i64,

    /// The client's magicsock UDP ip:port endpoints (IPv4 or IPv6).
    ///
    /// These can be ignored if `stream` is true and `version` >= 68.
    #[serde(flatten, with = "endpoint_serde")]
    pub endpoints: Vec<Endpoint>,

    /// Describes the hash of the latest AUM applied to the local Tailnet Key Authority, if one is
    /// operating.
    #[serde(rename = "TKAHead")]
    pub tka_head: &'a str,

    /// Deprecated. In the past, was set by Tailscale nodes when they wanted to fetch the full
    /// [`MapResponse`] from the control server without updating their [`MapRequest::endpoints`].
    /// The intended use was for clients to discover the DERP map at start-up before their first
    /// real endpoint update.
    ///
    /// This value must always be omitted or set to `false` as of [`MapRequest::version`] >= 68.
    #[deprecated = "do not use; must always be omitted/false"]
    pub read_only: Option<bool>,

    /// Whether the Tailscale node is okay with the [`MapResponse::peers`] list being omitted in the
    /// [`MapResponse`]. If `true`, the behavior of the control server varies based on the
    /// [`MapRequest::stream`] and [`MapRequest::read_only`] flags:
    ///
    /// - If [`MapRequest::omit_peers`] is `true`, [`MapRequest::stream`] is `false`, and
    ///   [`MapRequest::read_only`] is `false`: the control server will let Tailscale nodes update
    ///   their endpoints without breaking existing long-polling connections. In this case, the
    ///   server can omit the entire response; the Tailscale node only needs to check the HTTP
    ///   response status code.
    /// - If [`MapRequest::omit_peers`] is `true`, [`MapRequest::stream`] is `false`, and
    ///   [`MapRequest::read_only`] is `true`: the control server includes all fields in the
    ///   [`MapResponse`], as if the Tailscale node is fetching data from the control server for
    ///   the first time.
    pub omit_peers: bool,

    /// A list of strings specifying debugging and development features to enable in handling this
    /// [`MapRequest`]. The values are deliberately unspecified, as they get added and removed all
    /// the time during development, and offer no compatibility promise. To roll out semantic
    /// changes, bump the [`CapabilityVersion`] instead.
    ///
    /// Current valid values are:
    /// - `"warn-ip-forwarding-off"`: node is trying to be a subnet router, but their IP forwarding
    ///   is broken.
    /// - `"warn-router-unhealthy"`: node's subnet router implementation is having problems.
    pub debug_flags: Vec<&'a str>,

    /// If non-empty, an opaque string sent by the Tailscale node that identifies this specific
    /// connection to the control server. The server may choose to use this handle to identify
    /// the connection for debugging or testing purposes. It has no semantic meaning.
    pub connection_handle_for_test: &'a str,
}

/// An endpoint (address + port) on which a peer can be reached.
#[derive(Debug, Copy, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Endpoint {
    /// The address of this endpoint.
    pub endpoint: SocketAddr,

    /// The type of this endpoint.
    pub ty: EndpointType,
}

/// Distinguishes different sources of [`MapRequest::endpoints`] values.
#[derive(
    Debug, Copy, Clone, PartialEq, Eq, serde_repr::Serialize_repr, serde_repr::Deserialize_repr,
)]
#[repr(isize)]
pub enum EndpointType {
    /// Unknown endpoint type.
    Unknown = 0,

    /// Endpoint is a LAN address.
    Local = 1,

    /// Endpoint is a STUN address.
    Stun = 2,

    /// Endpoint is a router port-mapping.
    PortMapped = 3,

    /// Hard NAT: STUNed IPv4 with local fixed port.
    Stun4LocalPort = 4,

    /// Explicitly configured (routing to be done by client).
    ExplicitConf = 5,
}

mod endpoint_serde {
    use core::net::SocketAddr;

    use serde::{Deserialize, Serialize};

    use super::*;

    #[derive(Default, serde::Serialize, serde::Deserialize)]
    #[serde(rename_all = "PascalCase", default)]
    struct EndpointSerde {
        #[serde(default, deserialize_with = "crate::util::null_to_default")]
        pub endpoints: Vec<SocketAddr>,
        #[serde(default, deserialize_with = "crate::util::null_to_default")]
        pub endpoint_types: Vec<EndpointType>,
    }

    pub fn deserialize<'de, D>(de: D) -> Result<Vec<Endpoint>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let result = EndpointSerde::deserialize(de)?;

        let mut tys = result.endpoint_types.into_iter();
        let eps = result
            .endpoints
            .into_iter()
            .map(|endpoint| Endpoint {
                endpoint,
                ty: tys.next().unwrap_or(EndpointType::Unknown),
            })
            .collect();

        Ok(eps)
    }

    pub fn serialize<S>(t: &[Endpoint], s: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let tys = t.iter().map(|x| x.ty).collect();
        let addrs = t.iter().map(|x| x.endpoint).collect();

        EndpointSerde {
            endpoint_types: tys,
            endpoints: addrs,
        }
        .serialize(s)
    }
}

/// The response to a [`MapRequest`]. It describes the state of the local Tailscale node, the peer
/// nodes in the Tailnet, the DNS configuration, the packet filter, and more. A [`MapRequest`],
/// depending on its parameters, may result in the control plane coordination server sending 0, 1,
/// or a stream of multiple [`MapResponse`] values.
///
/// When a node sends a [`MapRequest`] to the control server with the [`MapRequest::stream`] flag
/// set to `true`, the server will respond with a stream of [`MapResponse`]s. The long-lived HTTP
/// transaction delivering the stream is called a "map poll". In a map poll, the first
/// [`MapResponse`] will be complete; subsequent [`MapResponse`]s will be incremental updates with
/// only changed information.
///
/// In general, fields omitted in the [`MapResponse`] JSON (or `None` in the deserialized struct
/// instance) indicate the field's value is unchanged from the previous value. However, several
/// older slice-like fields have different semantics; this is noted in the doc comments for the
/// relevant fields. For background, see the [doc comment for `MapResponse`] in the Go client.
///
/// [doc comment for MapResponse]: <https://github.com/tailscale/tailscale/blob/e2233b794247bf20d022d0ebefa99ad39bbad591/tailcfg/tailcfg.go#L1927-L1936>
///
/// The struct-level `#[serde_with::apply]` block makes every bare `Vec`/map field tolerate a wire
/// `null` (Go marshals empty `omitempty` slices/maps as `null`; see [`crate::util::null_to_default`])
/// and auto-covers any such field added later. This is deliberately scoped to **non-`Option`**
/// `Vec`/map fields: the delta-encoded fields whose `null`/absence means "unchanged from the prior
/// poll" (`peers`, `peers_changed`, `peers_removed`, `packet_filter` singular, etc.) are all
/// `Option<…>` — matched by none of the rules below (the `apply` macro matches the type **exactly
/// as written**, path qualifier and all), so they are left completely untouched and keep their
/// "unchanged" semantics. Note the path-qualified `ts_packetfilter::wire::Map` rule: a bare `Map`
/// token would NOT match it (the field is written with its full path), which is why each alias
/// spelling that appears on the struct needs its own rule.
#[serde_with::apply(
    ts_packetfilter::wire::Map => #[serde(default, deserialize_with = "crate::util::bounded_packet_filter_map")],
)]
#[derive(Default, Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
#[serde(remote = "Self")]
pub struct MapResponse<'a> {
    /// Optionally specifies a unique opaque handle for this stateful [`MapResponse`] session.
    /// Servers may choose not to send it, and it's only sent on the first [`MapResponse`] in a
    /// stream. The client can determine whether it's reattaching to a prior stream by seeing
    /// whether this value matches the requested [`MapResponse::map_session_handle`].
    #[serde(borrow)]
    pub map_session_handle: &'a str,
    /// Sequence number within a named map session (a response where the first message contains a
    /// [`MapResponse::map_session_handle`]). The sequence number may be omitted on responses that
    /// don't change the state of the stream, such as KeepAlive or certain types of PingRequests.
    /// This is the value to be sent in [`MapRequest::map_session_seq`] to resume after this
    /// message.
    pub seq: i64,
    /// If set, represents an empty message just to keep the connection alive. When `true`, all
    /// other fields except [`MapResponse::ping_request`], [`MapResponse::control_time`], and
    /// [`MapResponse::pop_browser_url`] are ignored.
    pub keep_alive: Option<bool>,
    /// If non-`None`, a request to the client to prove it's still there by sending an HTTP
    /// request to the provided URL. No auth headers are necessary. [`MapResponse::ping_request`]
    /// may be sent on any [`MapResponse`] (ones with [`MapResponse::keep_alive`] set to either
    /// `true` or `false`).
    pub ping_request: Option<PingRequest>,
    /// If non-`None`, a URL for the client to open to complete an action. The client should
    /// debounce identical URLs and only open it once for the same URL.
    ///
    /// A `Cow` because a URL legitimately carries `&` in its query string, which Go's `json.Marshal`
    /// escapes to `&` by default — a borrowed `&str` cannot decode that escaped form and would
    /// fail the whole `MapResponse` decode.
    ///
    /// Wire key `PopBrowserURL` (Go's `URL` acronym), not the `PascalCase` default `PopBrowserUrl`.
    #[serde(rename = "PopBrowserURL")]
    #[serde(borrow)]
    pub pop_browser_url: Option<Cow<'a, str>>,

    /// Describes the Tailscale node making the map request (ie, the "self" node). Starting with
    /// capability version 18, a value of `None` means unchanged.
    pub node: Option<Node<'a>>,

    /// Describes the set of available DERP regions and servers. If `None`, the set of servers is
    /// unchanged from the last set sent from the control plane to this client.
    #[serde(rename = "DERPMap")]
    pub derp_map: Option<DerpMap<'a>>,

    /// The complete list of peer Tailscale nodes in the same Tailnet as this node. This field will
    /// always be populated in the first [`MapResponse`] in a long-polled stream sent to this node.
    /// Subsequent [`MapResponse`]s in the stream will usually provide delta-encoded updates on
    /// nodes that have been added, removed, or changed since the previous [`MapResponse`] via the
    /// [`MapResponse::peers_changed`] and [`MapResponse::peers_removed`] fields.
    ///
    /// If this field is populated, it takes precedence over the other two fields; in other words,
    /// if [`MapResponse::peers`] is populated, you must ignore both the
    /// [`MapResponse::peers_changed`] and [`MapResponse::peers_removed`] fields and use only the
    /// values in this field.
    ///
    /// This list will always be sorted by [`Node::id`] in ascending order.
    #[serde(borrow, default, deserialize_with = "crate::util::netmap_opt_peers")]
    pub peers: Option<Vec<Node<'a>>>,
    /// The Tailscale nodes in the Tailnet that have changed or been added since the last
    /// [`MapResponse`] sent to this node. Do not use this field if [`MapResponse::peers`] is
    /// populated.
    ///
    /// This list will always be sorted by [`Node::id`] in ascending order.
    #[serde(borrow, default, deserialize_with = "crate::util::netmap_opt_peers")]
    pub peers_changed: Option<Vec<Node<'a>>>,
    /// IDs of Tailscale nodes that are no longer in the peer list for the Tailnet.
    #[serde(default, deserialize_with = "crate::util::netmap_opt_peer_ids")]
    pub peers_removed: Option<Vec<NodeId>>,

    /// If present, the indicated nodes have changed.
    ///
    /// This is a lighter version of `peers_changed` that only supports certain types of
    /// updates.
    ///
    /// These are applied after `peers*`, but in practice, the control server should only
    /// send these on their own, without the `peers*` fields also set.
    #[serde(
        borrow,
        default,
        deserialize_with = "crate::util::netmap_patches_null_to_default"
    )]
    pub peers_changed_patch: Vec<Option<PeerChange<'a>>>,

    /// How to update peers' [`last_seen`][crate::Node::last_seen] times (Go `PeerSeenChange`).
    ///
    /// This is the SOLE driver of `last_seen`, and it never touches `online`: `true` ⇒ set
    /// `last_seen` to now; `false` ⇒ clear `last_seen` (its value is unknown), NOT "mark offline".
    /// A peer's online state is driven exclusively by [`online_change`](Self::online_change) —
    /// conflating the two wrongly reports a peer offline merely because its last-seen is unknown.
    #[serde(
        default,
        deserialize_with = "crate::util::netmap_btreemap_null_to_default"
    )]
    pub peer_seen_change: BTreeMap<NodeId, bool>,

    /// Updates to peers' [`online`][crate::Node::online] states.
    #[serde(
        default,
        deserialize_with = "crate::util::netmap_btreemap_null_to_default"
    )]
    pub online_change: BTreeMap<NodeId, bool>,

    /// The DNS settings for the client to use.
    ///
    /// A `None` value means no change.
    #[serde(borrow, rename = "DNSConfig")]
    pub dns_config: Option<DnsConfig<'a>>,

    /// The name of the network that this node is in. It's either of the form:
    /// - "example.com" (for user foo@example.com, for multi-user networks)
    /// - "foo@gmail.com" (for siloed users on shared email providers)
    ///
    /// Do not depend on the exact format of this field; more forms will be added in the future. If
    /// empty, the value is unchanged.
    #[serde(borrow)]
    pub domain: Cow<'a, str>,

    /// Indicates whether this node's tailnet has requested that info about services be included in
    /// [`Node::host_info`]. If `None`, the most recent non-empty MapResponse value in the HTTP
    /// response stream is used.
    pub collect_services: Option<bool>,

    /// `packet_filter` are the firewall rules.
    ///
    /// For [`MapRequest::version`] >= 6, a `None` value means the most
    /// previously streamed non-`None` [`MapResponse::packet_filter`] within
    /// the same HTTP response. A present (`Some`) but empty list always means
    /// no `packet_filter` (that is, to block everything).
    ///
    /// See [`packet_filters`][MapResponse::packet_filters] for the newer way to send
    /// `packet_filter` updates.
    #[serde(
        borrow,
        default,
        deserialize_with = "crate::util::netmap_opt_packet_filter"
    )]
    pub packet_filter: Option<ts_packetfilter::wire::Ruleset<'a>>,

    /// `packet_filters` encodes incremental packet filter updates to the client
    /// without having to send the entire packet filter on any changes as
    /// required by the older `packet_filter` (singular) field above. The map keys
    /// are server-assigned arbitrary strings. The map values are the new rules
    /// for that key, or nil to delete it. The client then concatenates all the
    /// rules together to generate the final packet filter. Because the
    /// [`FilterRule`][ts_packetfilter::wire::FilterRule]s can only match or not match, the
    /// ordering of filter rules doesn't matter.
    ///
    /// If the server sends a non-nil [`packet_filter`][MapResponse::packet_filter]
    /// (above), that is equivalent to a named packet filter with the key "base". It is
    /// valid for the server to send both `packet_filter` and `packet_filters` in the same
    /// MapResponse or alternate between them within a session. `packet_filter` is applied
    /// first (if set), and then `packet_filters`.
    ///
    /// As a special case, the map key "*" with a value of `None` means to clear all
    /// prior named packet filters (including any implicit "base") before
    /// processing the other map entries.
    #[serde(borrow)]
    pub packet_filters: ts_packetfilter::wire::Map<'a>,

    // --------------------------------------------------------------------------------------------
    /// The [`UserProfile`]s associated with Tailscale nodes in the Tailnet. As of
    /// [`CapabilityVersion::V5`], contains only new or updated profiles.
    #[serde(
        borrow,
        default,
        deserialize_with = "crate::util::netmap_vec_null_to_default"
    )]
    pub user_profiles: Vec<UserProfile<'a>>,

    // --------------------------------------------------------------------------------------------
    /// Sets the health state of the node from the control plane's perspective (Go capver 24).
    ///
    /// In Go, `None` (absent or JSON `null`) means "no change from the previous `MapResponse`",
    /// `Some([])` clears prior control health warnings, and `Some([...])` replaces the control
    /// health warnings with the supplied list. Either this or
    /// [`display_messages`][MapResponse::display_messages] is set, but not both.
    #[serde(borrow, default, deserialize_with = "crate::util::node_opt_small_vec")]
    pub health: Option<Vec<Cow<'a, str>>>,

    /// Structured health/display messages from the control plane (Go capver 117).
    ///
    /// The map keys are opaque `DisplayMessageID` strings; a value of `None` (Go `nil`, JSON
    /// `null`) deletes that id. Go treats a populated map as a PATCH: new entries are added, `null`
    /// values delete, and existing entries with new values are updated. As a special case, the key
    /// `"*"` with a `None` value clears all prior display messages before the other entries are
    /// processed. A `nil`/absent map (and, in Go, an empty map) means no change.
    ///
    /// Either this or [`health`][MapResponse::health] is set, but not both.
    #[serde(
        borrow,
        default,
        deserialize_with = "crate::util::display_messages_null_to_default"
    )]
    pub display_messages: BTreeMap<Cow<'a, str>, Option<DisplayMessage<'a>>>,

    // --------------------------------------------------------------------------------------------
    /// The current timestamp according to the control server; otherwise, `None`.
    #[serde(default, deserialize_with = "crate::util::fast_opt_rfc3339_utc")]
    pub control_time: Option<DateTime<Utc>>,

    /// If populated, the per-tailnet log ID to be used when writing data plane audit logs.
    #[serde(rename = "DomainDataPlaneAuditLogID")]
    pub domain_data_plane_audit_log_id: Option<&'a str>,

    /// Deprecated. If populated, contains debug settings from the control server that this
    /// Tailscale node should set.
    #[deprecated = "use Node::capabilities or c2n requests instead"]
    pub debug: Option<Debug>,

    /// If populated, tells this Tailscale node how to connect to the control server. If `None`,
    /// the node should use DNS to look up the IP address of the control server.
    ///
    /// Used to maintain connection if the node's network state changes after the initial
    /// connection, or if the control server pushes other changes to the node (such as DNS config
    /// updates) that break connectivity.
    pub control_dial_plan: Option<ControlDialPlan<'a>>,

    /// If populated, describes the latest Tailscale version that's available for download for this
    /// node's platform and package type. If `None`, the latest version hasn't changed since the
    /// previous value.
    pub client_version: Option<ClientVersion<'a>>,

    /// The default node auto-update setting for this tailnet. The node is free to opt-in or out
    /// locally regardless of this value. This value is only used on first [`MapResponse`] from
    /// control; the auto-update setting doesn't change if the tailnet admin flips the default
    /// after the node registered.
    pub default_auto_update: Option<bool>,
}

/// `MapResponse` deserializes through a response-wide budget scope: the packet-filter wire
/// budget is shared by `PacketFilter` + `PacketFilters` (so they cannot stack independent
/// budgets) and the map-response collection budget caps `Peers*`/`PeersChangedPatch`/
/// `DNSConfig`/`DisplayMessages`/`CapMap` field families cumulatively. The `remote = "Self"`
/// derive above emits an inherent `MapResponse::deserialize` (not the trait impl) so this manual
/// impl can arm the scopes around it and fail the whole response once a budget overflows — the
/// caller (the map stream) turns that into a fail-closed packet-filter lockdown instead of
/// keeping a stale permissive filter.
impl<'de: 'a, 'a> Deserialize<'de> for MapResponse<'a> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let _wire_scope = ts_packetfilter::wire::begin_wire_filter_budget_scope();
        let _map_scope = crate::util::begin_map_response_budget_scope();
        let out = MapResponse::deserialize(deserializer)?;
        if ts_packetfilter::wire::ambient_wire_filter_overflow() {
            return Err(serde::de::Error::custom(
                "packet filter wire budget exceeded",
            ));
        }
        if crate::util::ambient_map_response_budget_overflow() {
            return Err(serde::de::Error::custom("map response budget exceeded"));
        }
        Ok(out)
    }
}

/// A structured health/display message pushed by the control plane (Go `tailcfg.DisplayMessage`,
/// capver 117), surfaced to the user as a warning/notice about node or tailnet state.
///
/// `#[serde(default)]` makes every field optional (Go marshals `Title`/`Text`/`Severity` with no
/// `omitempty`, but a tolerant decode shouldn't fail on a sparse message), and there is
/// deliberately no `deny_unknown_fields`: Go adds fields to this struct over time, and an unknown
/// field must not fail the whole netmap decode.
#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct DisplayMessage<'a> {
    /// Short, human-readable title summarizing the message.
    ///
    /// `Cow` because admin/control-authored prose can contain a JSON escape (a literal `"`, `\`, or
    /// — since Go's `json.Marshal` escapes `&`/`<`/`>` by default — an `&`); a borrowed `&str`
    /// cannot decode an escaped string and would fail the whole `MapResponse` decode.
    #[serde(borrow)]
    pub title: Cow<'a, str>,
    /// Longer, human-readable body text describing the message. `Cow` for the same escape-tolerance
    /// reason as [`title`][Self::title] (and body prose is the most likely to contain a newline).
    #[serde(borrow)]
    pub text: Cow<'a, str>,
    /// Severity of the message. Go's `DisplayMessageSeverity` is a string with known values
    /// `"high"`, `"medium"`, and `"low"`; this is kept as an open `Cow<'a, str>` (rather than a
    /// closed enum) so an unrecognized future severity decodes rather than failing the netmap.
    #[serde(borrow)]
    pub severity: Cow<'a, str>,
    /// Whether the condition this message describes impacts the node's connectivity.
    pub impacts_connectivity: bool,
    /// Optional primary call-to-action (e.g. a "learn more"/"fix it" link) for this message.
    #[serde(borrow)]
    pub primary_action: Option<DisplayMessageAction<'a>>,
}

/// A call-to-action attached to a [`DisplayMessage`] (Go `tailcfg.DisplayMessageAction`): a label
/// and a URL the client may surface as a button/link.
#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct DisplayMessageAction<'a> {
    /// The URL to open when the user activates the action. `Cow` because a URL's query string
    /// carries `&` (which Go's `json.Marshal` escapes to `&`), which a borrowed `&str` cannot
    /// decode.
    #[serde(borrow, rename = "URL")]
    pub url: Cow<'a, str>,
    /// The human-readable label for the action (e.g. button text). `Cow` for escape tolerance.
    #[serde(borrow)]
    pub label: Cow<'a, str>,
}

/// An update to a node.
#[derive(Default, Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct PeerChange<'a> {
    /// The ID of the node being mutated.
    ///
    /// If not known in the current netmap, this change should be ignored.
    #[serde(rename = "NodeID")]
    pub node_id: NodeId,

    /// If present, the node's home derp region is updated to the new value.
    #[serde(
        rename = "DERPRegion",
        deserialize_with = "crate::util::derp_region_id"
    )]
    pub derp_region: Option<DerpRegionId>,

    /// If present (non-zero), the node's capability version is the new value. A wire `Cap` of `0`
    /// deserializes to `None` ("no change") via `cap_version`, matching Go's `if pc.Cap != 0` guard
    /// (`control/controlclient/map.go`); without it a `0` would clobber the peer's real capability
    /// version. Mirrors the `DERPRegion` zero-is-absent treatment above.
    #[serde(deserialize_with = "crate::util::cap_version")]
    pub cap: Option<CapabilityVersion>,

    /// If present, the node's capability map has changed.
    #[serde(borrow, default, deserialize_with = "crate::util::node_opt_cap_map")]
    pub cap_map: Option<ts_capability::node::Map<'a>>,

    /// If present, the node's UDP endpoints have changed to the new value.
    #[serde(default, deserialize_with = "crate::util::node_opt_slice")]
    pub endpoints: Option<Vec<SocketAddr>>,

    /// If present, the node's wireguard public key has changed.
    pub key: Option<NodePublicKey>,

    /// If present, the signature of the node's wireguard public key has changed.
    #[serde(
        borrow,
        default,
        deserialize_with = "crate::util::deserialize_opt_marshaled_signature"
    )]
    pub key_signature: Option<MarshaledSignature<'a>>,

    /// If present, the node's disco key has changed.
    pub disco_key: Option<DiscoPublicKey>,
    /// If present, the node's online status changed.
    pub online: Option<bool>,
    /// If present, the node's last seen time changed.
    #[serde(default, deserialize_with = "crate::util::fast_opt_rfc3339_utc")]
    pub last_seen: Option<DateTime<Utc>>,

    /// If present, the node's key expiry has changed to the new value.
    #[serde(default, deserialize_with = "crate::util::fast_opt_rfc3339_utc")]
    pub key_expiry: Option<DateTime<Utc>>,
}

#[cfg(test)]
mod test {
    use super::*;
    use alloc::{
        format,
        string::{String, ToString},
    };

    #[test]
    fn endpoint() {
        const TEST: &str = r#"{
            "Version": 130,
            
            "Compress": "",
            "KeepAlive": false,
            "Stream": false,
            "ReadOnly": false,
            "OmitPeers": false,
            "DebugFlags": [],
            "ConnectionHandleForTest": "",
            "NodeKey": "nodekey:0000000000000000000000000000000000000000000000000000000000000000",
            "DiscoKey": "discokey:0000000000000000000000000000000000000000000000000000000000000000",
            "MapSessionHandle": "",
            "MapSessionSeq": 0,
            "TKAHead": "",
            
            "Endpoints": [
                "1.2.3.4:80"
            ],
            "EndpointTypes": [
                1
            ]
        }"#;

        let req = serde_json::from_str::<MapRequest>(TEST).unwrap();

        assert_eq!(
            req.endpoints,
            &[Endpoint {
                endpoint: "1.2.3.4:80".parse().unwrap(),
                ty: EndpointType::Local,
            }]
        );

        let serialized = serde_json::to_string_pretty(&req).unwrap();
        std::println!("{serialized}");
    }

    /// Go marshals empty slices/maps as JSON `null` for omitempty fields, so a control plane (esp.
    /// an IPv6-off Headscale) sends `null` for array/map fields the client modeled as required
    /// sequences. This used to fail the netmap decode with `invalid type: null, expected a
    /// sequence`. A `MapResponse` (and its nested peer `Node` + `DNSConfig`) with `null` everywhere
    /// a sequence/map is expected must now deserialize, treating `null` as the empty container.
    #[test]
    fn null_sequences_decode_as_empty() {
        const TEST: &str = r#"{
            "Seq": 1,
            "PeersChangedPatch": null,
            "PeerSeenChange": null,
            "OnlineChange": null,
            "PacketFilters": null,
            "UserProfiles": null,
            "Peers": [
                {
                    "ID": 2,
                    "StableID": "n2",
                    "Name": "peer.tail.ts.net.",
                    "User": 1,
                    "Addresses": ["100.64.0.2/32"],
                    "AllowedIPs": null,
                    "Endpoints": null,
                    "PrimaryRoutes": null,
                    "Capabilities": null,
                    "CapMap": null,
                    "Tags": null,
                    "ExitNodeDNSResolvers": null,
                    "Key": "nodekey:0000000000000000000000000000000000000000000000000000000000000000"
                }
            ],
            "DNSConfig": {
                "Resolvers": [
                    { "Addr": "1.1.1.1", "BootstrapResolution": null }
                ],
                "Routes": null,
                "FallbackResolvers": null,
                "Domains": null,
                "Nameservers": null,
                "CertDomains": null,
                "ExtraRecords": null,
                "ExitNodeFilteredSet": null
            }
        }"#;

        let resp = serde_json::from_str::<MapResponse>(TEST)
            .expect("MapResponse with null sequences must decode");
        let peers = resp.peers.expect("peers present");
        assert_eq!(peers.len(), 1);
        let peer = &peers[0];
        // Every null array on the peer Node decoded as empty (not a parse error).
        assert!(peer.endpoints.is_empty());
        assert!(peer.primary_routes.is_empty());
        assert!(peer.exit_node_dns_resolvers.is_empty());
        assert_eq!(peer.addresses.len(), 1);
        // MapResponse-level null containers are empty too.
        assert!(resp.peers_changed_patch.is_empty());
        assert!(resp.peer_seen_change.is_empty());
        assert!(resp.user_profiles.is_empty());
        // DNSConfig null arrays decoded as empty.
        let dns = resp.dns_config.expect("dns_config present");
        assert!(dns.search_domains.is_empty());
        assert!(dns.extra_records.is_empty());
        // A present resolver whose `BootstrapResolution` is `null` decodes with an empty list
        // (Resolver carries its own apply block) rather than failing the whole netmap decode.
        assert_eq!(dns.resolvers.len(), 1);
        let resolver = dns.resolvers[0].as_ref().expect("resolver present");
        assert!(resolver.bootstrap_resolution.is_empty());
    }

    /// `MapResponse.Health` (Go capver 24) distinguishes absent/`null` (`None` = unchanged), `[]`
    /// (`Some([])` = cleared), and non-empty lists (with `Cow` handling JSON escapes).
    #[test]
    fn health_decodes() {
        const TEST: &str = r#"{
            "Seq": 1,
            "Health": ["control says hello", "second warning", "line1\n\"quoted\" & ok"]
        }"#;
        let resp = serde_json::from_str::<MapResponse>(TEST).expect("must decode");
        assert_eq!(
            resp.health.as_deref(),
            Some(
                &[
                    Cow::Borrowed("control says hello"),
                    Cow::Borrowed("second warning"),
                    Cow::Owned(alloc::string::String::from("line1\n\"quoted\" & ok")),
                ][..]
            )
        );

        let cleared = serde_json::from_str::<MapResponse>(r#"{ "Seq": 2, "Health": [] }"#)
            .expect("empty health slice must decode");
        assert_eq!(cleared.health, Some(Vec::new()));
    }

    /// `MapResponse.DisplayMessages` (Go capver 117) must decode into the typed map without error,
    /// retaining the typed `DisplayMessage` values, the `null`-valued delete sentinel, and the
    /// `"*"` clear-all key.
    #[test]
    fn display_messages_decode() {
        const TEST: &str = r#"{
            "Seq": 1,
            "DisplayMessages": {
                "warning-id": {
                    "Title": "Update available",
                    "Text": "A new version is available.",
                    "Severity": "high",
                    "ImpactsConnectivity": true,
                    "PrimaryAction": {
                        "URL": "https://example.com/update",
                        "Label": "Update now"
                    }
                },
                "stale-id": null,
                "*": null
            }
        }"#;
        let resp = serde_json::from_str::<MapResponse>(TEST).expect("must decode");
        assert_eq!(resp.display_messages.len(), 3);

        // The typed message is retained with all fields.
        let msg = resp
            .display_messages
            .get("warning-id")
            .expect("warning-id present")
            .as_ref()
            .expect("warning-id has a message body");
        assert_eq!(msg.title, "Update available");
        assert_eq!(msg.text, "A new version is available.");
        assert_eq!(msg.severity, "high");
        assert!(msg.impacts_connectivity);
        let action = msg.primary_action.as_ref().expect("primary action present");
        assert_eq!(action.url, "https://example.com/update");
        assert_eq!(action.label, "Update now");

        // The `null` value (Go's `nil` *DisplayMessage`) is the delete sentinel and decodes to
        // `None`, not an error.
        assert!(
            resp.display_messages
                .get("stale-id")
                .expect("present")
                .is_none()
        );
        // The `"*"` clear-all key is carried (its patch semantics are applied downstream later).
        assert!(resp.display_messages.contains_key("*"));
        assert!(resp.display_messages.get("*").expect("present").is_none());
    }

    /// A sparse `DisplayMessage` (only some fields) and one carrying an unknown field must both
    /// decode — Go marshals `Title`/`Text`/`Severity` unconditionally but adds fields over time, so
    /// the struct is `default` + has no `deny_unknown_fields`.
    #[test]
    fn display_message_tolerant_of_sparse_and_unknown_fields() {
        const TEST: &str = r#"{
            "Seq": 1,
            "DisplayMessages": {
                "sparse": { "Title": "Just a title" },
                "future": {
                    "Title": "t",
                    "Text": "x",
                    "Severity": "low",
                    "SomeFutureFieldGoAdded": { "nested": true }
                }
            }
        }"#;
        let resp = serde_json::from_str::<MapResponse>(TEST).expect("must decode");
        let sparse = resp
            .display_messages
            .get("sparse")
            .expect("sparse present")
            .as_ref()
            .expect("has body");
        assert_eq!(sparse.title, "Just a title");
        assert_eq!(sparse.text, "");
        assert!(sparse.primary_action.is_none());

        let future = resp
            .display_messages
            .get("future")
            .expect("future present")
            .as_ref()
            .expect("has body");
        assert_eq!(future.severity, "low");
    }

    /// A `DisplayMessage` whose admin-authored `Title`/`Text` and the action `URL`/`Label` contain
    /// JSON escapes must decode (the fields are `Cow<'a, str>`). A borrowed `&str` could not decode
    /// the escaped form and would fail the whole `MapResponse` decode, dropping the netmap. Covers
    /// the Go-default HTML escaping (`&`→`&`) in the URL query string, plus `\n`/`\"`/`\\` in the
    /// body prose.
    #[test]
    fn display_message_with_escapes_decodes() {
        const TEST: &str = r#"{
            "Seq": 1,
            "DisplayMessages": {
                "warn": {
                    "Title": "Update \"now\"",
                    "Text": "Line1\nLine2: A & B \\ C",
                    "Severity": "high",
                    "PrimaryAction": {
                        "URL": "https://example.com/fix?a=1&b=2",
                        "Label": "Fix & continue"
                    }
                }
            }
        }"#;
        let resp = serde_json::from_str::<MapResponse>(TEST)
            .expect("DisplayMessage with escaped text/url must decode");
        let msg = resp
            .display_messages
            .get("warn")
            .expect("present")
            .as_ref()
            .expect("has body");
        assert_eq!(msg.title, r#"Update "now""#);
        assert_eq!(msg.text, "Line1\nLine2: A & B \\ C");
        let action = msg.primary_action.as_ref().expect("action present");
        assert_eq!(action.url, "https://example.com/fix?a=1&b=2");
        assert_eq!(action.label, "Fix & continue");
    }

    /// `null`/absent `Health` decodes to `None` (unchanged) and `null`/absent `DisplayMessages`
    /// decodes as empty (`{}`), preserving capver 24/117 semantics without parse errors.
    #[test]
    fn health_and_display_messages_null_decode_as_empty() {
        const TEST: &str = r#"{
            "Seq": 1,
            "Health": null,
            "DisplayMessages": null
        }"#;
        let resp = serde_json::from_str::<MapResponse>(TEST).expect("null must decode cleanly");
        assert!(resp.health.is_none());
        assert!(resp.display_messages.is_empty());

        let omitted = serde_json::from_str::<MapResponse>(r#"{ "Seq": 2 }"#)
            .expect("omitted fields must decode cleanly");
        assert!(omitted.health.is_none());
        assert!(omitted.display_messages.is_empty());
    }

    /// `MapResponse::domain` is admin/tenant-authored text typed `Cow<'a, str>` so it tolerates JSON
    /// escapes. A bare `&'a str` cannot zero-copy-borrow a string serde must unescape and fails the
    /// WHOLE `MapResponse` decode (`invalid type: string "...", expected a borrowed string`) — which
    /// silently drops the netmap. With `Cow`, serde owns the unescaped value and the decode succeeds.
    #[test]
    fn domain_with_escape_sequence_decodes() {
        const TEST: &str = r#"{ "Seq": 1, "Domain": "ex\n\"a\\mple.com" }"#;
        let resp = serde_json::from_str::<MapResponse>(TEST)
            .expect("MapResponse with an escaped Domain must decode");
        assert_eq!(resp.domain, "ex\n\"a\\mple.com");
    }

    /// The no-escape fast path still decodes (and borrows zero-copy, though that is not observable
    /// from outside): a plain `Domain` yields its value unchanged.
    #[test]
    fn domain_without_escape_decodes() {
        const TEST: &str = r#"{ "Seq": 1, "Domain": "example.com" }"#;
        let resp = serde_json::from_str::<MapResponse>(TEST)
            .expect("MapResponse with a plain Domain must decode");
        assert_eq!(resp.domain, "example.com");
    }

    /// A single peer whose `Node::name` carries a JSON escape must NOT drop the whole netmap.
    /// `Node::name` is `Cow<'a, str>`, so an escaped peer name (here `ho\nst`, i.e. a control name
    /// arriving with a newline) is owned-and-unescaped by serde rather than failing the peer's
    /// `Node` decode. Before the `Cow` conversion a bare `&'a str` failed that decode with `invalid
    /// type: string "...", expected a borrowed string`, which bubbled up and silently dropped the
    /// ENTIRE `MapResponse` (and thus every peer) from the netmap. This proves one escaped name no
    /// longer poisons the whole map. The peer `Node` shape mirrors `null_sequences_decode_as_empty`.
    #[test]
    fn peer_name_with_escape_does_not_drop_netmap() {
        const TEST: &str = r#"{
            "Seq": 1,
            "Peers": [
                {
                    "ID": 2,
                    "StableID": "n2",
                    "Name": "ho\nst.tail.ts.net.",
                    "User": 1,
                    "Addresses": ["100.64.0.2/32"],
                    "AllowedIPs": null,
                    "Endpoints": null,
                    "PrimaryRoutes": null,
                    "Capabilities": null,
                    "CapMap": null,
                    "Tags": null,
                    "ExitNodeDNSResolvers": null,
                    "Key": "nodekey:0000000000000000000000000000000000000000000000000000000000000000"
                }
            ]
        }"#;
        let resp = serde_json::from_str::<MapResponse>(TEST)
            .expect("MapResponse with an escaped peer Name must decode (not drop the netmap)");
        let peers = resp
            .peers
            .expect("peers present — the escaped name must not drop the netmap");
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].name, "ho\nst.tail.ts.net.");
    }

    /// `PeerChange.Cap` must follow Go's `if pc.Cap != 0` semantics: a wire `Cap` of `0` means "no
    /// change" and MUST decode to `None`, not `Some(CapabilityVersion(0))` — otherwise it would
    /// clobber the peer's real capability version. A non-zero `Cap` decodes to that version, and an
    /// absent `Cap` is `None`. Mirrors the established `DERPRegion` zero-is-absent treatment.
    #[test]
    fn peer_change_cap_zero_is_no_change() {
        // Cap: 0 ⇒ None (the bug this guards: 0 used to decode as Some(0) and clobber the version).
        let zero = serde_json::from_str::<PeerChange>(r#"{ "NodeID": 1, "Cap": 0 }"#)
            .expect("PeerChange with Cap:0 must decode");
        assert_eq!(zero.cap, None, "Cap:0 must be treated as no-change (None)");

        // A defined non-zero Cap decodes to that version.
        let some = serde_json::from_str::<PeerChange>(r#"{ "NodeID": 1, "Cap": 90 }"#)
            .expect("PeerChange with Cap:90 must decode");
        assert_eq!(some.cap, ts_capability::CapabilityVersion::new(90));

        // Absent Cap is None (container `default`).
        let absent = serde_json::from_str::<PeerChange>(r#"{ "NodeID": 1 }"#)
            .expect("PeerChange without Cap must decode");
        assert_eq!(absent.cap, None);
    }

    /// `PacketFilter` and every named `PacketFilters` entry share ONE wire packet-filter budget:
    /// two rulesets of 20_000 rules each total 40_000 rules, over the 32_768 cumulative cap.
    /// This used to pass because each ruleset parsed against its own fresh budget.
    #[test]
    fn packet_filter_wire_budget_shared_across_fields() {
        let rule = r#"{"SrcIPs":["*"],"IPProto":[6],"DstPorts":[{"IP":"10.0.0.0/8","Ports":{"First":1,"Last":100}}]}"#;
        let mut rules = String::from('[');
        for i in 0..20_000 {
            if i != 0 {
                rules.push(',');
            }
            rules.push_str(rule);
        }
        rules.push(']');
        let map = format!(r#"{{"Seq":1,"PacketFilter":{rules},"PacketFilters":{{"n1":{rules}}}}}"#);
        let err = serde_json::from_str::<MapResponse>(&map).unwrap_err();
        assert!(
            err.to_string()
                .contains("packet filter wire budget exceeded"),
            "expected wire budget failure, got: {err}"
        );
    }

    /// `IPProto` values must charge the wire budget cumulatively (across rules), not per rule:
    /// 513 rules of 256 protocols each total 131_328, over the 131_072 cumulative cap (the per-rule
    /// field cap is 256, so each rule is individually valid). This used to pass because `IPProto`
    /// was an unbudgeted field.
    #[test]
    fn ip_proto_wire_budget_cumulative() {
        let mut protos = String::new();
        for i in 0..256 {
            if i != 0 {
                protos.push(',');
            }
            protos.push('6');
        }
        let mut rules = String::from('[');
        for i in 0..513 {
            if i != 0 {
                rules.push(',');
            }
            rules.push_str(&format!(r#"{{"SrcIPs":["*"],"IPProto":[{protos}]}}"#));
        }
        rules.push(']');
        let map = format!(r#"{{"Seq":1,"PacketFilter":{rules}}}"#);
        let err = serde_json::from_str::<MapResponse>(&map).unwrap_err();
        assert!(
            err.to_string()
                .contains("packet filter wire budget exceeded"),
            "expected wire budget failure, got: {err}"
        );
    }

    /// The wire `CapGrant` budget is aligned with the retained-side cap of 16_384: 17 rules of
    /// 1024 grants each (the per-rule field cap) total 17_408, which must fail the wire budget,
    /// not just the retained-side truncation.
    #[test]
    fn cap_grants_wire_budget_capped_at_16384() {
        let mut grants = String::from('[');
        for i in 0..1024 {
            if i != 0 {
                grants.push(',');
            }
            grants.push_str(r#"{"Dsts":["10.0.0.0/8"],"CapMap":{}}"#);
        }
        grants.push(']');
        let mut rules = String::from('[');
        for i in 0..17 {
            if i != 0 {
                rules.push(',');
            }
            rules.push_str(&format!(r#"{{"SrcIPs":["*"],"CapGrant":{grants}}}"#));
        }
        rules.push(']');
        let map = format!(r#"{{"Seq":1,"PacketFilter":{rules}}}"#);
        let err = serde_json::from_str::<MapResponse>(&map).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("packet filter wire budget exceeded")
                || msg.contains("packet filter sequence exceeds maximum permitted length"),
            "expected wire budget failure, got: {err}"
        );
    }

    /// `DisplayMessages` gets a cumulative budget of 256 entries: 257 must fail the whole
    /// `MapResponse` decode, not silently truncate.
    #[test]
    fn display_messages_map_budget() {
        let mut msgs = String::new();
        for i in 0..257 {
            if i != 0 {
                msgs.push(',');
            }
            msgs.push_str(&format!(r#""k{i}":{{"Title":"t"}}"#));
        }
        let map = format!(r#"{{"Seq":1,"DisplayMessages":{{{msgs}}}}}}}"#);
        let err = serde_json::from_str::<MapResponse>(&map).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("map response budget exceeded")
                || msg.contains("map exceeds maximum permitted entry count"),
            "expected map budget failure, got: {err}"
        );
    }

    /// `PeersChangedPatch` gets a cumulative budget of 4096 patches: 4097 must fail the whole
    /// `MapResponse` decode.
    #[test]
    fn peers_changed_patch_map_budget() {
        let mut patches = String::from('[');
        for i in 0..4097 {
            if i != 0 {
                patches.push(',');
            }
            patches.push_str(&format!(r#"{{"NodeID":{i}}}"#));
        }
        patches.push(']');
        let map = format!(r#"{{"Seq":1,"PeersChangedPatch":{patches}}}"#);
        let err = serde_json::from_str::<MapResponse>(&map).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("map response budget exceeded")
                || msg.contains("sequence exceeds maximum permitted element count"),
            "expected map budget failure, got: {err}"
        );
    }

    /// DNS fields share one cumulative 32_768-entry budget: `Resolvers` + `FallbackResolvers` +
    /// `Domains` + `Nameservers` + `CertDomains` (5 × 4096) + `ExtraRecords` (16_384) total 36_864
    /// entries, which must fail the whole decode instead of silently dropping the tail.
    #[test]
    fn dns_config_map_budget_cumulative() {
        let mut resolvers = String::from('[');
        for i in 0..4096 {
            if i != 0 {
                resolvers.push(',');
            }
            resolvers.push_str(r#"{"Addr":"1.1.1.1:53"}"#);
        }
        resolvers.push(']');
        let mut names = String::from('[');
        for i in 0..4096 {
            if i != 0 {
                names.push(',');
            }
            names.push_str(&format!(r#""x{i}.example.com""#));
        }
        names.push(']');
        let mut ips = String::from('[');
        for i in 0..4096 {
            if i != 0 {
                ips.push(',');
            }
            ips.push_str(r#""1.1.1.1""#);
        }
        ips.push(']');
        let mut extra = String::from('[');
        for i in 0..16_384 {
            if i != 0 {
                extra.push(',');
            }
            extra.push_str(&format!(
                r#"{{"Name":"a{i}.example.com.","Value":"1.2.3.4","Type":"A"}}"#
            ));
        }
        extra.push(']');
        let map = format!(
            r#"{{"Seq":1,"DNSConfig":{{"Resolvers":{resolvers},"FallbackResolvers":{resolvers},"Domains":{names},"Nameservers":{ips},"CertDomains":{names},"ExtraRecords":{extra}}}}}"#
        );
        let err = serde_json::from_str::<MapResponse>(&map).unwrap_err();
        assert!(
            err.to_string().contains("map response budget exceeded"),
            "expected map budget failure, got: {err}"
        );
    }

    /// `MapResponseBudget` charges cumulatively per bucket and latches an overflow flag once a
    /// bucket's cap is exceeded — the primitive behind every cumulative map budget above.
    #[test]
    fn map_budget_charge_latches_overflow() {
        let budget = crate::util::MapResponseBudget::new();
        for _ in 0..crate::util::MAX_NETMAP_PEERS {
            budget
                .charge_bucket(crate::util::MapBudgetBucket::Peers, 1)
                .expect("within peers budget");
        }
        assert!(budget.overflow_message().is_none());
        assert!(
            budget
                .charge_bucket(crate::util::MapBudgetBucket::Peers, 1)
                .is_err()
        );
        assert_eq!(
            budget.overflow_message(),
            Some("map response budget exceeded")
        );
    }

    /// Peer-ID and per-node collection families each have their own cumulative bucket and latch
    /// the response-wide overflow flag on the first over-budget entry.
    #[test]
    fn map_budget_peer_ids_and_node_collections_latch_overflow() {
        for (bucket, max) in [
            (
                crate::util::MapBudgetBucket::PeerIds,
                crate::util::MAX_NETMAP_PEER_ID_ENTRIES,
            ),
            (
                crate::util::MapBudgetBucket::NodeCollections,
                crate::util::MAX_NETMAP_NODE_COLLECTION_ENTRIES,
            ),
        ] {
            let budget = crate::util::MapResponseBudget::new();
            budget.charge_bucket(bucket, max).expect("at cap");
            assert!(budget.charge_bucket(bucket, 1).is_err());
            assert_eq!(
                budget.overflow_message(),
                Some("map response budget exceeded")
            );
        }
    }

    #[test]
    fn dns_config_routes_inner_resolvers_map_budget() {
        let mut routes = String::from("{");
        for i in 0..512 {
            if i != 0 {
                routes.push(',');
            }
            routes.push_str(&format!(r#""r{i}":["#));
            for j in 0..64 {
                if j != 0 {
                    routes.push(',');
                }
                routes.push_str(r#"{"Addr":"1.1.1.1:53"}"#);
            }
            routes.push(']');
        }
        routes.push('}');
        let map = format!(r#"{{"Seq":1,"DNSConfig":{{"Routes":{routes}}}}}"#);
        let err = serde_json::from_str::<MapResponse>(&map).unwrap_err();
        assert!(
            err.to_string().contains("map response budget exceeded"),
            "expected DNS Routes budget failure, got: {err}"
        );
    }

    #[test]
    fn net_info_derp_latency_map_budget() {
        let mut entries = String::from("{");
        for i in 0..512 {
            if i != 0 {
                entries.push(',');
            }
            entries.push_str(&format!(r#""r{i}":1.0"#));
        }
        entries.push('}');
        let json = format!(r#"{{"DERPLatency":{entries}}}"#);
        let _scope = crate::util::begin_map_response_budget_scope();
        for _ in 0..512 {
            serde_json::from_str::<crate::net_info::NetInfo>(&json)
                .expect("within DERPLatency budget");
        }
        let err = serde_json::from_str::<crate::net_info::NetInfo>(&json).unwrap_err();
        assert!(
            err.to_string()
                .contains("map response budget exceeded for derp_latency"),
            "expected DERPLatency budget failure, got: {err}"
        );
    }

    #[test]
    fn fast_rfc3339_utc_deserializes_fractional_z_offsets_null_and_rejects_invalid() {
        use chrono::{DateTime, TimeZone, Utc};

        // Fast Z path: bare seconds, 1-digit, 9-digit, >9-digit fractional nanoseconds, and null.
        let json = r#"{
            "Seq": 1,
            "ControlTime": "2026-02-28T23:59:59.123456789999Z",
            "Node": {
                "ID": 1,
                "StableID": "n1",
                "Name": "h1.tail.ts.net.",
                "Key": "nodekey:0101010101010101010101010101010101010101010101010101010101010101",
                "Created": "2024-02-29T00:00:00Z",
                "KeyExpiry": "2027-07-04T12:34:56.5Z",
                "LastSeen": null
            },
            "PeersChangedPatch": [
                {
                    "NodeID": 1,
                    "KeyExpiry": "2027-07-04T20:34:56+08:00",
                    "LastSeen": "1970-01-01T00:00:00.000000001Z"
                }
            ]
        }"#;
        let resp: MapResponse = serde_json::from_str(json).expect("valid RFC3339 timestamps");
        assert_eq!(
            resp.control_time,
            Some(
                Utc.with_ymd_and_hms(2026, 2, 28, 23, 59, 59)
                    .single()
                    .unwrap()
                    + chrono::Duration::nanoseconds(123_456_789)
            )
        );
        let node = resp.node.expect("node present");
        assert_eq!(
            node.created,
            Utc.with_ymd_and_hms(2024, 2, 29, 0, 0, 0).single().unwrap()
        );
        assert_eq!(
            node.key_expiry,
            Some(
                Utc.with_ymd_and_hms(2027, 7, 4, 12, 34, 56)
                    .single()
                    .unwrap()
                    + chrono::Duration::nanoseconds(500_000_000)
            )
        );
        assert_eq!(node.last_seen, None);
        let patch = resp.peers_changed_patch[0].as_ref().expect("patch present");
        assert_eq!(
            patch.key_expiry,
            Some(
                "2027-07-04T20:34:56+08:00"
                    .parse::<DateTime<Utc>>()
                    .unwrap()
            )
        );
        assert_eq!(
            patch.last_seen,
            Some(DateTime::from_timestamp(0, 1).unwrap())
        );

        // Invalid calendar dates and malformed fractional dot must fail deserialization.
        for bad in [
            "2025-02-29T00:00:00Z",
            "2025-13-01T00:00:00Z",
            "2025-01-01T00:00:00.Z",
            "not-a-timestamp",
        ] {
            let bad_json = format!(r#"{{"Seq":1,"ControlTime":"{bad}"}}"#);
            assert!(
                serde_json::from_str::<MapResponse>(&bad_json).is_err(),
                "expected {bad} to be rejected"
            );
        }
    }
}
