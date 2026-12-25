//! Span kind direction inference for network flows.
//!
//! This module determines the OpenTelemetry [`SpanKind`] for a flow, and the matching
//! `flow.direction`. Both are the observer's inferred direction of the connection,
//! expressed relative to the flow's **source** endpoint (`source.*`): CLIENT means the
//! observer inferred that `source.*` is the connection initiator, SERVER means it
//! inferred that `source.*` is the responder, and INTERNAL means the roles cannot be
//! determined.
//!
//! # How roles are derived
//!
//! `source.*` and `destination.*` are the first packet of the flow as stored in
//! `FlowStats` (`src_ip`, `src_port`, `dst_ip`, `dst_port`): `source.*` is the endpoint
//! that sent the first packet. (The eBPF map key is normalized with the lower IP first,
//! but that key is only used for lookups and the Community ID, not for `source.*`.)
//!
//! Flow records are produced by an observer that is not necessarily an endpoint of the
//! connection (it may be a switch, for example), so the inference does not assume
//! anything about where Mermin sits. Every rule below is evidence about whether
//! `source.*` is the client or the server: a SYN comes from the client, a SYN-ACK from
//! the server, a packet addressed to a listening port from a client, and so on. The
//! rule's result is the source's role.
//!
//! The inferred role is the **source role** and drives the span kind and `flow.direction`.
//!
//! Service-latency attributes need a second, derived value: the **local role**, i.e. the
//! role of the endpoint on the local side of the capture hook (the source on egress, the
//! destination on ingress). [`local_role`] derives it from the source role and the first
//! packet's hook direction (`FlowStats::direction`). It is only meaningful when the
//! capture point is at or next to an endpoint, and is not exported as `flow.direction` or
//! span kind.
//!
//! # Inference Hierarchy
//!
//! The [`DirectionInferrer`] applies rules in priority order:
//!
//! 1. **TCP SYN Sender** (most reliable): If eBPF saw a SYN without ACK on the flow,
//!    whoever sent it is the client. This is direct evidence about this connection and
//!    is authoritative whichever packet came first.
//!
//! 2. **Listen Port State**: If either port of the first packet matches a local
//!    listening port tracked in the eBPF map, the listening side is the server. The map
//!    is a startup snapshot of host-namespace listeners keyed by port and protocol only
//!    (see `listening_ports`), so it is evidence about the port, not about this
//!    connection, and ranks below the SYN sender.
//!
//! 3. **TCP Handshake Flags**: For TCP flows, analyzes the first packet's flags:
//!    - SYN → source is the CLIENT
//!    - SYN-ACK → source is the SERVER
//!
//!    A bare ACK is *not* handled here: it is the third handshake packet only if
//!    Mermin saw the handshake, and it is just as likely to be mid-stream traffic from
//!    either endpoint. It is a last resort, see rule 6.
//!
//! 4. **Port Number Heuristic**: Higher port number is typically the client.
//!
//! 5. **ICMP Type-Based Logic**:
//!    - Request types (Echo Request, Timestamp Request, etc.) → CLIENT
//!    - Reply types (Echo Reply, Timestamp Reply, etc.) → SERVER
//!    - Error/informational types → INTERNAL
//!
//! 6. **TCP ACK-only fallback**: A TCP first packet that is exactly ACK, when nothing
//!    above decided, is treated as the final handshake ACK → source is the CLIENT.
//!    This is a weak guess.
//!
//! 7. **Fallback**: If no rule matches, returns INTERNAL.
//!
//! # Examples
//!
//! ```no_run
//! use std::sync::Arc;
//! use std::time::Duration;
//! use tokio::sync::Mutex;
//! # use mermin::span::direction::DirectionInferrer;
//!
//! # async fn example(listening_ports_map: Arc<Mutex<aya::maps::HashMap<aya::maps::MapData, mermin_common::ListeningPortKey, u8>>>) {
//! let inferrer = DirectionInferrer::new(listening_ports_map);
//!
//! // Use inferrer to analyze flows and determine span kind...
//! # }
//! ```

use std::sync::Arc;

use aya::maps::HashMap as EbpfHashMap;
use mermin_common::{
    Direction, FlowStats, ListeningPortKey,
    ip::IpProto,
    tcp::{TCP_FLAG_ACK, TCP_FLAG_SYN},
};
use opentelemetry::trace::SpanKind;
use tokio::sync::Mutex;
use tracing::warn;

use crate::metrics::{
    self,
    ebpf::{EbpfMapName, EbpfMapOperation, EbpfMapStatus},
};

// ICMP (IPv4) Type Constants
const ICMP_ECHO_REPLY: u8 = 0;
const ICMP_ECHO_REQUEST: u8 = 8;
const ICMP_TIMESTAMP_REQUEST: u8 = 13;
const ICMP_TIMESTAMP_REPLY: u8 = 14;
const ICMP_ADDRESS_MASK_REQUEST: u8 = 17;
const ICMP_ADDRESS_MASK_REPLY: u8 = 18;

// ICMPv6 Type Constants
const ICMPV6_ECHO_REQUEST: u8 = 128;
const ICMPV6_ECHO_REPLY: u8 = 129;
const ICMPV6_MLD_QUERY: u8 = 130;
const ICMPV6_MLD_REPORT: u8 = 131;

/// The observer's inferred direction of a flow, expressed relative to its `source.*`
/// endpoint.
///
/// `Forward` means the observer inferred that `source.*` is the initiator (client) and
/// `destination.*` the responder (server); `Reverse` is the opposite.
///
/// Corresponds to the OTel `flow.direction` semantic convention attribute and is
/// always consistent with the [`SpanKind`] (also relative to `source.*`):
///
/// | `SpanKind` | `FlowDirection` |
/// |------------|-----------------|
/// | Client     | Forward         |
/// | Server     | Reverse         |
/// | Internal   | Unknown         |
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowDirection {
    /// Traffic flows in the initiator→responder direction (client → server).
    Forward,
    /// Traffic flows in the responder→initiator direction (server → client).
    Reverse,
    /// Direction could not be reliably determined.
    Unknown,
}

impl FlowDirection {
    /// Returns the `flow.direction` attribute string value.
    pub fn as_str(self) -> &'static str {
        match self {
            FlowDirection::Forward => "forward",
            FlowDirection::Reverse => "reverse",
            FlowDirection::Unknown => "unknown",
        }
    }
}

impl From<SpanKind> for FlowDirection {
    fn from(kind: SpanKind) -> Self {
        match kind {
            SpanKind::Client => FlowDirection::Forward,
            SpanKind::Server => FlowDirection::Reverse,
            _ => FlowDirection::Unknown,
        }
    }
}

/// Role of the endpoint on the local side of the capture hook, derived from the role of
/// `source.*` (`source_kind`) and the hook the flow's first packet was seen on
/// (`FlowStats::direction`).
///
/// The local endpoint is the source on egress and the destination on ingress, so the
/// result is `source_kind` on egress and its opposite on ingress. Only meaningful when
/// the capture point is at or adjacent to an endpoint. Used solely to gate the
/// local-role dependent `flow.tcp.svc.*` (server) and `flow.tcp.rndtrip.*` (client)
/// attributes; never exported as span kind or `flow.direction`.
pub fn local_role(source_kind: &SpanKind, direction: Direction) -> SpanKind {
    match direction {
        Direction::Egress => source_kind.clone(),
        Direction::Ingress => flip_role(source_kind),
    }
}

/// Swap Client and Server; any other kind (Internal) is unchanged.
fn flip_role(kind: &SpanKind) -> SpanKind {
    match kind {
        SpanKind::Client => SpanKind::Server,
        SpanKind::Server => SpanKind::Client,
        other => other.clone(),
    }
}

/// Rule 2 decision, given which of the first packet's ports are local listening ports.
///
/// Returns the role of `source.*`: a packet addressed to a listening port came from a
/// client, and a packet sent from a listening port came from a server.
/// `dst_listening` takes priority over `src_listening`.
fn classify_listening(src_listening: bool, dst_listening: bool) -> Option<SpanKind> {
    if dst_listening {
        Some(SpanKind::Client)
    } else if src_listening {
        Some(SpanKind::Server)
    } else {
        None
    }
}

/// Direction inference engine
///
/// Determines whether a flow represents CLIENT, SERVER, or INTERNAL traffic
/// by analyzing listening ports, TCP handshake patterns, port numbers, and ICMP types.
pub struct DirectionInferrer {
    listening_ports_map: Arc<Mutex<EbpfHashMap<aya::maps::MapData, ListeningPortKey, u8>>>,
}

impl DirectionInferrer {
    pub fn new(
        listening_ports_map: Arc<Mutex<EbpfHashMap<aya::maps::MapData, ListeningPortKey, u8>>>,
    ) -> Self {
        Self {
            listening_ports_map,
        }
    }

    /// Infer the role of the flow's `source.*` endpoint (CLIENT, SERVER, or INTERNAL).
    ///
    /// Applies the inference rule hierarchy described in the [module-level documentation](self).
    /// The result is the observer's inferred role of `source.*`: use it for the span kind and
    /// `flow.direction`. For local-role dependent measurements such as service latency, pass
    /// it to [`local_role`] together with `stats.direction`.
    #[must_use = "direction inference result must be used to set the span kind"]
    pub async fn infer_from_stats(&self, stats: &FlowStats) -> SpanKind {
        // Each rule produces the role of source.*.
        // Rule 1: direct evidence from this connection beats the port-only snapshot.
        if let Some(source) = Self::check_syn_sender(stats) {
            return source;
        }

        // Rule 2
        if let Some(source) = self.check_listening_port(stats).await {
            return source;
        }

        Self::infer_after_listening_ports(stats)
    }

    /// The whole hierarchy except the listening-port lookup (which needs the eBPF map).
    /// Exists so rule ordering can be tested without a map.
    #[cfg(test)]
    fn infer_without_listening_ports(stats: &FlowStats) -> SpanKind {
        Self::check_syn_sender(stats).unwrap_or_else(|| Self::infer_after_listening_ports(stats))
    }

    /// Rules 3 to 7: everything below the listening-port rule, in priority order.
    fn infer_after_listening_ports(stats: &FlowStats) -> SpanKind {
        if stats.protocol == IpProto::Tcp
            && let Some(source) = Self::check_tcp_handshake(stats)
        {
            return source;
        }

        // Rule 4 compares the first packet's ports, so it also yields the source's role.
        if matches!(stats.protocol, IpProto::Tcp | IpProto::Udp)
            && let Some(source) = Self::check_ephemeral_port(stats.src_port, stats.dst_port)
        {
            return source;
        }

        if matches!(stats.protocol, IpProto::Icmp | IpProto::Ipv6Icmp)
            && let Some(source) = Self::check_icmp_type(stats)
        {
            return source;
        }

        // Weakest TCP evidence: only used when nothing above decided.
        if stats.protocol == IpProto::Tcp
            && let Some(source) = Self::check_tcp_ack_only_fallback(stats)
        {
            return source;
        }

        SpanKind::Internal
    }

    /// Rule 2: Check if either port is in listening ports map
    ///
    /// A packet addressed to a listening port was sent by a client; a packet sent from a
    /// listening port was sent by a server. Ports are taken from the first packet
    /// (`stats.src_port`/`stats.dst_port`), not from the normalized flow key, so they are
    /// in the same frame as `source.*` and `destination.*`.
    ///
    /// - `dst_port` listening → source is the client
    /// - `src_port` listening → source is the server
    ///
    /// The hook direction does not change this conclusion (the original per-hook table
    /// gave the same source role in every case), but it does change how much a match
    /// means: the map only holds this host's listening ports, so a match is solid
    /// evidence when the port is on the local side of the hook (ingress `dst_port`,
    /// egress `src_port`) and only reliable for loopback when it is on the far side.
    ///
    /// Returns the role of **source** as `Some(SpanKind)` when a local
    /// listening port is matched, or `None` when neither port is in the map.
    async fn check_listening_port(&self, stats: &FlowStats) -> Option<SpanKind> {
        let map = self.listening_ports_map.lock().await;

        let lookup_port = |port: u16| -> bool {
            let key = ListeningPortKey {
                port,
                protocol: stats.protocol,
            };

            match map.get(&key, 0) {
                Ok(_) => {
                    metrics::registry::EBPF_MAP_OPS_TOTAL
                        .with_label_values(&[
                            EbpfMapName::ListeningPorts.as_str(),
                            EbpfMapOperation::Read.as_str(),
                            EbpfMapStatus::Ok.as_str(),
                        ])
                        .inc();
                    true
                }
                Err(e) => {
                    let is_not_found = matches!(
                        e,
                        aya::maps::MapError::KeyNotFound | aya::maps::MapError::ElementNotFound
                    );

                    let status = if is_not_found {
                        EbpfMapStatus::NotFound
                    } else {
                        EbpfMapStatus::Error
                    };

                    metrics::registry::EBPF_MAP_OPS_TOTAL
                        .with_label_values(&[
                            EbpfMapName::ListeningPorts.as_str(),
                            EbpfMapOperation::Read.as_str(),
                            status.as_str(),
                        ])
                        .inc();

                    if !is_not_found {
                        warn!(
                            event.name = "ebpf.map_read_failed",
                            map = EbpfMapName::ListeningPorts.as_str(),
                            error.message = %e,
                            "failed to read listening ports map"
                        );
                    }
                    false
                }
            }
        };

        // dst_port takes priority, so skip the src_port lookup when it already matched.
        let dst_listening = lookup_port(stats.dst_port);
        let src_listening = !dst_listening && lookup_port(stats.src_port);

        classify_listening(src_listening, dst_listening)
    }

    /// Rule 1: TCP SYN sender
    ///
    /// eBPF records the direction of the first SYN without ACK seen on the flow
    /// (`FlowStats::tcp_syn_sender`). The SYN is always sent by the client, so the source
    /// is the client when the SYN travelled in the first packet's direction and the
    /// server otherwise. Returns `None` for non-TCP flows and when no SYN was seen.
    fn check_syn_sender(stats: &FlowStats) -> Option<SpanKind> {
        if stats.protocol != IpProto::Tcp {
            return None;
        }
        match stats.tcp_syn_sender {
            FlowStats::TCP_SYN_SENDER_FORWARD => Some(SpanKind::Client),
            FlowStats::TCP_SYN_SENDER_REVERSE => Some(SpanKind::Server),
            _ => None,
        }
    }

    /// Rule 3: TCP handshake analysis using the first packet's flags
    ///
    /// Returns the role of **source**: SYN comes from the client, SYN-ACK from the
    /// server. The capture hook (ingress or egress) does not matter, because the flags
    /// identify who sent the packet (source) regardless of where it was seen.
    ///
    /// A pure ACK is deliberately *not* decided here. It is the third handshake packet
    /// only if the handshake was observed, and otherwise ordinary mid-stream traffic that
    /// either endpoint may have sent, so it must not pre-empt the port heuristic. See
    /// [`Self::check_tcp_ack_only_fallback`].
    ///
    /// Only examines the FIRST packet's flags (`forward_tcp_flags`). A flow that starts
    /// mid-connection returns `None` and falls through to the port heuristic.
    fn check_tcp_handshake(stats: &FlowStats) -> Option<SpanKind> {
        const SYN_ACK: u8 = TCP_FLAG_SYN | TCP_FLAG_ACK;

        let flags = stats.forward_tcp_flags;

        let is_syn_only = (flags & TCP_FLAG_SYN) != 0 && (flags & TCP_FLAG_ACK) == 0;
        let is_syn_ack = (flags & SYN_ACK) == SYN_ACK;

        if is_syn_only {
            return Some(SpanKind::Client);
        }

        if is_syn_ack {
            return Some(SpanKind::Server);
        }

        None
    }

    /// Rule 6: TCP ACK-only fallback (weak evidence)
    ///
    /// A first packet of exactly ACK (no PSH/FIN/RST) is treated as the final handshake
    /// ACK, so the source is the client. It runs after the port and ICMP rules because a
    /// bare ACK is also what a flow re-created after the 20 s idle timeout starts with, in
    /// which case the source can be either endpoint.
    fn check_tcp_ack_only_fallback(stats: &FlowStats) -> Option<SpanKind> {
        (stats.forward_tcp_flags == TCP_FLAG_ACK).then_some(SpanKind::Client)
    }

    /// Rule 4: Port Number Heuristic (ephemeral vs well-known ports)
    ///
    /// Uses Linux's default ephemeral port range (32768-65535) to identify clients.
    /// If one port is ephemeral and the other is not, the ephemeral port is the client.
    /// If both are ephemeral (or both are well-known), uses higher port as tiebreaker.
    ///
    /// Takes the first packet's ports and returns the role of **source**, based on
    /// whether source is the client or server.
    ///
    /// Note: Linux default is 32768-60999 (/proc/sys/net/ipv4/ip_local_port_range).
    /// IANA standard is 49152-65535. We use 32768 to match actual Linux behavior.
    fn check_ephemeral_port(src_port: u16, dst_port: u16) -> Option<SpanKind> {
        const EPHEMERAL_PORT_START: u16 = 32768;

        let src_is_ephemeral = src_port >= EPHEMERAL_PORT_START;
        let dst_is_ephemeral = dst_port >= EPHEMERAL_PORT_START;

        match (src_is_ephemeral, dst_is_ephemeral) {
            // Source is client (ephemeral), destination is server (well-known)
            (true, false) => Some(SpanKind::Client),
            // Source is server (well-known), destination is client (ephemeral)
            (false, true) => Some(SpanKind::Server),
            (true, true) => {
                // Both ephemeral: use higher port as tiebreaker
                if src_port > dst_port {
                    Some(SpanKind::Client)
                } else if dst_port > src_port {
                    Some(SpanKind::Server)
                } else {
                    None
                }
            }
            (false, false) => None,
        }
    }

    /// Rule 5: ICMP Type-Based Logic using the message type
    ///
    /// Requests are sent by the client and replies by the server, so the first packet's
    /// message type identifies the role of source regardless of the capture hook.
    ///
    /// Returns the role of **source**.
    fn check_icmp_type(stats: &FlowStats) -> Option<SpanKind> {
        let icmp_type = stats.icmp_type;
        let is_icmpv6 = stats.protocol == IpProto::Ipv6Icmp;

        let is_request = if is_icmpv6 {
            matches!(icmp_type, ICMPV6_ECHO_REQUEST | ICMPV6_MLD_QUERY)
        } else {
            matches!(
                icmp_type,
                ICMP_ECHO_REQUEST | ICMP_TIMESTAMP_REQUEST | ICMP_ADDRESS_MASK_REQUEST
            )
        };

        let is_reply = if is_icmpv6 {
            matches!(icmp_type, ICMPV6_ECHO_REPLY | ICMPV6_MLD_REPORT)
        } else {
            matches!(
                icmp_type,
                ICMP_ECHO_REPLY | ICMP_TIMESTAMP_REPLY | ICMP_ADDRESS_MASK_REPLY
            )
        };

        if is_request {
            return Some(SpanKind::Client);
        }

        if is_reply {
            return Some(SpanKind::Server);
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use mermin_common::{ConnectionState, Direction, IpVersion, eth::EtherType};

    use super::*;

    fn create_test_stats(protocol: IpProto) -> FlowStats {
        FlowStats {
            first_seen_ns: 0,
            last_seen_ns: 0,
            packets: 1,
            bytes: 100,
            reverse_packets: 0,
            reverse_bytes: 0,
            tcp_syn_ns: 0,
            tcp_syn_ack_ns: 0,
            tcp_last_payload_fwd_ns: 0,
            tcp_last_payload_rev_ns: 0,
            tcp_txn_fwd_sum_ns: 0,
            tcp_txn_rev_sum_ns: 0,
            tcp_txn_fwd_max_ns: 0,
            tcp_txn_rev_max_ns: 0,
            src_ip: [192, 168, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            dst_ip: [192, 168, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ifindex: 1,
            ip_flow_label: 0,
            reverse_ip_flow_label: 0,
            tcp_txn_fwd_count: 0,
            tcp_txn_rev_count: 0,
            tcp_jitter_fwd_ns: 0,
            tcp_jitter_rev_ns: 0,
            tcp_prev_fwd_gap_ns: 0,
            tcp_prev_rev_gap_ns: 0,
            ether_type: EtherType::Ipv4,
            src_port: 50000,
            dst_port: 80,
            src_mac: [0; 6],
            direction: Direction::Egress,
            ip_version: IpVersion::V4,
            protocol,
            ip_dscp: 0,
            ip_ecn: 0,
            ip_ttl: 64,
            reverse_ip_dscp: 0,
            reverse_ip_ecn: 0,
            reverse_ip_ttl: 0,
            forward_metadata_seen: 1,
            reverse_metadata_seen: 0,
            tcp_flags: 0,
            tcp_state: ConnectionState::default(),
            forward_tcp_flags: 0,
            reverse_tcp_flags: 0,
            tcp_syn_sender: 0,
            icmp_type: 0,
            icmp_code: 0,
            reverse_icmp_type: 0,
            reverse_icmp_code: 0,
            pid: 0,
            comm: [0u8; 16],
            tunnel_src_ip: [0; 16],
            tunnel_dst_ip: [0; 16],
            tunnel_src_mac: [0; 6],
            tunnel_id: 0,
            tunnel_src_port: 0,
            tunnel_dst_port: 0,
            tunnel_type: mermin_common::TunnelType::None,
            tunnel_ip_version: mermin_common::IpVersion::Unknown,
        }
    }

    // Rules 3 and 5 identify the role of source, so the capture hook
    // must not change the answer.

    #[test]
    fn test_tcp_handshake_syn_source_is_client() {
        for direction in [Direction::Egress, Direction::Ingress] {
            let mut stats = create_test_stats(IpProto::Tcp);
            stats.direction = direction;
            stats.forward_tcp_flags = 0x02;

            let result = DirectionInferrer::check_tcp_handshake(&stats);
            assert_eq!(result, Some(SpanKind::Client), "direction={direction:?}");
        }
    }

    #[test]
    fn test_tcp_handshake_syn_ack_source_is_server() {
        for direction in [Direction::Egress, Direction::Ingress] {
            let mut stats = create_test_stats(IpProto::Tcp);
            stats.direction = direction;
            stats.forward_tcp_flags = 0x12;

            let result = DirectionInferrer::check_tcp_handshake(&stats);
            assert_eq!(result, Some(SpanKind::Server), "direction={direction:?}");
        }
    }

    #[test]
    fn test_tcp_handshake_pure_ack_is_not_decided() {
        for direction in [Direction::Egress, Direction::Ingress] {
            let mut stats = create_test_stats(IpProto::Tcp);
            stats.direction = direction;
            stats.forward_tcp_flags = 0x10;

            assert_eq!(
                DirectionInferrer::check_tcp_handshake(&stats),
                None,
                "direction={direction:?}"
            );
        }
    }

    #[test]
    fn test_ack_only_fallback_source_is_client() {
        for direction in [Direction::Egress, Direction::Ingress] {
            let mut stats = create_test_stats(IpProto::Tcp);
            stats.direction = direction;
            stats.forward_tcp_flags = 0x10;

            let result = DirectionInferrer::check_tcp_ack_only_fallback(&stats);
            assert_eq!(result, Some(SpanKind::Client), "direction={direction:?}");
        }
    }

    #[test]
    fn test_ack_only_fallback_ignores_other_flags() {
        for flags in [0x00, 0x02, 0x12, 0x18, 0x11, 0x14] {
            let mut stats = create_test_stats(IpProto::Tcp);
            stats.forward_tcp_flags = flags;
            assert_eq!(
                DirectionInferrer::check_tcp_ack_only_fallback(&stats),
                None,
                "flags={flags:#x}"
            );
        }
    }

    #[test]
    fn test_syn_sender_forward_means_source_is_client() {
        let mut stats = create_test_stats(IpProto::Tcp);
        stats.tcp_syn_sender = FlowStats::TCP_SYN_SENDER_FORWARD;
        assert_eq!(
            DirectionInferrer::check_syn_sender(&stats),
            Some(SpanKind::Client)
        );
    }

    #[test]
    fn test_syn_sender_reverse_means_source_is_server() {
        let mut stats = create_test_stats(IpProto::Tcp);
        stats.tcp_syn_sender = FlowStats::TCP_SYN_SENDER_REVERSE;
        assert_eq!(
            DirectionInferrer::check_syn_sender(&stats),
            Some(SpanKind::Server)
        );
    }

    #[test]
    fn test_syn_sender_unknown_is_not_decided() {
        let stats = create_test_stats(IpProto::Tcp);
        assert_eq!(DirectionInferrer::check_syn_sender(&stats), None);
    }

    #[test]
    fn test_ephemeral_port_client() {
        let result = DirectionInferrer::check_ephemeral_port(50000, 80);
        assert_eq!(result, Some(SpanKind::Client));
    }

    #[test]
    fn test_icmp_request_source_is_client() {
        for direction in [Direction::Egress, Direction::Ingress] {
            let mut stats = create_test_stats(IpProto::Icmp);
            stats.direction = direction;
            stats.icmp_type = ICMP_ECHO_REQUEST;

            let result = DirectionInferrer::check_icmp_type(&stats);
            assert_eq!(result, Some(SpanKind::Client), "direction={direction:?}");
        }
    }

    #[test]
    fn test_icmp_reply_source_is_server() {
        for direction in [Direction::Egress, Direction::Ingress] {
            let mut stats = create_test_stats(IpProto::Icmp);
            stats.direction = direction;
            stats.icmp_type = ICMP_ECHO_REPLY;

            let result = DirectionInferrer::check_icmp_type(&stats);
            assert_eq!(result, Some(SpanKind::Server), "direction={direction:?}");
        }
    }

    #[test]
    fn test_icmp_ambiguous_type() {
        let mut stats = create_test_stats(IpProto::Icmp);
        stats.direction = Direction::Egress;
        stats.icmp_type = 3;

        let result = DirectionInferrer::check_icmp_type(&stats);
        assert!(result.is_none());
    }

    #[test]
    fn test_port_heuristic_higher_source() {
        let result = DirectionInferrer::check_ephemeral_port(50000, 80);
        assert_eq!(result, Some(SpanKind::Client));
    }

    #[test]
    fn test_port_heuristic_higher_destination() {
        let result = DirectionInferrer::check_ephemeral_port(80, 50000);
        assert_eq!(result, Some(SpanKind::Server));
    }

    #[test]
    fn test_port_heuristic_both_ephemeral() {
        let result = DirectionInferrer::check_ephemeral_port(50000, 51000);
        assert_eq!(result, Some(SpanKind::Server));
    }

    #[test]
    fn test_port_heuristic_both_well_known() {
        let result = DirectionInferrer::check_ephemeral_port(80, 443);
        assert!(result.is_none());
    }

    #[test]
    fn test_port_heuristic_equal_ports() {
        let result = DirectionInferrer::check_ephemeral_port(8080, 8080);
        assert!(result.is_none());
    }

    #[test]
    fn test_icmpv6_client_egress_request() {
        let mut stats = create_test_stats(IpProto::Ipv6Icmp);
        stats.direction = Direction::Egress;
        stats.icmp_type = ICMPV6_ECHO_REQUEST;

        let result = DirectionInferrer::check_icmp_type(&stats);
        assert_eq!(result, Some(SpanKind::Client));
    }

    #[test]
    fn test_icmpv6_mld_query_egress() {
        let mut stats = create_test_stats(IpProto::Ipv6Icmp);
        stats.direction = Direction::Egress;
        stats.icmp_type = ICMPV6_MLD_QUERY;

        let result = DirectionInferrer::check_icmp_type(&stats);
        assert_eq!(result, Some(SpanKind::Client));
    }

    #[test]
    fn test_icmpv6_server_egress_reply() {
        let mut stats = create_test_stats(IpProto::Ipv6Icmp);
        stats.direction = Direction::Egress;
        stats.icmp_type = ICMPV6_ECHO_REPLY;

        let result = DirectionInferrer::check_icmp_type(&stats);
        assert_eq!(result, Some(SpanKind::Server));
    }

    #[test]
    fn test_tcp_handshake_non_handshake_packet() {
        let mut stats = create_test_stats(IpProto::Tcp);
        stats.direction = Direction::Egress;
        stats.forward_tcp_flags = 0x18;

        let result = DirectionInferrer::check_tcp_handshake(&stats);
        assert!(result.is_none());
    }

    #[test]
    fn test_both_ports_well_known() {
        let result = DirectionInferrer::check_ephemeral_port(80, 443);
        assert!(result.is_none());
    }

    // ---- Source role is independent of the hook; local role follows the hook (issue #639) ----

    const LOWER_IP: [u8; 16] = [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const HIGHER_IP: [u8; 16] = [10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const CLIENT_PORT: u16 = 50000;
    const SERVER_PORT: u16 = 80;

    /// Stats for a first packet sent by the lower IP's endpoint (the server, port 80) or
    /// by the higher IP's endpoint (the client, ephemeral port). Which IP is lower must
    /// not matter to the result: `FlowStats` keeps the packet's original orientation.
    fn stats_with_first_packet(
        protocol: IpProto,
        source_is_lower_ip: bool,
        direction: Direction,
    ) -> FlowStats {
        let mut stats = create_test_stats(protocol);
        stats.direction = direction;
        if source_is_lower_ip {
            stats.src_ip = LOWER_IP;
            stats.dst_ip = HIGHER_IP;
            stats.src_port = SERVER_PORT;
            stats.dst_port = CLIENT_PORT;
        } else {
            stats.src_ip = HIGHER_IP;
            stats.dst_ip = LOWER_IP;
            stats.src_port = CLIENT_PORT;
            stats.dst_port = SERVER_PORT;
        }
        stats
    }

    /// Expected local role when `source.*` has role `source_role`, written out per case
    /// instead of reusing the implementation's helpers.
    ///
    /// The local endpoint is the source on an egress hook and the destination on
    /// ingress.
    fn expected_local_role(source_role: &SpanKind, direction: Direction) -> SpanKind {
        let destination_role = match source_role {
            SpanKind::Client => SpanKind::Server,
            SpanKind::Server => SpanKind::Client,
            other => other.clone(),
        };
        match direction {
            Direction::Egress => source_role.clone(),
            Direction::Ingress => destination_role,
        }
    }

    const BOTH_DIRECTIONS: [Direction; 2] = [Direction::Egress, Direction::Ingress];
    const BOTH_ORIENTATIONS: [bool; 2] = [true, false];

    #[test]
    fn test_source_role_is_independent_of_capture_hook() {
        // A capture point does not have to be an endpoint, so whether the first packet
        // was seen on an ingress or an egress hook must never change the source's role.
        for flags in [0x02, 0x12] {
            let roles: Vec<_> = BOTH_DIRECTIONS
                .iter()
                .map(|&direction| {
                    let mut stats = stats_with_first_packet(IpProto::Tcp, false, direction);
                    stats.forward_tcp_flags = flags;
                    DirectionInferrer::check_tcp_handshake(&stats)
                })
                .collect();
            assert_eq!(roles[0], roles[1], "flags={flags:#x}");
        }
    }

    #[test]
    fn test_flip_role() {
        assert_eq!(flip_role(&SpanKind::Client), SpanKind::Server);
        assert_eq!(flip_role(&SpanKind::Server), SpanKind::Client);
        assert_eq!(flip_role(&SpanKind::Internal), SpanKind::Internal);
    }

    #[test]
    fn test_issue_639_syn_sent_by_higher_ip() {
        // The client has the higher IP and sends the SYN, so source.* is the client and the
        // span is CLIENT / Forward. Before the
        // fix source.* was the lower IP (the server) and the span was reported as CLIENT.
        // This holds on either hook, e.g. at a switch that only sees the packet in transit.
        for direction in BOTH_DIRECTIONS {
            let mut stats = stats_with_first_packet(IpProto::Tcp, false, direction);
            stats.forward_tcp_flags = 0x02;

            let source = DirectionInferrer::check_tcp_handshake(&stats).unwrap();

            assert_eq!(source, SpanKind::Client, "direction={direction:?}");
            assert_eq!(
                FlowDirection::from(source),
                FlowDirection::Forward,
                "direction={direction:?}"
            );
        }
    }

    #[test]
    fn test_issue_639_syn_ack_source_is_lower_ip() {
        // The server (lower IP) sends the first packet seen, a SYN-ACK (e.g. Mermin
        // started mid-handshake). source.* is the server: SERVER / Reverse.
        for direction in BOTH_DIRECTIONS {
            let mut stats = stats_with_first_packet(IpProto::Tcp, true, direction);
            stats.forward_tcp_flags = 0x12;

            let source = DirectionInferrer::check_tcp_handshake(&stats).unwrap();

            assert_eq!(source, SpanKind::Server, "direction={direction:?}");
            assert_eq!(
                FlowDirection::from(source),
                FlowDirection::Reverse,
                "direction={direction:?}"
            );
        }
    }

    #[test]
    fn test_local_role_follows_capture_hook() {
        // Client sends the SYN. Seen leaving the client (egress) the local side of the
        // hook is the client; seen arriving at the server (ingress) it is the server.
        // The source (the client) is the same either way.
        let mut egress = stats_with_first_packet(IpProto::Tcp, false, Direction::Egress);
        egress.forward_tcp_flags = 0x02;
        let source = DirectionInferrer::check_tcp_handshake(&egress).unwrap();
        assert_eq!(source, SpanKind::Client);
        assert_eq!(local_role(&source, egress.direction), SpanKind::Client);

        let mut ingress = stats_with_first_packet(IpProto::Tcp, false, Direction::Ingress);
        ingress.forward_tcp_flags = 0x02;
        let source = DirectionInferrer::check_tcp_handshake(&ingress).unwrap();
        assert_eq!(source, SpanKind::Client);
        assert_eq!(local_role(&source, ingress.direction), SpanKind::Server);

        // Internal has no local role either.
        for direction in BOTH_DIRECTIONS {
            assert_eq!(
                local_role(&SpanKind::Internal, direction),
                SpanKind::Internal
            );
        }
    }

    #[test]
    fn test_rule3_roles_for_every_handshake_position() {
        // (first-packet flags, role of source)
        let positions = [
            (0x02, SpanKind::Client), // SYN
            (0x12, SpanKind::Server), // SYN-ACK
        ];

        for (flags, source_role) in positions {
            for direction in BOTH_DIRECTIONS {
                for lower in BOTH_ORIENTATIONS {
                    let mut stats = stats_with_first_packet(IpProto::Tcp, lower, direction);
                    stats.forward_tcp_flags = flags;

                    let source = DirectionInferrer::check_tcp_handshake(&stats)
                        .expect("handshake packet must be classified");

                    assert_eq!(
                        source, source_role,
                        "flags={flags:#x} direction={direction:?} source_is_lower_ip={lower}"
                    );
                    assert_eq!(
                        local_role(&source, stats.direction),
                        expected_local_role(&source_role, direction),
                        "flags={flags:#x} direction={direction:?} source_is_lower_ip={lower}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_rule5_roles_for_icmp_request_and_reply() {
        let cases = [
            (IpProto::Icmp, ICMP_ECHO_REQUEST, SpanKind::Client),
            (IpProto::Icmp, ICMP_ECHO_REPLY, SpanKind::Server),
            (IpProto::Ipv6Icmp, ICMPV6_ECHO_REQUEST, SpanKind::Client),
            (IpProto::Ipv6Icmp, ICMPV6_ECHO_REPLY, SpanKind::Server),
        ];

        for (protocol, icmp_type, source_role) in cases {
            for direction in BOTH_DIRECTIONS {
                for lower in BOTH_ORIENTATIONS {
                    let mut stats = stats_with_first_packet(protocol, lower, direction);
                    stats.icmp_type = icmp_type;

                    let source = DirectionInferrer::check_icmp_type(&stats)
                        .expect("request/reply must be classified");

                    assert_eq!(
                        source, source_role,
                        "type={icmp_type} direction={direction:?} source_is_lower_ip={lower}"
                    );
                    assert_eq!(
                        local_role(&source, stats.direction),
                        expected_local_role(&source_role, direction),
                        "type={icmp_type} direction={direction:?} source_is_lower_ip={lower}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_rule4_uses_first_packet_ports_for_either_source() {
        // The first packet's ports decide: the ephemeral side is source when it is
        // the client, regardless of which IP is lower.
        for lower in BOTH_ORIENTATIONS {
            let stats = stats_with_first_packet(IpProto::Tcp, lower, Direction::Egress);
            let source = DirectionInferrer::check_ephemeral_port(stats.src_port, stats.dst_port);

            // Lower IP sends from port 80 (server); higher IP sends from port 50000 (client).
            let expected = if lower {
                SpanKind::Server
            } else {
                SpanKind::Client
            };
            assert_eq!(source, Some(expected), "source_is_lower_ip={lower}");
        }
    }

    #[test]
    fn test_rule2_classify_listening_table() {
        // A packet addressed to a listening port was sent by a client; a packet sent from
        // a listening port was sent by a server.
        assert_eq!(classify_listening(false, true), Some(SpanKind::Client));
        assert_eq!(classify_listening(true, false), Some(SpanKind::Server));
        assert_eq!(classify_listening(false, false), None);
        // dst_port takes priority when both ports are listening.
        assert_eq!(classify_listening(true, true), Some(SpanKind::Client));
    }

    /// The original listening-port table, which returned the role of the endpoint on the local
    /// side of the hook and so depended on the hook direction.
    fn legacy_listening_local_side_role(
        src_listening: bool,
        dst_listening: bool,
        direction: Direction,
    ) -> Option<SpanKind> {
        if dst_listening {
            return Some(match direction {
                Direction::Ingress => SpanKind::Server,
                Direction::Egress => SpanKind::Client,
            });
        }
        if src_listening {
            return Some(match direction {
                Direction::Egress => SpanKind::Server,
                Direction::Ingress => SpanKind::Client,
            });
        }
        None
    }

    #[test]
    fn test_rule2_source_role_matches_legacy_hook_based_table() {
        // Dropping the hook direction from the listening-port rule must not change any outcome: the legacy
        // table's local-side role, translated back to source (the local side is the source
        // on egress and the destination on ingress), is always the source role that
        // `classify_listening` returns.
        for direction in BOTH_DIRECTIONS {
            for src_listening in [false, true] {
                for dst_listening in [false, true] {
                    let legacy_source =
                        legacy_listening_local_side_role(src_listening, dst_listening, direction)
                            .map(|local| match direction {
                                Direction::Egress => local,
                                Direction::Ingress => flip_role(&local),
                            });

                    assert_eq!(
                        classify_listening(src_listening, dst_listening),
                        legacy_source,
                        "src_listening={src_listening} dst_listening={dst_listening} \
                         direction={direction:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_rule2_roles_for_either_source() {
        // A listening port on destination means source is the client; a listening port on
        // source means source is the server.
        let cases = [
            (false, true, SpanKind::Client),
            (true, false, SpanKind::Server),
        ];

        for (src_listening, dst_listening, source_role) in cases {
            for direction in BOTH_DIRECTIONS {
                for lower in BOTH_ORIENTATIONS {
                    let stats = stats_with_first_packet(IpProto::Tcp, lower, direction);
                    let source = classify_listening(src_listening, dst_listening)
                        .expect("listening port must be classified");

                    assert_eq!(
                        source, source_role,
                        "src_listening={src_listening} dst_listening={dst_listening} \
                         direction={direction:?} source_is_lower_ip={lower}"
                    );
                    assert_eq!(
                        local_role(&source, stats.direction),
                        expected_local_role(&source_role, direction),
                        "src_listening={src_listening} dst_listening={dst_listening} \
                         direction={direction:?} source_is_lower_ip={lower}"
                    );
                }
            }
        }
    }

    // ---- Rule ordering (SYN sender, ephemeral ports, ACK-only fallback) ----

    const ACK: u8 = 0x10;

    #[test]
    fn test_mid_stream_ack_from_client_port_uses_ephemeral_rule() {
        // First packet is a mid-stream ACK sent from the ephemeral port: the port rule
        // decides, and the ACK-only guess must not pre-empt it.
        for direction in BOTH_DIRECTIONS {
            let mut stats = stats_with_first_packet(IpProto::Tcp, false, direction);
            stats.forward_tcp_flags = ACK;

            assert_eq!(
                DirectionInferrer::infer_without_listening_ports(&stats),
                SpanKind::Client,
                "direction={direction:?}"
            );
        }
    }

    #[test]
    fn test_mid_stream_ack_from_server_port_is_server() {
        // First packet is a mid-stream ACK sent by the server (well-known source port).
        // The old handshake rule called this a CLIENT; now the port rule says the source is the server.
        for direction in BOTH_DIRECTIONS {
            let mut stats = stats_with_first_packet(IpProto::Tcp, true, direction);
            stats.forward_tcp_flags = ACK;

            assert_eq!(
                DirectionInferrer::infer_without_listening_ports(&stats),
                SpanKind::Server,
                "direction={direction:?}"
            );
        }
    }

    #[test]
    fn test_ack_only_fallback_applies_when_ports_are_inconclusive() {
        let mut stats = create_test_stats(IpProto::Tcp);
        stats.src_port = 80;
        stats.dst_port = 443;
        stats.forward_tcp_flags = ACK;

        assert_eq!(
            DirectionInferrer::infer_without_listening_ports(&stats),
            SpanKind::Client
        );
    }

    #[test]
    fn test_other_mid_stream_flags_with_inconclusive_ports_are_internal() {
        let mut stats = create_test_stats(IpProto::Tcp);
        stats.src_port = 80;
        stats.dst_port = 443;
        stats.forward_tcp_flags = 0x18; // PSH+ACK

        assert_eq!(
            DirectionInferrer::infer_without_listening_ports(&stats),
            SpanKind::Internal
        );
    }

    #[test]
    fn test_syn_sender_overrides_weaker_rules() {
        // The first packet is a data packet from the well-known port, which the port rule
        // alone would call the server, but the SYN travelled in the same direction, so the
        // source is the client.
        let mut stats = stats_with_first_packet(IpProto::Tcp, true, Direction::Egress);
        stats.forward_tcp_flags = 0x18;
        assert_eq!(
            DirectionInferrer::infer_without_listening_ports(&stats),
            SpanKind::Server
        );

        stats.tcp_syn_sender = FlowStats::TCP_SYN_SENDER_FORWARD;
        assert_eq!(
            DirectionInferrer::infer_without_listening_ports(&stats),
            SpanKind::Client
        );

        // SYN sent the other way: the source is the server.
        let mut stats = stats_with_first_packet(IpProto::Tcp, false, Direction::Egress);
        stats.forward_tcp_flags = 0x18;
        stats.tcp_syn_sender = FlowStats::TCP_SYN_SENDER_REVERSE;
        assert_eq!(
            DirectionInferrer::infer_without_listening_ports(&stats),
            SpanKind::Server
        );
    }

    #[test]
    fn test_syn_first_packet_without_syn_sender_is_client() {
        let mut stats = stats_with_first_packet(IpProto::Tcp, false, Direction::Egress);
        stats.forward_tcp_flags = 0x02;
        assert_eq!(
            DirectionInferrer::infer_without_listening_ports(&stats),
            SpanKind::Client
        );
    }

    #[test]
    fn test_syn_sender_is_ignored_for_non_tcp() {
        let mut stats = stats_with_first_packet(IpProto::Udp, true, Direction::Egress);
        stats.tcp_syn_sender = FlowStats::TCP_SYN_SENDER_FORWARD;
        assert_eq!(
            DirectionInferrer::infer_without_listening_ports(&stats),
            SpanKind::Server
        );
    }
}
