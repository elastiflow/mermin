use std::{
    borrow::Cow,
    collections::HashMap,
    net::IpAddr,
    sync::Arc,
    time::{Duration, SystemTime},
};

use mermin_common::{
    ConnectionState, TunnelType,
    eth::EtherType,
    ip::{IpDscp, IpEcn, IpProto},
};
use opentelemetry::{
    KeyValue, StringValue, Value,
    trace::{Span, SpanKind},
};
use serde::{Serialize, Serializer};

use crate::{
    otlp::trace::Traceable,
    span::{direction::FlowDirection, tcp::TcpFlags},
};

/// Flow End Reason based on RFC 5102 IPFIX Information Model
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FlowEndReason {
    /// 0x00: Reserved for future use
    #[default]
    Reserved,
    /// 0x01: The Flow was terminated because it was considered to be idle
    IdleTimeout,
    /// 0x02: The Flow was terminated for reporting purposes while it was still active
    ActiveTimeout,
    /// 0x03: The Flow was terminated because signals indicating the end of the Flow were detected (e.g., TCP FIN flag)
    EndOfFlowDetected,
    /// 0x04: The Flow was terminated because of some external event (e.g., shutdown of the Metering Process)
    #[allow(dead_code)]
    ForcedEnd,
    /// 0x05: The Flow was terminated because of lack of resources available to the Metering Process and/or the Exporting Process
    #[allow(dead_code)]
    LackOfResources,
}

impl FlowEndReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            FlowEndReason::Reserved => "reserved",
            FlowEndReason::IdleTimeout => "idle timeout",
            FlowEndReason::ActiveTimeout => "active timeout",
            FlowEndReason::EndOfFlowDetected => "end of Flow detected",
            FlowEndReason::ForcedEnd => "forced end",
            FlowEndReason::LackOfResources => "lack of resources",
        }
    }

    #[allow(dead_code)]
    pub fn to_u8(self) -> u8 {
        match self {
            FlowEndReason::Reserved => 0x00,
            FlowEndReason::IdleTimeout => 0x01,
            FlowEndReason::ActiveTimeout => 0x02,
            FlowEndReason::EndOfFlowDetected => 0x03,
            FlowEndReason::ForcedEnd => 0x04,
            FlowEndReason::LackOfResources => 0x05,
        }
    }

    #[allow(dead_code)]
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(FlowEndReason::Reserved),
            0x01 => Some(FlowEndReason::IdleTimeout),
            0x02 => Some(FlowEndReason::ActiveTimeout),
            0x03 => Some(FlowEndReason::EndOfFlowDetected),
            0x04 => Some(FlowEndReason::ForcedEnd),
            0x05 => Some(FlowEndReason::LackOfResources),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowSpan {
    // Trace ID for correlating flows with the same community ID
    #[serde(serialize_with = "serialize_option_trace_id")]
    pub trace_id: Option<opentelemetry::trace::TraceId>,
    pub start_time: SystemTime,
    pub end_time: SystemTime,
    /// The observer's inferred direction of the connection, expressed relative to
    /// `source.*`: `Client` means the observer inferred that the source initiated the
    /// connection, `Server` that the source is the responder.
    #[serde(serialize_with = "serialize_span_kind")]
    pub span_kind: SpanKind,
    pub attributes: Arc<SpanAttributes>,

    // eBPF map aggregation fields
    #[serde(skip)]
    pub flow_key: Option<mermin_common::FlowKey>,
    #[serde(skip)]
    pub last_recorded_packets: u64,
    #[serde(skip)]
    pub last_recorded_bytes: u64,
    #[serde(skip)]
    pub last_recorded_reverse_packets: u64,
    #[serde(skip)]
    pub last_recorded_reverse_bytes: u64,
    #[serde(skip)]
    pub boot_time_offset: u64,

    // Timing metadata for polling architecture
    #[serde(skip)]
    pub last_recorded_time: SystemTime,
    #[serde(skip)]
    pub last_activity_time: SystemTime,
    #[serde(skip)]
    pub timeout_duration: Duration,
}

impl FlowSpan {
    /// Returns a mutable reference to the span's attributes.
    ///
    /// Calls [`Arc::make_mut`] internally: if the `Arc` has a unique reference (refcount = 1)
    /// this is allocation-free; otherwise the inner [`SpanAttributes`] is cloned.
    #[must_use]
    pub fn attrs_mut(&mut self) -> &mut SpanAttributes {
        Arc::make_mut(&mut self.attributes)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SpanAttributes {
    // General Flow Attribute
    pub flow_community_id: Arc<str>,
    #[serde(serialize_with = "serialize_flow_direction")]
    pub flow_direction: FlowDirection,
    #[serde(serialize_with = "serialize_connection_state")]
    pub flow_connection_state: Option<ConnectionState>,
    #[serde(serialize_with = "serialize_flow_end_reason")]
    pub flow_end_reason: Option<FlowEndReason>,

    // L2-L4 Attributes
    pub source_address: IpAddr,
    /// Pre-formatted string representation of `source_address`, cached at construction
    /// time so that per-export calls to `record()` can clone the `Arc` cheaply instead
    /// of re-formatting the IP on every export.  Must remain in sync with `source_address`.
    pub source_address_str: Arc<str>,
    pub source_port: u16,
    pub destination_address: IpAddr,
    /// Pre-formatted string representation of `destination_address`. Same caching
    /// rationale as `source_address_str`.
    pub destination_address_str: Arc<str>,
    pub destination_port: u16,
    #[serde(serialize_with = "serialize_ip_proto")]
    pub network_transport: IpProto,
    #[serde(serialize_with = "serialize_ether_type")]
    pub network_type: EtherType,
    pub network_interface_index: Option<u32>,
    pub network_interface_name: Option<Arc<str>>,
    pub network_interface_mac: Option<Arc<str>>,
    pub flow_ip_dscp_id: Option<u8>,
    pub flow_ip_ecn_id: Option<u8>,
    pub flow_ip_ttl: Option<u8>,
    pub flow_ip_flow_label: Option<u32>,
    pub flow_reverse_ip_dscp_id: Option<u8>,
    pub flow_reverse_ip_ecn_id: Option<u8>,
    pub flow_reverse_ip_ttl: Option<u8>,
    pub flow_reverse_ip_flow_label: Option<u32>,
    pub flow_icmp_type_id: Option<u8>,
    pub flow_icmp_code_id: Option<u8>,
    pub flow_reverse_icmp_type_id: Option<u8>,
    pub flow_reverse_icmp_code_id: Option<u8>,
    pub flow_tcp_flags_bits: Option<u8>,
    pub flow_reverse_tcp_flags_bits: Option<u8>,

    // Process Attributes (from eBPF LSM hooks)
    /// PID of the process that created/owns this flow (None if unknown)
    pub process_pid: Option<u32>,
    /// Executable name of the process (TASK_COMM_LEN, None if unknown)
    pub process_executable_name: Option<Arc<str>>,

    // Flow Metrics
    pub flow_bytes_delta: i64,
    pub flow_bytes_total: i64,
    pub flow_packets_delta: i64,
    pub flow_packets_total: i64,
    pub flow_reverse_bytes_delta: i64,
    pub flow_reverse_bytes_total: i64,
    pub flow_reverse_packets_delta: i64,
    pub flow_reverse_packets_total: i64,

    // Performance Metrics
    /// SYN to SYN+ACK time at the capture point (network delay plus server accept time).
    /// Only set when Mermin saw both packets.
    pub flow_tcp_handshake_latency: Option<i64>,
    /// Mean request-to-response time when the capture point is on the server side
    /// (mostly application processing time). Cumulative over the flow's lifetime so far.
    pub flow_tcp_svc_latency: Option<i64>,
    /// Smoothed variation between consecutive request-to-response times (server side).
    pub flow_tcp_svc_jitter: Option<i64>,
    /// Mean request-to-response time when the capture point is on the client side
    /// (network time plus server processing time). This is not a TCP round-trip time
    /// measured from data segments to their ACKs. Idle gaps between a response and the
    /// next request are excluded. Cumulative over the flow's lifetime so far.
    pub flow_tcp_rndtrip_latency: Option<i64>,
    /// Smoothed variation between consecutive request-to-response times (client side).
    pub flow_tcp_rndtrip_jitter: Option<i64>,
    /// Number of request-to-response gaps behind `svc`/`rndtrip` latency. Use it to
    /// weight the mean.
    pub flow_tcp_txn_count: Option<i64>,
    /// Largest single request-to-response gap observed (nanoseconds).
    pub flow_tcp_txn_latency_max: Option<i64>,

    /// Set only for tunneled, IP-in-IP, or IPsec flows, so normal tracked flows don't pay for it.
    #[serde(flatten)]
    pub tunnel: Option<Box<TunnelAttributes>>,

    /// Set by the decorator once a span leaves the flow store, so tracked flows don't pay for it.
    #[serde(flatten)]
    pub k8s: Option<Box<K8sAttributes>>,
}

/// Tunnel, IP-in-IP, and IPsec encapsulation attributes.
#[derive(Debug, Clone, Default, Serialize)]
pub struct TunnelAttributes {
    // IPsec Attributes
    pub flow_ipsec_ah_spi: Option<u32>,
    pub flow_ipsec_esp_spi: Option<u32>,
    pub flow_ipsec_sender_index: Option<u32>,
    pub flow_ipsec_receiver_index: Option<u32>,

    // Ip-in-Ip Attributes
    #[serde(serialize_with = "serialize_option_ether_type")]
    pub ipip_network_type: Option<EtherType>,
    #[serde(serialize_with = "serialize_option_ip_proto")]
    pub ipip_network_transport: Option<IpProto>,
    pub ipip_source_address: Option<Arc<str>>,
    pub ipip_destination_address: Option<Arc<str>>,

    // Tunnel Attributes
    #[serde(serialize_with = "serialize_option_tunnel_type")]
    pub tunnel_type: Option<TunnelType>,
    pub tunnel_network_interface_mac: Option<Arc<str>>,
    #[serde(serialize_with = "serialize_option_ether_type")]
    pub tunnel_network_type: Option<EtherType>,
    #[serde(serialize_with = "serialize_option_ip_proto")]
    pub tunnel_network_transport: Option<IpProto>,
    pub tunnel_source_address: Option<Arc<str>>,
    pub tunnel_source_port: Option<u16>,
    pub tunnel_destination_address: Option<Arc<str>>,
    pub tunnel_destination_port: Option<u16>,
    pub tunnel_id: Option<u32>,
    pub tunnel_ipsec_ah_spi: Option<u32>,
}

/// Kubernetes and container attributes added at export.
#[derive(Debug, Clone, Default, Serialize)]
pub struct K8sAttributes {
    pub source_k8s_cluster_name: Option<Arc<str>>,
    pub source_k8s_cluster_uid: Option<Arc<str>>,
    pub source_k8s_node_annotations: Option<HashMap<String, Arc<str>>>,
    pub source_k8s_node_name: Option<Arc<str>>,
    pub source_k8s_node_uid: Option<Arc<str>>,
    pub source_k8s_namespace_name: Option<Arc<str>>,
    pub source_k8s_pod_annotations: Option<HashMap<String, Arc<str>>>,
    pub source_k8s_pod_name: Option<Arc<str>>,
    pub source_k8s_pod_uid: Option<Arc<str>>,
    pub source_k8s_container_name: Option<Arc<str>>,
    pub source_k8s_deployment_annotations: Option<HashMap<String, Arc<str>>>,
    pub source_k8s_deployment_name: Option<Arc<str>>,
    pub source_k8s_deployment_uid: Option<Arc<str>>,
    pub source_k8s_replicaset_annotations: Option<HashMap<String, Arc<str>>>,
    pub source_k8s_replicaset_name: Option<Arc<str>>,
    pub source_k8s_replicaset_uid: Option<Arc<str>>,
    pub source_k8s_statefulset_annotations: Option<HashMap<String, Arc<str>>>,
    pub source_k8s_statefulset_name: Option<Arc<str>>,
    pub source_k8s_statefulset_uid: Option<Arc<str>>,
    pub source_k8s_daemonset_annotations: Option<HashMap<String, Arc<str>>>,
    pub source_k8s_daemonset_name: Option<Arc<str>>,
    pub source_k8s_daemonset_uid: Option<Arc<str>>,
    pub source_k8s_job_annotations: Option<HashMap<String, Arc<str>>>,
    pub source_k8s_job_name: Option<Arc<str>>,
    pub source_k8s_job_uid: Option<Arc<str>>,
    pub source_k8s_cronjob_annotations: Option<HashMap<String, Arc<str>>>,
    pub source_k8s_cronjob_name: Option<Arc<str>>,
    pub source_k8s_cronjob_uid: Option<Arc<str>>,
    pub source_k8s_service_annotations: Option<HashMap<String, Arc<str>>>,
    pub source_k8s_service_name: Option<Arc<str>>,
    pub source_k8s_service_uid: Option<Arc<str>>,
    pub destination_k8s_cluster_name: Option<Arc<str>>,
    pub destination_k8s_cluster_uid: Option<Arc<str>>,
    pub destination_k8s_node_annotations: Option<HashMap<String, Arc<str>>>,
    pub destination_k8s_node_name: Option<Arc<str>>,
    pub destination_k8s_node_uid: Option<Arc<str>>,
    pub destination_k8s_namespace_name: Option<Arc<str>>,
    pub destination_k8s_pod_annotations: Option<HashMap<String, Arc<str>>>,
    pub destination_k8s_pod_name: Option<Arc<str>>,
    pub destination_k8s_pod_uid: Option<Arc<str>>,
    pub destination_k8s_container_name: Option<Arc<str>>,
    pub destination_k8s_deployment_annotations: Option<HashMap<String, Arc<str>>>,
    pub destination_k8s_deployment_name: Option<Arc<str>>,
    pub destination_k8s_deployment_uid: Option<Arc<str>>,
    pub destination_k8s_replicaset_annotations: Option<HashMap<String, Arc<str>>>,
    pub destination_k8s_replicaset_name: Option<Arc<str>>,
    pub destination_k8s_replicaset_uid: Option<Arc<str>>,
    pub destination_k8s_statefulset_annotations: Option<HashMap<String, Arc<str>>>,
    pub destination_k8s_statefulset_name: Option<Arc<str>>,
    pub destination_k8s_statefulset_uid: Option<Arc<str>>,
    pub destination_k8s_daemonset_annotations: Option<HashMap<String, Arc<str>>>,
    pub destination_k8s_daemonset_name: Option<Arc<str>>,
    pub destination_k8s_daemonset_uid: Option<Arc<str>>,
    pub destination_k8s_job_annotations: Option<HashMap<String, Arc<str>>>,
    pub destination_k8s_job_name: Option<Arc<str>>,
    pub destination_k8s_job_uid: Option<Arc<str>>,
    pub destination_k8s_cronjob_annotations: Option<HashMap<String, Arc<str>>>,
    pub destination_k8s_cronjob_name: Option<Arc<str>>,
    pub destination_k8s_cronjob_uid: Option<Arc<str>>,
    pub destination_k8s_service_annotations: Option<HashMap<String, Arc<str>>>,
    pub destination_k8s_service_name: Option<Arc<str>>,
    pub destination_k8s_service_uid: Option<Arc<str>>,
    pub network_policies_ingress: Option<Vec<String>>,
    pub network_policies_egress: Option<Vec<String>>,
    /// Container runtime name for source (e.g., from Docker/containerd).
    /// Distinct from source_k8s_container_name which comes from Pod spec.
    pub source_container_name: Option<Arc<str>>,
    pub source_container_image_name: Option<Arc<str>>,
    /// Container runtime name for destination (e.g., from Docker/containerd).
    /// Distinct from destination_k8s_container_name which comes from Pod spec.
    pub destination_container_name: Option<Arc<str>>,
    pub destination_container_image_name: Option<Arc<str>>,
}

impl Default for SpanAttributes {
    fn default() -> Self {
        Self {
            flow_community_id: Arc::from(""),
            flow_direction: FlowDirection::Unknown,
            flow_connection_state: None,
            flow_end_reason: None,
            source_address: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            source_address_str: Arc::from("0.0.0.0"),
            source_port: 0,
            destination_address: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            destination_address_str: Arc::from("0.0.0.0"),
            destination_port: 0,
            network_transport: IpProto::default(),
            network_type: EtherType::default(),
            network_interface_index: None,
            network_interface_name: None,
            network_interface_mac: None,
            flow_ip_dscp_id: None,
            flow_ip_ecn_id: None,
            flow_ip_ttl: None,
            flow_ip_flow_label: None,
            flow_reverse_ip_dscp_id: None,
            flow_reverse_ip_ecn_id: None,
            flow_reverse_ip_ttl: None,
            flow_reverse_ip_flow_label: None,
            flow_icmp_type_id: None,
            flow_icmp_code_id: None,
            flow_reverse_icmp_type_id: None,
            flow_reverse_icmp_code_id: None,
            flow_tcp_flags_bits: None,
            flow_reverse_tcp_flags_bits: None,
            process_pid: None,
            process_executable_name: None,
            flow_bytes_delta: 0,
            flow_bytes_total: 0,
            flow_packets_delta: 0,
            flow_packets_total: 0,
            flow_reverse_bytes_delta: 0,
            flow_reverse_bytes_total: 0,
            flow_reverse_packets_delta: 0,
            flow_reverse_packets_total: 0,
            flow_tcp_handshake_latency: None,
            flow_tcp_svc_latency: None,
            flow_tcp_svc_jitter: None,
            flow_tcp_rndtrip_latency: None,
            flow_tcp_rndtrip_jitter: None,
            flow_tcp_txn_count: None,
            flow_tcp_txn_latency_max: None,
            tunnel: None,
            k8s: None,
        }
    }
}

impl Traceable for FlowSpan {
    fn trace_id(&self) -> Option<opentelemetry::trace::TraceId> {
        self.trace_id
    }

    fn start_time(&self) -> SystemTime {
        self.start_time
    }

    fn end_time(&self) -> SystemTime {
        self.end_time
    }

    fn name(&self) -> Option<Cow<'static, str>> {
        let s = match (
            self.attributes.network_type,
            self.attributes.network_transport,
        ) {
            (EtherType::Ipv4, IpProto::Tcp) => "flow_ipv4_tcp",
            (EtherType::Ipv4, IpProto::Udp) => "flow_ipv4_udp",
            (EtherType::Ipv4, IpProto::Icmp) => "flow_ipv4_icmp",
            (EtherType::Ipv4, IpProto::Sctp) => "flow_ipv4_sctp",
            (EtherType::Ipv4, IpProto::Gre) => "flow_ipv4_gre",
            (EtherType::Ipv4, IpProto::Esp) => "flow_ipv4_esp",
            (EtherType::Ipv4, IpProto::Ah) => "flow_ipv4_ah",
            (EtherType::Ipv4, IpProto::Rsvp) => "flow_ipv4_rsvp",
            (EtherType::Ipv6, IpProto::Tcp) => "flow_ipv6_tcp",
            (EtherType::Ipv6, IpProto::Udp) => "flow_ipv6_udp",
            (EtherType::Ipv6, IpProto::Ipv6Icmp) => "flow_ipv6_icmpv6",
            (EtherType::Ipv6, IpProto::Sctp) => "flow_ipv6_sctp",
            (EtherType::Ipv6, IpProto::Gre) => "flow_ipv6_gre",
            (EtherType::Ipv6, IpProto::Esp) => "flow_ipv6_esp",
            (EtherType::Ipv6, IpProto::Ah) => "flow_ipv6_ah",
            (EtherType::Arp, _) => "flow_arp",
            _ => {
                return Some(Cow::Owned(format!(
                    "flow_{}_{}",
                    self.attributes.network_type.as_str(),
                    self.attributes.network_transport.as_str(),
                )));
            }
        };
        Some(Cow::Borrowed(s))
    }

    fn span_kind(&self) -> opentelemetry::trace::SpanKind {
        self.span_kind.clone()
    }

    fn record(&self, mut span: opentelemetry_sdk::trace::Span) -> opentelemetry_sdk::trace::Span {
        let mut kvs = Vec::with_capacity(115);
        let no_k8s = K8sAttributes::default();
        let k8s = self.attributes.k8s.as_deref().unwrap_or(&no_k8s);

        macro_rules! flatten_annotations {
            ($prefix:literal, $map:expr) => {
                if let Some(ref map) = $map {
                    for (key, value) in map {
                        let attr_key = format!("{}.{}", $prefix, key);
                        kvs.push(KeyValue::new(attr_key, Arc::clone(value)));
                    }
                }
            };
        }

        kvs.push(KeyValue::new(
            "flow.community_id",
            self.attributes.flow_community_id.clone(),
        ));
        kvs.push(KeyValue::new(
            "flow.direction",
            self.attributes.flow_direction.as_str(),
        ));
        kvs.push(KeyValue::new(
            "network.type",
            self.attributes.network_type.as_str(),
        ));
        kvs.push(KeyValue::new(
            "network.transport",
            self.attributes.network_transport.as_str(),
        ));
        kvs.push(KeyValue::new(
            "source.address",
            Arc::clone(&self.attributes.source_address_str),
        ));
        kvs.push(KeyValue::new(
            "source.port",
            self.attributes.source_port as i64,
        ));
        kvs.push(KeyValue::new(
            "destination.address",
            Arc::clone(&self.attributes.destination_address_str),
        ));
        kvs.push(KeyValue::new(
            "destination.port",
            self.attributes.destination_port as i64,
        ));
        kvs.push(KeyValue::new(
            "flow.bytes.delta",
            self.attributes.flow_bytes_delta,
        ));
        kvs.push(KeyValue::new(
            "flow.bytes.total",
            self.attributes.flow_bytes_total,
        ));
        kvs.push(KeyValue::new(
            "flow.packets.delta",
            self.attributes.flow_packets_delta,
        ));
        kvs.push(KeyValue::new(
            "flow.packets.total",
            self.attributes.flow_packets_total,
        ));
        kvs.push(KeyValue::new(
            "flow.reverse.bytes.delta",
            self.attributes.flow_reverse_bytes_delta,
        ));
        kvs.push(KeyValue::new(
            "flow.reverse.bytes.total",
            self.attributes.flow_reverse_bytes_total,
        ));
        kvs.push(KeyValue::new(
            "flow.reverse.packets.delta",
            self.attributes.flow_reverse_packets_delta,
        ));
        kvs.push(KeyValue::new(
            "flow.reverse.packets.total",
            self.attributes.flow_reverse_packets_total,
        ));
        if let Some(ref value) = self.attributes.flow_connection_state {
            kvs.push(KeyValue::new("flow.connection.state", value.as_str()));
        }
        if let Some(ref value) = self.attributes.flow_end_reason {
            kvs.push(KeyValue::new("flow.end_reason", value.as_str()));
        }
        if let Some(value) = self.attributes.network_interface_index {
            kvs.push(KeyValue::new("network.interface.index", value as i64));
        }
        if let Some(ref value) = self.attributes.network_interface_name {
            kvs.push(KeyValue::new("network.interface.name", Arc::clone(value)));
        }
        if let Some(ref value) = self.attributes.network_interface_mac {
            kvs.push(KeyValue::new("network.interface.mac", Arc::clone(value)));
        }
        if let Some(value) = self.attributes.flow_ip_dscp_id {
            kvs.push(KeyValue::new("flow.ip.dscp.id", value as i64));
            kvs.push(KeyValue::new(
                "flow.ip.dscp.name",
                IpDscp::try_from_u8(value).unwrap_or_default().as_str(),
            ));
        }
        if let Some(value) = self.attributes.flow_ip_ecn_id {
            kvs.push(KeyValue::new("flow.ip.ecn.id", value as i64));
            kvs.push(KeyValue::new(
                "flow.ip.ecn.name",
                IpEcn::try_from_u8(value).unwrap_or_default().as_str(),
            ));
        }
        if let Some(value) = self.attributes.flow_ip_ttl {
            kvs.push(KeyValue::new("flow.ip.ttl", value as i64));
        }
        if let Some(value) = self.attributes.flow_ip_flow_label {
            kvs.push(KeyValue::new("flow.ip.flow_label", value as i64));
        }
        if let Some(value) = self.attributes.flow_reverse_ip_ttl {
            kvs.push(KeyValue::new("flow.reverse.ip.ttl", value as i64));
        }
        if let Some(value) = self.attributes.flow_reverse_ip_dscp_id {
            kvs.push(KeyValue::new("flow.reverse.ip.dscp.id", value as i64));
        }
        if let Some(value) = self.attributes.flow_reverse_ip_ecn_id {
            kvs.push(KeyValue::new("flow.reverse.ip.ecn.id", value as i64));
        }
        if let Some(value) = self.attributes.flow_reverse_ip_flow_label {
            kvs.push(KeyValue::new("flow.reverse.ip.flow_label", value as i64));
        }
        let is_icmp = self.attributes.network_transport == IpProto::Icmp;
        let is_icmpv6 = self.attributes.network_transport == IpProto::Ipv6Icmp;
        if let Some(type_id) = self.attributes.flow_icmp_type_id {
            kvs.push(KeyValue::new("flow.icmp.type.id", type_id as i64));
            if let Some(name) = icmp_type_name(is_icmp, is_icmpv6, type_id) {
                kvs.push(KeyValue::new("flow.icmp.type.name", name));
            }
        }
        if let Some(code_id) = self.attributes.flow_icmp_code_id {
            kvs.push(KeyValue::new("flow.icmp.code.id", code_id as i64));
            if let Some(type_id) = self.attributes.flow_icmp_type_id
                && let Some(name) = icmp_code_name(is_icmp, is_icmpv6, type_id, code_id)
            {
                kvs.push(KeyValue::new("flow.icmp.code.name", name));
            }
        }
        if let Some(type_id) = self.attributes.flow_reverse_icmp_type_id {
            kvs.push(KeyValue::new("flow.reverse.icmp.type.id", type_id as i64));
            if let Some(name) = icmp_type_name(is_icmp, is_icmpv6, type_id) {
                kvs.push(KeyValue::new("flow.reverse.icmp.type.name", name));
            }
        }
        if let Some(code_id) = self.attributes.flow_reverse_icmp_code_id {
            kvs.push(KeyValue::new("flow.reverse.icmp.code.id", code_id as i64));
            if let Some(type_id) = self.attributes.flow_reverse_icmp_type_id
                && let Some(name) = icmp_code_name(is_icmp, is_icmpv6, type_id, code_id)
            {
                kvs.push(KeyValue::new("flow.reverse.icmp.code.name", name));
            }
        }
        if let Some(value) = self.attributes.flow_tcp_flags_bits {
            kvs.push(KeyValue::new("flow.tcp.flags.bits", value as i64));
            let flag_values: Vec<StringValue> = TcpFlags::flags_from_bits(value)
                .map(|f| StringValue::from(f.as_str()))
                .collect();
            kvs.push(KeyValue::new(
                "flow.tcp.flags.tags",
                Value::Array(flag_values.into()),
            ));
        }
        if let Some(value) = self.attributes.flow_reverse_tcp_flags_bits {
            kvs.push(KeyValue::new("flow.reverse.tcp.flags.bits", value as i64));
            let flag_values: Vec<StringValue> = TcpFlags::flags_from_bits(value)
                .map(|f| StringValue::from(f.as_str()))
                .collect();
            kvs.push(KeyValue::new(
                "flow.reverse.tcp.flags.tags",
                Value::Array(flag_values.into()),
            ));
        }
        if let Some(value) = self.attributes.flow_tcp_handshake_latency {
            kvs.push(KeyValue::new("flow.tcp.handshake.latency", value));
        }
        if let Some(value) = self.attributes.flow_tcp_svc_latency {
            kvs.push(KeyValue::new("flow.tcp.svc.latency", value));
        }
        if let Some(value) = self.attributes.flow_tcp_svc_jitter {
            kvs.push(KeyValue::new("flow.tcp.svc.jitter", value));
        }
        if let Some(value) = self.attributes.flow_tcp_rndtrip_latency {
            kvs.push(KeyValue::new("flow.tcp.rndtrip.latency", value));
        }
        if let Some(value) = self.attributes.flow_tcp_rndtrip_jitter {
            kvs.push(KeyValue::new("flow.tcp.rndtrip.jitter", value));
        }
        if let Some(value) = self.attributes.flow_tcp_txn_count {
            kvs.push(KeyValue::new("flow.tcp.txn.count", value));
        }
        if let Some(value) = self.attributes.flow_tcp_txn_latency_max {
            kvs.push(KeyValue::new("flow.tcp.txn.latency.max", value));
        }
        if let Some(ref tunnel) = self.attributes.tunnel {
            if let Some(value) = tunnel.flow_ipsec_ah_spi {
                kvs.push(KeyValue::new("flow.ipsec.ah.spi", value as i64));
            }
            if let Some(value) = tunnel.flow_ipsec_esp_spi {
                kvs.push(KeyValue::new("flow.ipsec.esp.spi", value as i64));
            }
            if let Some(value) = tunnel.flow_ipsec_sender_index {
                kvs.push(KeyValue::new("flow.ipsec.sender.index", value as i64));
            }
            if let Some(value) = tunnel.flow_ipsec_receiver_index {
                kvs.push(KeyValue::new("flow.ipsec.receiver.index", value as i64));
            }
            if let Some(ref value) = tunnel.ipip_network_type {
                kvs.push(KeyValue::new("ipip.network.type", value.as_str()));
            }
            if let Some(ref value) = tunnel.ipip_network_transport {
                kvs.push(KeyValue::new("ipip.network.transport", value.as_str()));
            }
            if let Some(ref value) = tunnel.ipip_source_address {
                kvs.push(KeyValue::new("ipip.source.address", Arc::clone(value)));
            }
            if let Some(ref value) = tunnel.ipip_destination_address {
                kvs.push(KeyValue::new("ipip.destination.address", Arc::clone(value)));
            }
            if let Some(ref value) = tunnel.tunnel_type {
                kvs.push(KeyValue::new("tunnel.type", value.as_str()));
            }
            if let Some(ref value) = tunnel.tunnel_network_interface_mac {
                kvs.push(KeyValue::new(
                    "tunnel.network.interface.mac",
                    Arc::clone(value),
                ));
            }
            if let Some(value) = tunnel.tunnel_network_type {
                kvs.push(KeyValue::new("tunnel.network.type", value.as_str()));
            }
            if let Some(value) = tunnel.tunnel_network_transport {
                kvs.push(KeyValue::new("tunnel.network.transport", value.as_str()));
            }
            if let Some(ref value) = tunnel.tunnel_source_address {
                kvs.push(KeyValue::new("tunnel.source.address", Arc::clone(value)));
            }
            if let Some(value) = tunnel.tunnel_source_port {
                kvs.push(KeyValue::new("tunnel.source.port", value as i64));
            }
            if let Some(ref value) = tunnel.tunnel_destination_address {
                kvs.push(KeyValue::new(
                    "tunnel.destination.address",
                    Arc::clone(value),
                ));
            }
            if let Some(value) = tunnel.tunnel_destination_port {
                kvs.push(KeyValue::new("tunnel.destination.port", value as i64));
            }
            if let Some(value) = tunnel.tunnel_id {
                kvs.push(KeyValue::new("tunnel.id", value as i64));
            }
            if let Some(value) = tunnel.tunnel_ipsec_ah_spi {
                kvs.push(KeyValue::new("tunnel.ipsec.ah.spi", value as i64));
            }
        }
        if let Some(ref value) = k8s.source_k8s_cluster_name {
            kvs.push(KeyValue::new("source.k8s.cluster.name", Arc::clone(value)));
        }
        if let Some(ref value) = k8s.source_k8s_cluster_uid {
            kvs.push(KeyValue::new("source.k8s.cluster.uid", Arc::clone(value)));
        }
        flatten_annotations!(
            "source.k8s.node.annotations",
            k8s.source_k8s_node_annotations
        );
        if let Some(ref value) = k8s.source_k8s_node_name {
            kvs.push(KeyValue::new("source.k8s.node.name", Arc::clone(value)));
        }
        if let Some(ref value) = k8s.source_k8s_node_uid {
            kvs.push(KeyValue::new("source.k8s.node.uid", Arc::clone(value)));
        }
        if let Some(ref value) = k8s.source_k8s_namespace_name {
            kvs.push(KeyValue::new(
                "source.k8s.namespace.name",
                Arc::clone(value),
            ));
        }
        flatten_annotations!("source.k8s.pod.annotations", k8s.source_k8s_pod_annotations);
        if let Some(ref value) = k8s.source_k8s_pod_name {
            kvs.push(KeyValue::new("source.k8s.pod.name", Arc::clone(value)));
        }
        if let Some(ref value) = k8s.source_k8s_pod_uid {
            kvs.push(KeyValue::new("source.k8s.pod.uid", Arc::clone(value)));
        }
        if let Some(ref value) = k8s.source_k8s_container_name {
            kvs.push(KeyValue::new(
                "source.k8s.container.name",
                Arc::clone(value),
            ));
        }
        flatten_annotations!(
            "source.k8s.deployment.annotations",
            k8s.source_k8s_deployment_annotations
        );
        if let Some(ref value) = k8s.source_k8s_deployment_name {
            kvs.push(KeyValue::new(
                "source.k8s.deployment.name",
                Arc::clone(value),
            ));
        }
        if let Some(ref value) = k8s.source_k8s_deployment_uid {
            kvs.push(KeyValue::new(
                "source.k8s.deployment.uid",
                Arc::clone(value),
            ));
        }
        flatten_annotations!(
            "source.k8s.replicaset.annotations",
            k8s.source_k8s_replicaset_annotations
        );
        if let Some(ref value) = k8s.source_k8s_replicaset_name {
            kvs.push(KeyValue::new(
                "source.k8s.replicaset.name",
                Arc::clone(value),
            ));
        }
        if let Some(ref value) = k8s.source_k8s_replicaset_uid {
            kvs.push(KeyValue::new(
                "source.k8s.replicaset.uid",
                Arc::clone(value),
            ));
        }
        flatten_annotations!(
            "source.k8s.statefulset.annotations",
            k8s.source_k8s_statefulset_annotations
        );
        if let Some(ref value) = k8s.source_k8s_statefulset_name {
            kvs.push(KeyValue::new(
                "source.k8s.statefulset.name",
                Arc::clone(value),
            ));
        }
        if let Some(ref value) = k8s.source_k8s_statefulset_uid {
            kvs.push(KeyValue::new(
                "source.k8s.statefulset.uid",
                Arc::clone(value),
            ));
        }
        flatten_annotations!(
            "source.k8s.daemonset.annotations",
            k8s.source_k8s_daemonset_annotations
        );
        if let Some(ref value) = k8s.source_k8s_daemonset_name {
            kvs.push(KeyValue::new(
                "source.k8s.daemonset.name",
                Arc::clone(value),
            ));
        }
        if let Some(ref value) = k8s.source_k8s_daemonset_uid {
            kvs.push(KeyValue::new("source.k8s.daemonset.uid", Arc::clone(value)));
        }
        flatten_annotations!("source.k8s.job.annotations", k8s.source_k8s_job_annotations);
        if let Some(ref value) = k8s.source_k8s_job_name {
            kvs.push(KeyValue::new("source.k8s.job.name", Arc::clone(value)));
        }
        if let Some(ref value) = k8s.source_k8s_job_uid {
            kvs.push(KeyValue::new("source.k8s.job.uid", Arc::clone(value)));
        }
        flatten_annotations!(
            "source.k8s.cronjob.annotations",
            k8s.source_k8s_cronjob_annotations
        );
        if let Some(ref value) = k8s.source_k8s_cronjob_name {
            kvs.push(KeyValue::new("source.k8s.cronjob.name", Arc::clone(value)));
        }
        if let Some(ref value) = k8s.source_k8s_cronjob_uid {
            kvs.push(KeyValue::new("source.k8s.cronjob.uid", Arc::clone(value)));
        }
        flatten_annotations!(
            "source.k8s.service.annotations",
            k8s.source_k8s_service_annotations
        );
        if let Some(ref value) = k8s.source_k8s_service_name {
            kvs.push(KeyValue::new("source.k8s.service.name", Arc::clone(value)));
        }
        if let Some(ref value) = k8s.source_k8s_service_uid {
            kvs.push(KeyValue::new("source.k8s.service.uid", Arc::clone(value)));
        }
        if let Some(ref value) = k8s.destination_k8s_cluster_name {
            kvs.push(KeyValue::new(
                "destination.k8s.cluster.name",
                Arc::clone(value),
            ));
        }
        if let Some(ref value) = k8s.destination_k8s_cluster_uid {
            kvs.push(KeyValue::new(
                "destination.k8s.cluster.uid",
                Arc::clone(value),
            ));
        }
        flatten_annotations!(
            "destination.k8s.node.annotations",
            k8s.destination_k8s_node_annotations
        );
        if let Some(ref value) = k8s.destination_k8s_node_name {
            kvs.push(KeyValue::new(
                "destination.k8s.node.name",
                Arc::clone(value),
            ));
        }
        if let Some(ref value) = k8s.destination_k8s_node_uid {
            kvs.push(KeyValue::new("destination.k8s.node.uid", Arc::clone(value)));
        }
        if let Some(ref value) = k8s.destination_k8s_namespace_name {
            kvs.push(KeyValue::new(
                "destination.k8s.namespace.name",
                Arc::clone(value),
            ));
        }
        flatten_annotations!(
            "destination.k8s.pod.annotations",
            k8s.destination_k8s_pod_annotations
        );
        if let Some(ref value) = k8s.destination_k8s_pod_name {
            kvs.push(KeyValue::new("destination.k8s.pod.name", Arc::clone(value)));
        }
        if let Some(ref value) = k8s.destination_k8s_pod_uid {
            kvs.push(KeyValue::new("destination.k8s.pod.uid", Arc::clone(value)));
        }
        if let Some(ref value) = k8s.destination_k8s_container_name {
            kvs.push(KeyValue::new(
                "destination.k8s.container.name",
                Arc::clone(value),
            ));
        }
        flatten_annotations!(
            "destination.k8s.deployment.annotations",
            k8s.destination_k8s_deployment_annotations
        );
        if let Some(ref value) = k8s.destination_k8s_deployment_name {
            kvs.push(KeyValue::new(
                "destination.k8s.deployment.name",
                Arc::clone(value),
            ));
        }
        if let Some(ref value) = k8s.destination_k8s_deployment_uid {
            kvs.push(KeyValue::new(
                "destination.k8s.deployment.uid",
                Arc::clone(value),
            ));
        }
        flatten_annotations!(
            "destination.k8s.replicaset.annotations",
            k8s.destination_k8s_replicaset_annotations
        );
        if let Some(ref value) = k8s.destination_k8s_replicaset_name {
            kvs.push(KeyValue::new(
                "destination.k8s.replicaset.name",
                Arc::clone(value),
            ));
        }
        if let Some(ref value) = k8s.destination_k8s_replicaset_uid {
            kvs.push(KeyValue::new(
                "destination.k8s.replicaset.uid",
                Arc::clone(value),
            ));
        }
        flatten_annotations!(
            "destination.k8s.statefulset.annotations",
            k8s.destination_k8s_statefulset_annotations
        );
        if let Some(ref value) = k8s.destination_k8s_statefulset_name {
            kvs.push(KeyValue::new(
                "destination.k8s.statefulset.name",
                Arc::clone(value),
            ));
        }
        if let Some(ref value) = k8s.destination_k8s_statefulset_uid {
            kvs.push(KeyValue::new(
                "destination.k8s.statefulset.uid",
                Arc::clone(value),
            ));
        }
        flatten_annotations!(
            "destination.k8s.daemonset.annotations",
            k8s.destination_k8s_daemonset_annotations
        );
        if let Some(ref value) = k8s.destination_k8s_daemonset_name {
            kvs.push(KeyValue::new(
                "destination.k8s.daemonset.name",
                Arc::clone(value),
            ));
        }
        if let Some(ref value) = k8s.destination_k8s_daemonset_uid {
            kvs.push(KeyValue::new(
                "destination.k8s.daemonset.uid",
                Arc::clone(value),
            ));
        }
        flatten_annotations!(
            "destination.k8s.job.annotations",
            k8s.destination_k8s_job_annotations
        );
        if let Some(ref value) = k8s.destination_k8s_job_name {
            kvs.push(KeyValue::new("destination.k8s.job.name", Arc::clone(value)));
        }
        if let Some(ref value) = k8s.destination_k8s_job_uid {
            kvs.push(KeyValue::new("destination.k8s.job.uid", Arc::clone(value)));
        }
        flatten_annotations!(
            "destination.k8s.cronjob.annotations",
            k8s.destination_k8s_cronjob_annotations
        );
        if let Some(ref value) = k8s.destination_k8s_cronjob_name {
            kvs.push(KeyValue::new(
                "destination.k8s.cronjob.name",
                Arc::clone(value),
            ));
        }
        if let Some(ref value) = k8s.destination_k8s_cronjob_uid {
            kvs.push(KeyValue::new(
                "destination.k8s.cronjob.uid",
                Arc::clone(value),
            ));
        }
        flatten_annotations!(
            "destination.k8s.service.annotations",
            k8s.destination_k8s_service_annotations
        );
        if let Some(ref value) = k8s.destination_k8s_service_name {
            kvs.push(KeyValue::new(
                "destination.k8s.service.name",
                Arc::clone(value),
            ));
        }
        if let Some(ref value) = k8s.destination_k8s_service_uid {
            kvs.push(KeyValue::new(
                "destination.k8s.service.uid",
                Arc::clone(value),
            ));
        }
        if let Some(ref value) = k8s.network_policies_ingress {
            kvs.push(KeyValue::new("network.policies.ingress", value.join(",")));
        }
        if let Some(ref value) = k8s.network_policies_egress {
            kvs.push(KeyValue::new("network.policies.egress", value.join(",")));
        }
        if let Some(value) = self.attributes.process_pid {
            kvs.push(KeyValue::new("process.pid", value as i64));
        }
        if let Some(ref value) = self.attributes.process_executable_name {
            kvs.push(KeyValue::new("process.executable.name", Arc::clone(value)));
        }
        if let Some(ref value) = k8s.source_container_name {
            kvs.push(KeyValue::new("source.container.name", Arc::clone(value)));
        }
        if let Some(ref value) = k8s.source_container_image_name {
            kvs.push(KeyValue::new(
                "source.container.image.name",
                Arc::clone(value),
            ));
        }
        if let Some(ref value) = k8s.destination_container_name {
            kvs.push(KeyValue::new(
                "destination.container.name",
                Arc::clone(value),
            ));
        }
        if let Some(ref value) = k8s.destination_container_image_name {
            kvs.push(KeyValue::new(
                "destination.container.image.name",
                Arc::clone(value),
            ));
        }
        span.set_attributes(kvs);
        span
    }
}

fn serialize_ip_proto<S>(proto: &IpProto, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&proto.to_string())
}

fn serialize_connection_state<S>(
    state: &Option<ConnectionState>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match state {
        Some(s) => serializer.serialize_str(s.as_str()),
        None => serializer.serialize_none(),
    }
}

fn serialize_ether_type<S>(ether_type: &EtherType, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(ether_type.as_str())
}

fn serialize_option_ip_proto<S>(proto: &Option<IpProto>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match proto {
        Some(p) => serializer.serialize_some(&p.to_string()),
        None => serializer.serialize_none(),
    }
}

fn serialize_option_ether_type<S>(
    ether_type: &Option<EtherType>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match ether_type {
        Some(et) => serializer.serialize_some(et.as_str()),
        None => serializer.serialize_none(),
    }
}

fn serialize_flow_direction<S>(direction: &FlowDirection, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(direction.as_str())
}

fn serialize_span_kind<S>(span_kind: &SpanKind, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let kind_str = match span_kind {
        SpanKind::Client => "CLIENT",
        SpanKind::Server => "SERVER",
        SpanKind::Producer => "PRODUCER",
        SpanKind::Consumer => "CONSUMER",
        SpanKind::Internal => "INTERNAL",
    };
    serializer.serialize_str(kind_str)
}

fn serialize_option_trace_id<S>(
    trace_id: &Option<opentelemetry::trace::TraceId>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match trace_id {
        Some(id) => serializer.serialize_str(&id.to_string()),
        None => serializer.serialize_none(),
    }
}

fn serialize_flow_end_reason<S>(
    reason: &Option<FlowEndReason>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match reason {
        Some(r) => serializer.serialize_str(r.as_str()),
        None => serializer.serialize_none(),
    }
}

fn serialize_option_tunnel_type<S>(
    tunnel_type: &Option<TunnelType>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match tunnel_type {
        Some(t) => serializer.serialize_str(t.as_str()),
        None => serializer.serialize_none(),
    }
}

/// Resolve an ICMP type value to its human-readable name for the given IP version.
///
/// Returns `None` for non-ICMP protocols or unknown type values.
fn icmp_type_name(is_icmp: bool, is_icmpv6: bool, icmp_type: u8) -> Option<&'static str> {
    if is_icmp {
        mermin_common::icmp::get_icmpv4_type_name(icmp_type)
    } else if is_icmpv6 {
        mermin_common::icmp::get_icmpv6_type_name(icmp_type)
    } else {
        None
    }
}

/// Resolve an ICMP type+code pair to the human-readable code name for the given IP version.
///
/// Returns `None` for non-ICMP protocols or unknown type/code combinations.
fn icmp_code_name(
    is_icmp: bool,
    is_icmpv6: bool,
    icmp_type: u8,
    icmp_code: u8,
) -> Option<&'static str> {
    if is_icmp {
        mermin_common::icmp::get_icmpv4_code_name(icmp_type, icmp_code)
    } else if is_icmpv6 {
        mermin_common::icmp::get_icmpv6_code_name(icmp_type, icmp_code)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn test_flow_end_reason_as_str() {
        assert_eq!(FlowEndReason::IdleTimeout.as_str(), "idle timeout");
        assert_eq!(FlowEndReason::ActiveTimeout.as_str(), "active timeout");
        assert_eq!(
            FlowEndReason::EndOfFlowDetected.as_str(),
            "end of Flow detected"
        );
        assert_eq!(FlowEndReason::ForcedEnd.as_str(), "forced end");
        assert_eq!(FlowEndReason::LackOfResources.as_str(), "lack of resources");
    }

    #[test]
    fn test_flow_end_reason_to_u8() {
        assert_eq!(FlowEndReason::IdleTimeout.to_u8(), 0x01);
        assert_eq!(FlowEndReason::ActiveTimeout.to_u8(), 0x02);
        assert_eq!(FlowEndReason::EndOfFlowDetected.to_u8(), 0x03);
        assert_eq!(FlowEndReason::ForcedEnd.to_u8(), 0x04);
        assert_eq!(FlowEndReason::LackOfResources.to_u8(), 0x05);
    }

    #[test]
    fn test_flow_end_reason_from_u8_valid() {
        assert_eq!(
            FlowEndReason::from_u8(0x01),
            Some(FlowEndReason::IdleTimeout)
        );
        assert_eq!(
            FlowEndReason::from_u8(0x02),
            Some(FlowEndReason::ActiveTimeout)
        );
        assert_eq!(
            FlowEndReason::from_u8(0x03),
            Some(FlowEndReason::EndOfFlowDetected)
        );
        assert_eq!(FlowEndReason::from_u8(0x04), Some(FlowEndReason::ForcedEnd));
        assert_eq!(
            FlowEndReason::from_u8(0x05),
            Some(FlowEndReason::LackOfResources)
        );
    }

    #[test]
    fn test_flow_end_reason_from_u8_invalid() {
        assert_eq!(FlowEndReason::from_u8(0x06), None);
        assert_eq!(FlowEndReason::from_u8(0xFF), None);
    }

    #[test]
    fn test_flow_end_reason_roundtrip() {
        let reasons = vec![
            FlowEndReason::IdleTimeout,
            FlowEndReason::ActiveTimeout,
            FlowEndReason::EndOfFlowDetected,
            FlowEndReason::ForcedEnd,
            FlowEndReason::LackOfResources,
        ];

        for reason in reasons {
            let byte = reason.to_u8();
            let recovered = FlowEndReason::from_u8(byte);
            assert_eq!(recovered, Some(reason));
        }
    }

    #[test]
    fn test_traceable_start_time() {
        let flow_span = FlowSpan {
            start_time: std::time::UNIX_EPOCH + Duration::from_secs(100),
            end_time: std::time::UNIX_EPOCH + Duration::from_secs(200),
            span_kind: SpanKind::Internal,
            attributes: Arc::new(SpanAttributes::default()),
            flow_key: None,
            last_recorded_packets: 0,
            last_recorded_bytes: 0,
            last_recorded_reverse_packets: 0,
            last_recorded_reverse_bytes: 0,
            boot_time_offset: 0,
            trace_id: None,
            last_recorded_time: std::time::UNIX_EPOCH,
            last_activity_time: std::time::UNIX_EPOCH,
            timeout_duration: Duration::from_secs(0),
        };

        assert_eq!(
            flow_span.start_time(),
            std::time::UNIX_EPOCH + Duration::from_secs(100)
        );
    }

    #[test]
    fn test_traceable_end_time() {
        let flow_span = FlowSpan {
            start_time: std::time::UNIX_EPOCH + Duration::from_secs(100),
            end_time: std::time::UNIX_EPOCH + Duration::from_secs(200),
            span_kind: SpanKind::Internal,
            attributes: Arc::new(SpanAttributes::default()),
            flow_key: None,
            last_recorded_packets: 0,
            last_recorded_bytes: 0,
            last_recorded_reverse_packets: 0,
            last_recorded_reverse_bytes: 0,
            boot_time_offset: 0,
            trace_id: None,
            last_recorded_time: std::time::UNIX_EPOCH,
            last_activity_time: std::time::UNIX_EPOCH,
            timeout_duration: Duration::from_secs(0),
        };

        assert_eq!(
            flow_span.end_time(),
            std::time::UNIX_EPOCH + Duration::from_secs(200)
        );
    }

    #[test]
    fn test_traceable_name_ipv4_tcp() {
        let mut flow_span = FlowSpan {
            start_time: std::time::UNIX_EPOCH,
            end_time: std::time::UNIX_EPOCH,
            span_kind: SpanKind::Internal,
            attributes: Arc::new(SpanAttributes::default()),
            flow_key: None,
            last_recorded_packets: 0,
            last_recorded_bytes: 0,
            last_recorded_reverse_packets: 0,
            last_recorded_reverse_bytes: 0,
            boot_time_offset: 0,
            trace_id: None,
            last_recorded_time: std::time::UNIX_EPOCH,
            last_activity_time: std::time::UNIX_EPOCH,
            timeout_duration: Duration::from_secs(0),
        };
        flow_span.attrs_mut().network_type = EtherType::Ipv4;
        flow_span.attrs_mut().network_transport = IpProto::Tcp;

        let name = flow_span.name();
        assert_eq!(name.as_deref(), Some("flow_ipv4_tcp"));
    }

    #[test]
    fn test_traceable_name_ipv6_udp() {
        let mut flow_span = FlowSpan {
            start_time: std::time::UNIX_EPOCH,
            end_time: std::time::UNIX_EPOCH,
            span_kind: SpanKind::Internal,
            attributes: Arc::new(SpanAttributes::default()),
            flow_key: None,
            last_recorded_packets: 0,
            last_recorded_bytes: 0,
            last_recorded_reverse_packets: 0,
            last_recorded_reverse_bytes: 0,
            boot_time_offset: 0,
            trace_id: None,
            last_recorded_time: std::time::UNIX_EPOCH,
            last_activity_time: std::time::UNIX_EPOCH,
            timeout_duration: Duration::from_secs(0),
        };
        flow_span.attrs_mut().network_type = EtherType::Ipv6;
        flow_span.attrs_mut().network_transport = IpProto::Udp;

        let name = flow_span.name();
        assert_eq!(name.as_deref(), Some("flow_ipv6_udp"));
    }

    #[test]
    fn test_span_attributes_default() {
        let attrs = SpanAttributes::default();

        assert_eq!(&*attrs.flow_community_id, "");
        assert_eq!(attrs.flow_connection_state, None);
        assert_eq!(attrs.flow_end_reason, None);
        assert_eq!(attrs.source_port, 0);
        assert_eq!(attrs.destination_port, 0);
        assert_eq!(attrs.flow_bytes_delta, 0);
        assert_eq!(attrs.flow_bytes_total, 0);
        assert_eq!(attrs.flow_packets_delta, 0);
        assert_eq!(attrs.flow_packets_total, 0);
        assert!(attrs.tunnel.is_none());
        assert_eq!(attrs.network_interface_index, None);
        assert_eq!(attrs.network_interface_name, None);
    }

    #[test]
    fn test_serialize_flow_end_reason_some() {
        use serde_json;

        #[derive(Serialize)]
        struct TestStruct {
            #[serde(serialize_with = "serialize_flow_end_reason")]
            reason: Option<FlowEndReason>,
        }

        let test = TestStruct {
            reason: Some(FlowEndReason::IdleTimeout),
        };

        let json = serde_json::to_string(&test).unwrap();
        assert!(json.contains("idle timeout"));
    }

    #[test]
    fn test_serialize_flow_end_reason_none() {
        use serde_json;

        #[derive(Serialize)]
        struct TestStruct {
            #[serde(serialize_with = "serialize_flow_end_reason")]
            reason: Option<FlowEndReason>,
        }

        let test = TestStruct { reason: None };

        let json = serde_json::to_string(&test).unwrap();
        assert!(json.contains("null"));
    }

    #[test]
    fn test_serialize_span_kind_internal() {
        use serde_json;

        #[derive(Serialize)]
        struct TestStruct {
            #[serde(serialize_with = "serialize_span_kind")]
            kind: SpanKind,
        }

        let test = TestStruct {
            kind: SpanKind::Internal,
        };

        let json = serde_json::to_string(&test).unwrap();
        assert!(json.contains("INTERNAL"));
    }

    #[test]
    fn test_serialize_span_kind_all_variants() {
        use serde_json;

        #[derive(Serialize)]
        struct TestStruct {
            #[serde(serialize_with = "serialize_span_kind")]
            kind: SpanKind,
        }

        let test_client = TestStruct {
            kind: SpanKind::Client,
        };
        assert!(
            serde_json::to_string(&test_client)
                .unwrap()
                .contains("CLIENT")
        );

        let test_server = TestStruct {
            kind: SpanKind::Server,
        };
        assert!(
            serde_json::to_string(&test_server)
                .unwrap()
                .contains("SERVER")
        );

        let test_producer = TestStruct {
            kind: SpanKind::Producer,
        };
        assert!(
            serde_json::to_string(&test_producer)
                .unwrap()
                .contains("PRODUCER")
        );

        let test_consumer = TestStruct {
            kind: SpanKind::Consumer,
        };
        assert!(
            serde_json::to_string(&test_consumer)
                .unwrap()
                .contains("CONSUMER")
        );
    }

    #[test]
    fn test_serialize_ip_proto() {
        use serde_json;

        #[derive(Serialize)]
        struct TestStruct {
            #[serde(serialize_with = "serialize_ip_proto")]
            proto: IpProto,
        }

        let test = TestStruct {
            proto: IpProto::Tcp,
        };

        let json = serde_json::to_string(&test).unwrap();
        assert!(json.contains("tcp"));
    }

    #[test]
    fn test_serialize_ether_type() {
        use serde_json;

        #[derive(Serialize)]
        struct TestStruct {
            #[serde(serialize_with = "serialize_ether_type")]
            ether_type: EtherType,
        }

        let test = TestStruct {
            ether_type: EtherType::Ipv4,
        };

        let json = serde_json::to_string(&test).unwrap();
        assert!(json.contains("ipv4"));
    }

    #[test]
    fn test_serialize_option_tunnel_type_some() {
        use serde_json;

        #[derive(Serialize)]
        struct TestStruct {
            #[serde(serialize_with = "serialize_option_tunnel_type")]
            tunnel_type: Option<TunnelType>,
        }

        let test = TestStruct {
            tunnel_type: Some(TunnelType::Vxlan),
        };

        let json = serde_json::to_string(&test).unwrap();
        assert!(json.contains("vxlan"));
    }

    #[test]
    fn test_serialize_option_tunnel_type_none() {
        use serde_json;

        #[derive(Serialize)]
        struct TestStruct {
            #[serde(serialize_with = "serialize_option_tunnel_type")]
            tunnel_type: Option<TunnelType>,
        }

        let test = TestStruct { tunnel_type: None };

        let json = serde_json::to_string(&test).unwrap();
        assert!(json.contains("null"));
    }

    #[test]
    fn test_flow_span_clone() {
        let flow_span = FlowSpan {
            start_time: std::time::UNIX_EPOCH,
            end_time: std::time::UNIX_EPOCH + Duration::from_secs(10),
            span_kind: SpanKind::Internal,
            attributes: Arc::new(SpanAttributes::default()),
            flow_key: None,
            last_recorded_packets: 0,
            last_recorded_bytes: 0,
            last_recorded_reverse_packets: 0,
            last_recorded_reverse_bytes: 0,
            boot_time_offset: 0,
            trace_id: None,
            last_recorded_time: std::time::UNIX_EPOCH,
            last_activity_time: std::time::UNIX_EPOCH,
            timeout_duration: Duration::from_secs(0),
        };

        let cloned = flow_span.clone();
        assert_eq!(flow_span.start_time, cloned.start_time);
        assert_eq!(flow_span.end_time, cloned.end_time);
    }

    #[test]
    fn test_span_attributes_with_k8s_metadata() {
        let mut attrs = SpanAttributes::default();
        let k8s = attrs.k8s.get_or_insert_default();
        k8s.source_k8s_pod_name = Some(Arc::from("test-pod"));
        k8s.source_k8s_namespace_name = Some(Arc::from("test-namespace"));
        k8s.destination_k8s_service_name = Some(Arc::from("test-service"));

        assert_eq!(k8s.source_k8s_pod_name.as_deref(), Some("test-pod"));
        assert_eq!(
            k8s.source_k8s_namespace_name.as_deref(),
            Some("test-namespace")
        );
        assert_eq!(
            k8s.destination_k8s_service_name.as_deref(),
            Some("test-service")
        );
    }

    #[test]
    fn test_tracked_flows_stay_small() {
        // One of these is held per tracked flow, up to flow_stats_capacity of them.
        let attrs = SpanAttributes::default();
        assert!(attrs.k8s.is_none());
        assert!(attrs.tunnel.is_none());
        assert!(size_of::<SpanAttributes>() < 512);
    }

    #[test]
    fn test_record_exports_tunnel_and_derived_attributes() {
        use mermin_common::tcp::{TCP_FLAG_ACK, TCP_FLAG_SYN};
        use opentelemetry::trace::{Tracer, TracerProvider};

        let provider = opentelemetry_sdk::trace::SdkTracerProvider::default();
        let mut flow_span = FlowSpan {
            start_time: std::time::UNIX_EPOCH,
            end_time: std::time::UNIX_EPOCH,
            span_kind: SpanKind::Internal,
            attributes: Arc::new(SpanAttributes::default()),
            flow_key: None,
            last_recorded_packets: 0,
            last_recorded_bytes: 0,
            last_recorded_reverse_packets: 0,
            last_recorded_reverse_bytes: 0,
            boot_time_offset: 0,
            trace_id: None,
            last_recorded_time: std::time::UNIX_EPOCH,
            last_activity_time: std::time::UNIX_EPOCH,
            timeout_duration: Duration::from_secs(0),
        };
        let attrs_map = |flow_span: &FlowSpan| -> HashMap<String, Value> {
            let span = flow_span.record(provider.tracer("test").start("flow"));
            span.exported_data()
                .unwrap()
                .attributes
                .into_iter()
                .map(|kv| (kv.key.to_string(), kv.value))
                .collect()
        };

        let initial = attrs_map(&flow_span);
        assert!(!initial.keys().any(|k| k.starts_with("tunnel.")));
        assert!(!initial.keys().any(|k| k.starts_with("ipip.")));
        assert!(!initial.keys().any(|k| k.starts_with("flow.ipsec.")));

        {
            let attrs = flow_span.attrs_mut();
            attrs.flow_ip_dscp_id = Some(46);
            attrs.flow_ip_ecn_id = Some(3);
            attrs.flow_tcp_flags_bits = Some(TCP_FLAG_SYN | TCP_FLAG_ACK);
            attrs.network_transport = IpProto::Icmp;
            attrs.flow_icmp_type_id = Some(3);
            attrs.flow_icmp_code_id = Some(3);
            let tunnel = attrs.tunnel.get_or_insert_default();
            tunnel.tunnel_type = Some(TunnelType::Vxlan);
            tunnel.ipip_source_address = Some(Arc::from("10.0.0.1"));
            tunnel.flow_ipsec_esp_spi = Some(42);
        }

        let exported = attrs_map(&flow_span);
        assert_eq!(
            exported.get("flow.ip.dscp.name"),
            Some(&Value::String(StringValue::from("ef")))
        );
        assert_eq!(
            exported.get("flow.ip.ecn.name"),
            Some(&Value::String(StringValue::from("ce")))
        );
        assert_eq!(
            exported.get("flow.tcp.flags.tags"),
            Some(&Value::Array(
                vec![StringValue::from("syn"), StringValue::from("ack")].into()
            ))
        );
        assert_eq!(
            exported.get("flow.icmp.type.name"),
            Some(&Value::String(StringValue::from("destination_unreachable")))
        );
        assert_eq!(
            exported.get("flow.icmp.code.name"),
            Some(&Value::String(StringValue::from("port_unreachable")))
        );
        assert_eq!(
            exported.get("tunnel.type"),
            Some(&Value::String(StringValue::from("vxlan")))
        );
        assert_eq!(
            exported.get("ipip.source.address"),
            Some(&Value::String(StringValue::from("10.0.0.1")))
        );
        assert_eq!(exported.get("flow.ipsec.esp.spi"), Some(&Value::I64(42)));
    }

    #[test]
    fn test_record_exports_k8s_attributes() {
        use opentelemetry::trace::{Tracer, TracerProvider};

        let provider = opentelemetry_sdk::trace::SdkTracerProvider::default();
        let mut flow_span = FlowSpan {
            start_time: std::time::UNIX_EPOCH,
            end_time: std::time::UNIX_EPOCH,
            span_kind: SpanKind::Internal,
            attributes: Arc::new(SpanAttributes::default()),
            flow_key: None,
            last_recorded_packets: 0,
            last_recorded_bytes: 0,
            last_recorded_reverse_packets: 0,
            last_recorded_reverse_bytes: 0,
            boot_time_offset: 0,
            trace_id: None,
            last_recorded_time: std::time::UNIX_EPOCH,
            last_activity_time: std::time::UNIX_EPOCH,
            timeout_duration: Duration::from_secs(0),
        };
        let keys = |flow_span: &FlowSpan| -> Vec<String> {
            let span = flow_span.record(provider.tracer("test").start("flow"));
            let attributes = span.exported_data().unwrap().attributes;
            attributes.iter().map(|kv| kv.key.to_string()).collect()
        };
        assert!(!keys(&flow_span).iter().any(|k| k.contains("k8s")));

        let k8s = flow_span.attrs_mut().k8s.get_or_insert_default();
        k8s.source_k8s_pod_name = Some(Arc::from("test-pod"));
        k8s.network_policies_ingress = Some(vec!["ns/allow".to_string()]);
        let keys = keys(&flow_span);
        assert!(keys.contains(&"source.k8s.pod.name".to_string()));
        assert!(keys.contains(&"network.policies.ingress".to_string()));
    }

    #[test]
    fn test_flow_span_serialization() {
        use serde_json;

        let flow_span = FlowSpan {
            start_time: std::time::UNIX_EPOCH,
            end_time: std::time::UNIX_EPOCH + Duration::from_secs(10),
            span_kind: SpanKind::Internal,
            attributes: Arc::new(SpanAttributes::default()),
            flow_key: None,
            last_recorded_packets: 0,
            last_recorded_bytes: 0,
            last_recorded_reverse_packets: 0,
            last_recorded_reverse_bytes: 0,
            boot_time_offset: 0,
            trace_id: None,
            last_recorded_time: std::time::UNIX_EPOCH,
            last_activity_time: std::time::UNIX_EPOCH,
            timeout_duration: Duration::from_secs(0),
        };

        let json = serde_json::to_string(&flow_span);
        assert!(json.is_ok());
    }

    #[test]
    fn test_connection_state_serialization() {
        use serde_json;

        #[derive(Serialize)]
        struct TestStruct {
            #[serde(serialize_with = "serialize_connection_state")]
            state: Option<ConnectionState>,
        }

        let test = TestStruct {
            state: Some(ConnectionState::Established),
        };

        let json = serde_json::to_string(&test).unwrap();
        assert!(json.contains("established"));
    }

    #[test]
    fn test_serialize_option_mac_addr() {
        use serde_json;

        #[derive(Serialize)]
        struct TestStruct {
            mac: Option<Arc<str>>,
        }

        let test = TestStruct {
            mac: Some(Arc::from("aa:bb:cc:dd:ee:ff")),
        };

        let json = serde_json::to_string(&test).unwrap();
        assert!(json.contains("aa:bb:cc:dd:ee:ff"));
    }

    #[test]
    fn test_flow_end_reason_all_values() {
        let all_reasons = vec![
            FlowEndReason::IdleTimeout,
            FlowEndReason::ActiveTimeout,
            FlowEndReason::EndOfFlowDetected,
            FlowEndReason::ForcedEnd,
            FlowEndReason::LackOfResources,
        ];

        for reason in all_reasons {
            let str_repr = reason.as_str();
            let byte_repr = reason.to_u8();
            let recovered = FlowEndReason::from_u8(byte_repr);

            assert!(str_repr.len() > 0);
            assert_eq!(recovered, Some(reason));
        }
    }

    #[tokio::test]
    async fn test_traceable_export_trace_id_none() {
        use std::sync::{Arc, Mutex};

        use futures::future::BoxFuture;
        use opentelemetry::trace::TraceId;
        use opentelemetry_sdk::trace::{
            SdkTracerProvider, SimpleSpanProcessor, SpanData, SpanExporter,
        };

        use crate::otlp::trace::{TraceExporterAdapter, TraceableExporter};

        #[derive(Debug, Clone)]
        struct MockExporter {
            spans: Arc<Mutex<Vec<SpanData>>>,
        }

        impl SpanExporter for MockExporter {
            #[allow(refining_impl_trait)]
            fn export(
                &self,
                batch: Vec<SpanData>,
            ) -> BoxFuture<'static, opentelemetry_sdk::error::OTelSdkResult> {
                let spans = self.spans.clone();
                Box::pin(async move {
                    spans.lock().unwrap().extend(batch);
                    Ok(())
                })
            }
        }

        let captured_spans = Arc::new(Mutex::new(Vec::new()));
        let exporter = MockExporter {
            spans: captured_spans.clone(),
        };
        let processor = SimpleSpanProcessor::new(exporter);
        let provider = SdkTracerProvider::builder()
            .with_span_processor(processor)
            .build();
        let adapter = TraceExporterAdapter::new(provider);

        let flow_span = FlowSpan {
            start_time: std::time::UNIX_EPOCH,
            end_time: std::time::UNIX_EPOCH + Duration::from_secs(10),
            span_kind: SpanKind::Internal,
            attributes: Arc::new(SpanAttributes::default()),
            flow_key: None,
            last_recorded_packets: 0,
            last_recorded_bytes: 0,
            last_recorded_reverse_packets: 0,
            last_recorded_reverse_bytes: 0,
            boot_time_offset: 0,
            trace_id: None,
            last_recorded_time: std::time::UNIX_EPOCH,
            last_activity_time: std::time::UNIX_EPOCH,
            timeout_duration: Duration::from_secs(0),
        };

        adapter.export(Arc::new(flow_span)).await;

        let spans = captured_spans.lock().unwrap();
        assert_eq!(spans.len(), 1);
        assert_ne!(spans[0].span_context.trace_id(), TraceId::INVALID);
    }

    #[tokio::test]
    async fn test_traceable_export_trace_id_some() {
        use std::sync::{Arc, Mutex};

        use futures::future::BoxFuture;
        use opentelemetry::trace::TraceId;
        use opentelemetry_sdk::trace::{
            SdkTracerProvider, SimpleSpanProcessor, SpanData, SpanExporter,
        };

        use crate::otlp::trace::{TraceExporterAdapter, TraceableExporter};

        #[derive(Debug, Clone)]
        struct MockExporter {
            spans: Arc<Mutex<Vec<SpanData>>>,
        }

        impl SpanExporter for MockExporter {
            #[allow(refining_impl_trait)]
            fn export(
                &self,
                batch: Vec<SpanData>,
            ) -> BoxFuture<'static, opentelemetry_sdk::error::OTelSdkResult> {
                let spans = self.spans.clone();
                Box::pin(async move {
                    spans.lock().unwrap().extend(batch);
                    Ok(())
                })
            }
        }

        let captured_spans = Arc::new(Mutex::new(Vec::new()));
        let exporter = MockExporter {
            spans: captured_spans.clone(),
        };
        let processor = SimpleSpanProcessor::new(exporter);
        let provider = SdkTracerProvider::builder()
            .with_span_processor(processor)
            .build();
        let adapter = TraceExporterAdapter::new(provider);

        let test_trace_id = TraceId::from_bytes([
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10,
        ]);

        let flow_span = FlowSpan {
            start_time: std::time::UNIX_EPOCH,
            end_time: std::time::UNIX_EPOCH + Duration::from_secs(10),
            span_kind: SpanKind::Internal,
            attributes: Arc::new(SpanAttributes::default()),
            flow_key: None,
            last_recorded_packets: 0,
            last_recorded_bytes: 0,
            last_recorded_reverse_packets: 0,
            last_recorded_reverse_bytes: 0,
            boot_time_offset: 0,
            trace_id: Some(test_trace_id),
            last_recorded_time: std::time::UNIX_EPOCH,
            last_activity_time: std::time::UNIX_EPOCH,
            timeout_duration: Duration::from_secs(0),
        };

        adapter.export(Arc::new(flow_span)).await;

        let spans = captured_spans.lock().unwrap();
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].span_context.trace_id(), test_trace_id);
    }
}
