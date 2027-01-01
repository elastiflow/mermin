//! # Mermin eBPF Flow Aggregator
//!
//! High-performance network flow aggregation implemented as a Linux eBPF TC (Traffic Control) classifier.
//! Processes packets at line rate, aggregating them into bidirectional flows with rich metadata for
//! network observability and telemetry.
//!
//! ## Overview
//!
//! This eBPF program attaches to network interfaces via TC (Traffic Control) and performs:
//! - **Flow Key Extraction**: Parses Ethernet, IP, and L4 headers to extract 5-tuple (src IP, dst IP, src port, dst port, protocol)
//! - **Bidirectional Aggregation**: Normalizes flow keys for bidirectional flow tracking (compatible with Community ID). The normalized key only selects the map entry; the first packet's orientation is kept in `FlowStats` and defines the forward direction and `source.*`
//! - **Metadata Collection**: Captures MACs, DSCP, ECN, TTL, TCP flags, ICMP type/code from first packet
//! - **Statistics Tracking**: Counts packets/bytes per direction, timestamps (first/last seen)
//! - **Event Notification**: Signals userspace about new flows via ring buffer
//!
//! ## Supported Protocols
//!
//! ### Layer 2
//! - Ethernet II
//!
//! ### Layer 3
//! - IPv4 (with variable-length options via IHL)
//! - IPv6 (fixed 40-byte header, no extension header parsing)
//!
//! ### Layer 4
//! - **TCP**: Ports + flag accumulation
//! - **UDP**: Ports only
//! - **ICMP/ICMPv6**: Type + Code (encoded as ports for Community ID compatibility)
//!
//! ## Userspace Integration
//!
//! Userspace consumers poll `FLOW_EVENTS` ring buffer for new flows, then:
//! 1. Use the flow key from the event (tunnels are already decapsulated here)
//! 2. Periodically read `FLOW_STATS` for statistics updates (active/idle timeouts)
//! 3. Export aggregated flows to telemetry systems (OpenTelemetry, etc.)
//! 4. Remove expired flows from the map
//!
//! ## Architecture Diagram
//!
//! ┌──────────────────────────────────────────────────────────────┐
//! │  Network Interface (TC Hook)                                 │
//! └──────────────────┬───────────────────────────────────────────┘
//!                    │ Packet
//!                    ▼
//! ┌─────────────────────────────────────────────────────────────────┐
//! │  eBPF TC Classifier (mermin_flow_ingress / mermin_flow_egress)  │
//! │                                                                 │
//! │  1. Parse minimal flow key (Eth + IP + L4)                      │
//! │  2. Normalize key (map lookup only; FlowStats keeps 1st pkt dir)│
//! │  3. Lookup/create flow in FLOW_STATS map                        │
//! │  4. Update forward/reverse packet/byte counters                 │
//! │  5. Signal userspace if new flow                                │
//! │  6. Return TC_ACT_UNSPEC (pass packet)                          │
//! └──────────────────┬──────────────────────┬───────────────────────┘
//!                    │                      │
//!          ┌─────────▼────────┐             │
//!          │  FLOW_STATS Map  │             │ New flow event
//!          │ (100K-1M flows)  │             ▼
//!          │                  │  ┌──────────────────────┐
//!          │  FlowKey →       │  │  FLOW_EVENTS RingBuf │
//!          │  FlowStats       │  │  (256 KB)            │
//!          │                  │  └──────────┬───────────┘
//!          │  - packets       │             │
//!          │  - bytes         │             │
//!          │  - reverse_*     │             │
//!          │  - timestamps    │             │
//!          │  - metadata      │             │
//!          └──────────────────┘             │
//!                    ▲                      │
//!                    │                      │
//!                    │ Periodic polling     │ Event-driven
//!                    │ (30s intervals)      │ (new flows only)
//!                    │                      │
//!          ┌─────────┴──────────────────────▼─────────────────┐
//!          │  Userspace (FlowSpanProducer)                    │
//!          │                                                  │
//!          │  - React to new flow events from ring buffer     │
//!          │  - Pull stats from FLOW_STATS map periodically   │
//!          │  - Calculate deltas (packets/bytes since last)   │
//!          │  - Generate Community ID from FlowKey            │
//!          │  - Export flow telemetry (OTLP)                  │
//!          └──────────────────────────────────────────────────┘

#![cfg_attr(not(test), no_main)]
#![cfg_attr(not(test), no_std)]
#[cfg(not(feature = "test"))]
use aya_ebpf::{
    EbpfContext,
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_probe_read_kernel},
    programs::FExitContext,
};
#[cfg(not(feature = "test"))]
use aya_ebpf::{
    bindings::TC_ACT_UNSPEC,
    helpers::bpf_ktime_get_boot_ns,
    macros::{classifier, fexit, lsm, map},
    maps::{Array, HashMap, PerCpuArray, RingBuf},
    programs::{LsmContext, TcContext},
};
#[cfg(not(feature = "test"))]
use mermin_common::FlowEvent;
#[cfg(not(feature = "test"))]
use mermin_common::LogEntry;
use mermin_common::{
    ConnectionState, Direction, EbpfError, FlowKey, FlowStats, IpVersion, TunnelType, eth,
    eth::EtherType,
    geneve, icmp,
    ip::{IpProto, ipv4, ipv6},
    tcp, udp, vxlan,
};

/// Maximum number of flows to track in the eBPF map.
///
/// This is an upper bound that can be overridden at runtime by the userspace
/// loader using aya's `set_max_entries()` API. The runtime value from config
/// (`pipeline.flow_capture.flow_stats_capacity`) sets the max capacity (fixed
/// ceiling) for the map.
///
/// Default at runtime: 16,384 flows (~5.9 MB)
/// Configurable in config.hcl:
///   pipeline {
///     flow_capture {
///       flow_stats_capacity = 500000  # For high-traffic (500K flows, ~179 MB)
///     }
///   }
///
/// Memory calculation: flows × ~358 bytes (FlowStats: 280 + FlowKey: 40 aligned + htab_elem overhead: ~38)
#[cfg(not(feature = "test"))]
const MAX_FLOWS: u32 = 10_000_000; // Upper bound, overridden at runtime
#[cfg(not(feature = "test"))]
const BPF_F_NO_PREALLOC: u32 = 1;

// New eBPF map aggregation architecture
// Flow statistics map: normalized FlowKey -> FlowStats
#[cfg(not(feature = "test"))]
#[map]
static mut FLOW_STATS: HashMap<FlowKey, FlowStats> =
    HashMap::with_max_entries(MAX_FLOWS, BPF_F_NO_PREALLOC);

// Size: 256 KB (~5,400 FlowEvent records: 38-byte event + 8-byte header, padded to 48)
// Provides buffering for new flow bursts while worker channels absorb backpressure.
// In normal operation, ring buffer stays nearly empty due to event-driven polling.
// When full, new flow events are dropped (flow still tracked in FLOW_STATS, but userspace
// is not told about it).
#[cfg(not(feature = "test"))]
const RING_BUF_SIZE_BYTES: u32 = 256 * 1024;

// Flow events ring buffer: signals userspace about new flows
#[cfg(not(feature = "test"))]
#[map]
static mut FLOW_EVENTS: RingBuf = RingBuf::with_byte_size(RING_BUF_SIZE_BYTES, 0);

// Size: 4 KB (~256 LogEntry entries, each 16 bytes)
// Small buffer for eBPF logging - replaces aya_log to avoid BTF issues.
// Logs are low-volume (errors only), so a small buffer is sufficient.
#[cfg(not(feature = "test"))]
const LOG_BUF_SIZE_BYTES: u32 = 4 * 1024;

// Log events ring buffer: sends log entries to userspace
#[cfg(not(feature = "test"))]
#[map]
static mut LOG_EVENTS: RingBuf = RingBuf::with_byte_size(LOG_BUF_SIZE_BYTES, 0);

// Per-CPU scratch space for FlowStats initialization
// Used to avoid stack overflow (FlowStats is 280 bytes, eBPF stack limit is 512 bytes)
#[cfg(not(feature = "test"))]
#[map]
static mut FLOW_STATS_SCRATCH: PerCpuArray<FlowStats> = PerCpuArray::with_max_entries(1, 0);

/// Per-CPU scratch space for FlowKey parsing (avoids stack overflow).
#[cfg(not(feature = "test"))]
#[map]
static mut FLOW_KEY_SCRATCH: PerCpuArray<FlowKey> = PerCpuArray::with_max_entries(1, 0);

/// Outer key of a decapsulated packet, kept off the stack until the new-flow path copies it.
#[cfg(not(feature = "test"))]
#[map]
static mut TUNNEL_KEY_SCRATCH: PerCpuArray<FlowKey> = PerCpuArray::with_max_entries(1, 0);

/// UDP ports to decapsulate, written by userspace from the `parser` config.
/// Index 0 is VXLAN and index 1 is Geneve. A zero port is disabled.
#[cfg(not(feature = "test"))]
#[map]
static mut TUNNEL_PORTS: Array<u16> = Array::with_max_entries(2, 0);

/// Map to track listening ports for client/server direction inference.
/// Key: ListeningPortKey (port + protocol), Value: 1 (presence marker)
/// Max entries: 1024 — covers dense nodes (~500 pods × 2 listening ports each).
/// Pre-allocated (flags=0) for predictable kernel memory usage.
#[cfg(not(feature = "test"))]
#[map]
static mut LISTENING_PORTS: HashMap<mermin_common::ListeningPortKey, u8> =
    HashMap::with_max_entries(1024, 0);

/// Log level constants matching LogLevel enum in mermin-common.
///
/// Only levels actually used in `log_error()` are defined here.
/// Full set: Trace=0, Debug=1, Info=2, Warn=3, Error=4
#[cfg(not(feature = "test"))]
const LOG_LEVEL_TRACE: u8 = 0;
#[cfg(not(feature = "test"))]
const LOG_LEVEL_WARN: u8 = 3;
#[cfg(not(feature = "test"))]
const LOG_LEVEL_ERROR: u8 = 4;

/// Log errors at appropriate severity levels via ring buffer.
#[cfg(not(feature = "test"))]
#[inline(always)]
fn log_error(ctx: &TcContext, err: EbpfError, direction: Direction) {
    let level = match err {
        EbpfError::OutOfBounds
        | EbpfError::MalformedHeader
        | EbpfError::InternalError
        | EbpfError::ScratchUnavailable
        | EbpfError::MapInsertFailed => LOG_LEVEL_ERROR,
        EbpfError::FlowEventDropped => LOG_LEVEL_WARN,
        EbpfError::UnsupportedEtherType | EbpfError::UnsupportedProtocol => LOG_LEVEL_TRACE,
    };

    // Try to reserve space in the log ring buffer
    #[allow(static_mut_refs)]
    if let Some(mut entry) = unsafe { LOG_EVENTS.reserve::<LogEntry>(0) } {
        let log_entry = LogEntry {
            timestamp_ns: unsafe { bpf_ktime_get_boot_ns() },
            ifindex: unsafe { (*ctx.skb.skb).ifindex },
            level,
            error_code: err as u8,
            direction: direction as u8,
            _pad: 0,
        };
        entry.write(log_entry);
        entry.submit(0);
    }
    // If ring buffer is full, silently drop the log (non-critical)
}

#[cfg(not(feature = "test"))]
#[classifier]
pub fn mermin_flow_ingress(ctx: TcContext) -> i32 {
    run_flow_stats(&ctx, Direction::Ingress)
}

#[cfg(not(feature = "test"))]
#[classifier]
pub fn mermin_flow_egress(ctx: TcContext) -> i32 {
    run_flow_stats(&ctx, Direction::Egress)
}

// ============================================================================
// LSM and fentry/fexit hooks for process tracking
// ============================================================================

#[cfg(not(feature = "test"))]
const AF_INET: i32 = 2;
#[cfg(not(feature = "test"))]
const AF_INET6: i32 = 10;

/// An fexit hook for `tcp_v4_connect` that captures process info for outbound TCP connections.
/// This fires after `tcp_v4_connect()` completes, when the source port has been assigned.
///
/// On success, it records the PID and process name (comm) associated with the socket so that
/// downstream packet-level hooks can correlate flows back to the originating process.
#[cfg(not(feature = "test"))]
#[fexit(function = "tcp_v4_connect")]
pub fn tcp_v4_connect_exit(ctx: FExitContext) -> i32 {
    try_tcp_v4_connect_exit(&ctx).unwrap_or_default()
}

/// Extracts process info from a completed `tcp_v4_connect` call via its fexit context.
///
/// The underlying kernel signature is:
/// `int tcp_v4_connect(struct sock *sk, struct sockaddr *uaddr, int addr_len)`
///
/// On fexit, the context exposes the original arguments followed by the return value.
/// Arguments are accessed positionally through the context pointer (return value is at
/// index 3, after the three original arguments).
///
/// NOTE: There is a timing edge case where the TC hook may create a `FLOW_STATS` entry
/// before this hook runs, causing the process info to be lost. A `pid` of 0 in flow
/// stats indicates an unknown process. See CAN-137.
#[cfg(not(feature = "test"))]
#[inline(always)]
#[allow(static_mut_refs)]
fn try_tcp_v4_connect_exit(ctx: &FExitContext) -> Result<i32, i64> {
    let args_ptr = ctx.as_ptr() as *const usize;
    let ret: i32 = unsafe { *(args_ptr.add(3) as *const i32) }; // Return value is arg 3 in fexit

    if ret != 0 {
        // Connection failed, don't track
        return Ok(0);
    }

    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let comm = bpf_get_current_comm().unwrap_or([0u8; 16]);

    // arg(0) is struct sock *sk
    let sk: *const core::ffi::c_void = unsafe { *(args_ptr as *const *const core::ffi::c_void) };
    if sk.is_null() {
        return Ok(0);
    }

    let flow_key = match extract_flow_key_from_sock_v4(sk) {
        Ok(key) => key,
        Err(_) => return Ok(0),
    };

    let normalized_key = flow_key.normalize();

    #[allow(static_mut_refs)]
    if let Some(stats_ptr) = unsafe { FLOW_STATS.get_ptr_mut(&normalized_key) } {
        let stats = unsafe { &mut *stats_ptr };
        if stats.pid == 0 {
            stats.pid = pid;
            stats.comm = comm;
        }
    }

    Ok(0)
}

/// An LSM hook for `socket_accept` that captures process info for inbound TCP connections.
/// This fires when a server accepts an incoming connection.
///
/// Returns 0 (allowing the operation) regardless of whether process info capture succeeds,
/// so it never blocks legitimate traffic.
#[cfg(not(feature = "test"))]
#[lsm(hook = "socket_accept")]
pub fn socket_accept(ctx: LsmContext) -> i32 {
    try_socket_accept(&ctx).unwrap_or_default()
}

/// Extracts process info from an accepted socket connection via its LSM context.
///
/// The underlying kernel signature is:
/// `int socket_accept(struct socket *sock, struct socket *newsock)`
///
/// `sock` is the listening socket and `newsock` is the newly accepted connection.
/// The `newsock` (arg 1) is used to read the underlying `struct sock` and extract
/// the flow key. Future work includes type-safe access via `aya_ebpf_bindings`.
#[cfg(not(feature = "test"))]
#[inline(always)]
#[allow(static_mut_refs)]
fn try_socket_accept(ctx: &LsmContext) -> Result<i32, i64> {
    let args_ptr = ctx.as_ptr() as *const usize;
    let newsock: *const core::ffi::c_void =
        unsafe { *(args_ptr.add(1) as *const *const core::ffi::c_void) };
    if newsock.is_null() {
        return Ok(0);
    }

    let sk: *const core::ffi::c_void = match read_socket_sk(newsock) {
        Ok(sk) => sk,
        Err(_) => return Ok(0),
    };
    if sk.is_null() {
        return Ok(0);
    }

    let family: u16 = match read_sock_family(sk) {
        Ok(f) => f,
        Err(_) => return Ok(0),
    };
    if family != AF_INET as u16 && family != AF_INET6 as u16 {
        return Ok(0);
    }

    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let comm = bpf_get_current_comm().unwrap_or([0u8; 16]);

    let flow_key = if family == AF_INET as u16 {
        match extract_flow_key_from_sock_v4(sk) {
            Ok(key) => key,
            Err(_) => return Ok(0),
        }
    } else {
        match extract_flow_key_from_sock_v6(sk) {
            Ok(key) => key,
            Err(_) => return Ok(0),
        }
    };

    let normalized_key = flow_key.normalize();

    #[allow(static_mut_refs)]
    if let Some(stats_ptr) = unsafe { FLOW_STATS.get_ptr_mut(&normalized_key) } {
        let stats = unsafe { &mut *stats_ptr };
        // Only update if pid is not already set
        if stats.pid == 0 {
            stats.pid = pid;
            stats.comm = comm;
        }
    }

    Ok(0)
}

// ============================================================================
// Kernel struct offsets for sock structure access
// These are typically stable across kernel versions but may need adjustment
// for specific kernel builds. Using BTF would be more robust.
// ============================================================================

/// Offset of sk field in struct socket (typically 24-32 depending on kernel)
#[cfg(not(feature = "test"))]
const SOCKET_SK_OFFSET: usize = 32;

/// Offsets within struct sock's __sk_common union (struct sock_common)
/// These are relative to the start of struct sock
#[cfg(not(feature = "test"))]
const SK_COMMON_SKC_FAMILY_OFFSET: usize = 16; // skc_family (u16)
#[cfg(not(feature = "test"))]
const SK_COMMON_SKC_DADDR_OFFSET: usize = 0; // skc_daddr (IPv4 remote addr)
#[cfg(not(feature = "test"))]
const SK_COMMON_SKC_RCV_SADDR_OFFSET: usize = 4; // skc_rcv_saddr (IPv4 local addr)
#[cfg(not(feature = "test"))]
const SK_COMMON_SKC_DPORT_OFFSET: usize = 12; // skc_dport (remote port, network order)
#[cfg(not(feature = "test"))]
const SK_COMMON_SKC_NUM_OFFSET: usize = 14; // skc_num (local port, host order)
#[cfg(not(feature = "test"))]
const SK_COMMON_SKC_V6_DADDR_OFFSET: usize = 40; // skc_v6_daddr (IPv6 remote addr)
#[cfg(not(feature = "test"))]
const SK_COMMON_SKC_V6_RCV_SADDR_OFFSET: usize = 56; // skc_v6_rcv_saddr (IPv6 local addr)

#[cfg(not(feature = "test"))]
#[inline(always)]
fn read_socket_sk(socket: *const core::ffi::c_void) -> Result<*const core::ffi::c_void, i64> {
    let sk_ptr =
        unsafe { (socket as *const u8).add(SOCKET_SK_OFFSET) as *const *const core::ffi::c_void };
    unsafe { bpf_probe_read_kernel(sk_ptr).map_err(|_| -1i64) }
}

#[cfg(not(feature = "test"))]
#[inline(always)]
fn read_sock_family(sk: *const core::ffi::c_void) -> Result<u16, i64> {
    let family_ptr = unsafe { (sk as *const u8).add(SK_COMMON_SKC_FAMILY_OFFSET) as *const u16 };
    unsafe { bpf_probe_read_kernel(family_ptr).map_err(|_| -1i64) }
}

#[cfg(not(feature = "test"))]
#[inline(always)]
fn extract_flow_key_from_sock_v4(sk: *const core::ffi::c_void) -> Result<FlowKey, i64> {
    if sk.is_null() {
        return Err(-1);
    }

    let sk_bytes = sk as *const u8;

    let src_addr: u32 = unsafe {
        bpf_probe_read_kernel(sk_bytes.add(SK_COMMON_SKC_RCV_SADDR_OFFSET) as *const u32)
            .map_err(|_| -1i64)?
    };

    let dst_addr: u32 = unsafe {
        bpf_probe_read_kernel(sk_bytes.add(SK_COMMON_SKC_DADDR_OFFSET) as *const u32)
            .map_err(|_| -1i64)?
    };

    let src_port: u16 = unsafe {
        bpf_probe_read_kernel(sk_bytes.add(SK_COMMON_SKC_NUM_OFFSET) as *const u16)
            .map_err(|_| -1i64)?
    };

    let dst_port_be: u16 = unsafe {
        bpf_probe_read_kernel(sk_bytes.add(SK_COMMON_SKC_DPORT_OFFSET) as *const u16)
            .map_err(|_| -1i64)?
    };
    let dst_port = u16::from_be(dst_port_be);

    let mut key = FlowKey {
        src_ip: [0u8; 16],
        dst_ip: [0u8; 16],
        src_port,
        dst_port,
        ip_version: IpVersion::V4,
        protocol: mermin_common::ip::IpProto::Tcp,
    };

    key.src_ip[0..4].copy_from_slice(&src_addr.to_ne_bytes());
    key.dst_ip[0..4].copy_from_slice(&dst_addr.to_ne_bytes());

    Ok(key)
}

/// Extract FlowKey from struct sock for IPv6 connections.
/// Reads connection 4-tuple from kernel sock structure using bpf_probe_read_kernel.
#[cfg(not(feature = "test"))]
#[inline(always)]
fn extract_flow_key_from_sock_v6(sk: *const core::ffi::c_void) -> Result<FlowKey, i64> {
    if sk.is_null() {
        return Err(-1);
    }

    let sk_bytes = sk as *const u8;

    let src_port: u16 = unsafe {
        bpf_probe_read_kernel(sk_bytes.add(SK_COMMON_SKC_NUM_OFFSET) as *const u16)
            .map_err(|_| -1i64)?
    };

    let dst_port_be: u16 = unsafe {
        bpf_probe_read_kernel(sk_bytes.add(SK_COMMON_SKC_DPORT_OFFSET) as *const u16)
            .map_err(|_| -1i64)?
    };
    let dst_port = u16::from_be(dst_port_be);

    let src_addr: [u8; 16] = unsafe {
        bpf_probe_read_kernel(sk_bytes.add(SK_COMMON_SKC_V6_RCV_SADDR_OFFSET) as *const [u8; 16])
            .map_err(|_| -1i64)?
    };

    let dst_addr: [u8; 16] = unsafe {
        bpf_probe_read_kernel(sk_bytes.add(SK_COMMON_SKC_V6_DADDR_OFFSET) as *const [u8; 16])
            .map_err(|_| -1i64)?
    };

    let key = FlowKey {
        src_ip: src_addr,
        dst_ip: dst_addr,
        src_port,
        dst_port,
        ip_version: IpVersion::V6,
        protocol: mermin_common::ip::IpProto::Tcp,
    };

    Ok(key)
}

/// Helper to handle flow stats with error logging
#[cfg(not(feature = "test"))]
#[inline(always)]
fn run_flow_stats(ctx: &TcContext, direction: Direction) -> i32 {
    match try_flow_stats(ctx, direction) {
        Ok(ret) => ret,
        Err(e) => {
            log_error(ctx, e, direction);
            TC_ACT_UNSPEC
        }
    }
}

/// Helper for calculating/applying tcp timing stats
#[inline(always)]
fn update_tcp_timing(
    stats: &mut FlowStats,
    is_forward: bool,
    has_payload: bool,
    current_flags: u8,
    timestamp: u64,
) {
    let is_syn = (current_flags & FlowStats::TCP_FLAG_SYN) != 0;
    let is_ack = (current_flags & FlowStats::TCP_FLAG_ACK) != 0;

    if is_syn && !is_ack {
        stats.tcp_syn_ns = timestamp;
        if stats.tcp_syn_sender == FlowStats::TCP_SYN_SENDER_NONE {
            stats.tcp_syn_sender = if is_forward {
                FlowStats::TCP_SYN_SENDER_FORWARD
            } else {
                FlowStats::TCP_SYN_SENDER_REVERSE
            };
        }
    } else if is_syn && is_ack {
        stats.tcp_syn_ack_ns = timestamp;
    }

    if !has_payload {
        return;
    }

    // A payload packet closes a gap when the opposite direction has a pending payload
    // timestamp. The gap is recorded in the accumulator named for the *earlier* packet's
    // direction, so gaps that start with a request and gaps that start with a response
    // never mix: `fwd` holds forward-to-reverse gaps, `rev` holds reverse-to-forward gaps.
    // Userspace reads the accumulator whose earlier packet is the client's request.
    if is_forward {
        // Earlier packet was reverse, this packet is forward: a reverse-to-forward gap.
        if stats.tcp_last_payload_rev_ns != 0 {
            let delta = timestamp.saturating_sub(stats.tcp_last_payload_rev_ns);
            let has_prev_gap = stats.tcp_txn_rev_count > 0;
            stats.tcp_txn_rev_sum_ns = stats.tcp_txn_rev_sum_ns.saturating_add(delta);
            stats.tcp_txn_rev_count = stats.tcp_txn_rev_count.saturating_add(1);
            if delta > stats.tcp_txn_rev_max_ns {
                stats.tcp_txn_rev_max_ns = delta;
            }
            stats.tcp_jitter_rev_ns = next_jitter(
                stats.tcp_jitter_rev_ns,
                has_prev_gap,
                stats.tcp_prev_rev_gap_ns,
                delta,
            );
            stats.tcp_prev_rev_gap_ns = clamp_gap(delta);

            // Clear the pending timestamp so further packets of the same burst (for example
            // the remaining segments of a multi-segment message) do not close another gap.
            stats.tcp_last_payload_rev_ns = 0;
        }
        stats.tcp_last_payload_fwd_ns = timestamp;
    } else {
        // Earlier packet was forward, this packet is reverse: a forward-to-reverse gap.
        if stats.tcp_last_payload_fwd_ns != 0 {
            let delta = timestamp.saturating_sub(stats.tcp_last_payload_fwd_ns);
            let has_prev_gap = stats.tcp_txn_fwd_count > 0;
            stats.tcp_txn_fwd_sum_ns = stats.tcp_txn_fwd_sum_ns.saturating_add(delta);
            stats.tcp_txn_fwd_count = stats.tcp_txn_fwd_count.saturating_add(1);
            if delta > stats.tcp_txn_fwd_max_ns {
                stats.tcp_txn_fwd_max_ns = delta;
            }
            stats.tcp_jitter_fwd_ns = next_jitter(
                stats.tcp_jitter_fwd_ns,
                has_prev_gap,
                stats.tcp_prev_fwd_gap_ns,
                delta,
            );
            stats.tcp_prev_fwd_gap_ns = clamp_gap(delta);

            stats.tcp_last_payload_fwd_ns = 0;
        }
        stats.tcp_last_payload_rev_ns = timestamp;
    }
}

/// Clamp a gap to `u32::MAX` nanoseconds (about 4.29 s) for the 32-bit jitter state.
#[inline(always)]
fn clamp_gap(delta: u64) -> u32 {
    delta.min(u32::MAX as u64) as u32
}

/// Next smoothed jitter value for a new gap `delta`, given the previous gap.
///
/// Follows the RFC 3550 interarrival jitter estimator `J = J + (|D| - J) / 16`, where `D`
/// is the difference between consecutive gaps (`|delta - prev_gap|`) and not the gap itself.
/// A flow with a constant gap therefore has a jitter that stays near 0. The first gap has
/// no predecessor (`has_prev_gap` is false) and does not contribute a sample. This is
/// tracked explicitly rather than with `prev_gap == 0`, since a real gap can be 0 ns.
/// Gaps are clamped to `u32::MAX` ns (about 4.3 s) for the 32-bit jitter state, so jitter
/// under-reports for responses slower than that; the mean and max are not clamped.
#[inline(always)]
fn next_jitter(jitter: u32, has_prev_gap: bool, prev_gap: u32, delta: u64) -> u32 {
    if !has_prev_gap {
        return jitter;
    }
    let current = clamp_gap(delta);
    let diff = current.abs_diff(prev_gap);
    if diff > jitter {
        jitter + (diff - jitter) / 16
    } else {
        jitter - (jitter - diff) / 16
    }
}

#[cfg(not(feature = "test"))]
#[inline(always)]
#[allow(static_mut_refs)]
fn try_flow_stats(ctx: &TcContext, direction: Direction) -> Result<i32, EbpfError> {
    // Use per-CPU scratch space for FlowKey parsing (avoids stack overflow)
    #[allow(static_mut_refs)]
    let flow_key_ptr = unsafe {
        FLOW_KEY_SCRATCH
            .get_ptr_mut(0)
            .ok_or(EbpfError::ScratchUnavailable)?
    };
    let flow_key = unsafe { &mut *flow_key_ptr };
    let (mut eth_type, mut l4_offset) = parse_flow_key(ctx, flow_key, 0)?;

    // VXLAN/Geneve: key the flow on the inner frame so stats, TCP state and direction
    // describe the workload traffic, and keep the outer key as tunnel metadata.
    let mut frame_offset = 0;
    let mut tunnel: Option<(TunnelType, u32, *const FlowKey)> = None;
    if flow_key.protocol == IpProto::Udp {
        let vxlan_port = unsafe { TUNNEL_PORTS.get(0) }.copied().unwrap_or(0);
        let geneve_port = unsafe { TUNNEL_PORTS.get(1) }.copied().unwrap_or(0);
        if let Some((tunnel_type, vni, inner_offset)) =
            parse_tunnel(ctx, flow_key, l4_offset, vxlan_port, geneve_port)
        {
            let outer_key_ptr = unsafe {
                TUNNEL_KEY_SCRATCH
                    .get_ptr_mut(0)
                    .ok_or(EbpfError::ScratchUnavailable)?
            };
            unsafe { *outer_key_ptr = *flow_key };
            match parse_flow_key(ctx, flow_key, inner_offset) {
                Ok(inner) => {
                    (eth_type, l4_offset) = inner;
                    frame_offset = inner_offset;
                    tunnel = Some((tunnel_type, vni, outer_key_ptr));
                }
                // Inner frames without a flow key (e.g. ARP, SCTP) stay on the outer UDP flow.
                Err(_) => unsafe { *flow_key = *outer_key_ptr },
            }
        }
    }
    let l3_offset = frame_offset + eth::ETH_LEN;
    let frame_len = (ctx.len() as u64).saturating_sub(frame_offset as u64);

    // Normalize the flow key for map lookup (bidirectional aggregation)
    let normalized_key = flow_key.normalize();
    let timestamp = unsafe { bpf_ktime_get_boot_ns() };

    #[allow(static_mut_refs)]
    let stats_ptr = unsafe { FLOW_STATS.get_ptr_mut(&normalized_key) };

    // Defer the ring buffer event for new flows until after packet counters have been
    // incremented. If we sent the event immediately after FLOW_STATS.insert(), userspace
    // could read the entry and observe 0 packets/bytes before the counter update below.
    // Remember the new flow here so the event is sent at the bottom of the function,
    // after the scratch struct is fully populated and inserted.
    let mut is_new_flow = false;

    if stats_ptr.is_none() {
        let ifindex = unsafe { (*ctx.skb.skb).ifindex };

        // Use per-CPU scratch space to initialize FlowStats (avoids stack overflow)
        #[allow(static_mut_refs)]
        let flow_stats = unsafe {
            FLOW_STATS_SCRATCH
                .get_ptr_mut(0)
                .ok_or(EbpfError::ScratchUnavailable)?
        };
        unsafe { core::ptr::write_bytes(flow_stats, 0, 1) };
        let stats = unsafe { &mut *flow_stats };
        stats.first_seen_ns = timestamp;
        stats.last_seen_ns = timestamp;
        stats.ifindex = ifindex;
        stats.direction = direction;
        stats.ether_type = eth_type;
        stats.ip_version = flow_key.ip_version;
        stats.protocol = flow_key.protocol;
        stats.src_ip = flow_key.src_ip;
        stats.dst_ip = flow_key.dst_ip;
        stats.src_port = flow_key.src_port;
        stats.dst_port = flow_key.dst_port;
        if let Some((tunnel_type, vni, outer_key_ptr)) = tunnel {
            record_tunnel(
                ctx,
                stats,
                tunnel_type,
                vni,
                unsafe { &*outer_key_ptr },
                flow_key,
            );
        }

        let parsed_offset = parse_metadata(ctx, stats, l4_offset)?;

        // Capture metadata for the initial packet's direction
        // The creating packet defines the flow's forward direction: stats.src_ip/dst_ip were
        // just set from this packet's (un-normalized) key, so it is forward by definition.
        // The normalized key only selects the map entry and does not define "forward".
        capture_direction_metadata(ctx, stats, eth_type, l3_offset, l4_offset, true)?;
        stats.forward_metadata_seen = 1;
        stats.reverse_metadata_seen = 0;

        stats.packets += 1;
        stats.bytes = stats.bytes.saturating_add(frame_len);

        if stats.protocol == IpProto::Tcp {
            let current_flags: tcp::Flags = ctx
                .load(l4_offset + tcp::TCP_FLAGS_OFFSET)
                .map_err(|_| EbpfError::OutOfBounds)?;
            stats.tcp_flags |= current_flags;
            stats.tcp_state = determine_tcp_state(stats.tcp_state, current_flags, direction);
            if stats.forward_tcp_flags == 0 {
                stats.forward_tcp_flags = current_flags;
            }
            let has_payload = ctx.len() > parsed_offset as u32;
            update_tcp_timing(stats, true, has_payload, current_flags, timestamp);
        }

        unsafe {
            #[allow(static_mut_refs)]
            FLOW_STATS
                .insert(&normalized_key, &*stats, 0)
                .map_err(|_| EbpfError::MapInsertFailed)?;
        }

        // stats_ptr intentionally left as None — the existing-flow update block below
        // is skipped for new flows since all updates are already applied above.
        is_new_flow = true;
    }

    // Update stats for current packet — existing flows only (stats_ptr is Some).
    // New flows have already applied their counter and TCP updates above.
    #[allow(static_mut_refs)]
    if let Some(s_ptr) = stats_ptr {
        let stats = unsafe { &mut *s_ptr };
        stats.last_seen_ns = timestamp;
        // The same inner flow can be seen on a veth before its encapsulated copy on the uplink.
        if let Some((tunnel_type, vni, outer_key_ptr)) = tunnel
            && stats.tunnel_type == TunnelType::None
        {
            record_tunnel(
                ctx,
                stats,
                tunnel_type,
                vni,
                unsafe { &*outer_key_ptr },
                flow_key,
            );
        }

        // Determine packet direction relative to the creating packet.
        // stats.src_ip/src_port hold the creating packet's (un-normalized) source. The source
        // IP decides; ports are only compared when both endpoints share an IP (loopback), so
        // reverse packets are still counted there. `flow_key` is the raw, un-normalized key.
        let is_forward = stats.is_first_packet_direction(flow_key);
        if is_forward {
            stats.packets += 1;
            stats.bytes = stats.bytes.saturating_add(frame_len);
        } else {
            stats.reverse_packets += 1;
            stats.reverse_bytes = stats.reverse_bytes.saturating_add(frame_len);
        }

        // Capture metadata if userspace has reset the flags for re-capture
        // (userspace resets flags after each recording interval to detect changes in DSCP, TTL, etc.)
        let needs_capture = if is_forward {
            stats.forward_metadata_seen == 0
        } else {
            stats.reverse_metadata_seen == 0
        };

        if needs_capture {
            capture_direction_metadata(ctx, stats, eth_type, l3_offset, l4_offset, is_forward)?;
            // Set the appropriate metadata flag to 1 after successful capture
            // to prevent repeated capture on subsequent packets in the same direction
            if is_forward {
                stats.forward_metadata_seen = 1;
            } else {
                stats.reverse_metadata_seen = 1;
            }
        }

        if stats.protocol == IpProto::Tcp {
            let current_flags: tcp::Flags = ctx
                .load(l4_offset + tcp::TCP_FLAGS_OFFSET)
                .map_err(|_| EbpfError::OutOfBounds)?;
            stats.tcp_flags |= current_flags;
            stats.tcp_state = determine_tcp_state(stats.tcp_state, current_flags, direction);

            let data_offset: tcp::OffRes = ctx
                .load(l4_offset + tcp::TCP_OFF_RES_OFFSET)
                .map_err(|_| EbpfError::OutOfBounds)?;
            let tcp_hdr_len = tcp::hdr_len(data_offset);
            let tcp_payload_offset = (l4_offset + tcp_hdr_len) as u32;

            if is_forward && stats.forward_tcp_flags == 0 {
                stats.forward_tcp_flags = current_flags;
            } else if !is_forward && stats.reverse_tcp_flags == 0 {
                stats.reverse_tcp_flags = current_flags;
            }

            let has_payload = ctx.len() > tcp_payload_offset;
            update_tcp_timing(stats, is_forward, has_payload, current_flags, timestamp);
        }
    }

    // Send ring buffer event for new flows AFTER counters have been incremented.
    // This guarantees userspace always sees packets >= 1 when it reads FLOW_STATS.
    if is_new_flow {
        #[allow(static_mut_refs)]
        if let Some(mut event) = unsafe { FLOW_EVENTS.reserve::<FlowEvent>(0) } {
            event.write(FlowEvent {
                flow_key: normalized_key,
            });
            event.submit(0);
        } else {
            // The flow is still tracked in FLOW_STATS, but userspace won't get
            // a new flow event for it.
            log_error(ctx, EbpfError::FlowEventDropped, direction);
        }
    }

    Ok(TC_ACT_UNSPEC)
}

/// Parse L2 + L3 + L4 headers to extract flow key (Ethernet, IP, Transport/ICMP)
///
/// Parses 3 layers:
/// - Layer 2: Ethernet (EtherType)
/// - Layer 3: IPv4/IPv6 (addresses, protocol)
/// - Layer 4: TCP/UDP ports or ICMP type/code
///
/// `frame_offset` is where the Ethernet header starts (0, or the inner frame of a tunnel).
/// Returns `(eth_type, l4_offset)` where `l4_offset` is the byte offset of the
/// L4 header within the packet (i.e. past Ethernet + IP headers). Returning this
/// avoids the duplicate IHL read that `try_flow_stats` would otherwise need.
///
/// This function uses bounded loops to satisfy old kernel verifiers (5.14+).
#[inline(always)]
fn parse_flow_key(
    ctx: &TcContext,
    key: &mut FlowKey,
    frame_offset: usize,
) -> Result<(EtherType, usize), EbpfError> {
    if frame_offset + eth::ETH_LEN > ctx.len() as usize {
        return Err(EbpfError::MalformedHeader);
    }

    key.src_ip = [0u8; 16];
    key.dst_ip = [0u8; 16];
    key.ip_version = IpVersion::Unknown;
    key.protocol = IpProto::default();
    key.src_port = 0;
    key.dst_port = 0;

    let eth_type: EtherType = ctx
        .load(frame_offset + eth::ETH_ETHER_TYPE_OFFSET)
        .map_err(|_| EbpfError::OutOfBounds)?;
    let offset = frame_offset + eth::ETH_LEN;

    let offset = match eth_type {
        EtherType::Ipv4 => {
            if offset + ipv4::IPV4_LEN > ctx.len() as usize {
                return Err(EbpfError::OutOfBounds);
            }
            let ihl = ipv4::ihl(
                ctx.load::<ipv4::Vihl>(offset)
                    .map_err(|_| EbpfError::OutOfBounds)?,
            ) as usize;
            if ihl < ipv4::IPV4_LEN {
                return Err(EbpfError::MalformedHeader);
            }

            key.ip_version = IpVersion::V4;
            key.protocol = ctx
                .load(offset + ipv4::IPV4_PROTOCOL_OFFSET)
                .map_err(|_| EbpfError::OutOfBounds)?;

            let src_ipv4: [u8; 4] = ctx
                .load(offset + ipv4::IPV4_SRC_ADDR_OFFSET)
                .map_err(|_| EbpfError::OutOfBounds)?;
            key.src_ip[0..4].copy_from_slice(&src_ipv4);
            let dst_ipv4: [u8; 4] = ctx
                .load(offset + ipv4::IPV4_DST_ADDR_OFFSET)
                .map_err(|_| EbpfError::OutOfBounds)?;
            key.dst_ip[0..4].copy_from_slice(&dst_ipv4);

            offset + ihl
        }
        EtherType::Ipv6 => {
            if offset + ipv6::IPV6_LEN > ctx.len() as usize {
                return Err(EbpfError::OutOfBounds);
            }

            key.ip_version = IpVersion::V6;
            key.protocol = ctx
                .load(offset + ipv6::IPV6_NEXT_HDR_OFFSET)
                .map_err(|_| EbpfError::OutOfBounds)?;
            key.src_ip = ctx
                .load(offset + ipv6::IPV6_SRC_ADDR_OFFSET)
                .map_err(|_| EbpfError::OutOfBounds)?;
            key.dst_ip = ctx
                .load(offset + ipv6::IPV6_DST_ADDR_OFFSET)
                .map_err(|_| EbpfError::OutOfBounds)?;
            offset + ipv6::IPV6_LEN
        }
        _ => return Err(EbpfError::UnsupportedEtherType),
    };

    match key.protocol {
        IpProto::Tcp => {
            if offset + tcp::TCP_LEN > ctx.len() as usize {
                return Err(EbpfError::OutOfBounds);
            }

            key.src_port = tcp::src_port(
                ctx.load(offset + tcp::TCP_SRC_PORT_OFFSET)
                    .map_err(|_| EbpfError::OutOfBounds)?,
            );
            key.dst_port = tcp::dst_port(
                ctx.load(offset + tcp::TCP_DST_PORT_OFFSET)
                    .map_err(|_| EbpfError::OutOfBounds)?,
            );
        }
        IpProto::Udp => {
            if offset + udp::UDP_LEN > ctx.len() as usize {
                return Err(EbpfError::OutOfBounds);
            }

            key.src_port = udp::src_port(
                ctx.load(offset + udp::UDP_SRC_PORT_OFFSET)
                    .map_err(|_| EbpfError::OutOfBounds)?,
            );
            key.dst_port = udp::dst_port(
                ctx.load(offset + udp::UDP_DST_PORT_OFFSET)
                    .map_err(|_| EbpfError::OutOfBounds)?,
            );
        }
        IpProto::Icmp | IpProto::Ipv6Icmp => {
            if offset + icmp::ICMP_LEN > ctx.len() as usize {
                return Err(EbpfError::OutOfBounds);
            }

            // ICMP has no ports, so map type/code to port fields for Community ID compatibility
            // Per Community ID spec: src_port = type, dst_port = code
            // Reference: https://github.com/corelight/community-id-spec
            let icmp_type: u8 = ctx
                .load(offset + icmp::ICMP_TYPE_OFFSET)
                .map_err(|_| EbpfError::OutOfBounds)?;
            let icmp_code: u8 = ctx
                .load(offset + icmp::ICMP_CODE_OFFSET)
                .map_err(|_| EbpfError::OutOfBounds)?;

            key.src_port = icmp_type as u16;
            key.dst_port = icmp_code as u16;
        }
        _ => {
            return Err(EbpfError::UnsupportedProtocol);
        }
    }

    Ok((eth_type, offset))
}

/// Stores the outer headers oriented like the flow's first packet, which is what the span reports
/// as source/destination. `inner` is the packet's inner key; it is reversed when it runs against
/// the flow's first packet (`stats.src_ip`), so the outer endpoints swap with it.
#[inline(always)]
fn record_tunnel(
    ctx: &TcContext,
    stats: &mut FlowStats,
    tunnel_type: TunnelType,
    vni: u32,
    outer: &FlowKey,
    inner: &FlowKey,
) {
    stats.tunnel_type = tunnel_type;
    stats.tunnel_id = vni;
    stats.tunnel_ip_version = outer.ip_version;
    let src_mac_offset = if !stats.is_first_packet_direction(inner) {
        stats.tunnel_src_ip = outer.dst_ip;
        stats.tunnel_dst_ip = outer.src_ip;
        stats.tunnel_src_port = outer.dst_port;
        stats.tunnel_dst_port = outer.src_port;
        eth::ETH_DST_MAC_ADDR_OFFSET
    } else {
        stats.tunnel_src_ip = outer.src_ip;
        stats.tunnel_dst_ip = outer.dst_ip;
        stats.tunnel_src_port = outer.src_port;
        stats.tunnel_dst_port = outer.dst_port;
        eth::ETH_SRC_MAC_ADDR_OFFSET
    };
    if let Ok(mac) = ctx.load(src_mac_offset) {
        stats.tunnel_src_mac = mac;
    }
}

/// Detects VXLAN or Geneve on an outer UDP key and returns
/// `(tunnel_type, vni, inner_frame_offset)`. Anything else, including a Geneve payload
/// that is not Ethernet, stays keyed on the outer headers.
#[inline(always)]
fn parse_tunnel(
    ctx: &TcContext,
    outer: &FlowKey,
    l4_offset: usize,
    vxlan_port: u16,
    geneve_port: u16,
) -> Option<(TunnelType, u32, usize)> {
    let hdr = l4_offset + udp::UDP_LEN;
    let is_port = |port: u16| port != 0 && (outer.src_port == port || outer.dst_port == port);

    if is_port(vxlan_port) {
        let flags: vxlan::Flags = ctx.load(hdr).ok()?;
        if !vxlan::flags_i_flag(flags) {
            return None;
        }
        let vni: vxlan::Vni = ctx.load(hdr + 4).ok()?;
        return Some((TunnelType::Vxlan, vxlan::vni(vni), hdr + vxlan::VXLAN_LEN));
    }

    if is_port(geneve_port) {
        let ver_opt_len: geneve::VerOptLen = ctx.load(hdr).ok()?;
        let protocol: u16 = ctx.load(hdr + 2).ok()?;
        if geneve::ver(ver_opt_len) != 0 || protocol != EtherType::Ethernet as u16 {
            return None;
        }
        let vni: geneve::Vni = ctx.load(hdr + 4).ok()?;
        return Some((
            TunnelType::Geneve,
            geneve::vni(vni),
            hdr + geneve::total_hdr_len(ver_opt_len),
        ));
    }

    None
}

/// Capture metadata (DSCP, ECN, TTL, flow label, ICMP type/code) for a specific direction.
/// Used both during initial flow creation and when userspace resets metadata flags for re-capture.
#[inline(always)]
fn capture_direction_metadata(
    ctx: &TcContext,
    stats: &mut FlowStats,
    eth_type: EtherType,
    l3_offset: usize,
    l4_offset: usize,
    is_forward: bool,
) -> Result<(), EbpfError> {
    match eth_type {
        EtherType::Ipv4 => {
            let dscp_ecn: ipv4::DscpEcn = ctx
                .load(l3_offset + ipv4::IPV4_DSCP_ECN_OFFSET)
                .map_err(|_| EbpfError::OutOfBounds)?;
            let ttl: ipv4::Ttl = ctx
                .load(l3_offset + ipv4::IPV4_TTL_OFFSET)
                .map_err(|_| EbpfError::OutOfBounds)?;

            if is_forward {
                stats.ip_dscp = ipv4::dscp(dscp_ecn);
                stats.ip_ecn = ipv4::ecn(dscp_ecn);
                stats.ip_ttl = ttl;
            } else {
                stats.reverse_ip_dscp = ipv4::dscp(dscp_ecn);
                stats.reverse_ip_ecn = ipv4::ecn(dscp_ecn);
                stats.reverse_ip_ttl = ttl;
            }
        }
        EtherType::Ipv6 => {
            let vtcfl: ipv6::Vcf = ctx.load(l3_offset).map_err(|_| EbpfError::OutOfBounds)?;
            let hop_limit: ipv6::HopLimit = ctx
                .load(l3_offset + ipv6::IPV6_HOP_LIMIT_OFFSET)
                .map_err(|_| EbpfError::OutOfBounds)?;

            if is_forward {
                stats.ip_dscp = ipv6::dscp(vtcfl);
                stats.ip_ecn = ipv6::ecn(vtcfl);
                stats.ip_flow_label = ipv6::flow_label(vtcfl);
                stats.ip_ttl = hop_limit;
            } else {
                stats.reverse_ip_dscp = ipv6::dscp(vtcfl);
                stats.reverse_ip_ecn = ipv6::ecn(vtcfl);
                stats.reverse_ip_flow_label = ipv6::flow_label(vtcfl);
                stats.reverse_ip_ttl = hop_limit;
            }
        }
        _ => {}
    }

    if stats.protocol == IpProto::Icmp || stats.protocol == IpProto::Ipv6Icmp {
        let icmp_type: u8 = ctx
            .load(l4_offset + icmp::ICMP_TYPE_OFFSET)
            .map_err(|_| EbpfError::OutOfBounds)?;
        let icmp_code: u8 = ctx
            .load(l4_offset + icmp::ICMP_CODE_OFFSET)
            .map_err(|_| EbpfError::OutOfBounds)?;

        if is_forward {
            stats.icmp_type = icmp_type;
            stats.icmp_code = icmp_code;
        } else {
            stats.reverse_icmp_type = icmp_type;
            stats.reverse_icmp_code = icmp_code;
        }
    }

    Ok(())
}

/// Parse full packet metadata into FlowStats (MACs, DSCP, TTL, ICMP type/code, etc.)
///
/// TCP flags are accumulated separately in `try_flow_stats()` for all packets.
/// Returns the offset where parsing stopped (= start of the L4 payload).
///
/// # Errors
///
/// Returns [`EbpfError::OutOfBounds`] if packet data cannot be read, or
/// [`EbpfError::UnsupportedProtocol`] for unsupported L4 protocols.
#[inline(always)]
fn parse_metadata(
    ctx: &TcContext,
    stats: &mut FlowStats,
    l4_offset: usize,
) -> Result<usize, EbpfError> {
    stats.src_mac = ctx
        .load::<eth::SrcMacAddr>(eth::ETH_SRC_MAC_ADDR_OFFSET)
        .map_err(|_| EbpfError::OutOfBounds)?;

    // Calculate final offset (start of unparsed payload data)
    let payload_offset = match stats.protocol {
        IpProto::Tcp => {
            // TCP flags are accumulated in try_flow_stats() for all packets
            // No need to capture here - accumulation handles both first and subsequent packets
            let data_offset: tcp::OffRes = ctx
                .load(l4_offset + tcp::TCP_OFF_RES_OFFSET)
                .map_err(|_| EbpfError::OutOfBounds)?;
            let tcp_hdr_len = tcp::hdr_len(data_offset);
            l4_offset + tcp_hdr_len
        }
        IpProto::Udp => l4_offset + udp::UDP_LEN,
        IpProto::Icmp | IpProto::Ipv6Icmp => l4_offset + icmp::ICMP_LEN,
        _ => return Err(EbpfError::UnsupportedProtocol),
    };

    Ok(payload_offset)
}

/// Determines TCP connection state using hybrid stateless/stateful approach.
///
/// # Examples
///
/// ```ignore
/// // Normal handshake progression
/// let state = determine_tcp_state(
///     ConnectionState::Closed,
///     tcp::TCP_FLAG_SYN,
///     Direction::Egress
/// );
/// assert_eq!(state, ConnectionState::SynSent);
///
/// // Receiving SYN+ACK response
/// let state = determine_tcp_state(
///     ConnectionState::SynSent,
///     tcp::TCP_FLAG_SYN | tcp::TCP_FLAG_ACK,
///     Direction::Ingress
/// );
/// assert_eq!(state, ConnectionState::Established);
///
/// // RST always closes connection from any state
/// let state = determine_tcp_state(
///     ConnectionState::Established,
///     tcp::TCP_FLAG_RST,
///     Direction::Egress
/// );
/// assert_eq!(state, ConnectionState::Closed);
/// ```
///
/// # TCP Connection State Machine from RFC 9293: https://datatracker.ietf.org/doc/html/rfc9293#section-3.3.2
///
///                             +---------+ ---------\      active OPEN
///                             |  CLOSED |            \    -----------
///                             +---------+<---------\   \   create TCB
///                               |     ^              \   \  snd SYN
///                  passive OPEN |     |   CLOSE        \   \
///                  ------------ |     | ----------       \   \
///                   create TCB  |     | delete TCB         \   \
///                               V     |                      \   \
///           rcv RST (note 1)  +---------+            CLOSE    |    \
///        -------------------->|  LISTEN |          ---------- |     |
///       /                     +---------+          delete TCB |     |
///      /           rcv SYN      |     |     SEND              |     |
///     /           -----------   |     |    -------            |     V
/// +--------+      snd SYN,ACK  /       \   snd SYN          +--------+
/// |        |<-----------------           ------------------>|        |
/// |  SYN   |                    rcv SYN                     |  SYN   |
/// |  RCVD  |<-----------------------------------------------|  SENT  |
/// |        |                  snd SYN,ACK                   |        |
/// |        |------------------           -------------------|        |
/// +--------+   rcv ACK of SYN  \       /  rcv SYN,ACK       +--------+
///    |         --------------   |     |   -----------
///    |                x         |     |     snd ACK
///    |                          V     V
///    |  CLOSE                 +---------+
///    | -------                |  ESTAB  |
///    | snd FIN                +---------+
///    |                 CLOSE    |     |    rcv FIN
///    V                -------   |     |    -------
/// +---------+         snd FIN  /       \   snd ACK         +---------+
/// |  FIN    |<----------------          ------------------>|  CLOSE  |
/// | WAIT-1  |------------------                            |   WAIT  |
/// +---------+          rcv FIN  \                          +---------+
///   | rcv ACK of FIN   -------   |                          CLOSE  |
///   | --------------   snd ACK   |                         ------- |
///   V        x                   V                         snd FIN V
/// +---------+               +---------+                    +---------+
/// |FINWAIT-2|               | CLOSING |                    | LAST-ACK|
/// +---------+               +---------+                    +---------+
///   |              rcv ACK of FIN |                 rcv ACK of FIN |
///   |  rcv FIN     -------------- |    Timeout=2MSL -------------- |
///   |  -------            x       V    ------------        x       V
///    \ snd ACK              +---------+delete TCB          +---------+
///      -------------------->|TIME-WAIT|------------------->| CLOSED  |
///                           +---------+                    +---------+
#[inline(always)]
#[must_use]
fn determine_tcp_state(
    current_state: ConnectionState,
    flags: u8,
    direction: Direction,
) -> ConnectionState {
    if matches!(
        current_state,
        ConnectionState::Closed | ConnectionState::SynSent | ConnectionState::SynReceived
    ) && let Some(new_state) = infer_initial_state(flags, direction)
    {
        return new_state;
    }

    if matches!(
        current_state,
        ConnectionState::Established
            | ConnectionState::FinWait1
            | ConnectionState::FinWait2
            | ConnectionState::CloseWait
            | ConnectionState::Closing
            | ConnectionState::LastAck
            | ConnectionState::TimeWait
    ) {
        return advance_closing_state(current_state, flags, direction);
    }

    current_state
}

/// Infers initial TCP state from a single packet without prior context.
///
/// Based on RFC 9293 section 3.3.2: https://datatracker.ietf.org/doc/html/rfc9293#section-3.3.2
///
/// This stateless approach handles:
/// - Connection establishment: SYN → SYN_SENT, SYN+ACK → ESTABLISHED
/// - Late-start scenarios: First packet seen is ACK/FIN/RST
/// - Reset handling: RST → CLOSED
///
/// Returns None if the packet doesn't provide enough information to infer state,
/// allowing the caller to fall back to stateful logic.
///
/// # Examples
///
/// ```ignore
/// // SYN packet on egress initiates connection
/// let state = infer_initial_state(tcp::TCP_FLAG_SYN, Direction::Egress);
/// assert_eq!(state, Some(ConnectionState::SynSent));
///
/// // Late-start: seeing ACK packet assumes established connection
/// let state = infer_initial_state(tcp::TCP_FLAG_ACK, Direction::Ingress);
/// assert_eq!(state, Some(ConnectionState::Established));
///
/// // RST packet closes connection
/// let state = infer_initial_state(tcp::TCP_FLAG_RST, Direction::Egress);
/// assert_eq!(state, Some(ConnectionState::Closed));
///
/// // Late-start FIN: assumes connection was established
/// let state = infer_initial_state(tcp::TCP_FLAG_FIN, Direction::Egress);
/// assert_eq!(state, Some(ConnectionState::FinWait1));
/// ```
#[inline(always)]
#[must_use]
fn infer_initial_state(flags: u8, direction: Direction) -> Option<ConnectionState> {
    let syn = tcp::syn_flag(flags);
    let ack = tcp::ack_flag(flags);
    let fin = tcp::fin_flag(flags);
    let rst = tcp::rst_flag(flags);

    // RST always closes connection immediately
    if rst {
        return Some(ConnectionState::Closed);
    }

    // Handle FIN packets for late-start scenarios
    // If we see FIN as first packet, assume connection was established and transition to closing state
    if fin {
        match direction {
            Direction::Egress => {
                // This node is sending FIN (active close from established)
                return Some(ConnectionState::FinWait1);
            }
            Direction::Ingress => {
                // This node is receiving FIN (passive close from established)
                return Some(ConnectionState::CloseWait);
            }
        }
    }

    // Stateless inference based on current packet only
    // Note: RST and FIN are already handled above, so they're not set when we reach here
    match (syn, ack, direction) {
        // Pure SYN on egress = this node is initiating connection
        (true, false, Direction::Egress) => Some(ConnectionState::SynSent),

        // Pure SYN on ingress = this node is receiving connection attempt
        (true, false, Direction::Ingress) => Some(ConnectionState::SynReceived),

        // SYN+ACK on egress = this node is responding to SYN
        (true, true, Direction::Egress) => Some(ConnectionState::SynReceived),

        // SYN+ACK on ingress = late-start, receiving SYN+ACK response
        // Jump directly to ESTABLISHED as this is the final handshake packet
        (true, true, Direction::Ingress) => Some(ConnectionState::Established),

        // Pure ACK (no SYN/FIN/RST) = late-start, connection already established
        // RST and FIN are guaranteed to be unset due to early returns above
        (false, true, _) if !fin && !rst => Some(ConnectionState::Established),

        // No recognizable establishment pattern - return None to use stateful logic
        _ => None,
    }
}

/// Advances through the TCP closing handshake states (RFC 9293 FIN handshake).
///
/// Maintains granular states: FIN_WAIT_1, FIN_WAIT_2, CLOSE_WAIT, CLOSING, LAST_ACK, TIME_WAIT
///
/// Tracks state from THIS NODE's perspective (where Mermin is running):
/// - Egress: This node sent the packet
/// - Ingress: This node received the packet
///
/// # Examples
///
/// ```ignore
/// // Active close: this node sends FIN
/// let state = advance_closing_state(
///     ConnectionState::Established,
///     tcp::TCP_FLAG_FIN | tcp::TCP_FLAG_ACK,
///     Direction::Egress
/// );
/// assert_eq!(state, ConnectionState::FinWait1);
///
/// // Peer ACKs our FIN
/// let state = advance_closing_state(
///     ConnectionState::FinWait1,
///     tcp::TCP_FLAG_ACK,
///     Direction::Ingress
/// );
/// assert_eq!(state, ConnectionState::FinWait2);
///
/// // Peer sends their FIN
/// let state = advance_closing_state(
///     ConnectionState::FinWait2,
///     tcp::TCP_FLAG_FIN,
///     Direction::Ingress
/// );
/// assert_eq!(state, ConnectionState::TimeWait);
/// ```
#[inline(always)]
#[must_use]
fn advance_closing_state(
    current_state: ConnectionState,
    flags: u8,
    direction: Direction,
) -> ConnectionState {
    let ack = tcp::ack_flag(flags);
    let fin = tcp::fin_flag(flags);
    let rst = tcp::rst_flag(flags);

    // RST always closes connection immediately
    if rst {
        return ConnectionState::Closed;
    }

    match (current_state, fin, ack, direction) {
        // ESTABLISHED state transitions
        (ConnectionState::Established, true, _, Direction::Egress) => ConnectionState::FinWait1, // Active close
        (ConnectionState::Established, true, _, Direction::Ingress) => ConnectionState::CloseWait, // Passive close

        // FIN_WAIT_1 state transitions (we sent FIN, waiting for peer's response)
        (ConnectionState::FinWait1, true, true, Direction::Ingress) => ConnectionState::TimeWait, // Received FIN+ACK from peer (RFC 9293 Note 2)
        (ConnectionState::FinWait1, true, false, Direction::Ingress) => ConnectionState::Closing, // Received FIN from peer (simultaneous close)
        (ConnectionState::FinWait1, false, true, Direction::Ingress) => ConnectionState::FinWait2, // Received ACK of our FIN

        // FIN_WAIT_2 state transitions (waiting for peer's FIN)
        (ConnectionState::FinWait2, true, _, Direction::Ingress) => ConnectionState::TimeWait,

        // CLOSING state transitions (simultaneous close: waiting for peer's ACK)
        (ConnectionState::Closing, _, true, Direction::Ingress) => ConnectionState::TimeWait,

        // CLOSE_WAIT state transitions (peer closed, we're now closing our side)
        (ConnectionState::CloseWait, true, _, Direction::Egress) => ConnectionState::LastAck,

        // LAST_ACK state transitions (waiting for peer's ACK of our FIN)
        (ConnectionState::LastAck, _, true, Direction::Ingress) => ConnectionState::Closed,

        // TIME_WAIT and default cases
        _ => current_state,
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(not(test))]
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";

#[cfg(feature = "test")]
mod host_test_shim {
    extern crate alloc;
    use alloc::vec::Vec;
    use core::mem;

    use mermin_common::EbpfError;

    #[repr(C)]
    pub struct MockSkBuff {
        pub ifindex: u32,
    }

    pub struct SkBuff {
        #[allow(dead_code)]
        pub skb: *mut MockSkBuff,
        _data: Vec<u8>,
        _mock_skb: alloc::boxed::Box<MockSkBuff>,
    }

    impl SkBuff {
        pub fn new(data: Vec<u8>, ifindex: u32) -> Self {
            let mock_skb = alloc::boxed::Box::new(MockSkBuff { ifindex });
            let skb_ptr = mock_skb.as_ref() as *const MockSkBuff as *mut MockSkBuff;

            Self {
                skb: skb_ptr,
                _data: data,
                _mock_skb: mock_skb,
            }
        }

        pub fn len(&self) -> u32 {
            self._data.len() as u32
        }

        pub fn load<T: Copy>(&self, offset: usize) -> Result<T, EbpfError> {
            if offset + mem::size_of::<T>() > self._data.len() {
                return Err(EbpfError::OutOfBounds);
            }
            let mut value = core::mem::MaybeUninit::<T>::uninit();
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self._data.as_ptr().add(offset),
                    value.as_mut_ptr() as *mut u8,
                    mem::size_of::<T>(),
                );
                Ok(value.assume_init())
            }
        }
    }

    // Test TcContext that mimics the real aya_ebpf TcContext interface
    pub struct TcContext {
        pub skb: SkBuff,
    }

    impl TcContext {
        pub fn new(data: Vec<u8>) -> Self {
            let skb = SkBuff::new(data, 42);
            Self { skb }
        }

        pub fn len(&self) -> u32 {
            self.skb.len()
        }

        pub fn load<T: Copy>(&self, offset: usize) -> Result<T, EbpfError> {
            self.skb.load(offset)
        }
    }

    // No-op logging macros to satisfy calls in parsing code
    #[cfg(feature = "test")]
    #[macro_export]
    macro_rules! error {
        ($ctx:expr, $($arg:tt)*) => {{
            let _ = &$ctx;
            let _ = format_args!($($arg)*);
        }};
    }

    #[cfg(feature = "test")]
    #[macro_export]
    macro_rules! debug {
        ($ctx:expr, $($arg:tt)*) => {{
            let _ = &$ctx;
            let _ = format_args!($($arg)*);
        }};
    }
}

#[cfg(feature = "test")]
use host_test_shim::TcContext;

#[cfg(test)]
mod tests {
    use mermin_common::{Direction, IpVersion, eth::EtherType, ip::IpProto};

    use super::*;

    // Helper to create test FlowStats
    fn create_test_flow_stats(ether_type: EtherType, protocol: IpProto) -> FlowStats {
        FlowStats {
            first_seen_ns: 0,
            last_seen_ns: 0,
            packets: 0,
            bytes: 0,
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
            src_ip: [0; 16],
            dst_ip: [0; 16],
            ifindex: 0,
            ip_flow_label: 0,
            reverse_ip_flow_label: 0,
            tcp_txn_fwd_count: 0,
            tcp_txn_rev_count: 0,
            tcp_jitter_fwd_ns: 0,
            tcp_jitter_rev_ns: 0,
            tcp_prev_fwd_gap_ns: 0,
            tcp_prev_rev_gap_ns: 0,
            ether_type,
            src_port: 0,
            dst_port: 0,
            src_mac: [0; 6],
            direction: Direction::Ingress,
            ip_version: IpVersion::Unknown,
            protocol,
            ip_dscp: 0,
            ip_ecn: 0,
            ip_ttl: 0,
            reverse_ip_dscp: 0,
            reverse_ip_ecn: 0,
            reverse_ip_ttl: 0,
            forward_metadata_seen: 0,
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
            comm: [0; 16],
            tunnel_src_ip: [0; 16],
            tunnel_dst_ip: [0; 16],
            tunnel_src_mac: [0; 6],
            tunnel_id: 0,
            tunnel_src_port: 0,
            tunnel_dst_port: 0,
            tunnel_type: TunnelType::None,
            tunnel_ip_version: IpVersion::Unknown,
        }
    }

    // Helper to build Ethernet + IPv4 + TCP packet
    fn build_ipv4_tcp_packet() -> Vec<u8> {
        let mut pkt = Vec::new();

        // Ethernet header
        pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]); // Dst MAC
        pkt.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]); // Src MAC
        pkt.extend_from_slice(&[0x08, 0x00]); // EtherType: IPv4
        // IPv4 header (20 bytes, no options)
        pkt.push(0x45); // Version=4, IHL=5 (20 bytes)
        pkt.push(0xB8); // DSCP=46 (0xB8 = 10111000, DSCP=101110=46), ECN=0
        pkt.extend_from_slice(&[0x00, 0x3C]); // Total length: 60 bytes
        pkt.extend_from_slice(&[0x1C, 0x46]); // Identification
        pkt.extend_from_slice(&[0x40, 0x00]); // Flags + Fragment offset
        pkt.push(64); // TTL
        pkt.push(6); // Protocol: TCP
        pkt.extend_from_slice(&[0x00, 0x00]); // Checksum (ignore)
        pkt.extend_from_slice(&[192, 168, 1, 10]); // Src IP: 192.168.1.10
        pkt.extend_from_slice(&[10, 0, 0, 5]); // Dst IP: 10.0.0.5

        // TCP header (20 bytes, no options)
        pkt.extend_from_slice(&[0x30, 0x39]); // Src port: 12345
        pkt.extend_from_slice(&[0x01, 0xBB]); // Dst port: 443
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]); // Seq number
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // Ack number
        pkt.push(0x50); // Data offset: 5 (20 bytes)
        pkt.push(0x02); // Flags: SYN
        pkt.extend_from_slice(&[0x71, 0x10]); // Window size
        pkt.extend_from_slice(&[0x00, 0x00]); // Checksum
        pkt.extend_from_slice(&[0x00, 0x00]); // Urgent pointer

        // Payload (6 bytes to reach 60 total)
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

        pkt
    }

    // Helper to build Ethernet + IPv4 + UDP packet
    fn build_ipv4_udp_packet() -> Vec<u8> {
        let mut pkt = Vec::new();

        // Ethernet header
        pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        pkt.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        pkt.extend_from_slice(&[0x08, 0x00]); // IPv4
        // IPv4 header
        pkt.push(0x45); // IHL=5
        pkt.push(0x00); // DSCP=0, ECN=0
        pkt.extend_from_slice(&[0x00, 0x24]); // Total length: 36 bytes
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // ID + Flags
        pkt.push(128); // TTL
        pkt.push(17); // Protocol: UDP
        pkt.extend_from_slice(&[0x00, 0x00]); // Checksum
        pkt.extend_from_slice(&[10, 0, 0, 1]); // Src IP
        pkt.extend_from_slice(&[10, 0, 0, 2]); // Dst IP
        // UDP header
        pkt.extend_from_slice(&[0x04, 0xD2]); // Src port: 1234
        pkt.extend_from_slice(&[0x16, 0x2E]); // Dst port: 5678
        pkt.extend_from_slice(&[0x00, 0x10]); // Length: 16 bytes
        pkt.extend_from_slice(&[0x00, 0x00]); // Checksum
        // Payload (8 bytes)
        pkt.extend_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);

        pkt
    }

    // Helper to build Ethernet + IPv4 + ICMP packet
    fn build_ipv4_icmp_packet() -> Vec<u8> {
        let mut pkt = Vec::new();

        // Ethernet header
        pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        pkt.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        pkt.extend_from_slice(&[0x08, 0x00]); // IPv4
        // IPv4 header
        pkt.push(0x45);
        pkt.push(0x00);
        pkt.extend_from_slice(&[0x00, 0x1C]); // Total length: 28 bytes
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        pkt.push(64);
        pkt.push(1); // Protocol: ICMP
        pkt.extend_from_slice(&[0x00, 0x00]);
        pkt.extend_from_slice(&[192, 168, 1, 1]); // Src IP
        pkt.extend_from_slice(&[8, 8, 8, 8]); // Dst IP
        // ICMP header
        pkt.push(8); // Type: Echo Request
        pkt.push(0); // Code: 0
        pkt.extend_from_slice(&[0x00, 0x00]); // Checksum
        pkt.extend_from_slice(&[0x12, 0x34]); // ID
        pkt.extend_from_slice(&[0x00, 0x01]); // Sequence

        pkt
    }

    // Helper to build Ethernet + IPv6 + TCP packet
    fn build_ipv6_tcp_packet() -> Vec<u8> {
        let mut pkt = Vec::new();

        // Ethernet header
        pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        pkt.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        pkt.extend_from_slice(&[0x86, 0xDD]); // EtherType: IPv6
        // IPv6 header (40 bytes)
        // Version (4 bits) = 6, Traffic Class (8 bits) = 0x0E (DSCP=3, ECN=2)
        // Bits layout: |Version(4)|TC_upper(4)||TC_lower(4)|FlowLabel_upper(4)||FlowLabel_mid(8)||FlowLabel_lower(8)|
        pkt.push(0x60); // Version=6 (bits 0-3), TC upper 4 bits=0 (bits 4-7)
        pkt.push(0xE1); // TC lower 4 bits=0xE (bits 0-3), Flow Label upper 4 bits=1 (bits 4-7)
        pkt.extend_from_slice(&[0x23, 0x45]); // Flow Label remaining 16 bits = 0x2345, total FL=0x12345
        pkt.extend_from_slice(&[0x00, 0x14]); // Payload length: 20 bytes (TCP)
        pkt.push(6); // Next Header: TCP
        pkt.push(255); // Hop Limit
        // Src IPv6: 2001:db8::1
        pkt.extend_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01,
        ]);
        // Dst IPv6: 2001:db8::2
        pkt.extend_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x02,
        ]);
        // TCP header (20 bytes)
        pkt.extend_from_slice(&[0x1F, 0x90]); // Src port: 8080
        pkt.extend_from_slice(&[0x00, 0x50]); // Dst port: 80
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]); // Seq
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // Ack
        pkt.push(0x50); // Data offset: 5
        pkt.push(0x12); // Flags: SYN+ACK
        pkt.extend_from_slice(&[0x71, 0x10]); // Window
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // Checksum + Urgent

        pkt
    }

    // Outer Eth + IPv4 + UDP(54321 -> dst_port) wrapping the plain IPv4 TCP frame.
    fn build_tunnel_packet(dst_port: u16, tunnel_hdr: &[u8]) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01, 0x08, 0x00]);
        pkt.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 64, 17, 0x00, 0x00, 172, 18, 0, 3, 172,
            18, 0, 4,
        ]);
        pkt.extend_from_slice(&54321u16.to_be_bytes());
        pkt.extend_from_slice(&dst_port.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        pkt.extend_from_slice(tunnel_hdr);
        pkt.extend_from_slice(&build_ipv4_tcp_packet());
        pkt
    }

    const VXLAN_HDR: [u8; 8] = [0x08, 0, 0, 0, 0x12, 0x34, 0x56, 0];

    fn decap(pkt: Vec<u8>) -> Option<(TunnelType, u32, FlowKey, EtherType, usize, usize)> {
        let ctx = TcContext::new(pkt);
        let mut key = FlowKey::default();
        let (_, l4_offset) = parse_flow_key(&ctx, &mut key, 0).unwrap();
        let (tunnel_type, vni, inner) = parse_tunnel(&ctx, &key, l4_offset, 4789, 6081)?;
        let (eth_type, inner_l4) = parse_flow_key(&ctx, &mut key, inner).unwrap();
        Some((tunnel_type, vni, key, eth_type, inner, inner_l4))
    }

    #[test]
    fn test_parse_tunnel_vxlan_keys_inner_flow() {
        let (tunnel_type, vni, key, eth_type, inner, inner_l4) =
            decap(build_tunnel_packet(4789, &VXLAN_HDR)).unwrap();

        assert_eq!(tunnel_type, TunnelType::Vxlan);
        assert_eq!(vni, 0x123456);
        assert_eq!(inner, 50);
        assert_eq!(inner_l4, 50 + 34);
        assert_eq!(eth_type, EtherType::Ipv4);
        assert_eq!(key.protocol, IpProto::Tcp);
        assert_eq!(key.src_ip[..4], [192, 168, 1, 10]);
        assert_eq!(key.dst_ip[..4], [10, 0, 0, 5]);
        assert_eq!((key.src_port, key.dst_port), (12345, 443));
    }

    #[test]
    fn test_parse_tunnel_inner_metadata_uses_inner_headers() {
        let pkt = build_tunnel_packet(4789, &VXLAN_HDR);
        let len = pkt.len();
        let (_, _, key, eth_type, inner, inner_l4) = decap(pkt.clone()).unwrap();
        let ctx = TcContext::new(pkt);
        let mut stats = create_test_flow_stats(eth_type, key.protocol);
        capture_direction_metadata(
            &ctx,
            &mut stats,
            eth_type,
            inner + eth::ETH_LEN,
            inner_l4,
            true,
        )
        .unwrap();

        // The inner TCP header carries DSCP 46 and TTL 64; the outer IPv4 header has 0 and 64.
        assert_eq!(stats.ip_dscp, 46);
        assert_eq!(len - inner, 60);
    }

    #[test]
    fn test_parse_tunnel_geneve_skips_options() {
        let geneve_hdr = [0x01, 0x00, 0x65, 0x58, 0x00, 0xAB, 0xCD, 0x00, 1, 2, 3, 4];
        let (tunnel_type, vni, key, _, inner, _) =
            decap(build_tunnel_packet(6081, &geneve_hdr)).unwrap();

        assert_eq!(tunnel_type, TunnelType::Geneve);
        assert_eq!(vni, 0xABCD);
        assert_eq!(inner, 42 + 12);
        assert_eq!((key.src_port, key.dst_port), (12345, 443));
    }

    #[test]
    fn test_parse_tunnel_ipv6_outer_and_inner() {
        let inner_frame = build_ipv6_tcp_packet();
        let mut pkt = inner_frame[..eth::ETH_LEN + ipv6::IPV6_LEN].to_vec();
        pkt[eth::ETH_LEN + ipv6::IPV6_NEXT_HDR_OFFSET] = 17;
        pkt[eth::ETH_LEN + ipv6::IPV6_SRC_ADDR_OFFSET + 15] = 0xAA;
        pkt.extend_from_slice(&54321u16.to_be_bytes());
        pkt.extend_from_slice(&4789u16.to_be_bytes());
        pkt.extend_from_slice(&[0, 0, 0, 0]);
        pkt.extend_from_slice(&VXLAN_HDR);
        pkt.extend_from_slice(&inner_frame);
        let (_, vni, key, eth_type, inner, inner_l4) = decap(pkt).unwrap();

        assert_eq!(vni, 0x123456);
        assert_eq!((inner, inner_l4), (70, 70 + 54));
        assert_eq!((eth_type, key.ip_version), (EtherType::Ipv6, IpVersion::V6));
        assert_eq!(key.src_ip[15], 1);
        assert_eq!((key.src_port, key.dst_port), (8080, 80));
    }

    #[test]
    fn test_parse_tunnel_rejects_non_tunnel_traffic() {
        // Wrong port, VXLAN without the I flag, and Geneve carrying IPv4 instead of Ethernet.
        assert!(decap(build_tunnel_packet(5000, &VXLAN_HDR)).is_none());
        assert!(decap(build_tunnel_packet(4789, &[0, 0, 0, 0, 0, 0, 1, 0])).is_none());
        assert!(decap(build_tunnel_packet(6081, &[0, 0, 0x08, 0x00, 0, 0, 1, 0])).is_none());
    }

    #[test]
    fn test_record_tunnel_follows_flow_direction() {
        let pkt = build_tunnel_packet(4789, &VXLAN_HDR);
        let (_, _, inner, _, _, _) = decap(pkt.clone()).unwrap();
        let ctx = TcContext::new(pkt);
        let mut outer = FlowKey::default();
        parse_flow_key(&ctx, &mut outer, 0).unwrap();
        let mut stats = create_test_flow_stats(EtherType::Ipv4, IpProto::Tcp);
        // The first packet (inner 192.168.1.10 -> 10.0.0.5) set the flow's source and ports.
        stats.src_ip = inner.src_ip;
        stats.dst_ip = inner.dst_ip;
        stats.src_port = inner.src_port;
        stats.dst_port = inner.dst_port;

        // The first packet was sent by the node at 172.18.0.3, so that is the flow's source.
        record_tunnel(&ctx, &mut stats, TunnelType::Vxlan, 1, &outer, &inner);
        assert_eq!(stats.tunnel_src_ip[..4], [172, 18, 0, 3]);
        assert_eq!(stats.tunnel_dst_ip[..4], [172, 18, 0, 4]);
        assert_eq!(stats.tunnel_src_mac, [0x02, 0, 0, 0, 0, 0x01]);
        assert_eq!(
            (stats.tunnel_src_port, stats.tunnel_dst_port),
            (54321, 4789)
        );

        // A reply (inner 10.0.0.5 -> 192.168.1.10) runs against the first packet, so the outer
        // endpoints swap. The outer key is reused here, which only checks the orientation.
        let reply = FlowKey {
            src_ip: inner.dst_ip,
            dst_ip: inner.src_ip,
            src_port: inner.dst_port,
            dst_port: inner.src_port,
            ..inner
        };
        record_tunnel(&ctx, &mut stats, TunnelType::Vxlan, 1, &outer, &reply);
        assert_eq!(stats.tunnel_src_ip[..4], [172, 18, 0, 4]);
        assert_eq!(stats.tunnel_dst_ip[..4], [172, 18, 0, 3]);
        assert_eq!(stats.tunnel_src_mac, [0x02, 0, 0, 0, 0, 0x02]);
        assert_eq!(
            (stats.tunnel_src_port, stats.tunnel_dst_port),
            (4789, 54321)
        );
    }

    #[test]
    fn test_parse_tunnel_disabled_port_is_ignored() {
        let pkt = build_tunnel_packet(4789, &VXLAN_HDR);
        let ctx = TcContext::new(pkt);
        let mut key = FlowKey::default();
        let (_, l4_offset) = parse_flow_key(&ctx, &mut key, 0).unwrap();
        assert!(parse_tunnel(&ctx, &key, l4_offset, 0, 0).is_none());
    }

    #[test]
    fn test_parse_flow_key_ipv4_tcp() {
        let pkt = build_ipv4_tcp_packet();
        let ctx = TcContext::new(pkt);
        let mut flow_key = FlowKey::default();
        let result = parse_flow_key(&ctx, &mut flow_key, 0);
        let (ether_type, _l4_offset) = result.unwrap();
        let expected_src = [192, 168, 1, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let expected_dst = [10, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

        assert_eq!(ether_type, EtherType::Ipv4);
        assert_eq!(flow_key.ip_version, IpVersion::V4);
        assert_eq!(flow_key.protocol, IpProto::Tcp);
        assert_eq!(flow_key.src_ip, expected_src);
        assert_eq!(flow_key.dst_ip, expected_dst);
        assert_eq!(flow_key.src_port, 12345);
        assert_eq!(flow_key.dst_port, 443);
    }

    #[test]
    fn test_parse_flow_key_ipv4_udp() {
        let pkt = build_ipv4_udp_packet();
        let ctx = TcContext::new(pkt);
        let mut flow_key = FlowKey::default();
        let (ether_type, _l4_offset) = parse_flow_key(&ctx, &mut flow_key, 0).unwrap();

        assert_eq!(ether_type, EtherType::Ipv4);
        assert_eq!(flow_key.protocol, IpProto::Udp);
        assert_eq!(flow_key.src_port, 1234);
        assert_eq!(flow_key.dst_port, 5678);
    }

    #[test]
    fn test_parse_flow_key_ipv4_icmp() {
        let pkt = build_ipv4_icmp_packet();
        let ctx = TcContext::new(pkt);
        let mut flow_key = FlowKey::default();
        let (ether_type, _l4_offset) = parse_flow_key(&ctx, &mut flow_key, 0).unwrap();

        assert_eq!(ether_type, EtherType::Ipv4);
        assert_eq!(flow_key.protocol, IpProto::Icmp);
        assert_eq!(flow_key.src_port, 8);
        assert_eq!(flow_key.dst_port, 0);
    }

    #[test]
    fn test_parse_flow_key_ipv6_tcp() {
        let pkt = build_ipv6_tcp_packet();
        let ctx = TcContext::new(pkt);
        let mut flow_key = FlowKey::default();
        let (ether_type, _l4_offset) = parse_flow_key(&ctx, &mut flow_key, 0).unwrap();

        assert_eq!(ether_type, EtherType::Ipv6);
        assert_eq!(flow_key.ip_version, IpVersion::V6);
        assert_eq!(flow_key.protocol, IpProto::Tcp);
        assert_eq!(flow_key.src_port, 8080);
        assert_eq!(flow_key.dst_port, 80);
    }

    #[test]
    fn test_parse_flow_key_truncated_ethernet() {
        let pkt = vec![0x00, 0x01, 0x02];
        let ctx = TcContext::new(pkt);
        let mut flow_key = FlowKey::default();
        let result = parse_flow_key(&ctx, &mut flow_key, 0);

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), EbpfError::MalformedHeader);
    }

    #[test]
    fn test_parse_flow_key_truncated_ipv4() {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        pkt.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        pkt.extend_from_slice(&[0x08, 0x00]);
        pkt.extend_from_slice(&[0x45, 0x00, 0x00, 0x3C, 0x1C, 0x46, 0x40, 0x00, 0x40, 0x06]);
        let ctx = TcContext::new(pkt);
        let mut flow_key = FlowKey::default();
        let result = parse_flow_key(&ctx, &mut flow_key, 0);

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), EbpfError::OutOfBounds);
    }

    #[test]
    fn test_parse_flow_key_invalid_ihl() {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        pkt.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        pkt.extend_from_slice(&[0x08, 0x00]);
        pkt.push(0x42);
        pkt.extend_from_slice(&[0x00; 19]);
        let ctx = TcContext::new(pkt);
        let mut flow_key = FlowKey::default();
        let result = parse_flow_key(&ctx, &mut flow_key, 0);

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), EbpfError::MalformedHeader);
    }

    #[test]
    fn test_parse_flow_key_unsupported_ethertype() {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        pkt.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        pkt.extend_from_slice(&[0x08, 0x06]); // ARP
        let ctx = TcContext::new(pkt);
        let mut flow_key = FlowKey::default();
        let result = parse_flow_key(&ctx, &mut flow_key, 0);

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), EbpfError::UnsupportedEtherType);
    }

    #[test]
    fn test_parse_metadata_ipv4_tcp() {
        let pkt = build_ipv4_tcp_packet();
        let ctx = TcContext::new(pkt);
        let mut flow_key = FlowKey::default();
        let (ether_type, l4_offset) = parse_flow_key(&ctx, &mut flow_key, 0).unwrap();
        let mut stats = create_test_flow_stats(ether_type, flow_key.protocol);

        let result = parse_metadata(&ctx, &mut stats, l4_offset);
        let parsed_offset = result.unwrap();

        capture_direction_metadata(&ctx, &mut stats, ether_type, eth::ETH_LEN, l4_offset, true)
            .unwrap();

        assert!(result.is_ok());
        assert_eq!(stats.src_mac, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        assert_eq!(stats.ip_dscp, 46);
        assert_eq!(stats.ip_ecn, 0);
        assert_eq!(stats.ip_ttl, 64);
        assert_eq!(stats.ip_flow_label, 0);
        assert_eq!(parsed_offset, 54);
    }

    #[test]
    fn test_parse_metadata_ipv6_tcp() {
        let pkt = build_ipv6_tcp_packet();
        let ctx = TcContext::new(pkt);
        let mut flow_key = FlowKey::default();
        let (ether_type, l4_offset) = parse_flow_key(&ctx, &mut flow_key, 0).unwrap();
        let mut stats = create_test_flow_stats(ether_type, flow_key.protocol);

        let result = parse_metadata(&ctx, &mut stats, l4_offset);
        let parsed_offset = result.unwrap();

        capture_direction_metadata(&ctx, &mut stats, ether_type, eth::ETH_LEN, l4_offset, true)
            .unwrap();

        assert!(result.is_ok());
        assert_eq!(stats.src_mac, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        assert_eq!(stats.ip_dscp, 3);
        assert_eq!(stats.ip_ecn, 2);
        assert_eq!(stats.ip_ttl, 255);
        assert_eq!(stats.ip_flow_label, 0x12345);
        assert_eq!(parsed_offset, 74);
    }

    #[test]
    fn test_parse_metadata_ipv4_udp() {
        let pkt = build_ipv4_udp_packet();
        let ctx = TcContext::new(pkt);
        let mut flow_key = FlowKey::default();
        let (ether_type, l4_offset) = parse_flow_key(&ctx, &mut flow_key, 0).unwrap();
        let mut stats = create_test_flow_stats(ether_type, flow_key.protocol);

        let result = parse_metadata(&ctx, &mut stats, l4_offset);
        let parsed_offset = result.unwrap();

        capture_direction_metadata(&ctx, &mut stats, ether_type, eth::ETH_LEN, l4_offset, true)
            .unwrap();

        assert!(result.is_ok());
        assert_eq!(stats.ip_ttl, 128);
        assert_eq!(parsed_offset, 42);
    }

    #[test]
    fn test_parse_metadata_ipv4_icmp() {
        let pkt = build_ipv4_icmp_packet();
        let ctx = TcContext::new(pkt);
        let mut flow_key = FlowKey::default();
        let (ether_type, l4_offset) = parse_flow_key(&ctx, &mut flow_key, 0).unwrap();
        let mut stats = create_test_flow_stats(ether_type, flow_key.protocol);

        let result = parse_metadata(&ctx, &mut stats, l4_offset);
        let parsed_offset = result.unwrap();

        capture_direction_metadata(&ctx, &mut stats, ether_type, eth::ETH_LEN, l4_offset, true)
            .unwrap();

        assert!(result.is_ok());
        assert_eq!(stats.icmp_type, 8);
        assert_eq!(stats.icmp_code, 0);
        assert_eq!(parsed_offset, 42);
    }

    #[test]
    fn test_parse_metadata_tcp_with_options() {
        let mut pkt = Vec::new();

        pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        pkt.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        pkt.extend_from_slice(&[0x08, 0x00]);
        pkt.push(0x45);
        pkt.push(0x00);
        pkt.extend_from_slice(&[0x00, 0x40]);
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        pkt.push(64);
        pkt.push(6);
        pkt.extend_from_slice(&[0x00, 0x00]);
        pkt.extend_from_slice(&[192, 168, 1, 1, 10, 0, 0, 1]);
        pkt.extend_from_slice(&[0x00, 0x50, 0x01, 0xBB]);
        pkt.extend_from_slice(&[0x00; 8]);
        pkt.push(0x80);
        pkt.push(0x02);
        pkt.extend_from_slice(&[0x71, 0x10, 0x00, 0x00, 0x00, 0x00]);
        pkt.extend_from_slice(&[0x00; 12]);

        let ctx = TcContext::new(pkt);
        let mut flow_key = FlowKey::default();
        let (ether_type, l4_offset) = parse_flow_key(&ctx, &mut flow_key, 0).unwrap();
        let mut stats = create_test_flow_stats(ether_type, flow_key.protocol);

        let result = parse_metadata(&ctx, &mut stats, l4_offset);
        let parsed_offset = result.unwrap();

        assert_eq!(parsed_offset, 66);
    }

    #[test]
    fn test_capture_direction_metadata_forward_ipv4() {
        let pkt = build_ipv4_tcp_packet();
        let ctx = TcContext::new(pkt);
        let mut stats = create_test_flow_stats(EtherType::Ipv4, IpProto::Tcp);
        let result =
            capture_direction_metadata(&ctx, &mut stats, EtherType::Ipv4, eth::ETH_LEN, 34, true);

        assert!(result.is_ok());
        assert_eq!(stats.ip_dscp, 46);
        assert_eq!(stats.ip_ecn, 0);
        assert_eq!(stats.ip_ttl, 64);
        assert_eq!(stats.ip_flow_label, 0);
        assert_eq!(stats.reverse_ip_dscp, 0);
        assert_eq!(stats.reverse_ip_ecn, 0);
        assert_eq!(stats.reverse_ip_ttl, 0);
        assert_eq!(stats.reverse_ip_flow_label, 0);
    }

    #[test]
    fn test_capture_direction_metadata_reverse_ipv4() {
        let pkt = build_ipv4_tcp_packet();
        let ctx = TcContext::new(pkt);
        let mut stats = create_test_flow_stats(EtherType::Ipv4, IpProto::Tcp);
        let result =
            capture_direction_metadata(&ctx, &mut stats, EtherType::Ipv4, eth::ETH_LEN, 34, false);

        assert!(result.is_ok());
        assert_eq!(stats.ip_dscp, 0);
        assert_eq!(stats.ip_ecn, 0);
        assert_eq!(stats.ip_ttl, 0);
        assert_eq!(stats.reverse_ip_dscp, 46);
        assert_eq!(stats.reverse_ip_ecn, 0);
        assert_eq!(stats.reverse_ip_ttl, 64);
    }

    #[test]
    fn test_capture_direction_metadata_forward_ipv6() {
        let pkt = build_ipv6_tcp_packet();
        let ctx = TcContext::new(pkt);
        let mut stats = create_test_flow_stats(EtherType::Ipv6, IpProto::Tcp);
        let result =
            capture_direction_metadata(&ctx, &mut stats, EtherType::Ipv6, eth::ETH_LEN, 54, true);

        assert!(result.is_ok());
        assert_eq!(stats.ip_dscp, 3);
        assert_eq!(stats.ip_ecn, 2);
        assert_eq!(stats.ip_ttl, 255);
        assert_eq!(stats.ip_flow_label, 0x12345);
        assert_eq!(stats.reverse_ip_dscp, 0);
        assert_eq!(stats.reverse_ip_ecn, 0);
        assert_eq!(stats.reverse_ip_ttl, 0);
        assert_eq!(stats.reverse_ip_flow_label, 0);
    }

    #[test]
    fn test_capture_direction_metadata_reverse_ipv6() {
        let pkt = build_ipv6_tcp_packet();
        let ctx = TcContext::new(pkt);
        let mut stats = create_test_flow_stats(EtherType::Ipv6, IpProto::Tcp);
        let result =
            capture_direction_metadata(&ctx, &mut stats, EtherType::Ipv6, eth::ETH_LEN, 54, false);

        assert!(result.is_ok());
        assert_eq!(stats.ip_dscp, 0);
        assert_eq!(stats.ip_ecn, 0);
        assert_eq!(stats.ip_ttl, 0);
        assert_eq!(stats.ip_flow_label, 0);
        assert_eq!(stats.reverse_ip_dscp, 3);
        assert_eq!(stats.reverse_ip_ecn, 2);
        assert_eq!(stats.reverse_ip_ttl, 255);
        assert_eq!(stats.reverse_ip_flow_label, 0x12345);
    }

    #[test]
    fn test_capture_direction_metadata_icmp_forward() {
        let pkt = build_ipv4_icmp_packet();
        let ctx = TcContext::new(pkt);
        let mut stats = create_test_flow_stats(EtherType::Ipv4, IpProto::Icmp);
        let result =
            capture_direction_metadata(&ctx, &mut stats, EtherType::Ipv4, eth::ETH_LEN, 34, true);

        assert!(result.is_ok());
        assert_eq!(stats.icmp_type, 8); // Echo Request
        assert_eq!(stats.icmp_code, 0);
        assert_eq!(stats.reverse_icmp_type, 0);
        assert_eq!(stats.reverse_icmp_code, 0);
    }

    #[test]
    fn test_capture_direction_metadata_icmp_reverse() {
        let pkt = build_ipv4_icmp_packet();
        let ctx = TcContext::new(pkt);
        let mut stats = create_test_flow_stats(EtherType::Ipv4, IpProto::Icmp);
        let result =
            capture_direction_metadata(&ctx, &mut stats, EtherType::Ipv4, eth::ETH_LEN, 34, false);

        assert!(result.is_ok());
        assert_eq!(stats.icmp_type, 0);
        assert_eq!(stats.icmp_code, 0);
        assert_eq!(stats.reverse_icmp_type, 8);
        assert_eq!(stats.reverse_icmp_code, 0);
    }

    #[test]
    fn test_parse_flow_key_unsupported_protocol() {
        let mut pkt = Vec::new();

        // Ethernet header
        pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        pkt.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        pkt.extend_from_slice(&[0x08, 0x00]); // IPv4
        // IPv4 header with protocol 255 (Reserved)
        pkt.push(0x45); // IHL=5
        pkt.push(0x00); // DSCP=0, ECN=0
        pkt.extend_from_slice(&[0x00, 0x28]); // Total length: 40 bytes
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // ID + Flags
        pkt.push(64); // TTL
        pkt.push(255); // Protocol: 255 (Reserved)
        pkt.extend_from_slice(&[0x00, 0x00]); // Checksum
        pkt.extend_from_slice(&[192, 168, 1, 1]); // Src IP
        pkt.extend_from_slice(&[192, 168, 1, 2]); // Dst IP
        // Some payload
        pkt.extend_from_slice(&[0x00; 20]);

        let ctx = TcContext::new(pkt);
        let mut flow_key = FlowKey::default();
        let result = parse_flow_key(&ctx, &mut flow_key, 0);

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), EbpfError::UnsupportedProtocol);
    }

    #[test]
    fn test_tcp_timing_logic() {
        let mut stats = create_test_flow_stats(EtherType::Ipv4, IpProto::Tcp);

        stats.tcp_flags = FlowStats::TCP_FLAG_SYN;
        update_tcp_timing(&mut stats, true, false, FlowStats::TCP_FLAG_SYN, 1_000);
        assert_eq!(stats.tcp_syn_ns, 1_000);
        assert_eq!(stats.tcp_syn_ack_ns, 0);

        // Once ACK is also present, SYN timestamp should NOT be overwritten, but SYN/ACK should be set.
        let syn_ack_flags = FlowStats::TCP_FLAG_SYN | FlowStats::TCP_FLAG_ACK;
        stats.tcp_flags |= FlowStats::TCP_FLAG_ACK;
        update_tcp_timing(&mut stats, false, false, syn_ack_flags, 1_200);
        assert_eq!(stats.tcp_syn_ns, 1_000);
        assert_eq!(stats.tcp_syn_ack_ns, 1_200);

        // --------------------------------------------------------------------
        // Payload timing:
        // - a payload packet closes a gap only when the opposite direction has a pending
        //   payload timestamp
        // - the gap is recorded in the accumulator named for the earlier packet's direction
        //   (fwd = forward-to-reverse, rev = reverse-to-forward), then the pending timestamp
        //   is cleared
        // --------------------------------------------------------------------

        // Request (forward payload): nothing to close yet.
        update_tcp_timing(&mut stats, true, true, FlowStats::TCP_FLAG_ACK, 2_000);
        assert_eq!(stats.tcp_last_payload_fwd_ns, 2_000);
        assert_eq!(stats.tcp_last_payload_rev_ns, 0);
        assert_eq!(stats.tcp_txn_fwd_count, 0);
        assert_eq!(stats.tcp_txn_rev_count, 0);

        // Response (reverse payload): a forward-to-reverse gap of 100.
        update_tcp_timing(&mut stats, false, true, FlowStats::TCP_FLAG_ACK, 2_100);
        assert_eq!(stats.tcp_last_payload_rev_ns, 2_100);
        assert_eq!(stats.tcp_last_payload_fwd_ns, 0);
        assert_eq!(stats.tcp_txn_fwd_sum_ns, 100);
        assert_eq!(stats.tcp_txn_fwd_count, 1);
        assert_eq!(stats.tcp_txn_fwd_max_ns, 100);
        // The first gap has no predecessor, so it contributes no jitter sample.
        assert_eq!(stats.tcp_jitter_fwd_ns, 0);
        assert_eq!(stats.tcp_prev_fwd_gap_ns, 100);
        assert_eq!(stats.tcp_txn_rev_count, 0);

        // Idle gap, then the next request: a reverse-to-forward gap of 900. It lands in the
        // rev accumulator and does not touch the request-to-response accumulator.
        update_tcp_timing(&mut stats, true, true, FlowStats::TCP_FLAG_ACK, 3_000);
        assert_eq!(stats.tcp_last_payload_fwd_ns, 3_000);
        assert_eq!(stats.tcp_last_payload_rev_ns, 0);
        assert_eq!(stats.tcp_txn_rev_sum_ns, 900);
        assert_eq!(stats.tcp_txn_rev_count, 1);
        assert_eq!(stats.tcp_txn_rev_max_ns, 900);
        assert_eq!(stats.tcp_txn_fwd_sum_ns, 100);
        assert_eq!(stats.tcp_txn_fwd_count, 1);

        // Second response: gap 116. Mean of forward-to-reverse gaps is (100 + 116) / 2.
        // Jitter: J = 0 + (|116 - 100| - 0) / 16 = 1.
        update_tcp_timing(&mut stats, false, true, FlowStats::TCP_FLAG_ACK, 3_116);
        assert_eq!(stats.tcp_txn_fwd_sum_ns, 216);
        assert_eq!(stats.tcp_txn_fwd_count, 2);
        assert_eq!(stats.tcp_txn_fwd_max_ns, 116);
        assert_eq!(stats.tcp_jitter_fwd_ns, 1);
        assert_eq!(stats.tcp_last_payload_fwd_ns, 0);

        // - payload_len == 0 should not touch payload timestamps / txn counters
        let snap = stats;

        update_tcp_timing(&mut stats, true, false, FlowStats::TCP_FLAG_ACK, 9_999);
        update_tcp_timing(&mut stats, false, false, FlowStats::TCP_FLAG_ACK, 9_999);

        assert_eq!(stats.tcp_txn_fwd_sum_ns, snap.tcp_txn_fwd_sum_ns);
        assert_eq!(stats.tcp_txn_fwd_count, snap.tcp_txn_fwd_count);
        assert_eq!(stats.tcp_txn_rev_sum_ns, snap.tcp_txn_rev_sum_ns);
        assert_eq!(stats.tcp_txn_rev_count, snap.tcp_txn_rev_count);
        assert_eq!(stats.tcp_jitter_fwd_ns, snap.tcp_jitter_fwd_ns);
        assert_eq!(stats.tcp_last_payload_fwd_ns, snap.tcp_last_payload_fwd_ns);
        assert_eq!(stats.tcp_last_payload_rev_ns, snap.tcp_last_payload_rev_ns);
    }

    #[test]
    fn test_tcp_timing_excludes_idle_gap_from_request_response_mean() {
        // Client request/response pairs of 100 ns separated by 10 s of idle time. The
        // forward-to-reverse mean must stay at 100 ns and not be dragged up by the idle time.
        let mut stats = create_test_flow_stats(EtherType::Ipv4, IpProto::Tcp);
        let ack = FlowStats::TCP_FLAG_ACK;
        let idle = 10_000_000_000u64;
        let mut t = 1_000u64;

        for _ in 0..5 {
            update_tcp_timing(&mut stats, true, true, ack, t);
            update_tcp_timing(&mut stats, false, true, ack, t + 100);
            t += 100 + idle;
        }

        assert_eq!(stats.tcp_txn_fwd_count, 5);
        assert_eq!(
            stats.tcp_txn_fwd_sum_ns / stats.tcp_txn_fwd_count as u64,
            100
        );
        assert_eq!(stats.tcp_txn_fwd_max_ns, 100);
        // The idle gaps are recorded separately, one fewer than the pairs.
        assert_eq!(stats.tcp_txn_rev_count, 4);
        assert_eq!(stats.tcp_txn_rev_max_ns, idle);
        // A constant gap has no variation.
        assert_eq!(stats.tcp_jitter_fwd_ns, 0);
    }

    #[test]
    fn test_tcp_timing_server_first_flow_uses_rev_accumulator() {
        // The flow's first packet came from the server (for example Mermin started
        // mid-connection), so the client's requests travel in the reverse direction. The
        // request-to-response gaps are then the reverse-to-forward ones.
        let mut stats = create_test_flow_stats(EtherType::Ipv4, IpProto::Tcp);
        let ack = FlowStats::TCP_FLAG_ACK;

        // Response from the server (forward) arrives before any request is seen: no gap.
        update_tcp_timing(&mut stats, true, true, ack, 1_000);
        // Next request (reverse) closes a forward-to-reverse gap (idle time).
        update_tcp_timing(&mut stats, false, true, ack, 6_000);
        // Its response (forward) closes a reverse-to-forward gap of 50.
        update_tcp_timing(&mut stats, true, true, ack, 6_050);

        assert_eq!(stats.tcp_txn_rev_count, 1);
        assert_eq!(stats.tcp_txn_rev_sum_ns, 50);
        assert_eq!(stats.tcp_txn_fwd_count, 1);
        assert_eq!(stats.tcp_txn_fwd_sum_ns, 5_000);
    }

    #[test]
    fn test_tcp_timing_multi_segment_response_closes_one_gap() {
        let mut stats = create_test_flow_stats(EtherType::Ipv4, IpProto::Tcp);
        let ack = FlowStats::TCP_FLAG_ACK;

        update_tcp_timing(&mut stats, true, true, ack, 1_000);
        // Three response segments: only the first closes a gap.
        update_tcp_timing(&mut stats, false, true, ack, 1_100);
        update_tcp_timing(&mut stats, false, true, ack, 1_110);
        update_tcp_timing(&mut stats, false, true, ack, 1_120);

        assert_eq!(stats.tcp_txn_fwd_count, 1);
        assert_eq!(stats.tcp_txn_fwd_sum_ns, 100);
        assert_eq!(stats.tcp_txn_rev_count, 0);
        // The next request measures its idle gap from the last response segment.
        update_tcp_timing(&mut stats, true, true, ack, 2_000);
        assert_eq!(stats.tcp_txn_rev_count, 1);
        assert_eq!(stats.tcp_txn_rev_sum_ns, 880);
    }

    #[test]
    fn test_tcp_timing_jitter_tracks_variation_not_latency() {
        let mut stats = create_test_flow_stats(EtherType::Ipv4, IpProto::Tcp);
        let ack = FlowStats::TCP_FLAG_ACK;
        let mut t = 1_000u64;

        // Constant 1 ms gaps: jitter stays at 0 regardless of the absolute latency.
        for _ in 0..20 {
            update_tcp_timing(&mut stats, true, true, ack, t);
            update_tcp_timing(&mut stats, false, true, ack, t + 1_000_000);
            t += 2_000_000;
        }
        assert_eq!(stats.tcp_jitter_fwd_ns, 0);

        // A gap that differs by 16_000 ns from the previous one adds 16_000 / 16 = 1_000.
        update_tcp_timing(&mut stats, true, true, ack, t);
        update_tcp_timing(&mut stats, false, true, ack, t + 1_016_000);
        assert_eq!(stats.tcp_jitter_fwd_ns, 1_000);
        assert_eq!(stats.tcp_txn_fwd_max_ns, 1_016_000);
    }

    #[test]
    fn test_tcp_timing_zero_gap_still_counts_as_previous_gap() {
        // A 0 ns gap is a real sample: the next gap must be compared against it.
        let mut stats = create_test_flow_stats(EtherType::Ipv4, IpProto::Tcp);
        let ack = FlowStats::TCP_FLAG_ACK;

        update_tcp_timing(&mut stats, true, true, ack, 1_000);
        update_tcp_timing(&mut stats, false, true, ack, 1_000);
        assert_eq!(stats.tcp_txn_fwd_count, 1);
        assert_eq!(stats.tcp_prev_fwd_gap_ns, 0);

        update_tcp_timing(&mut stats, true, true, ack, 2_000);
        update_tcp_timing(&mut stats, false, true, ack, 2_160);
        // |160 - 0| / 16 = 10
        assert_eq!(stats.tcp_jitter_fwd_ns, 10);
    }

    #[test]
    fn test_tcp_syn_sender_is_recorded_once() {
        let mut stats = create_test_flow_stats(EtherType::Ipv4, IpProto::Tcp);
        assert_eq!(stats.tcp_syn_sender, FlowStats::TCP_SYN_SENDER_NONE);

        // A SYN-ACK (or any non-SYN packet) does not set the sender.
        let syn_ack = FlowStats::TCP_FLAG_SYN | FlowStats::TCP_FLAG_ACK;
        update_tcp_timing(&mut stats, true, false, syn_ack, 500);
        assert_eq!(stats.tcp_syn_sender, FlowStats::TCP_SYN_SENDER_NONE);

        // The first SYN travelling in the reverse direction is recorded and not overwritten
        // by a later SYN (for example a retransmission or a reused 5-tuple).
        update_tcp_timing(&mut stats, false, false, FlowStats::TCP_FLAG_SYN, 1_000);
        assert_eq!(stats.tcp_syn_sender, FlowStats::TCP_SYN_SENDER_REVERSE);
        update_tcp_timing(&mut stats, true, false, FlowStats::TCP_FLAG_SYN, 2_000);
        assert_eq!(stats.tcp_syn_sender, FlowStats::TCP_SYN_SENDER_REVERSE);
    }

    #[test]
    fn test_rst_resets_connection() {
        let states = [
            ConnectionState::SynSent,
            ConnectionState::Established,
            ConnectionState::FinWait1,
            ConnectionState::TimeWait,
        ];

        for state in states {
            assert_eq!(
                determine_tcp_state(state, tcp::TCP_FLAG_RST, Direction::Egress),
                ConnectionState::Closed,
                "State {:?} did not reset on RST",
                state
            );
        }
    }

    #[test]
    fn test_handshake_transitions() {
        // This node sends SYN (egress) from CLOSED state (RFC 9293: initial state)
        assert_eq!(
            determine_tcp_state(
                ConnectionState::Closed,
                tcp::TCP_FLAG_SYN,
                Direction::Egress,
            ),
            ConnectionState::SynSent
        );

        // Receives SYN+ACK (ingress) - jump directly to ESTABLISHED
        assert_eq!(
            determine_tcp_state(
                ConnectionState::SynSent,
                tcp::TCP_FLAG_SYN | tcp::TCP_FLAG_ACK,
                Direction::Ingress,
            ),
            ConnectionState::Established
        );

        // This node sends final ACK (egress) - stays ESTABLISHED
        assert_eq!(
            determine_tcp_state(
                ConnectionState::Established,
                tcp::TCP_FLAG_ACK,
                Direction::Egress,
            ),
            ConnectionState::Established
        );
    }

    #[test]
    fn test_simultaneous_open() {
        // Receive SYN from peer while in SYN_SENT (simultaneous open)
        // Stateless logic sees SYN on ingress → SYN_RECEIVED
        assert_eq!(
            determine_tcp_state(
                ConnectionState::SynSent,
                tcp::TCP_FLAG_SYN,
                Direction::Ingress,
            ),
            ConnectionState::SynReceived
        );
    }

    #[test]
    fn test_active_close() {
        // This node initiates close with FIN+ACK (egress)
        assert_eq!(
            determine_tcp_state(
                ConnectionState::Established,
                tcp::TCP_FLAG_FIN | tcp::TCP_FLAG_ACK,
                Direction::Egress,
            ),
            ConnectionState::FinWait1
        );

        // Peer ACKs the FIN (ingress)
        assert_eq!(
            determine_tcp_state(
                ConnectionState::FinWait1,
                tcp::TCP_FLAG_ACK,
                Direction::Ingress,
            ),
            ConnectionState::FinWait2
        );

        // Peer sends its own FIN+ACK (ingress)
        assert_eq!(
            determine_tcp_state(
                ConnectionState::FinWait2,
                tcp::TCP_FLAG_FIN | tcp::TCP_FLAG_ACK,
                Direction::Ingress,
            ),
            ConnectionState::TimeWait
        );
    }

    #[test]
    fn test_passive_close() {
        // Peer initiates close with FIN+ACK (ingress)
        assert_eq!(
            determine_tcp_state(
                ConnectionState::Established,
                tcp::TCP_FLAG_FIN | tcp::TCP_FLAG_ACK,
                Direction::Ingress,
            ),
            ConnectionState::CloseWait
        );

        // This node sends its own FIN+ACK (egress)
        assert_eq!(
            determine_tcp_state(
                ConnectionState::CloseWait,
                tcp::TCP_FLAG_FIN | tcp::TCP_FLAG_ACK,
                Direction::Egress,
            ),
            ConnectionState::LastAck
        );

        // Peer ACKs our FIN (ingress)
        assert_eq!(
            determine_tcp_state(
                ConnectionState::LastAck,
                tcp::TCP_FLAG_ACK,
                Direction::Ingress,
            ),
            ConnectionState::Closed
        );
    }

    #[test]
    fn test_simultaneous_close() {
        // This node sends FIN+ACK (egress)
        assert_eq!(
            determine_tcp_state(
                ConnectionState::Established,
                tcp::TCP_FLAG_FIN | tcp::TCP_FLAG_ACK,
                Direction::Egress,
            ),
            ConnectionState::FinWait1
        );

        // Peer also sends FIN before ACKing our FIN (ingress)
        assert_eq!(
            determine_tcp_state(
                ConnectionState::FinWait1,
                tcp::TCP_FLAG_FIN,
                Direction::Ingress,
            ),
            ConnectionState::Closing
        );

        // Peer ACKs our FIN (ingress)
        assert_eq!(
            determine_tcp_state(
                ConnectionState::Closing,
                tcp::TCP_FLAG_ACK,
                Direction::Ingress,
            ),
            ConnectionState::TimeWait
        );
    }

    #[test]
    fn test_noise_ignored() {
        // Pure ACK in ESTABLISHED stays ESTABLISHED (egress)
        assert_eq!(
            determine_tcp_state(
                ConnectionState::Established,
                tcp::TCP_FLAG_ACK,
                Direction::Egress,
            ),
            ConnectionState::Established
        );

        // PSH+ACK (data packets) stay ESTABLISHED (ingress)
        assert_eq!(
            determine_tcp_state(
                ConnectionState::Established,
                tcp::TCP_FLAG_PSH | tcp::TCP_FLAG_ACK,
                Direction::Ingress,
            ),
            ConnectionState::Established
        );
    }

    // Late-start scenario tests: mermin starts observing mid-connection

    #[test]
    fn test_late_start_syn_ack() {
        // Late-start: First packet seen is SYN+ACK (ingress) from CLOSED state
        // Should infer we're in handshake and jump to ESTABLISHED
        assert_eq!(
            determine_tcp_state(
                ConnectionState::Closed,
                tcp::TCP_FLAG_SYN | tcp::TCP_FLAG_ACK,
                Direction::Ingress,
            ),
            ConnectionState::Established
        );
    }

    #[test]
    fn test_late_start_ack_only() {
        // Late-start: First packet seen is pure ACK from CLOSED state (data transfer already happening)
        // Should infer connection is ESTABLISHED
        assert_eq!(
            determine_tcp_state(
                ConnectionState::Closed,
                tcp::TCP_FLAG_ACK,
                Direction::Egress,
            ),
            ConnectionState::Established
        );
    }

    #[test]
    fn test_late_start_psh_ack() {
        // Late-start: First packet seen is PSH+ACK from CLOSED state (data transfer)
        // Should infer connection is ESTABLISHED
        assert_eq!(
            determine_tcp_state(
                ConnectionState::Closed,
                tcp::TCP_FLAG_PSH | tcp::TCP_FLAG_ACK,
                Direction::Ingress,
            ),
            ConnectionState::Established
        );
    }

    #[test]
    fn test_late_start_fin_ingress() {
        // Late-start: First packet seen is FIN+ACK (ingress) from CLOSED state - peer is closing
        // Assume connection was established, transition directly to CLOSE_WAIT
        assert_eq!(
            determine_tcp_state(
                ConnectionState::Closed,
                tcp::TCP_FLAG_FIN | tcp::TCP_FLAG_ACK,
                Direction::Ingress,
            ),
            ConnectionState::CloseWait
        );

        // This node sends its own FIN (egress)
        assert_eq!(
            determine_tcp_state(
                ConnectionState::CloseWait,
                tcp::TCP_FLAG_FIN,
                Direction::Egress,
            ),
            ConnectionState::LastAck
        );

        // Peer ACKs our FIN (ingress)
        assert_eq!(
            determine_tcp_state(
                ConnectionState::LastAck,
                tcp::TCP_FLAG_ACK,
                Direction::Ingress,
            ),
            ConnectionState::Closed
        );
    }

    #[test]
    fn test_late_start_fin_egress() {
        // Late-start: First packet seen is FIN (egress) from CLOSED state - this node is closing
        // Assume connection was established, transition directly to FIN_WAIT_1
        assert_eq!(
            determine_tcp_state(
                ConnectionState::Closed,
                tcp::TCP_FLAG_FIN,
                Direction::Egress,
            ),
            ConnectionState::FinWait1
        );

        // Peer ACKs our FIN (ingress)
        assert_eq!(
            determine_tcp_state(
                ConnectionState::FinWait1,
                tcp::TCP_FLAG_ACK,
                Direction::Ingress,
            ),
            ConnectionState::FinWait2
        );

        // Peer sends its own FIN (ingress)
        assert_eq!(
            determine_tcp_state(
                ConnectionState::FinWait2,
                tcp::TCP_FLAG_FIN,
                Direction::Ingress,
            ),
            ConnectionState::TimeWait
        );
    }

    #[test]
    fn test_syn_on_egress() {
        // This node initiating connection on egress from CLOSED should be SYN_SENT
        assert_eq!(
            determine_tcp_state(
                ConnectionState::Closed,
                tcp::TCP_FLAG_SYN,
                Direction::Egress,
            ),
            ConnectionState::SynSent
        );
    }

    #[test]
    fn test_closed_state_with_no_flags() {
        // Verify that CLOSED state (RFC 9293: "no connection state at all")
        // doesn't incorrectly transition on packets with no flags
        assert_eq!(
            determine_tcp_state(
                ConnectionState::Closed,
                0, // No flags
                Direction::Egress,
            ),
            ConnectionState::Closed
        );
    }

    #[test]
    fn test_rst_from_closed() {
        // RST from CLOSED state should stay CLOSED
        assert_eq!(
            determine_tcp_state(
                ConnectionState::Closed,
                tcp::TCP_FLAG_RST,
                Direction::Egress,
            ),
            ConnectionState::Closed
        );
    }
}
