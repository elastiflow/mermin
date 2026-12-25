# Flow Direction Detection

Mermin uses a two-layer system to determine the direction of a network flow. The first layer captures a raw, hook-level direction from the eBPF kernel program. The second layer, running in userspace, uses that signal along with other evidence to infer the semantic role of each endpoint — whether it is acting as a **client**, a **server**, or an endpoint whose role is **unknown**. The result is the observer's inferred direction of the connection, expressed relative to `source.*`: `SpanKind` and `flow.direction` say whether the observer inferred that the source endpoint is the client or the server.

---

## Layer 1 — Raw TC Hook Direction (eBPF)

Two eBPF TC classifiers are attached to each monitored network interface — one on the ingress path and one on the egress path (`mermin-ebpf/src/main.rs`):

```rust
#[classifier]
pub fn mermin_flow_ingress(ctx: TcContext) -> i32 {
    run_flow_stats(&ctx, Direction::Ingress)
}

#[classifier]
pub fn mermin_flow_egress(ctx: TcContext) -> i32 {
    run_flow_stats(&ctx, Direction::Egress)
}
```

Whichever hook fires **first** for a new flow sets `FlowStats.direction` to either `Direction::Ingress` or `Direction::Egress` (`mermin-common/src/lib.rs`). Mermin is a capture point, not necessarily an endpoint of the flows it sees, so this hook direction says which way the packet crossed the interface and nothing more. It does not decide which endpoint is the client or server; it is only used to work out the local role that gates the service-latency attributes (see [Source role and local role](#source-role-and-local-role)).

### Flow Key Normalization and Bidirectional Tracking

The `FlowKey` (5-tuple: src IP, dst IP, src port, dst port, protocol) is **normalized** before every eBPF map lookup so that both directions of the same connection share one map entry. Normalization rules (defined in `mermin-common/src/lib.rs`):

- Compare src IP vs dst IP byte-by-byte; the **lower** value always becomes `src`.
- If IPs are equal, compare ports; the **lower** port always becomes `src`.

```
FlowKey { 10.0.0.2:80 → 10.0.0.1:54321 }
    ──normalize──►
FlowKey { src=10.0.0.1:54321, dst=10.0.0.2:80 }   ← same map slot as the forward direction
```

The map key is normalized, but `FlowStats.src_ip`, `dst_ip`, `src_port` and `dst_port` are **not**: they hold the first packet exactly as it was seen, in the same frame as `FlowStats.direction` and `forward_tcp_flags`. Within the existing-flow update path, `is_forward` is derived by comparing the incoming packet's source IP against `FlowStats.src_ip` (`source.*`) via `FlowStats::is_first_packet_direction`. When both endpoints share an IP (loopback or processes on the same host), the source IP cannot tell the directions apart, so the ports are compared as well, as RFC 5103 defines the biflow direction by the full IP and port pair. Packets travelling the same way as the first packet increment `packets`/`bytes`; packets in the opposite direction increment `reverse_packets`/`reverse_bytes`. First-seen TCP flags are stored separately in `forward_tcp_flags` and `reverse_tcp_flags`.

Because the first packet can come from either endpoint, "forward" in `FlowStats` means "same direction as the first packet", which is not necessarily the normalized key's `src → dst` direction. The normalized key is used only to find the map entry and to compute the Community ID. The exported `source.*` and `destination.*` come from the `FlowStats` record, not from the key (see [Source and Destination Attribute Attribution](#source-and-destination-attribute-attribution)).

---

## Layer 2 — Semantic Direction Inference (Userspace)

After the eBPF map is drained into userspace, `DirectionInferrer.infer_from_stats()` (`mermin/src/span/direction.rs`) determines the **semantic role** of each endpoint. It applies its rules in priority order, stopping as soon as one produces a definitive answer. The order is: TCP SYN sender, listening ports, TCP handshake flags, ephemeral ports, ICMP type, TCP ACK-only fallback, `Internal`.

Flow records can be produced by a capture point that is not an endpoint (for example a switch or a forwarding node), so the rules make no assumption about where Mermin sits. Each one is evidence about whether `source.*` is the client or the server: a SYN comes from the client, a SYN-ACK from the server, and so on. The rule's conclusion is the role of `source.*`; see [Source role and local role](#source-role-and-local-role).

### Rule 1 — TCP SYN Sender *(highest priority)*

Applies to TCP flows only. eBPF records which way the first SYN without ACK travelled (`FlowStats.tcp_syn_sender`: unknown, same direction as the first packet, or the opposite direction). Only the client sends a SYN, so when it is set it is authoritative. It is direct evidence about this connection, which is why it ranks above the listening-port snapshot:

| SYN direction | Conclusion |
|---|---|
| Same direction as the first packet | `source.*` is the **client** |
| Opposite direction | `source.*` is the **server** |
| No SYN seen | No determination; fall through |

### Rule 2 — Listening Port Map

At startup, `ListeningPortScanner` reads `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, and `/proc/net/udp6` (using `/proc/1/net/` when running with `hostPID: true`) and populates the shared eBPF `LISTENING_PORTS` hashmap. Each entry is keyed by `ListeningPortKey { port: u16, protocol: IpProto }`.

The inferrer looks up the first packet's `dst_port` and then `src_port` in the map. The ports come from `FlowStats` (the first packet as seen), not from the normalized key, so they are in the same frame as `source.*` and `destination.*`. The conclusion is the role of **`source.*`**:

| Port match | TC direction | Where the listening port is, if Mermin's host is an endpoint | Conclusion |
|---|---|---|---|
| `dst_port` is listening | Ingress | On the local receiver: the host received a request on its own listening port | `source.*` is the **client** |
| `src_port` is listening | Egress | On the local sender: the host sent a response from its own listening port | `source.*` is the **server** |
| `dst_port` is listening | Egress | On the far end (or on the same host, for loopback) | `source.*` is the **client** |
| `src_port` is listening | Ingress | On the far end (or on the same host, for loopback) | `source.*` is the **server** |

`dst_port` takes priority when both ports are listening.

The conclusion in each row is the same as the previous version of this rule, which phrased it from the local side of the hook ("we are the server", "we are the client connecting to our own server") and so appeared to depend on the hook. Expressed as the role of `source.*`, the hook never changes the conclusion, and a test checks this against the old table for every combination.

What the hook does change is how much a match means. The map only holds ports listening on the host Mermin runs on. The first two rows put the matched port on that host's own side of the hook, which is solid evidence. The last two rows put it on the far end, so a match is only reliable for loopback traffic and can be a coincidence otherwise (for example a remote service that uses a port the host also listens on). That was already true before this change, and it matters most when Mermin's host is not an endpoint of the flow.

Known limits of the map:

- It is a **startup snapshot**. Nothing updates it afterwards, so services that start listening later are missed and services that stop are still matched.
- It is keyed by port and protocol only, with no network namespace or address, and the scan reads the host namespace. A pod's listener is not in it unless the host listens on the same port number.

### Rule 3 — TCP Handshake Flags

Applies to TCP flows only. Analyses `forward_tcp_flags` (the flags of the first observed packet). The result does not depend on the hook `Direction`; the raw `Direction` only appears in the table below to show the resulting local role. It decides the two handshake positions that identify the sender:

The "Local role" column is the role of the endpoint on the local side of the hook (see [Source role and local role](#source-role-and-local-role)). The last column is the role of the exported `source.*`. It follows from who sent the packet, so a given flag pattern gives the same `source.*` role on either hook:

| First-packet flags | TC direction | Local role | `source.*` |
|---|---|---|---|
| SYN only | Egress | **Client** — we sent the initial SYN | **Client** (it sent the SYN) |
| SYN+ACK | Ingress | **Client** — we received the server's SYN-ACK | **Server** (it sent the SYN-ACK) |
| SYN only | Ingress | **Server** — we received an inbound SYN | **Client** (it sent the SYN) |
| SYN+ACK | Egress | **Server** — we sent the SYN-ACK response | **Server** (it sent the SYN-ACK) |

A bare ACK is deliberately **not** decided here. It is the third handshake packet only if Mermin saw the handshake. Otherwise it is mid-stream traffic that either endpoint may have sent, and it is also what a flow re-created after an idle timeout starts with (see [Known limits](#known-limits)). Treating it as a client packet here would pre-empt the port rule and mislabel server-to-client ACKs. It is handled by the [ACK-only fallback](#rule-6--tcp-ack-only-fallback) instead.

### Rule 4 — Ephemeral Port Heuristic

Applies to TCP and UDP flows. Uses Linux's default ephemeral port range (≥ 32768, matching `/proc/sys/net/ipv4/ip_local_port_range`). This rule reads the first packet's ports from `FlowStats`, so its conclusion is the role of `source.*`:

| Port situation (first packet) | Conclusion |
|---|---|
| `src_port` ephemeral, `dst_port` well-known | `source.*` is the **client** |
| `src_port` well-known, `dst_port` ephemeral | `source.*` is the **server** |
| Both ephemeral | Tiebreak: **higher** port → Client; lower port → Server |
| Both well-known | No determination; fall through to next rule |

### Rule 5 — ICMP Type

Applies to ICMPv4 and ICMPv6 flows. Combines the ICMP message type with the raw `Direction`. As in Rule 3, the "Local role" column is the role of the endpoint on the local side of the hook and the last column is the role of the exported `source.*`, which does not depend on the hook:

| Scenario | Local role | `source.*` |
|---|---|---|
| Egress ICMP Request | **Client** — we initiated the exchange | **Client** (it sent the request) |
| Ingress ICMP Reply | **Client** — we completed the exchange | **Server** (it sent the reply) |
| Ingress ICMP Request | **Server** — we received the exchange | **Client** (it sent the request) |
| Egress ICMP Reply | **Server** — we responded to the exchange | **Server** (it sent the reply) |

Recognised request types: Echo Request, Timestamp Request, Address Mask Request, MLD Query.
Recognised reply types: Echo Reply, Timestamp Reply, Address Mask Reply, MLD Report.

### Rule 6 — TCP ACK-only Fallback

Only reached for TCP flows when none of the rules above decided. If the first packet's flags are exactly ACK, `source.*` is treated as the **client** (the final handshake ACK). This is a weak guess, so it runs last: a first packet of mid-stream ACK from a well-known port is resolved as a server by Rule 4 instead.

### Fallback

If no rule produces a result, the span kind is `SpanKind::Internal`.

### Source role and local role

`source.*` is the endpoint that sent the flow's first packet, and `destination.*` is the endpoint that received it. They are read from `FlowStats.src_ip`, `dst_ip`, `src_port` and `dst_port`, which keep the first packet in its original orientation. Every rule above concludes whether `source.*` is the client or the server. This follows [RFC 5103](https://datatracker.ietf.org/doc/html/rfc5103) (IPFIX biflow export). Section 5.1 (direction by initiator) says the Biflow Source should be the initiator and that, roughly, the first packet seen in a Biflow can stand in for the initiating packet, refined with protocol knowledge such as TCP flags. Mermin keeps `source.*` as the first packet's sender, which is that approximation, and then uses the rules above to say whether `source.*` really is the initiator. That result maps to the `biflowDirection` Information Element (section 6.3): `forward` is `initiator`, `reverse` is `reverseInitiator`, which exists so an exporter can "revise an initiator estimate without re-encoding the Biflow Record", and `unknown` is `arbitrary` (section 5.3). Section 5.3 also asks that the direction, once assigned, is kept for the lifetime of the Biflow even across active timeouts. This holds because the first packet's orientation stays in the `FlowStats` record and is not reset when the record is exported.

The first packet can be sent by either endpoint, so a `source.*` that is the server (for example when Mermin starts mid-connection and the first packet it sees is a SYN-ACK) is normal and is reported as `SERVER` / `reverse`.

Example: the client has the higher IP and sends the SYN. Rule 3 says `source.*` is the client, so `source.*` is the client and the span is `CLIENT` / `forward`. This is the same whether the packet is seen leaving the client, arriving at the server, or in transit at a switch, and it does not depend on which IP is lower.

The inference produces one result, the **source role** (whether `source.*` is the client or the server). It drives `SpanKind` and `flow.direction`.

The service-latency attributes need one more value, the **local role**: the role of the endpoint on the local side of the capture hook. It is not stored or exported. It is derived on demand from the source role and `FlowStats.direction`: the local endpoint is `source.*` on `Egress` and `destination.*` on `Ingress`, so the local role equals the source role on `Egress` and is its opposite on `Ingress`. It is only meaningful when Mermin is at or next to an endpoint, so nothing that identifies the endpoints in exported telemetry uses it.

---

## Source and Destination Attribute Attribution

### How `source.address` and `destination.address` Are Assigned

`source.address`, `destination.address` and their port counterparts are taken from the **first packet recorded in `FlowStats`**, not from the normalized `FlowKey` (`mermin/src/span/producer.rs`):

```
source.address      = FlowStats.src_ip     (the first packet's source)
destination.address = FlowStats.dst_ip     (receiver of the first packet)
source.port         = FlowStats.src_port
destination.port    = FlowStats.dst_port
```

The forward counters (`flow.packets.*`, `flow.bytes.*`) and the forward per-direction attributes use the same orientation, so they describe traffic travelling from `source.*` to `destination.*`, and the `flow.reverse.*` counters describe the opposite direction.

The normalized `FlowKey` (lower IP first) is used only for the eBPF map key and the Community ID. This means `source.*` is **not** a stable identifier of an endpoint across observers or restarts: it is whichever endpoint sent the first packet *this observer* saw. Two observers that start capturing at different points of the same connection can report opposite `source.*` / `destination.*` for it, and a connection that Mermin sees again after its record expired can come back with the endpoints swapped. To correlate records of the same conversation, use `flow.community_id`, which is built from the normalized key and is the same for both orientations. `source.address` / `destination.address` filters and Kubernetes `source.*` / `destination.*` attribution follow the same orientation as the exported attributes.

### Interpreting Source and Destination Together with SpanKind

`SpanKind` and `flow.direction` carry the observer's inferred direction of the connection, which tells you **which endpoint it inferred initiated the connection**:

| `SpanKind` | `flow.direction` | Semantic meaning |
|---|---|---|
| `CLIENT` | `forward` | `source.address` is the **initiator (client)**; `destination.address` is the **responder (server)** |
| `SERVER` | `reverse` | `source.address` is the **responder (server)**; `destination.address` is the **initiator (client)** |
| `INTERNAL` | `unknown` | Role of each endpoint cannot be determined |

---

## Output in OTLP Telemetry

Each exported flow span (`mermin/src/span/flow.rs`, `mermin/src/span/producer.rs`) carries:

| OTel field / attribute | Value | Set when |
|---|---|---|
| `SpanKind` | `Client` / `Server` / `Internal` | Always |
| `flow.direction` | `"forward"` / `"reverse"` / `"unknown"` | Always |
| `source.address` | Source of the flow's first packet (string) | Always |
| `source.port` | Source port of the flow's first packet | Always |
| `destination.address` | Receiver of the flow's first packet (string) | Always |
| `destination.port` | Port of the first packet's receiver | Always |
| `flow.tcp.svc.latency` | Mean request-to-response time, server side | TCP, when the **local role** is server and at least one transaction was seen |
| `flow.tcp.svc.jitter` | Jitter of that time, server side | same as `svc.latency` |
| `flow.tcp.rndtrip.latency` | Mean request-to-response time, client side | TCP, when the **local role** is client and at least one transaction was seen |
| `flow.tcp.rndtrip.jitter` | Jitter of that time, client side | same as `rndtrip.latency` |
| `flow.tcp.txn.count` | Number of request-response transactions behind the means | TCP, same condition as the latency attributes |
| `flow.tcp.txn.latency.max` | Largest single transaction time | TCP, same condition as the latency attributes |
| `flow.tcp.handshake.latency` | SYN to SYN-ACK time | TCP, when Mermin saw both packets |

The latency attributes are measured from where Mermin captures the packets, not from which endpoint is `source.*`, so they are gated on the local role (see [Source role and local role](#source-role-and-local-role)) rather than on `SpanKind`. They are most meaningful when the capture point is at or next to an endpoint.

### What the TCP timing attributes measure

- `flow.tcp.rndtrip.latency` is **not** a data-segment-to-ACK TCP round-trip time. It is the mean time from a request payload (sent by the client) to the next response payload (sent by the server), observed on the client side. It includes network time and server processing. The name follows the "full round trip of a request and its response" meaning. Long polls, streaming RPCs and slow handlers show up as large values: that is the request-to-response time, not network delay.
- `flow.tcp.svc.latency` is the same measurement observed on the server side. With the capture point at the server it is close to the application's processing time.
- `flow.tcp.handshake.latency` (SYN to SYN-ACK) is the only network-delay measurement. It needs the handshake to have been observed.
- A transaction is counted once per request: payload from one side, then payload from the other. Several response segments close one transaction, and the idle gap between a response and the next request is **not** counted.
- Pure ACKs carry no payload and are ignored. An exchange where both sides send simultaneously, or a one-way stream, produces few or no transactions, and then the latency attributes are not exported.
- Values are cumulative over the life of the flow record, so successive exports of a long flow report running means, not per-interval values. The means are not reset on export. `flow.tcp.txn.count` and `flow.tcp.txn.latency.max` let consumers weight and sanity-check them.
- Jitter follows RFC 3550: a running estimate of the variation between consecutive transaction times, not an average of the latency itself.

### Known limits

- **Idle re-creation.** The userspace flow record for a TCP connection ends after `span.tcp_timeout` without packets (default 20 s), or after `span.tcp_fin_timeout` / `span.tcp_rst_timeout` (default 5 s) once a FIN or RST was seen. A long-lived idle connection that resumes starts a new record whose first packet is mid-stream, so its `source.*` is whichever endpoint sent that packet and may be the server. Use `flow.direction` and `flow.community_id` and do not assume `source.*` is the client.
- **Same-node traffic.** Mermin attaches to interfaces such as the host side of each pod's veth, in both directions. A flow between two pods on the same node is seen on both veths and is counted twice.
- **Host-network traffic on tunnel devices.** Tunnel devices are not monitored by default. Traffic from a host-network process that leaves through a tunnel is not counted on the sending node. It is counted on the destination node's pod veth only if it lands in a pod.
- **Listening ports** are a startup snapshot (see Rule 2).

---

## End-to-End Pipeline

```
Packet arrives on network interface
        │
        ├─ ingress TC hook ──► Direction::Ingress ──┐
        └─ egress  TC hook ──► Direction::Egress  ──┤
                                                    │
                        ┌───────────────────────────┘
                        │
                        ▼
         eBPF (mermin-ebpf/src/main.rs)
         ┌───────────────────────────────────────────────┐
         │  FlowKey.normalize()  → map key + Community ID│
         │  FlowStats.src/dst    = first packet (raw)    │
         │  FlowStats.direction  = first-packet hook     │
         │  forward_tcp_flags    = first-packet flags    │
         │  forward/reverse byte & packet counters       │
         │  tcp_syn_sender, request/response gap sums    │
         │  LISTENING_PORTS map  ← /proc/net at startup  │
         └───────────────────┬───────────────────────────┘
                             │  ring buffer + periodic map poll
                             ▼
         Userspace FlowWorker (mermin/src/span/producer.rs)
         ┌───────────────────────────────────────────────┐
         │  flow_stats_to_ip_addrs(stats)                │
         │    → source.address  = FlowStats.src_ip       │
         │    → destination.address = FlowStats.dst_ip   │
         │                                               │
         │  DirectionInferrer.infer_from_stats()         │
         │  (mermin/src/span/direction.rs)               │
         │  Rules decide: is source.* client or server?  │
         │   1. TCP SYN sender                           │
         │   2. LISTENING_PORTS                          │
         │   3. TCP handshake flags (SYN, SYN-ACK)       │
         │   4. Ephemeral port heuristic                 │
         │   5. ICMP type                                │
         │   6. TCP ACK-only fallback                    │
         │   7. Fallback → Internal                      │
         │  Result: Client, Server, or Internal          │
         │  Local role derived from the hook             │
         └───────────────────┬───────────────────────────┘
                             │
                             ▼
         OTLP Export
         ┌───────────────────────────────────────────────┐
         │  SpanKind       = inferred role of source.*   │
         │  flow.direction = forward / reverse / unknown │
         │  source.address / source.port                 │
         │  destination.address / destination.port       │
         │  flow.tcp.svc.latency      (local = server)   │
         │  flow.tcp.rndtrip.latency  (local = client)   │
         │  flow.tcp.txn.count / .latency.max            │
         └───────────────────────────────────────────────┘
```
