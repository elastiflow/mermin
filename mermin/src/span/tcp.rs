use mermin_common::{
    FlowStats,
    tcp::{
        TCP_FLAG_ACK, TCP_FLAG_CWR, TCP_FLAG_ECE, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST,
        TCP_FLAG_SYN, TCP_FLAG_URG,
    },
};

/// Request-to-response timing of a TCP flow, in nanoseconds.
///
/// A "transaction" is the gap between the last payload packet of a request and the first
/// payload packet of the response that follows it, as seen at the capture point. The values
/// are cumulative over the flow's lifetime so far (they are not reset between exports).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxnTiming {
    /// Mean request-to-response gap.
    pub latency_ns: i64,
    /// Largest single request-to-response gap.
    pub latency_max_ns: i64,
    /// Smoothed variation between consecutive gaps (RFC 3550 style estimator).
    pub jitter_ns: i64,
    /// Number of request-to-response gaps the mean covers.
    pub count: i64,
}

/// Individual TCP flag as specified in the TCP header
/// Based on IANA "TCP Header Flags" registry
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TcpFlag {
    /// FIN: No more data from sender
    Fin,
    /// SYN: Synchronize sequence numbers
    Syn,
    /// RST: Reset the connection
    Rst,
    /// PSH: Push function
    Psh,
    /// ACK: Acknowledgment field is significant
    Ack,
    /// URG: Urgent pointer field is significant
    Urg,
    /// ECE: ECN-Echo
    Ece,
    /// CWR: Congestion Window Reduced
    Cwr,
}

impl TcpFlag {
    pub const fn as_str(&self) -> &'static str {
        match self {
            TcpFlag::Fin => "fin",
            TcpFlag::Syn => "syn",
            TcpFlag::Rst => "rst",
            TcpFlag::Psh => "psh",
            TcpFlag::Ack => "ack",
            TcpFlag::Urg => "urg",
            TcpFlag::Ece => "ece",
            TcpFlag::Cwr => "cwr",
        }
    }
}

impl std::fmt::Display for TcpFlag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpFlags {
    flags: [bool; 8],
}

impl TcpFlags {
    /// Convert a bit-flag byte into an iterator of active [`TcpFlag`] variants.
    /// Order: [FIN, SYN, RST, PSH, ACK, URG, ECE, CWR]
    ///
    /// Returns a lazy iterator with no heap allocation. Callers that need a
    /// collected value can call `.collect::<Vec<_>>()`.
    pub fn flags_from_bits(bits: u8) -> impl Iterator<Item = TcpFlag> {
        const FLAG_MAP: [(u8, TcpFlag); 8] = [
            (TCP_FLAG_FIN, TcpFlag::Fin),
            (TCP_FLAG_SYN, TcpFlag::Syn),
            (TCP_FLAG_RST, TcpFlag::Rst),
            (TCP_FLAG_PSH, TcpFlag::Psh),
            (TCP_FLAG_ACK, TcpFlag::Ack),
            (TCP_FLAG_URG, TcpFlag::Urg),
            (TCP_FLAG_ECE, TcpFlag::Ece),
            (TCP_FLAG_CWR, TcpFlag::Cwr),
        ];
        FLAG_MAP
            .into_iter()
            .filter_map(move |(mask, flag)| (bits & mask != 0).then_some(flag))
    }

    /// Latency between SYN and SYN+ACK timestamps (nanoseconds).
    pub fn handshake_latency_from_stats(syn_ns: u64, syn_ack_ns: u64) -> i64 {
        if syn_ns == 0 || syn_ack_ns == 0 || syn_ack_ns <= syn_ns {
            return 0;
        }

        syn_ack_ns.saturating_sub(syn_ns) as i64
    }

    /// Request-to-response timing for a flow, or `None` when no complete request/response
    /// pair has been seen.
    ///
    /// eBPF records two accumulators: forward-to-reverse gaps and reverse-to-forward gaps,
    /// where "forward" is the direction of the flow's first packet. Only the gaps that start
    /// with a request are transaction latencies. The gaps that start with a response measure
    /// the idle time before the next request, so they are ignored here.
    /// `client_sends_forward` says which accumulator holds the requests: true when the flow's
    /// source (first packet sender) is the client.
    pub fn transaction_timing_from_stats(
        stats: &FlowStats,
        client_sends_forward: bool,
    ) -> Option<TxnTiming> {
        let (sum, count, max, jitter) = if client_sends_forward {
            (
                stats.tcp_txn_fwd_sum_ns,
                stats.tcp_txn_fwd_count,
                stats.tcp_txn_fwd_max_ns,
                stats.tcp_jitter_fwd_ns,
            )
        } else {
            (
                stats.tcp_txn_rev_sum_ns,
                stats.tcp_txn_rev_count,
                stats.tcp_txn_rev_max_ns,
                stats.tcp_jitter_rev_ns,
            )
        };

        (count > 0).then(|| TxnTiming {
            latency_ns: Self::transaction_latency_from_stats(sum, count),
            latency_max_ns: max.min(i64::MAX as u64) as i64,
            jitter_ns: i64::from(jitter),
            count: i64::from(count),
        })
    }

    /// Average transaction latency from sum and count (nanoseconds).
    pub fn transaction_latency_from_stats(sum: u64, count: u32) -> i64 {
        if count == 0 {
            return 0;
        }
        (sum / count as u64) as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tcp_flags_from_struct() {
        let tcp_flags = TCP_FLAG_SYN | TCP_FLAG_ACK;

        let flags = TcpFlags::flags_from_bits(tcp_flags).collect::<Vec<_>>();
        assert_eq!(flags, [TcpFlag::Syn, TcpFlag::Ack]);
    }

    #[test]
    fn test_flags_from_bits() {
        // Test no flags
        assert_eq!(
            TcpFlags::flags_from_bits(0x00).collect::<Vec<_>>(),
            [] as [TcpFlag; 0]
        );

        // Test individual flags
        assert_eq!(
            TcpFlags::flags_from_bits(TCP_FLAG_FIN).collect::<Vec<_>>(),
            [TcpFlag::Fin]
        );
        assert_eq!(
            TcpFlags::flags_from_bits(TCP_FLAG_SYN).collect::<Vec<_>>(),
            [TcpFlag::Syn]
        );
        assert_eq!(
            TcpFlags::flags_from_bits(TCP_FLAG_RST).collect::<Vec<_>>(),
            [TcpFlag::Rst]
        );
        assert_eq!(
            TcpFlags::flags_from_bits(TCP_FLAG_PSH).collect::<Vec<_>>(),
            [TcpFlag::Psh]
        );
        assert_eq!(
            TcpFlags::flags_from_bits(TCP_FLAG_ACK).collect::<Vec<_>>(),
            [TcpFlag::Ack]
        );
        assert_eq!(
            TcpFlags::flags_from_bits(TCP_FLAG_URG).collect::<Vec<_>>(),
            [TcpFlag::Urg]
        );
        assert_eq!(
            TcpFlags::flags_from_bits(TCP_FLAG_ECE).collect::<Vec<_>>(),
            [TcpFlag::Ece]
        );
        assert_eq!(
            TcpFlags::flags_from_bits(TCP_FLAG_CWR).collect::<Vec<_>>(),
            [TcpFlag::Cwr]
        );

        // Test common flag combinations
        assert_eq!(
            TcpFlags::flags_from_bits(TCP_FLAG_SYN | TCP_FLAG_ACK).collect::<Vec<_>>(), // SYN+ACK
            [TcpFlag::Syn, TcpFlag::Ack]
        );
        assert_eq!(
            TcpFlags::flags_from_bits(TCP_FLAG_FIN | TCP_FLAG_ACK).collect::<Vec<_>>(), // FIN+ACK
            [TcpFlag::Fin, TcpFlag::Ack]
        );
        assert_eq!(
            TcpFlags::flags_from_bits(TCP_FLAG_PSH | TCP_FLAG_ACK).collect::<Vec<_>>(), // PSH+ACK
            [TcpFlag::Psh, TcpFlag::Ack]
        );

        // Test all flags
        assert_eq!(
            TcpFlags::flags_from_bits(0xFF).collect::<Vec<_>>(),
            [
                TcpFlag::Fin,
                TcpFlag::Syn,
                TcpFlag::Rst,
                TcpFlag::Psh,
                TcpFlag::Ack,
                TcpFlag::Urg,
                TcpFlag::Ece,
                TcpFlag::Cwr
            ]
        );
    }

    #[test]
    fn test_handshake_latency_from_stats() {
        assert_eq!(
            TcpFlags::handshake_latency_from_stats(1000u64, 1500u64),
            500
        );
    }

    #[test]
    fn test_transaction_latency_from_stats() {
        assert_eq!(TcpFlags::transaction_latency_from_stats(8u64, 4u32), 2);
        assert_eq!(TcpFlags::transaction_latency_from_stats(16u64, 0u32), 0);
    }
}
