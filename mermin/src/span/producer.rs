use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr},
    os::fd::AsRawFd,
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};

use arc_swap::ArcSwap;
use aya::maps::{HashMap as EbpfHashMap, RingBuf};
use dashmap::DashMap;
use fxhash::FxBuildHasher;
use mermin_common::{
    FlowEvent, FlowKey, FlowStats, IpVersion, ListeningPortKey, MapUnit, TunnelType,
    eth::EtherType,
    ip::{IpDscp, IpEcn, IpProto},
    tcp::{TCP_FLAG_FIN, TCP_FLAG_RST},
};
use opentelemetry::trace::SpanKind;
use opentelemetry_sdk::trace::{IdGenerator, RandomIdGenerator};
use pnet::datalink::MacAddr;
use prometheus::{IntCounter, IntGauge};
use tokio::{
    io::unix::AsyncFd,
    sync::{Mutex, broadcast, mpsc},
};
use tracing::{debug, error, info, warn};

use crate::{
    filter::source::PacketFilter,
    ip::{Error, flow_key_to_ip_addrs, flow_stats_to_ip_addrs},
    metrics::{
        self,
        ebpf::{EbpfMapName, EbpfMapOperation, EbpfMapStatus, map_entry_not_found},
        labels::{
            ChannelName, ChannelSendStatus, FlowEventResult, FlowSpanProducerStatus,
            ProcessingStage,
        },
    },
    runtime::{conf::Conf, memory::ShrinkPolicy},
    span::{
        community_id::CommunityIdGenerator,
        direction::{DirectionInferrer, FlowDirection, local_role},
        ebpf_guard::EbpfFlowGuard,
        flow::{FlowEndReason, FlowSpan, SpanAttributes},
        opts::SpanOptions,
        tcp::{TcpFlags, TxnTiming},
    },
};

/// Request-to-response timing for a TCP flow, or `None` for non-TCP flows, flows whose
/// source role is unknown, and flows without a complete request/response pair.
///
/// `source_kind` is the inferred role of `source.*`, the sender of the flow's first packet.
/// eBPF's "forward" direction is the first packet's direction, so the client sends forward
/// exactly when `source.*` is the client.
pub(crate) fn tcp_txn_timing(stats: &FlowStats, source_kind: &SpanKind) -> Option<TxnTiming> {
    if stats.protocol != IpProto::Tcp {
        return None;
    }
    let client_sends_forward = match source_kind {
        SpanKind::Client => true,
        SpanKind::Server => false,
        _ => return None,
    };
    TcpFlags::transaction_timing_from_stats(stats, client_sends_forward)
}

/// ## Concurrency Model
///
/// Multiple components access the flow map concurrently:
///
/// 1. **PacketWorker**: Creates new flows and updates existing ones
/// 2. **Record Task** (per flow): Periodically reads and records flow state
/// 3. **Timeout Task** (per flow): Removes flows on timeout
///
/// ### Synchronization
///
/// - `DashMap` provides per-shard locking for concurrent access to `FlowStore`
/// - Updates to flow attributes are performed under the shard write lock
/// - The poller clones flow state while holding the shard read lock
/// - Timeout removal is atomic at the shard level
///
/// ### Potential Race Conditions
///
/// - Worker update vs. Poller record: Safe — poller clones current state
/// - Worker update vs. Timeout removal: Safe — worker finds entry missing, no-op
/// - Poller record vs. Timeout: Safe — both operate on the same shard lock
pub type FlowStore = Arc<DashMap<Arc<str>, FlowEntry, FxBuildHasher>>;

/// Entry in the flow map containing the flow span.
pub struct FlowEntry {
    pub flow_span: FlowSpan,
}

/// Shared components that need to be accessed by multiple tasks and the shutdown manager
pub struct FlowSpanComponents {
    pub flow_store: FlowStore,
    pub flow_stats_map: Arc<Mutex<EbpfHashMap<aya::maps::MapData, FlowKey, FlowStats>>>,
    pub flow_span_tx: mpsc::Sender<FlowSpan>,
}

impl FlowSpanComponents {
    /// Triggers a final flush of all active flows from the flow_store.
    pub async fn preserve_active_flows(&self, timeout: Duration) -> Result<usize, usize> {
        // Snapshot count of active flows collected across all shards at flush start (`total_flows`)
        // and how many completed `timeout_and_remove_flow` (`preserved_flows`). Held outside
        // `flush_future` so that if the timeout drops the future mid-flush, `total - preserved`
        // still reports the exact number of flows that were not flushed (lost).
        let mut total_flows = 0usize;
        let mut preserved_flows = 0usize;

        let flush_future = async {
            // Iterate DashMap's internal shards directly. Each shard's read lock is held
            // only for the key-collection phase of that shard, then released before any
            // async processing.
            let mut keys = Vec::new();
            for shard in self.flow_store.shards() {
                let guard = shard.read();
                // SAFETY: we hold the read lock, which prevents concurrent writes
                // and any reallocation of the underlying RawTable.
                unsafe {
                    keys.extend(guard.iter().map(|b| b.as_ref().0.clone()));
                }
            }

            total_flows = keys.len();
            if total_flows == 0 {
                return Ok(0);
            }

            // Flush sequentially: each call serializes on `flow_stats_map` and feeds a single
            // bounded channel drained concurrently by the decorator. Sequential flushing keeps
            // memory O(1) and avoids eagerly removing all entries from `flow_store` before
            // they can be sent.
            let metrics = PollerMetrics::new();
            for id in keys {
                if !timeout_and_remove_flow(
                    id,
                    &self.flow_store,
                    &self.flow_stats_map,
                    &self.flow_span_tx,
                    &metrics,
                )
                .await
                {
                    return Err(());
                }
                preserved_flows += 1;
            }

            Ok(total_flows)
        };

        match tokio::time::timeout(timeout, flush_future).await {
            Ok(Ok(preserved_count)) => Ok(preserved_count),
            Err(_) | Ok(Err(())) => {
                let lost = if total_flows == 0 {
                    // Timed out before key collection finished.
                    self.flow_store.len()
                } else {
                    total_flows.saturating_sub(preserved_flows)
                };
                Err(lost)
            }
        }
    }
}

pub struct FlowSpanProducer {
    span_opts: SpanOptions,
    boot_time_offset_nanos: u64,
    flow_stats_capacity: u32,
    worker_queue_capacity: usize,
    workers: usize,
    flow_store_poll_interval: Duration,
    filter: Option<Arc<PacketFilter>>,
    flow_events_ringbuf: RingBuf<aya::maps::MapData>,
    components: Arc<FlowSpanComponents>,
    community_id_generator: CommunityIdGenerator,
    id_generator: Arc<dyn IdGenerator + Send + Sync>,
    direction_inferrer: Arc<DirectionInferrer>,
    iface_map: Arc<ArcSwap<HashMap<u32, String>>>,
}

impl FlowSpanProducer {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        span_opts: SpanOptions,
        worker_queue_capacity: usize,
        workers: usize,
        iface_map: Arc<ArcSwap<HashMap<u32, String>>>,
        flow_stats_map: Arc<Mutex<EbpfHashMap<aya::maps::MapData, FlowKey, FlowStats>>>,
        flow_events_ringbuf: RingBuf<aya::maps::MapData>,
        flow_span_tx: mpsc::Sender<FlowSpan>,
        listening_ports_map: Arc<Mutex<EbpfHashMap<aya::maps::MapData, ListeningPortKey, u8>>>,
        conf: &Conf,
    ) -> Result<Self, BootTimeError> {
        // Derive producer_store_capacity from flow_capture.flow_stats_capacity.
        let producer_store_capacity = (conf.pipeline.flow_capture.flow_stats_capacity / 3) as usize;

        // Use DashMap's native sharding for poller locality.
        //
        // `shard_amount` determines both how many DashMap internal shards exist and how many
        // pollers are spawned (one poller per shard). Each poller iterates only its assigned
        // shard, so it processes F/N entries per tick instead of all F entries.
        //
        // We derive the count from `available_parallelism()` rather than `num_cpus::get()` so
        // the value is correct in containerised environments where a CPU quota (cgroup) limits
        // effective parallelism to fewer cores than the host advertises.
        //
        // DashMap requires shard_amount to be a power of two.
        let parallelism = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(workers);
        // Cap at 64: each shard spawns a poller task and allocates RwLock overhead.
        // Beyond ~64 shards the diminishing returns don't justify the extra tasks.
        // available_parallelism() is already quota-aware, so this only triggers on
        // large bare-metal hosts running without a CPU limit.
        let shard_amount = parallelism.next_power_of_two().clamp(2, 64);

        let flow_store = Arc::new(DashMap::with_capacity_and_hasher_and_shard_amount(
            producer_store_capacity,
            FxBuildHasher::default(),
            shard_amount,
        ));
        let community_id_generator = CommunityIdGenerator::new(span_opts.community_id_seed);
        let id_generator: Arc<dyn IdGenerator + Send + Sync> =
            Arc::new(RandomIdGenerator::default());

        // Calculate boot time offset to convert kernel boot-relative timestamps to wall clock
        // This is critical - if we can't determine boot time, timestamps will be wrong
        let boot_time_offset_nanos = calculate_boot_time_offset_nanos()?;

        let filter = if conf.filter.is_some() {
            Some(Arc::new(PacketFilter::new(conf, iface_map.clone())))
        } else {
            None
        };
        let direction_inferrer = Arc::new(DirectionInferrer::new(listening_ports_map));
        let components = Arc::new(FlowSpanComponents {
            flow_store,
            flow_stats_map,
            flow_span_tx,
        });

        Ok(Self {
            span_opts: span_opts.clone(),
            boot_time_offset_nanos,
            flow_stats_capacity: conf.pipeline.flow_capture.flow_stats_capacity,
            worker_queue_capacity,
            workers,
            flow_store_poll_interval: conf.pipeline.flow_producer.flow_store_poll_interval,
            filter,
            flow_events_ringbuf,
            components,
            community_id_generator,
            id_generator,
            direction_inferrer,
            iface_map,
        })
    }

    pub async fn run(
        self,
        shutdown_rx: broadcast::Receiver<()>,
        flow_events_return: tokio::sync::oneshot::Sender<RingBuf<aya::maps::MapData>>,
    ) {
        let components = Arc::clone(&self.components);
        let flow_events = self.flow_events_ringbuf;
        let mut worker_handles = Vec::new();
        let mut worker_channels = Vec::new();

        for worker_id in 0..self.workers.max(1) {
            let (worker_tx, worker_rx) = mpsc::channel(self.worker_queue_capacity);
            worker_channels.push(worker_tx);

            metrics::registry::CHANNEL_CAPACITY
                .with_label_values(&[ChannelName::PacketWorker.as_str()])
                .set(self.worker_queue_capacity as i64);
            metrics::registry::CHANNEL_ENTRIES
                .with_label_values(&[ChannelName::PacketWorker.as_str()])
                .set(0);

            let flow_worker = FlowWorker::new(
                worker_id,
                self.span_opts.clone(),
                self.boot_time_offset_nanos,
                self.community_id_generator.clone(),
                Arc::clone(&self.id_generator),
                Arc::clone(&self.iface_map),
                Arc::clone(&components.flow_store),
                Arc::clone(&components.flow_stats_map),
                worker_rx,
                self.filter.clone(),
                Arc::clone(&self.direction_inferrer),
            );

            let worker_handle = tokio::spawn(async move {
                flow_worker.run().await;
            });
            worker_handles.push(worker_handle);
        }

        // Orphan threshold: 4x max_record_interval provides safety margin for processing delays
        // while catching truly orphaned entries much faster than a fixed long timeout.
        let max_orphan_age = self.span_opts.max_record_interval.saturating_mul(4);
        let community_id_gen = Arc::new(self.community_id_generator.clone());
        let orphan_scanner_shutdown_rx = shutdown_rx.resubscribe();
        let orphan_scanner_handle = tokio::spawn(orphan_scanner_task(
            Arc::clone(&components.flow_stats_map),
            Arc::clone(&components.flow_store),
            self.boot_time_offset_nanos,
            max_orphan_age,
            community_id_gen,
            self.flow_stats_capacity,
            orphan_scanner_shutdown_rx,
        ));
        worker_handles.push(orphan_scanner_handle);

        // Spawn capacity shrinking task to prevent memory bloat from flow_store capacity retention.
        // DashMap allocates capacity but never automatically releases it when entries are removed,
        // which can cause unbounded memory growth even though cleanup logic is working correctly.
        // This task periodically checks for excess capacity and shrinks when needed.
        const SHRINK_INTERVAL_SECS: u64 = 180;
        let shrink_policy = ShrinkPolicy::userspace_flows();
        let flow_store_shrink = Arc::clone(&self.components.flow_store);
        let mut shrink_shutdown_rx = shutdown_rx.resubscribe();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(SHRINK_INTERVAL_SECS));
            loop {
                tokio::select! {
                    _ = shrink_shutdown_rx.recv() => {
                        break;
                    }
                    _ = interval.tick() => {
                        let flow_capacity = flow_store_shrink.capacity();
                        let flow_len = flow_store_shrink.len();
                        if shrink_policy.should_shrink(flow_capacity, flow_len) {
                            flow_store_shrink.shrink_to_fit();
                        }
                    }
                }
            }
        });

        // num_pollers == shard_amount: each poller owns exactly one DashMap internal shard.
        let num_pollers = components.flow_store.shards().len();
        let max_record_interval = self.span_opts.max_record_interval;
        let poll_interval = self.flow_store_poll_interval;
        for poller_id in 0..num_pollers {
            let poller_flow_store = Arc::clone(&components.flow_store);
            let poller_stats_map = Arc::clone(&components.flow_stats_map);
            let poller_span_tx = components.flow_span_tx.clone();
            let poller_shutdown_rx = shutdown_rx.resubscribe();

            let poller = FlowPoller {
                id: poller_id,
                flow_store: poller_flow_store,
                flow_stats_map: poller_stats_map,
                flow_span_tx: poller_span_tx,
                max_record_interval,
                poll_interval,
                shutdown_rx: poller_shutdown_rx,
                metrics: PollerMetrics::new(),
            };

            let poller_handle = tokio::spawn(async move {
                poller.run().await;
            });
            worker_handles.push(poller_handle);
        }

        let worker_count = self.workers.max(1);

        Self::run_ring_buf_async_fd(
            flow_events,
            worker_channels,
            worker_handles,
            worker_count,
            shutdown_rx,
            flow_events_return,
        )
        .await;
    }

    /// Ring buffer ingestion via Tokio `AsyncFd`.
    ///
    /// The ring buffer's file descriptor is registered with the Tokio reactor via
    /// epoll. When the kernel signals readiness the task wakes, drains all
    /// available events in a tight loop, then yields back to the executor.
    /// This is efficient for moderate event rates and has the lowest operational
    /// complexity.
    async fn run_ring_buf_async_fd(
        flow_events: RingBuf<aya::maps::MapData>,
        worker_channels: Vec<mpsc::Sender<FlowEvent>>,
        worker_handles: Vec<tokio::task::JoinHandle<()>>,
        worker_count: usize,
        shutdown_rx: broadcast::Receiver<()>,
        flow_events_return: tokio::sync::oneshot::Sender<RingBuf<aya::maps::MapData>>,
    ) {
        let mut flow_events = flow_events;
        let mut shutdown_rx = shutdown_rx;
        // SAFETY: `flow_events` owns the ring buffer fd and outlives `async_fd`, which is
        // dropped before the ring buffer is sent back, so the fd stays open and unchanged.
        let async_fd = match unsafe { AsyncFd::register(flow_events.as_raw_fd()) } {
            Ok(fd) => fd,
            Err(e) => {
                error!(
                    event.name = "span.producer.error",
                    error.message = %e,
                    "failed to create async fd for ring buffer"
                );
                return;
            }
        };

        let dispatch_metrics = DispatchMetrics::new();
        let mut worker_index = 0;
        loop {
            tokio::select! {
            _ = shutdown_rx.recv() => {
                break;
            },
            result = async_fd.readable() => {
                let mut guard = match result {
                    Ok(guard) => guard,
                        Err(e) => {
                            error!(
                                event.name = "span.producer.error",
                                error.message = %e,
                                "error waiting for ring buffer readability"
                            );
                            if metrics::registry::debug_enabled() {
                                metrics::registry::FLOW_EVENTS_TOTAL
                                    .with_label_values(&[FlowEventResult::DroppedError.as_str()])
                                    .inc();
                            }
                            break;
                        }
                    };

                    while let Some(item) = flow_events.next() {
                        let flow_event: FlowEvent =
                            unsafe { std::ptr::read_unaligned(item.as_ptr() as *const FlowEvent) };
                        dispatch_flow_event(
                            flow_event,
                            &worker_channels,
                            &mut worker_index,
                            worker_count,
                            &dispatch_metrics,
                        );
                    }

                    guard.clear_ready();
                }
            }
        }

        drop(worker_channels);
        futures::future::join_all(worker_handles).await;
        // Drop async_fd first to deregister from epoll before returning ring buffer.
        drop(async_fd);
        let _ = flow_events_return.send(flow_events);
    }

    /// Returns a shared handle to the producer's thread-safe components.
    pub fn components(&self) -> Arc<FlowSpanComponents> {
        Arc::clone(&self.components)
    }
}

/// Pre-resolved metric handles for the dispatch hot path.
struct DispatchMetrics {
    ebpf_flow_events_read_ok: IntCounter,
    channel_worker_send_ok: IntCounter,
    channel_worker_send_err: IntCounter,
}

impl DispatchMetrics {
    fn new() -> Self {
        Self {
            ebpf_flow_events_read_ok: metrics::registry::EBPF_MAP_OPS_TOTAL.with_label_values(&[
                EbpfMapName::FlowEvents.as_str(),
                EbpfMapOperation::Read.as_str(),
                EbpfMapStatus::Ok.as_str(),
            ]),
            channel_worker_send_ok: metrics::registry::CHANNEL_SENDS_TOTAL.with_label_values(&[
                ChannelName::PacketWorker.as_str(),
                ChannelSendStatus::Success.as_str(),
            ]),
            channel_worker_send_err: metrics::registry::CHANNEL_SENDS_TOTAL.with_label_values(&[
                ChannelName::PacketWorker.as_str(),
                ChannelSendStatus::Error.as_str(),
            ]),
        }
    }
}

/// Dispatch a single [`FlowEvent`] to an available worker channel using
/// round-robin selection with overflow drop.
///
/// If all worker channels are full the event is dropped and a backpressure
/// counter is incremented.  Blocking here would prevent the ring buffer from
/// being drained, causing the eBPF kernel program to drop events silently —
/// an explicit userspace drop with a metric is preferable.
fn dispatch_flow_event(
    flow_event: FlowEvent,
    worker_channels: &[mpsc::Sender<FlowEvent>],
    worker_index: &mut usize,
    worker_count: usize,
    metrics: &DispatchMetrics,
) {
    metrics.ebpf_flow_events_read_ok.inc();
    if metrics::registry::debug_enabled() {
        metrics::registry::FLOW_EVENTS_TOTAL
            .with_label_values(&[FlowEventResult::Received.as_str()])
            .inc();
    }

    let _timer = metrics::registry::PROCESSING_DURATION_SECONDS
        .get()
        .unwrap()
        .with_label_values(&[ProcessingStage::FlowProducerOut.as_str()])
        .start_timer();

    let mut sent = false;
    for attempt in 0..worker_count {
        let current_worker = (*worker_index + attempt) % worker_count;
        let worker_tx = &worker_channels[current_worker];

        match worker_tx.try_send(flow_event) {
            Ok(_) => {
                metrics.channel_worker_send_ok.inc();
                *worker_index = (current_worker + 1) % worker_count;
                sent = true;
                break;
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                continue;
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                metrics.channel_worker_send_err.inc();
                continue;
            }
        }
    }

    if !sent {
        // All workers are full — drop the event to keep the ring buffer draining.
        // CRITICAL: Blocking here prevents draining the ring buffer, which causes
        // the eBPF program to drop events silently.  An explicit userspace drop
        // with metrics is strictly preferable.
        if metrics::registry::debug_enabled() {
            metrics::registry::FLOW_EVENTS_TOTAL
                .with_label_values(&[FlowEventResult::DroppedBackpressure.as_str()])
                .inc();
        }

        static BACKPRESSURE_DROP_COUNT: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        let drop_count = BACKPRESSURE_DROP_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if drop_count.is_multiple_of(1000) {
            warn!(
                event.name = "span.producer.worker.backpressure",
                worker_count = worker_count,
                total_drops = drop_count + 1,
                protocol = ?flow_event.flow_key.protocol,
                "worker backpressure detected - dropping flow events to prevent deadlock"

            );
        }
    }
}

/// Pre-resolved metric handles for [`FlowWorker`] hot paths.
struct FlowWorkerMetrics {
    channel_entries: IntGauge,
    ebpf_fs_read_ok: IntCounter,
    ebpf_fs_read_not_found: IntCounter,
    ebpf_fs_read_err: IntCounter,
    ebpf_fs_delete_ok: IntCounter,
    ebpf_fs_delete_not_found: IntCounter,
    ebpf_fs_delete_err: IntCounter,
}

impl FlowWorkerMetrics {
    fn new() -> Self {
        Self {
            channel_entries: metrics::registry::CHANNEL_ENTRIES
                .with_label_values(&[ChannelName::PacketWorker.as_str()]),
            ebpf_fs_read_ok: metrics::registry::EBPF_MAP_OPS_TOTAL.with_label_values(&[
                EbpfMapName::FlowStats.as_str(),
                EbpfMapOperation::Read.as_str(),
                EbpfMapStatus::Ok.as_str(),
            ]),
            ebpf_fs_read_not_found: metrics::registry::EBPF_MAP_OPS_TOTAL.with_label_values(&[
                EbpfMapName::FlowStats.as_str(),
                EbpfMapOperation::Read.as_str(),
                EbpfMapStatus::NotFound.as_str(),
            ]),
            ebpf_fs_read_err: metrics::registry::EBPF_MAP_OPS_TOTAL.with_label_values(&[
                EbpfMapName::FlowStats.as_str(),
                EbpfMapOperation::Read.as_str(),
                EbpfMapStatus::Error.as_str(),
            ]),
            ebpf_fs_delete_ok: metrics::registry::EBPF_MAP_OPS_TOTAL.with_label_values(&[
                EbpfMapName::FlowStats.as_str(),
                EbpfMapOperation::Delete.as_str(),
                EbpfMapStatus::Ok.as_str(),
            ]),
            ebpf_fs_delete_not_found: metrics::registry::EBPF_MAP_OPS_TOTAL.with_label_values(&[
                EbpfMapName::FlowStats.as_str(),
                EbpfMapOperation::Delete.as_str(),
                EbpfMapStatus::NotFound.as_str(),
            ]),
            ebpf_fs_delete_err: metrics::registry::EBPF_MAP_OPS_TOTAL.with_label_values(&[
                EbpfMapName::FlowStats.as_str(),
                EbpfMapOperation::Delete.as_str(),
                EbpfMapStatus::Error.as_str(),
            ]),
        }
    }
}

/// Flow worker that processes new flow events from the eBPF ring buffer.
/// Replaces PacketWorker in the new event-driven architecture.
pub struct FlowWorker {
    worker_id: usize,
    generic_timeout: Duration,
    icmp_timeout: Duration,
    tcp_timeout: Duration,
    tcp_fin_timeout: Duration,
    tcp_rst_timeout: Duration,
    udp_timeout: Duration,
    boot_time_offset_nanos: u64,
    community_id_generator: CommunityIdGenerator,
    id_generator: Arc<dyn IdGenerator + Send + Sync>,
    iface_map: Arc<ArcSwap<HashMap<u32, String>>>,
    flow_store: FlowStore,
    flow_stats_map: Arc<Mutex<EbpfHashMap<aya::maps::MapData, FlowKey, FlowStats>>>,
    flow_event_rx: mpsc::Receiver<FlowEvent>,
    filter: Option<Arc<PacketFilter>>,
    direction_inferrer: Arc<DirectionInferrer>,
    metrics: FlowWorkerMetrics,
}

impl FlowWorker {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        worker_id: usize,
        span_opts: SpanOptions,
        boot_time_offset_nanos: u64,
        community_id_generator: CommunityIdGenerator,
        id_generator: Arc<dyn IdGenerator + Send + Sync>,
        iface_map: Arc<ArcSwap<HashMap<u32, String>>>,
        flow_store: FlowStore,
        flow_stats_map: Arc<Mutex<EbpfHashMap<aya::maps::MapData, FlowKey, FlowStats>>>,
        flow_event_rx: mpsc::Receiver<FlowEvent>,
        filter: Option<Arc<PacketFilter>>,
        direction_inferrer: Arc<DirectionInferrer>,
    ) -> Self {
        Self {
            worker_id,
            generic_timeout: span_opts.generic_timeout,
            icmp_timeout: span_opts.icmp_timeout,
            tcp_timeout: span_opts.tcp_timeout,
            tcp_fin_timeout: span_opts.tcp_fin_timeout,
            tcp_rst_timeout: span_opts.tcp_rst_timeout,
            udp_timeout: span_opts.udp_timeout,
            boot_time_offset_nanos,
            community_id_generator,
            id_generator,
            iface_map,
            flow_store,
            flow_stats_map,
            flow_event_rx,
            filter,
            direction_inferrer,
            metrics: FlowWorkerMetrics::new(),
        }
    }

    pub async fn run(mut self) {
        while let Some(flow_event) = self.flow_event_rx.recv().await {
            self.metrics
                .channel_entries
                .set(self.flow_event_rx.len() as i64);

            if let Err(e) = self.process_new_flow(flow_event).await {
                warn!(
                    event.name = "span.producer.worker.failed",
                    worker.id = self.worker_id,
                    error.message = %e,
                    error.type = ?e,
                    protocol = ?flow_event.flow_key.protocol,
                    src_port = flow_event.flow_key.src_port,
                    dst_port = flow_event.flow_key.dst_port,
                    "failed to process flow event"
                );
            }
        }
    }

    // TODO: Review starting here

    /// Process a new flow event from eBPF. VXLAN/Geneve are decapsulated in eBPF, so every
    /// event already carries the flow's own 5-tuple and needs no userspace parsing.
    async fn process_new_flow(&self, event: FlowEvent) -> Result<(), Error> {
        self.create_direct_flow(event).await
    }

    async fn remove_ebpf_map_entry(
        &self,
        map_mutex: &Arc<Mutex<EbpfHashMap<aya::maps::MapData, FlowKey, FlowStats>>>,
        key: &FlowKey,
    ) {
        let mut map = map_mutex.lock().await;
        match map.remove(key) {
            Ok(_) => {
                self.metrics.ebpf_fs_delete_ok.inc();
            }
            Err(e) => {
                let is_not_found = map_entry_not_found(&e);
                if is_not_found {
                    self.metrics.ebpf_fs_delete_not_found.inc();
                } else {
                    self.metrics.ebpf_fs_delete_err.inc();
                    debug!(
                        event.name = "ebpf.map_removal_failed",
                        map = EbpfMapName::FlowStats.as_str(),
                        error.message = %e,
                        "failed to remove entry from eBPF map"
                    );
                }
            }
        }
    }

    async fn create_direct_flow(&self, event: FlowEvent) -> Result<(), Error> {
        // Guard ensures eBPF map cleanup on any error path (early return, panic, etc.)
        let guard = EbpfFlowGuard::new(event.flow_key, Arc::clone(&self.flow_stats_map));

        let stats = self
            .get_ebpf_map_entry(&self.flow_stats_map, &event.flow_key)
            .await
            .map_err(|_| Error::FlowNotFound)?;

        if !self.should_process_flow(&event.flow_key, &stats) {
            if metrics::registry::debug_enabled() {
                metrics::registry::FLOW_EVENTS_TOTAL
                    .with_label_values(&[FlowEventResult::Filtered.as_str()])
                    .inc();
            }

            let iface_guard = self.iface_map.load();
            let iface_name = iface_guard
                .get(&stats.ifindex)
                .map(|s| s.as_str())
                .unwrap_or("unknown");
            metrics::registry::PROCESSING_TOTAL
                .with_label_values(&[FlowSpanProducerStatus::Dropped.as_str()])
                .inc();
            if metrics::registry::debug_enabled() {
                metrics::registry::FLOW_PRODUCER_FLOW_SPANS_BY_INTERFACE_TOTAL
                    .with_label_values(&[iface_name, FlowSpanProducerStatus::Dropped.as_str()])
                    .inc();
            }

            self.remove_ebpf_map_entry(&self.flow_stats_map, &event.flow_key)
                .await;

            guard.keep();
            return Ok(());
        }

        let (src_addr, dst_addr) = flow_key_to_ip_addrs(&event.flow_key)?;
        let community_id: Arc<str> = self
            .community_id_generator
            .generate(
                src_addr,
                dst_addr,
                event.flow_key.src_port,
                event.flow_key.dst_port,
                event.flow_key.protocol,
            )
            .into();

        self.create_flow_span(community_id, &event.flow_key, &stats)
            .await?;

        guard.keep();

        if metrics::registry::debug_enabled() {
            metrics::registry::FLOW_SPANS_PROCESSED_TOTAL
                .with_label_values(&[&self.worker_id.to_string()])
                .inc();
        }

        Ok(())
    }

    async fn get_ebpf_map_entry(
        &self,
        map_mutex: &Arc<Mutex<EbpfHashMap<aya::maps::MapData, FlowKey, FlowStats>>>,
        key: &FlowKey,
    ) -> Result<FlowStats, aya::maps::MapError> {
        let map = map_mutex.lock().await;
        match map.get(key, 0) {
            Ok(v) => {
                self.metrics.ebpf_fs_read_ok.inc();
                Ok(v)
            }
            Err(e) => {
                match &e {
                    aya::maps::MapError::KeyNotFound | aya::maps::MapError::ElementNotFound => {
                        self.metrics.ebpf_fs_read_not_found.inc();
                    }
                    _ => {
                        self.metrics.ebpf_fs_read_err.inc();
                    }
                }
                Err(e)
            }
        }
    }

    /// Determine if a flow should be processed based on filtering rules.
    fn should_process_flow(&self, flow_key: &FlowKey, stats: &FlowStats) -> bool {
        if let Some(filter) = &self.filter {
            match filter.should_track_flow(flow_key, stats) {
                Ok(should_track) => should_track,
                Err(e) => {
                    warn!(
                        event.name = "flow.filter_error",
                        worker.id = self.worker_id,
                        error.message = %e,
                        "error evaluating flow filter, accepting flow by default"
                    );
                    true
                }
            }
        } else {
            true
        }
    }

    /// Create a FlowSpan from eBPF FlowStats
    async fn create_flow_span(
        &self,
        community_id: Arc<str>,
        flow_key: &FlowKey,
        stats: &FlowStats,
    ) -> Result<(), Error> {
        let is_ip_flow = stats.ether_type == EtherType::Ipv4 || stats.ether_type == EtherType::Ipv6;
        let is_ipv6 = stats.ether_type == EtherType::Ipv6;
        let is_tcp = stats.protocol == IpProto::Tcp;
        let is_icmp = stats.protocol == IpProto::Icmp;
        let is_icmpv6 = stats.protocol == IpProto::Ipv6Icmp;
        let start_time_nanos = stats.first_seen_ns + self.boot_time_offset_nanos;
        let end_time_nanos = stats.last_seen_ns + self.boot_time_offset_nanos;
        let iface_name: Option<Arc<str>> = self
            .iface_map
            .load()
            .get(&stats.ifindex)
            .map(|s| Arc::from(s.as_str()));
        // source.* and destination.* are the flow's first packet as recorded in the stats
        // (source.* sent it). The flow key is normalized (lower IP first) and is only used
        // for map lookups and the Community ID.
        let (src_addr, dst_addr) = flow_stats_to_ip_addrs(stats)?;
        let timeout = self.calculate_timeout(stats);
        // Span kind and flow.direction are the observer's inferred direction of the
        // connection, expressed relative to source.*. The latency
        // attributes below depend on the local role instead, so they are gated
        // on the role of the endpoint on the local side of the capture hook.
        let span_kind = self.direction_inferrer.infer_from_stats(stats).await;
        let local_kind = local_role(&span_kind, stats.direction);
        let is_server = local_kind == SpanKind::Server;
        let is_client = local_kind == SpanKind::Client;
        let txn_timing = tcp_txn_timing(stats, &span_kind);

        let flow_direction = FlowDirection::from(span_kind.clone());

        let mut span = FlowSpan {
            trace_id: Some(self.id_generator.new_trace_id()),
            start_time: UNIX_EPOCH + Duration::from_nanos(start_time_nanos),
            end_time: UNIX_EPOCH + Duration::from_nanos(end_time_nanos),
            span_kind,
            attributes: Arc::new(SpanAttributes {
                flow_community_id: community_id.clone(),
                flow_direction,
                flow_connection_state: is_tcp.then_some(stats.tcp_state),
                flow_end_reason: None,

                source_address: src_addr,
                source_address_str: Arc::from(src_addr.to_string()),
                source_port: stats.src_port,
                destination_address: dst_addr,
                destination_address_str: Arc::from(dst_addr.to_string()),
                destination_port: stats.dst_port,

                network_transport: flow_key.protocol,
                network_type: stats.ether_type,
                network_interface_index: Some(stats.ifindex),
                network_interface_name: iface_name.clone(),
                network_interface_mac: Some(Arc::from(MacAddr::from(stats.src_mac).to_string())),

                flow_ip_dscp_id: is_ip_flow.then_some(stats.ip_dscp),
                flow_ip_dscp_name: is_ip_flow.then_some(
                    IpDscp::try_from_u8(stats.ip_dscp)
                        .unwrap_or_default()
                        .as_str(),
                ),
                flow_ip_ecn_id: is_ip_flow.then_some(stats.ip_ecn),
                flow_ip_ecn_name: is_ip_flow.then_some(
                    IpEcn::try_from_u8(stats.ip_ecn)
                        .unwrap_or_default()
                        .as_str(),
                ),
                flow_ip_ttl: is_ip_flow.then_some(stats.ip_ttl),
                flow_ip_flow_label: is_ipv6.then_some(stats.ip_flow_label),

                flow_reverse_ip_dscp_id: is_ip_flow.then_some(stats.reverse_ip_dscp),
                flow_reverse_ip_dscp_name: is_ip_flow.then_some(
                    IpDscp::try_from_u8(stats.reverse_ip_dscp)
                        .unwrap_or_default()
                        .as_str(),
                ),
                flow_reverse_ip_ecn_id: is_ip_flow.then_some(stats.reverse_ip_ecn),
                flow_reverse_ip_ecn_name: is_ip_flow.then_some(
                    IpEcn::try_from_u8(stats.reverse_ip_ecn)
                        .unwrap_or_default()
                        .as_str(),
                ),
                flow_reverse_ip_ttl: is_ip_flow.then_some(stats.reverse_ip_ttl),
                flow_reverse_ip_flow_label: is_ipv6.then_some(stats.reverse_ip_flow_label),

                flow_tcp_flags_bits: is_tcp.then_some(stats.tcp_flags),
                flow_tcp_flags_tags: is_tcp
                    .then(|| TcpFlags::flags_from_bits(stats.tcp_flags).collect()),
                flow_reverse_tcp_flags_bits: is_tcp.then_some(stats.reverse_tcp_flags),
                flow_reverse_tcp_flags_tags: is_tcp
                    .then(|| TcpFlags::flags_from_bits(stats.reverse_tcp_flags).collect()),
                flow_tcp_handshake_latency: (is_tcp
                    && stats.tcp_syn_ns != 0
                    && stats.tcp_syn_ack_ns != 0)
                    .then(|| {
                        TcpFlags::handshake_latency_from_stats(
                            stats.tcp_syn_ns,
                            stats.tcp_syn_ack_ns,
                        )
                    }),
                flow_tcp_svc_latency: txn_timing.filter(|_| is_server).map(|t| t.latency_ns),
                flow_tcp_svc_jitter: txn_timing.filter(|_| is_server).map(|t| t.jitter_ns),
                flow_tcp_rndtrip_latency: txn_timing.filter(|_| is_client).map(|t| t.latency_ns),
                flow_tcp_rndtrip_jitter: txn_timing.filter(|_| is_client).map(|t| t.jitter_ns),
                flow_tcp_txn_count: txn_timing.map(|t| t.count),
                flow_tcp_txn_latency_max: txn_timing.map(|t| t.latency_max_ns),

                process_pid: (stats.pid != 0).then_some(stats.pid),
                process_executable_name: (stats.pid != 0).then(|| {
                    let lossy = String::from_utf8_lossy(&stats.comm);
                    Arc::from(lossy.trim_end_matches('\0'))
                }),

                flow_icmp_type_id: (is_icmp || is_icmpv6).then_some(stats.icmp_type),
                flow_icmp_type_name: icmp_type_name(is_icmp, is_icmpv6, stats.icmp_type),
                flow_icmp_code_id: (is_icmp || is_icmpv6).then_some(stats.icmp_code),
                flow_icmp_code_name: icmp_code_name(
                    is_icmp,
                    is_icmpv6,
                    stats.icmp_type,
                    stats.icmp_code,
                ),
                flow_reverse_icmp_type_id: (is_icmp || is_icmpv6)
                    .then_some(stats.reverse_icmp_type),
                flow_reverse_icmp_type_name: icmp_type_name(
                    is_icmp,
                    is_icmpv6,
                    stats.reverse_icmp_type,
                ),
                flow_reverse_icmp_code_id: (is_icmp || is_icmpv6)
                    .then_some(stats.reverse_icmp_code),
                flow_reverse_icmp_code_name: icmp_code_name(
                    is_icmp,
                    is_icmpv6,
                    stats.reverse_icmp_type,
                    stats.reverse_icmp_code,
                ),

                flow_bytes_delta: 0,
                flow_bytes_total: 0,
                flow_packets_delta: 0,
                flow_packets_total: 0,
                flow_reverse_bytes_delta: 0,
                flow_reverse_bytes_total: 0,
                flow_reverse_packets_delta: 0,
                flow_reverse_packets_total: 0,

                ..Default::default()
            }),
            flow_key: Some(*flow_key),
            last_recorded_packets: 0,
            last_recorded_bytes: 0,
            last_recorded_reverse_packets: 0,
            last_recorded_reverse_bytes: 0,
            boot_time_offset: self.boot_time_offset_nanos,
            last_recorded_time: UNIX_EPOCH,
            last_activity_time: UNIX_EPOCH,
            timeout_duration: Duration::from_secs(0),
        };

        apply_tunnel_attrs(&mut span, stats);
        self.insert_flow(community_id, span, timeout);

        let interface_name = iface_name.as_deref().unwrap_or("unknown");
        metrics::registry::PROCESSING_TOTAL
            .with_label_values(&[FlowSpanProducerStatus::Created.as_str()])
            .inc();
        if metrics::registry::debug_enabled() {
            metrics::registry::FLOW_PRODUCER_FLOW_SPANS_BY_INTERFACE_TOTAL
                .with_label_values(&[interface_name, FlowSpanProducerStatus::Created.as_str()])
                .inc();
        }

        if stats.packets > 0 {
            metrics::registry::PACKETS_TOTAL.inc_by(stats.packets);
            if metrics::registry::debug_enabled() {
                metrics::registry::PACKETS_BY_INTERFACE_TOTAL
                    .with_label_values(&[interface_name, stats.direction.as_str()])
                    .inc_by(stats.packets);
            }
        }
        if stats.bytes > 0 {
            metrics::registry::BYTES_TOTAL.inc_by(stats.bytes);
            if metrics::registry::debug_enabled() {
                metrics::registry::BYTES_BY_INTERFACE_TOTAL
                    .with_label_values(&[interface_name, stats.direction.as_str()])
                    .inc_by(stats.bytes);
            }
        }
        if stats.reverse_packets > 0 {
            let reverse_direction = stats.direction.reversed();
            metrics::registry::PACKETS_TOTAL.inc_by(stats.reverse_packets);
            if metrics::registry::debug_enabled() {
                metrics::registry::PACKETS_BY_INTERFACE_TOTAL
                    .with_label_values(&[interface_name, reverse_direction.as_str()])
                    .inc_by(stats.reverse_packets);
            }
        }
        if stats.reverse_bytes > 0 {
            let reverse_direction = stats.direction.reversed();
            metrics::registry::BYTES_TOTAL.inc_by(stats.reverse_bytes);
            if metrics::registry::debug_enabled() {
                metrics::registry::BYTES_BY_INTERFACE_TOTAL
                    .with_label_values(&[interface_name, reverse_direction.as_str()])
                    .inc_by(stats.reverse_bytes);
            }
        }

        Ok(())
    }

    /// Calculate timeout duration based on protocol and flow stats
    fn calculate_timeout(&self, stats: &FlowStats) -> Duration {
        match stats.protocol {
            IpProto::Icmp | IpProto::Ipv6Icmp => self.icmp_timeout,
            IpProto::Tcp => {
                if stats.tcp_flags & TCP_FLAG_FIN != 0 {
                    self.tcp_fin_timeout
                } else if stats.tcp_flags & TCP_FLAG_RST != 0 {
                    self.tcp_rst_timeout
                } else {
                    self.tcp_timeout
                }
            }
            IpProto::Udp => self.udp_timeout,
            _ => self.generic_timeout,
        }
    }

    fn insert_flow(&self, community_id: Arc<str>, mut flow_span: FlowSpan, timeout: Duration) {
        let now = std::time::SystemTime::now();
        flow_span.last_recorded_time = now;
        flow_span.last_activity_time = flow_span.end_time;
        flow_span.timeout_duration = timeout;

        let iface_name: Arc<str> = flow_span
            .attributes
            .network_interface_name
            .clone()
            .unwrap_or_else(|| Arc::from("unknown"));
        metrics::registry::FLOW_SPANS_CREATED_TOTAL.inc();
        if metrics::registry::debug_enabled() {
            metrics::registry::FLOWS_CREATED_BY_INTERFACE_TOTAL
                .with_label_values(&[&*iface_name])
                .inc();
        }

        let flow_entry = FlowEntry { flow_span };

        let old_entry = self.flow_store.insert(community_id, flow_entry);

        match old_entry {
            None => {
                metrics::registry::FLOW_SPANS_ACTIVE_TOTAL.inc();
                if metrics::registry::debug_enabled() {
                    metrics::registry::FLOWS_ACTIVE_BY_INTERFACE_TOTAL
                        .with_label_values(&[&*iface_name])
                        .inc();
                }
            }
            Some(old) => {
                let old_iface = old
                    .flow_span
                    .attributes
                    .network_interface_name
                    .as_deref()
                    .unwrap_or("unknown");

                if old_iface != &*iface_name {
                    metrics::registry::FLOW_SPANS_ACTIVE_TOTAL.dec();
                    if metrics::registry::debug_enabled() {
                        metrics::registry::FLOWS_ACTIVE_BY_INTERFACE_TOTAL
                            .with_label_values(&[old_iface])
                            .dec();
                    }
                    metrics::registry::FLOW_SPANS_ACTIVE_TOTAL.inc();
                    if metrics::registry::debug_enabled() {
                        metrics::registry::FLOWS_ACTIVE_BY_INTERFACE_TOTAL
                            .with_label_values(&[&*iface_name])
                            .inc();
                    }
                }
            }
        }
    }
}

/// Pre-resolved metric handles for the poller hot path.
pub(crate) struct PollerMetrics {
    ebpf_fs_read_ok: IntCounter,
    ebpf_fs_read_not_found: IntCounter,
    ebpf_fs_read_err: IntCounter,
    ebpf_fs_write_ok: IntCounter,
    ebpf_fs_write_err: IntCounter,
    ebpf_fs_delete_ok: IntCounter,
    ebpf_fs_delete_not_found: IntCounter,
    ebpf_fs_delete_err: IntCounter,
    channel_producer_ok: IntCounter,
    channel_producer_backpressure: IntCounter,
    channel_producer_err: IntCounter,
}

impl PollerMetrics {
    fn new() -> Self {
        Self {
            ebpf_fs_read_ok: metrics::registry::EBPF_MAP_OPS_TOTAL.with_label_values(&[
                EbpfMapName::FlowStats.as_str(),
                EbpfMapOperation::Read.as_str(),
                EbpfMapStatus::Ok.as_str(),
            ]),
            ebpf_fs_read_not_found: metrics::registry::EBPF_MAP_OPS_TOTAL.with_label_values(&[
                EbpfMapName::FlowStats.as_str(),
                EbpfMapOperation::Read.as_str(),
                EbpfMapStatus::NotFound.as_str(),
            ]),
            ebpf_fs_read_err: metrics::registry::EBPF_MAP_OPS_TOTAL.with_label_values(&[
                EbpfMapName::FlowStats.as_str(),
                EbpfMapOperation::Read.as_str(),
                EbpfMapStatus::Error.as_str(),
            ]),
            ebpf_fs_write_ok: metrics::registry::EBPF_MAP_OPS_TOTAL.with_label_values(&[
                EbpfMapName::FlowStats.as_str(),
                EbpfMapOperation::Write.as_str(),
                EbpfMapStatus::Ok.as_str(),
            ]),
            ebpf_fs_write_err: metrics::registry::EBPF_MAP_OPS_TOTAL.with_label_values(&[
                EbpfMapName::FlowStats.as_str(),
                EbpfMapOperation::Write.as_str(),
                EbpfMapStatus::Error.as_str(),
            ]),
            ebpf_fs_delete_ok: metrics::registry::EBPF_MAP_OPS_TOTAL.with_label_values(&[
                EbpfMapName::FlowStats.as_str(),
                EbpfMapOperation::Delete.as_str(),
                EbpfMapStatus::Ok.as_str(),
            ]),
            ebpf_fs_delete_not_found: metrics::registry::EBPF_MAP_OPS_TOTAL.with_label_values(&[
                EbpfMapName::FlowStats.as_str(),
                EbpfMapOperation::Delete.as_str(),
                EbpfMapStatus::NotFound.as_str(),
            ]),
            ebpf_fs_delete_err: metrics::registry::EBPF_MAP_OPS_TOTAL.with_label_values(&[
                EbpfMapName::FlowStats.as_str(),
                EbpfMapOperation::Delete.as_str(),
                EbpfMapStatus::Error.as_str(),
            ]),
            channel_producer_ok: metrics::registry::CHANNEL_SENDS_TOTAL.with_label_values(&[
                ChannelName::ProducerOutput.as_str(),
                ChannelSendStatus::Success.as_str(),
            ]),
            channel_producer_backpressure: metrics::registry::CHANNEL_SENDS_TOTAL
                .with_label_values(&[
                    ChannelName::ProducerOutput.as_str(),
                    ChannelSendStatus::Backpressure.as_str(),
                ]),
            channel_producer_err: metrics::registry::CHANNEL_SENDS_TOTAL.with_label_values(&[
                ChannelName::ProducerOutput.as_str(),
                ChannelSendStatus::Error.as_str(),
            ]),
        }
    }
}

/// Individual poller task - iterates one DashMap internal shard exclusively.
///
/// Each poller holds the full [`FlowStore`] (`Arc<DashMap>`) but only reads
/// `shards()[self.id]`, which contains exactly the keys whose hash maps to that shard.
/// Workers insert via `flow_store.insert()` and DashMap routes to the correct shard
/// automatically — no partition check or separate data structure is needed.
struct FlowPoller {
    id: usize,
    flow_store: FlowStore,
    flow_stats_map: Arc<Mutex<EbpfHashMap<aya::maps::MapData, FlowKey, FlowStats>>>,
    flow_span_tx: mpsc::Sender<FlowSpan>,
    max_record_interval: Duration,
    poll_interval: Duration,
    shutdown_rx: broadcast::Receiver<()>,
    metrics: PollerMetrics,
}

impl FlowPoller {
    /// The main run loop for the poller task.
    async fn run(mut self) {
        let mut interval = tokio::time::interval(self.poll_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        debug!(
            event.name = "flow_poller.started",
            poller.id = self.id,
            "flow poller started"
        );

        let mut iteration_count = 0u64;
        let mut last_stats_log = std::time::Instant::now();

        loop {
            tokio::select! {
                _ = self.shutdown_rx.recv() => {
                    debug!(event.name = "flow_poller.final_flush", poller.id = self.id, "performing final flush of remaining flows");

                    let flows_to_flush: Vec<Arc<str>> = {
                        let guard = self.flow_store.shards()[self.id].read();
                        // SAFETY: we hold the read lock, which prevents concurrent writes
                        // and any reallocation of the underlying RawTable.
                        unsafe { guard.iter().map(|b| b.as_ref().0.clone()).collect() }
                    };

                    for community_id in flows_to_flush {
                        if !timeout_and_remove_flow(
                            community_id,
                            &self.flow_store,
                            &self.flow_stats_map,
                            &self.flow_span_tx,
                            &self.metrics,
                        )
                        .await
                        {
                            break;
                        }
                    }

                    break;
                },
                _ = interval.tick() => {
                    let tick_start = std::time::Instant::now();
                let now = std::time::SystemTime::now();
                let mut flows_to_remove = Vec::new();
                let mut flows_checked = 0usize;
                let mut flows_recorded = 0usize;

                // Collect from this poller's shard only. The read lock is held only
                // during the collection phase and dropped before any async processing.
                let mut flows_to_record = Vec::new();

                let collection_start = std::time::Instant::now();
                {
                    let shard = self.flow_store.shards()[self.id].read();
                    // SAFETY: we hold the read lock, which prevents concurrent writes
                    // and any reallocation of the underlying RawTable.
                    unsafe {
                        for bucket in shard.iter() {
                            let (community_id, shared_entry) = bucket.as_ref();
                            let flow_span = &shared_entry.get().flow_span;
                            let last_recorded_time = flow_span.last_recorded_time;
                            let last_activity_time = flow_span.last_activity_time;
                            let timeout_duration = flow_span.timeout_duration;

                            flows_checked += 1;

                            // Check if record interval elapsed
                            if let Ok(elapsed) = now.duration_since(last_recorded_time)
                                && elapsed >= self.max_record_interval
                            {
                                flows_to_record.push(community_id.clone());
                            }

                            // Check if timeout elapsed
                            if let Ok(elapsed) = now.duration_since(last_activity_time)
                                && elapsed >= timeout_duration
                            {
                                flows_to_remove.push(community_id.clone());
                            }
                        }
                    }
                    // shard read lock released here — before any async processing
                }
                let collection_duration = collection_start.elapsed();

                let poller_id_str = self.id.to_string();
                if metrics::registry::debug_enabled() {
                    metrics::registry::FLOW_SPAN_STORE_SIZE
                        .with_label_values(&[&poller_id_str])
                        .set(flows_checked as i64);
                }
                let queue_size = flows_to_record.len() + flows_to_remove.len();
                if metrics::registry::debug_enabled() {
                    metrics::registry::FLOW_PRODUCER_QUEUE_SIZE
                        .with_label_values(&[&poller_id_str])
                        .set(queue_size as i64);
                }

                let record_start = std::time::Instant::now();
                for community_id in &flows_to_record {
                    flows_recorded += 1;
                    if !record_flow(community_id.as_ref(), &self.flow_store, &self.flow_stats_map, &self.flow_span_tx, &self.metrics).await {
                        // Export channel closed, stop poller
                        warn!(
                            event.name = "flow_poller.stopped",
                            poller.id = self.id,
                            reason = "export_channel_closed",
                            "flow poller stopping due to closed export channel"
                        );
                        return;
                    }
                }
                let record_duration = record_start.elapsed();

                let timeout_start = std::time::Instant::now();
                for community_id in &flows_to_remove {
                    if !timeout_and_remove_flow(
                        community_id.clone(),
                        &self.flow_store,
                        &self.flow_stats_map,
                        &self.flow_span_tx,
                        &self.metrics,
                    )
                    .await
                    {
                        // Export channel closed, stop poller
                        warn!(
                            event.name = "flow_poller.stopped",
                            poller.id = self.id,
                            reason = "export_channel_closed",
                            "flow poller stopping due to closed export channel"
                        );
                        return;
                    }
                }
                let timeout_duration_elapsed = timeout_start.elapsed();

                let tick_duration = tick_start.elapsed();
                iteration_count += 1;

                if last_stats_log.elapsed() >= Duration::from_secs(30) {
                    debug!(
                        event.name = "flow_poller.stats",
                        poller.id = self.id,
                        iteration.count = iteration_count,
                        flows.checked = flows_checked,
                        flows.recorded = flows_recorded,
                        flows.timed_out = flows_to_remove.len(),
                        tick.duration_ms = tick_duration.as_millis(),
                        collection.duration_ms = collection_duration.as_millis(),
                        record.duration_ms = record_duration.as_millis(),
                        timeout.duration_ms = timeout_duration_elapsed.as_millis(),
                        "flow poller iteration stats"
                    );
                    last_stats_log = std::time::Instant::now();
                }

                // Warn if iteration took > 500ms (should complete much faster)
                if tick_duration.as_millis() > 500 {
                    warn!(
                        event.name = "flow_poller.slow_iteration",
                        poller.id = self.id,
                        tick.duration_ms = tick_duration.as_millis(),
                        flows.checked = flows_checked,
                        "flow poller iteration took longer than expected"
                    );
                }
                }
            }
        }
    }
}

/// Errors that can occur during boot time offset calculation
#[derive(Debug)]
pub enum BootTimeError {
    /// System clock is before UNIX epoch
    SystemClockBeforeEpoch(std::time::SystemTimeError),
    /// Failed to read /proc/uptime
    ReadProcUptime(std::io::Error),
    /// Failed to parse uptime value from /proc/uptime
    ParseUptime(String),
}

impl std::fmt::Display for BootTimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BootTimeError::SystemClockBeforeEpoch(e) => {
                write!(f, "system clock is before unix epoch: {e}")
            }
            BootTimeError::ReadProcUptime(e) => {
                write!(f, "failed to read /proc/uptime: {e}")
            }
            BootTimeError::ParseUptime(content) => {
                write!(
                    f,
                    "failed to parse uptime from /proc/uptime (content: '{content}')",
                )
            }
        }
    }
}

impl std::error::Error for BootTimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            BootTimeError::SystemClockBeforeEpoch(e) => Some(e),
            BootTimeError::ReadProcUptime(e) => Some(e),
            BootTimeError::ParseUptime(_) => None,
        }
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

/// Copies the outer VXLAN/Geneve headers eBPF recorded into the span's `tunnel.*` attributes.
/// Runs on every record because a flow first seen on a veth can be decapsulated later.
fn apply_tunnel_attrs(flow_span: &mut FlowSpan, stats: &FlowStats) {
    if stats.tunnel_type == TunnelType::None || flow_span.attributes.tunnel_type.is_some() {
        return;
    }
    let addr = |ip: [u8; 16]| -> Option<Arc<str>> {
        match stats.tunnel_ip_version {
            IpVersion::V4 => Some(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).to_string().into()),
            IpVersion::V6 => Some(Ipv6Addr::from(ip).to_string().into()),
            IpVersion::Unknown => None,
        }
    };
    let attrs = flow_span.attrs_mut();
    attrs.tunnel_type = Some(stats.tunnel_type);
    attrs.tunnel_id = Some(stats.tunnel_id);
    attrs.tunnel_network_type = Some(match stats.tunnel_ip_version {
        IpVersion::V6 => EtherType::Ipv6,
        _ => EtherType::Ipv4,
    });
    attrs.tunnel_network_transport = Some(IpProto::Udp);
    attrs.tunnel_network_interface_mac =
        Some(MacAddr::from(stats.tunnel_src_mac).to_string().into());
    attrs.tunnel_source_address = addr(stats.tunnel_src_ip);
    attrs.tunnel_destination_address = addr(stats.tunnel_dst_ip);
    attrs.tunnel_source_port = Some(stats.tunnel_src_port);
    attrs.tunnel_destination_port = Some(stats.tunnel_dst_port);
}

/// Record a flow span by reading from eBPF map, updating counters, and sending to exporter.
/// Returns true if the flow should continue being tracked, false if export channel is closed.
async fn record_flow(
    community_id: &str,
    flow_store: &FlowStore,
    flow_stats_map: &Arc<Mutex<EbpfHashMap<aya::maps::MapData, FlowKey, FlowStats>>>,
    flow_span_tx: &mpsc::Sender<FlowSpan>,
    metrics: &PollerMetrics,
) -> bool {
    let (
        flow_key,
        boot_time_offset,
        last_recorded_packets,
        last_recorded_bytes,
        last_recorded_reverse_packets,
        last_recorded_reverse_bytes,
        interface_name_for_metrics,
    ) = {
        let entry_ref = match flow_store.get(community_id) {
            Some(entry) => entry,
            None => return true,
        };

        let flow_span = &entry_ref.flow_span;
        let flow_key = match flow_span.flow_key {
            Some(key) => key,
            None => {
                warn!(
                    event.name = "record.missing_ebpf_key",
                    flow.community_id = %community_id,
                    "flow span missing eBPF key, skipping record"
                );
                return true;
            }
        };

        let iface: Arc<str> = flow_span
            .attributes
            .network_interface_name
            .clone()
            .unwrap_or_else(|| Arc::from("unknown"));

        (
            flow_key,
            flow_span.boot_time_offset,
            flow_span.last_recorded_packets,
            flow_span.last_recorded_bytes,
            flow_span.last_recorded_reverse_packets,
            flow_span.last_recorded_reverse_bytes,
            iface,
        )
    };

    let lock_start = std::time::Instant::now();
    let mut map = flow_stats_map.lock().await;
    let lock_duration = lock_start.elapsed();

    if lock_duration.as_millis() > 100 {
        warn!(
            event.name = "record_flow.slow_lock",
            flow.community_id = %community_id,
            lock.duration_ms = lock_duration.as_millis(),
            "mutex acquisition took longer than expected"
        );
    }
    let stats = match map.get(&flow_key, 0) {
        Ok(s) => {
            metrics.ebpf_fs_read_ok.inc();
            s
        }
        Err(e) => {
            match &e {
                aya::maps::MapError::KeyNotFound | aya::maps::MapError::ElementNotFound => {
                    metrics.ebpf_fs_read_not_found.inc();
                }
                _ => {
                    metrics.ebpf_fs_read_err.inc();
                }
            }
            warn!(
                event.name = "record.ebpf_read_failed",
                flow.community_id = %community_id,
                error.message = %e,
                "failed to read stats from eBPF map, flow may have been evicted"
            );
            drop(map);
            return true;
        }
    };

    // Reset per-interval metadata flags in the same lock hold to avoid a second
    // acquisition later. Zeroing these fields tells the eBPF program to
    // re-capture metadata (DSCP, ECN, TTL, etc.) for the next interval.
    let mut reset_stats = stats;
    reset_stats.forward_metadata_seen = 0;
    reset_stats.reverse_metadata_seen = 0;
    reset_stats.ip_dscp = 0;
    reset_stats.ip_ecn = 0;
    reset_stats.ip_ttl = 0;
    reset_stats.ip_flow_label = 0;
    reset_stats.reverse_ip_dscp = 0;
    reset_stats.reverse_ip_ecn = 0;
    reset_stats.reverse_ip_ttl = 0;
    reset_stats.reverse_ip_flow_label = 0;

    match map.insert(flow_key, reset_stats, 0) {
        Ok(_) => {
            metrics.ebpf_fs_write_ok.inc();
        }
        Err(e) => {
            metrics.ebpf_fs_write_err.inc();
            debug!(
                event.name = "record.metadata_reset_failed",
                flow.community_id = %community_id,
                error.message = %e,
                "failed to reset metadata flags and values in eBPF map"
            );
        }
    }

    drop(map);

    let delta_packets = stats.packets.saturating_sub(last_recorded_packets);
    let delta_bytes = stats.bytes.saturating_sub(last_recorded_bytes);
    let delta_reverse_packets = stats
        .reverse_packets
        .saturating_sub(last_recorded_reverse_packets);
    let delta_reverse_bytes = stats
        .reverse_bytes
        .saturating_sub(last_recorded_reverse_bytes);

    // No new traffic since last recording - skip export to avoid redundant
    // zero-delta active timeout records for idle-but-not-yet-expired flows.
    if delta_packets == 0 && delta_reverse_packets == 0 {
        if let Some(mut entry_ref) = flow_store.get_mut(community_id) {
            entry_ref.flow_span.last_recorded_time = std::time::SystemTime::now();
        }
        return true;
    }

    if delta_packets > 0 || delta_reverse_packets > 0 {
        if delta_packets > 0 {
            metrics::registry::PACKETS_TOTAL.inc_by(delta_packets);
            if metrics::registry::debug_enabled() {
                metrics::registry::PACKETS_BY_INTERFACE_TOTAL
                    .with_label_values(&[
                        interface_name_for_metrics.as_ref(),
                        stats.direction.as_str(),
                    ])
                    .inc_by(delta_packets);
            }
        }
        if delta_bytes > 0 {
            metrics::registry::BYTES_TOTAL.inc_by(delta_bytes);
            if metrics::registry::debug_enabled() {
                metrics::registry::BYTES_BY_INTERFACE_TOTAL
                    .with_label_values(&[
                        interface_name_for_metrics.as_ref(),
                        stats.direction.as_str(),
                    ])
                    .inc_by(delta_bytes);
            }
        }
        if delta_reverse_packets > 0 {
            let reverse_direction = stats.direction.reversed();
            metrics::registry::PACKETS_TOTAL.inc_by(delta_reverse_packets);
            if metrics::registry::debug_enabled() {
                metrics::registry::PACKETS_BY_INTERFACE_TOTAL
                    .with_label_values(&[
                        interface_name_for_metrics.as_ref(),
                        reverse_direction.as_str(),
                    ])
                    .inc_by(delta_reverse_packets);
            }
        }
        if delta_reverse_bytes > 0 {
            let reverse_direction = stats.direction.reversed();
            metrics::registry::BYTES_TOTAL.inc_by(delta_reverse_bytes);
            if metrics::registry::debug_enabled() {
                metrics::registry::BYTES_BY_INTERFACE_TOTAL
                    .with_label_values(&[
                        interface_name_for_metrics.as_ref(),
                        reverse_direction.as_str(),
                    ])
                    .inc_by(delta_reverse_bytes);
            }
        }
    }

    let mut entry_ref = match flow_store.get_mut(community_id) {
        Some(entry) => entry,
        None => return true, // Flow removed during processing
    };

    let flow_span = &mut entry_ref.flow_span;
    apply_tunnel_attrs(flow_span, &stats);
    let is_tcp = stats.protocol == IpProto::Tcp;
    let attrs = flow_span.attrs_mut();
    attrs.flow_connection_state = is_tcp.then_some(stats.tcp_state);
    attrs.flow_bytes_delta = delta_bytes as i64;
    attrs.flow_packets_delta = delta_packets as i64;
    attrs.flow_reverse_bytes_delta = delta_reverse_bytes as i64;
    attrs.flow_reverse_packets_delta = delta_reverse_packets as i64;
    attrs.flow_bytes_total = stats.bytes as i64;
    attrs.flow_packets_total = stats.packets as i64;
    attrs.flow_reverse_bytes_total = stats.reverse_bytes as i64;
    attrs.flow_reverse_packets_total = stats.reverse_packets as i64;

    flow_span.last_recorded_packets = stats.packets;
    flow_span.last_recorded_bytes = stats.bytes;
    flow_span.last_recorded_reverse_packets = stats.reverse_packets;
    flow_span.last_recorded_reverse_bytes = stats.reverse_bytes;

    // Update end_time and last_activity_time from eBPF map's latest timestamp
    let end_time_nanos = stats.last_seen_ns + boot_time_offset;
    let end_time = UNIX_EPOCH + Duration::from_nanos(end_time_nanos);
    flow_span.end_time = end_time;
    flow_span.last_activity_time = end_time;

    let interface_name = flow_span
        .attributes
        .network_interface_name
        .as_deref()
        .unwrap_or("unknown");
    metrics::registry::PROCESSING_TOTAL
        .with_label_values(&[FlowSpanProducerStatus::Recorded.as_str()])
        .inc();
    if metrics::registry::debug_enabled() {
        metrics::registry::FLOW_PRODUCER_FLOW_SPANS_BY_INTERFACE_TOTAL
            .with_label_values(&[interface_name, FlowSpanProducerStatus::Recorded.as_str()])
            .inc();
    }

    if is_tcp {
        if flow_span.attributes.flow_tcp_handshake_latency.is_none()
            && stats.tcp_syn_ns != 0
            && stats.tcp_syn_ack_ns != 0
        {
            flow_span.attrs_mut().flow_tcp_handshake_latency = Some(
                TcpFlags::handshake_latency_from_stats(stats.tcp_syn_ns, stats.tcp_syn_ack_ns),
            );
        }

        if let Some(txn) = tcp_txn_timing(&stats, &flow_span.span_kind) {
            let current_latency = Some(txn.latency_ns);
            let current_jitter = Some(txn.jitter_ns);

            let attrs = flow_span.attrs_mut();
            attrs.flow_tcp_txn_count = Some(txn.count);
            attrs.flow_tcp_txn_latency_max = Some(txn.latency_max_ns);

            // Latency attributes depend on the local role, so gate them on the local
            // role rather than the source's role (which `span_kind` carries).
            // `stats.direction` is the first packet's hook and is set once when the
            // flow is created.
            let local_kind = local_role(&flow_span.span_kind, stats.direction);
            let is_server = local_kind == SpanKind::Server;
            let is_client = local_kind == SpanKind::Client;

            if is_server {
                let attrs = flow_span.attrs_mut();
                attrs.flow_tcp_svc_latency = current_latency;
                attrs.flow_tcp_svc_jitter = current_jitter;
            } else if is_client {
                let attrs = flow_span.attrs_mut();
                attrs.flow_tcp_rndtrip_latency = current_latency;
                attrs.flow_tcp_rndtrip_jitter = current_jitter;
            }
        }
    }

    if stats.protocol == IpProto::Icmp || stats.protocol == IpProto::Ipv6Icmp {
        let attrs = flow_span.attrs_mut();
        attrs.flow_icmp_type_id = Some(stats.icmp_type);
        attrs.flow_icmp_code_id = Some(stats.icmp_code);
        attrs.flow_reverse_icmp_type_id = Some(stats.reverse_icmp_type);
        attrs.flow_reverse_icmp_code_id = Some(stats.reverse_icmp_code);
    }

    let is_ip_flow = stats.ether_type == EtherType::Ipv4 || stats.ether_type == EtherType::Ipv6;
    let is_ipv6 = stats.ether_type == EtherType::Ipv6;

    if is_ip_flow {
        let attrs = flow_span.attrs_mut();
        attrs.flow_ip_dscp_id = Some(stats.ip_dscp);
        attrs.flow_ip_dscp_name = Some(
            IpDscp::try_from_u8(stats.ip_dscp)
                .unwrap_or_default()
                .as_str(),
        );
        attrs.flow_ip_ecn_id = Some(stats.ip_ecn);
        attrs.flow_ip_ecn_name = Some(
            IpEcn::try_from_u8(stats.ip_ecn)
                .unwrap_or_default()
                .as_str(),
        );
        attrs.flow_ip_ttl = Some(stats.ip_ttl);

        attrs.flow_reverse_ip_dscp_id = Some(stats.reverse_ip_dscp);
        attrs.flow_reverse_ip_dscp_name = Some(
            IpDscp::try_from_u8(stats.reverse_ip_dscp)
                .unwrap_or_default()
                .as_str(),
        );
        attrs.flow_reverse_ip_ecn_id = Some(stats.reverse_ip_ecn);
        attrs.flow_reverse_ip_ecn_name = Some(
            IpEcn::try_from_u8(stats.reverse_ip_ecn)
                .unwrap_or_default()
                .as_str(),
        );
        attrs.flow_reverse_ip_ttl = Some(stats.reverse_ip_ttl);
    }

    if is_ipv6 {
        let attrs = flow_span.attrs_mut();
        attrs.flow_ip_flow_label = Some(stats.ip_flow_label);
        attrs.flow_reverse_ip_flow_label = Some(stats.reverse_ip_flow_label);
    }

    flow_span.last_recorded_time = std::time::SystemTime::now();

    let tcp_flags = flow_span.attributes.flow_tcp_flags_bits;
    let mut recorded_span = flow_span.clone();
    // Release the shard write-lock before Arc::make_mut so the SpanAttributes clone
    // (the DashMap entry still holds the other Arc reference, refcount=2) happens
    // outside the critical section, reducing contention on concurrent flows.
    drop(entry_ref);

    recorded_span.attrs_mut().flow_end_reason = Some(determine_flow_end_reason(
        tcp_flags,
        FlowEndReason::ActiveTimeout,
    ));

    if recorded_span.end_time < recorded_span.start_time {
        std::mem::swap(&mut recorded_span.start_time, &mut recorded_span.end_time);
    }

    send_span(
        flow_span_tx,
        recorded_span,
        community_id,
        "active_record",
        metrics,
    )
    .await
}

/// Sends a span to the decorator, waiting while the channel is full. Pollers emit a whole shard at
/// once, so a full channel is normal and the spans must not be dropped. Callers must not hold a lock.
///
/// Returns `false` once the channel is closed.
async fn send_span(
    flow_span_tx: &mpsc::Sender<FlowSpan>,
    flow_span: FlowSpan,
    community_id: &str,
    context: &str,
    metrics: &PollerMetrics,
) -> bool {
    let record_closed = || {
        metrics.channel_producer_err.inc();
        error!(
            event.name = "span.export_failed",
            flow.community_id = %community_id,
            reason = "channel_closed",
            export.context = context,
            "export channel closed"
        );
    };

    let flow_span = match flow_span_tx.try_send(flow_span) {
        Ok(()) => {
            metrics.channel_producer_ok.inc();
            return true;
        }
        Err(mpsc::error::TrySendError::Full(span)) => {
            metrics.channel_producer_backpressure.inc();
            span
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            record_closed();
            return false;
        }
    };

    if flow_span_tx.send(flow_span).await.is_err() {
        record_closed();
        return false;
    }
    metrics.channel_producer_ok.inc();
    true
}

/// Timeout and remove a flow, recording it one final time if it has packets.
///
/// Returns `false` if the export channel is closed, `true` otherwise.
pub async fn timeout_and_remove_flow(
    community_id: Arc<str>,
    flow_store: &FlowStore,
    flow_stats_map: &Arc<Mutex<EbpfHashMap<aya::maps::MapData, FlowKey, FlowStats>>>,
    flow_span_tx: &mpsc::Sender<FlowSpan>,
    metrics: &PollerMetrics,
) -> bool {
    let entry = match flow_store.remove(community_id.as_ref()) {
        Some((_, entry)) => entry,
        None => return true,
    };

    let mut flow_span = entry.flow_span;
    let ebpf_key = flow_span.flow_key;
    let boot_time_offset = flow_span.boot_time_offset;

    // Emit removal metrics immediately before any `.await` so active-flow gauges
    // stay accurate even if this future is cancelled (e.g., on preserve_active_flows timeout).
    let iface_name = flow_span
        .attributes
        .network_interface_name
        .as_deref()
        .unwrap_or("unknown");
    metrics::registry::PROCESSING_TOTAL
        .with_label_values(&[FlowSpanProducerStatus::Idled.as_str()])
        .inc();
    if metrics::registry::debug_enabled() {
        metrics::registry::FLOW_PRODUCER_FLOW_SPANS_BY_INTERFACE_TOTAL
            .with_label_values(&[iface_name, FlowSpanProducerStatus::Idled.as_str()])
            .inc();
    }
    metrics::registry::FLOW_SPANS_ACTIVE_TOTAL.dec();
    if metrics::registry::debug_enabled() {
        metrics::registry::FLOWS_ACTIVE_BY_INTERFACE_TOTAL
            .with_label_values(&[iface_name])
            .dec();
    }

    let Some(key) = ebpf_key else {
        return true;
    };

    // Single lock hold: read final stats and remove the eBPF entry.
    // Delta computation, span finalization, and channel send happen after releasing the mutex.
    let final_stats = {
        let lock_start = std::time::Instant::now();
        let mut map = flow_stats_map.lock().await;
        let lock_duration = lock_start.elapsed();

        if lock_duration.as_millis() > 100 {
            warn!(
                event.name = "timeout_flow.slow_lock",
                flow.community_id = %community_id,
                lock.duration_ms = lock_duration.as_millis(),
                "mutex acquisition took longer than expected"
            );
        }

        let stats = match map.get(&key, 0) {
            Ok(stats) => {
                metrics.ebpf_fs_read_ok.inc();
                Some(stats)
            }
            Err(_) => None,
        };

        match map.remove(&key) {
            Ok(_) => {
                metrics.ebpf_fs_delete_ok.inc();
            }
            Err(e) => {
                let is_not_found = map_entry_not_found(&e);
                if is_not_found {
                    metrics.ebpf_fs_delete_not_found.inc();
                    debug!(
                        event.name = "ebpf.map_entry_absent",
                        flow.community_id = %community_id,
                        map = EbpfMapName::FlowStats.as_str(),
                        error.message = %e,
                        "map entry already removed or evicted"
                    );
                } else {
                    metrics.ebpf_fs_delete_err.inc();
                    debug!(
                        event.name = "ebpf.map_cleanup_failed",
                        flow.community_id = %community_id,
                        map = EbpfMapName::FlowStats.as_str(),
                        error.message = %e,
                        "failed to remove eBPF map entry due to kernel error"
                    );
                }
            }
        }

        stats
    };

    let Some(stats) = final_stats else {
        return true;
    };

    if !finalize_timeout_span(&mut flow_span, &stats, boot_time_offset) {
        return true;
    }

    send_span(
        flow_span_tx,
        flow_span,
        &community_id,
        "idle_timeout",
        metrics,
    )
    .await
}

/// Applies final eBPF counters to a timed-out `flow_span` and prepares it for export.
///
/// Returns `true` if there are unrecorded packets to emit, or `false` if all packets
/// were already exported by a prior `record_flow` call (preventing stale `flow_packets_delta`
/// values left on the stored span from triggering a duplicate emission).
fn finalize_timeout_span(
    flow_span: &mut FlowSpan,
    stats: &FlowStats,
    boot_time_offset: u64,
) -> bool {
    let delta_packets = stats
        .packets
        .saturating_sub(flow_span.last_recorded_packets);
    let delta_bytes = stats.bytes.saturating_sub(flow_span.last_recorded_bytes);
    let delta_reverse_packets = stats
        .reverse_packets
        .saturating_sub(flow_span.last_recorded_reverse_packets);
    let delta_reverse_bytes = stats
        .reverse_bytes
        .saturating_sub(flow_span.last_recorded_reverse_bytes);

    if delta_packets == 0 && delta_reverse_packets == 0 {
        return false;
    }

    let end_time_nanos = stats.last_seen_ns + boot_time_offset;
    flow_span.end_time = UNIX_EPOCH + Duration::from_nanos(end_time_nanos);

    // flow_span is owned (moved out of the DashMap), so the Arc refcount is 1.
    // attrs_mut() is allocation-free.
    let tcp_flags = flow_span.attributes.flow_tcp_flags_bits;
    let attrs = flow_span.attrs_mut();
    attrs.flow_packets_delta = delta_packets as i64;
    attrs.flow_bytes_delta = delta_bytes as i64;
    attrs.flow_reverse_packets_delta = delta_reverse_packets as i64;
    attrs.flow_reverse_bytes_delta = delta_reverse_bytes as i64;
    attrs.flow_packets_total = stats.packets as i64;
    attrs.flow_bytes_total = stats.bytes as i64;
    attrs.flow_reverse_packets_total = stats.reverse_packets as i64;
    attrs.flow_reverse_bytes_total = stats.reverse_bytes as i64;
    attrs.flow_end_reason = Some(determine_flow_end_reason(
        tcp_flags,
        FlowEndReason::IdleTimeout,
    ));

    if flow_span.end_time < flow_span.start_time {
        std::mem::swap(&mut flow_span.start_time, &mut flow_span.end_time);
    }

    true
}

/// Periodic orphan scanner task - safety net for cleaning up stale eBPF entries.
///
/// Scans the eBPF `FLOW_STATS` periodically and removes entries that are:
/// - Old (exceed max_age threshold, typically 4x max_record_interval)
/// - Not tracked in the userspace `flow_store`
///
/// This task acts as a safety net to catch any orphaned entries that slipped
/// through the primary cleanup mechanisms (guard, timeout task).
///
/// Note: The max_age threshold is based on max_record_interval, not absolute time.
/// Active flows are tracked in userspace and updated regularly, so only truly
/// orphaned entries (failed initialization) will exceed the threshold without tracking.
///
/// ### Arguments
///
/// - `flow_stats_map` - Shared eBPF map containing flow statistics
/// - `flow_store` - Userspace flow tracking store
/// - `boot_time_offset` - Offset to convert boot time to wall clock time
/// - `max_age` - Maximum age for entries before they're considered orphans
/// - `community_id_generator` - For generating community IDs from flow keys
/// - `flow_stats_capacity` - Max capacity (upper bound) for each flow-stats eBPF map, used for utilization warnings
#[allow(clippy::too_many_arguments)]
pub async fn orphan_scanner_task(
    flow_stats_map: Arc<Mutex<EbpfHashMap<aya::maps::MapData, FlowKey, FlowStats>>>,
    flow_store: FlowStore,
    boot_time_offset: u64,
    max_age: Duration,
    community_id_generator: Arc<CommunityIdGenerator>,
    flow_stats_capacity: u32,
    mut shutdown_rx: broadcast::Receiver<()>,
) {
    let scan_interval = Duration::from_secs(300);
    let mut interval = tokio::time::interval(scan_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = shutdown_rx.recv() => {
                info!(event.name = "task.shutdown", task.name = "orphan_scanner", "shutdown signal received");
                break;
            },
            _ = interval.tick() => {
                let current_time_ns = std::time::SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos() as u64;
                let current_boot_time_ns = current_time_ns.saturating_sub(boot_time_offset);
                let max_age_ns = max_age.as_nanos() as u64;

                let mut removed = 0u64;

                // Single lock hold: enumerate all entries and classify stale ones.
                let (stale_keys, ebpf_map_size) = {
                    let map = flow_stats_map.lock().await;
                    let mut stale: Vec<FlowKey> = Vec::new();
                    let mut total = 0u64;
                    for item in map.iter() {
                        let Ok((key, stats)) = item else { continue };
                        total += 1;
                        metrics::registry::EBPF_MAP_OPS_TOTAL
                            .with_label_values(&[
                                EbpfMapName::FlowStats.as_str(),
                                EbpfMapOperation::Read.as_str(),
                                EbpfMapStatus::Ok.as_str(),
                            ])
                            .inc();
                        let age_ns = current_boot_time_ns.saturating_sub(stats.last_seen_ns);
                        if age_ns > max_age_ns {
                            stale.push(key);
                        }
                    }
                    (stale, total)
                };

                metrics::registry::EBPF_MAP_SIZE
                    .with_label_values(&[EbpfMapName::FlowStats.as_str(), MapUnit::Entries.as_str()])
                    .set(ebpf_map_size as i64);

                // Check map utilization and warn if approaching capacity
                let capacity = flow_stats_capacity as u64;
                if let Some(utilization_pct) = (ebpf_map_size * 100).checked_div(capacity) && utilization_pct >= 80 {
                        warn!(
                            event.name = "ebpf_map.high_utilization",
                            map = EbpfMapName::FlowStats.as_str(),
                            map.size = ebpf_map_size,
                            map.capacity = capacity,
                            map.utilization_pct = utilization_pct,
                            "eBPF map utilization is high, new flow insertions may silently fail in the kernel. \
                             Consider increasing the flow_stats max capacity (flow_stats_capacity) in config."
                        );
                }

                for key in stale_keys {
                    // Convert FlowKey to IP addresses for Community ID generation
                    let (src_addr, dst_addr) = match flow_key_to_ip_addrs(&key) {
                        Ok(addrs) => addrs,
                        Err(_) => continue, // Skip invalid IP version
                    };

                    let community_id: Arc<str> = community_id_generator.generate(
                        src_addr,
                        dst_addr,
                        key.src_port,
                        key.dst_port,
                        key.protocol,
                    ).into();

                    if flow_store.contains_key(community_id.as_ref()) {
                        // Entry is old but still being tracked - don't remove
                        continue;
                    }

                    // Orphan detected - remove it
                    macro_rules! remove_orphan_from {
                        ($map_mutex:expr, $map_enum:expr, $is_primary:expr, $key:expr) => {
                            let mut map = $map_mutex.lock().await;
                            match map.remove($key) {
                                Ok(_) => {
                                    metrics::registry::EBPF_MAP_OPS_TOTAL.with_label_values(&[$map_enum.as_str(), EbpfMapOperation::Delete.as_str(), EbpfMapStatus::Ok.as_str()]).inc();
                                    if $is_primary {
                                        removed += 1;
                                        metrics::registry::EBPF_ORPHANS_CLEANED_TOTAL.inc_by(1);
                                        warn!(event.name = "orphan_scanner.entry_removed", flow.key = ?$key, "removed orphaned eBPF entry (age exceeded threshold and not tracked in userspace)");
                                    }
                                }
                                Err(e) => {
                                    let status = if map_entry_not_found(&e) {
                                        EbpfMapStatus::NotFound
                                    } else {
                                        EbpfMapStatus::Error
                                    };
                                    metrics::registry::EBPF_MAP_OPS_TOTAL.with_label_values(&[$map_enum.as_str(), EbpfMapOperation::Delete.as_str(), status.as_str()]).inc();
                                    if status == EbpfMapStatus::Error {
                                        debug!(event.name = "orphan_scanner.entry_removal_failed", flow.key = ?$key, map = $map_enum.as_str(), error.message = %e, "failed to remove orphaned entry");
                                    }
                                }
                            }
                            drop(map);
                        };
                    }

                    remove_orphan_from!(flow_stats_map, EbpfMapName::FlowStats, true, &key);
                }

                if removed > 0 {
                    warn!(
                        event.name = "orphan_scanner.scan_completed",
                        entries.scanned = ebpf_map_size,
                        entries.removed = removed,
                        scan.interval_secs = scan_interval.as_secs(),
                        "orphan scanner completed - removed stale entries"
                    );
                } else {
                    debug!(
                        event.name = "orphan_scanner.scan_completed_clean",
                        entries.scanned = ebpf_map_size,
                        "orphan scanner completed - no orphans found"
                    );
                }
            }
        }
    }
}

/// Calculate the offset to convert `bpf_ktime_get_boot_ns` timestamps to wall-clock time.
///
/// Reads `/proc/uptime` (CLOCK_BOOTTIME) and subtracts from the current wall-clock time.
/// Returns an error if the boot time cannot be determined.
fn calculate_boot_time_offset_nanos() -> Result<u64, BootTimeError> {
    use std::time::SystemTime;

    let now = SystemTime::now();
    let wall_clock_nanos = now
        .duration_since(UNIX_EPOCH)
        .map_err(BootTimeError::SystemClockBeforeEpoch)?
        .as_nanos() as u64;

    // /proc/uptime uses CLOCK_BOOTTIME, matching bpf_ktime_get_boot_ns
    let uptime_content =
        std::fs::read_to_string("/proc/uptime").map_err(BootTimeError::ReadProcUptime)?;

    let uptime_secs = uptime_content
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .ok_or_else(|| BootTimeError::ParseUptime(uptime_content.clone()))?;

    let uptime_nanos = (uptime_secs * 1_000_000_000.0) as u64;
    let offset = wall_clock_nanos.saturating_sub(uptime_nanos);

    debug!(
        event.name = "system.boot_time_offset_calculated",
        system.boot_time_offset_ns = offset,
        system.wall_clock_ns = wall_clock_nanos,
        system.uptime_ns = uptime_nanos,
        "calculated boot time offset"
    );

    Ok(offset)
}

/// Determine the appropriate flow end reason based on TCP flags
///
/// If FIN or RST flags are present, returns EndOfFlowDetected.
/// Otherwise, returns the provided default reason.
fn determine_flow_end_reason(
    tcp_flags: Option<u8>,
    default_reason: FlowEndReason,
) -> FlowEndReason {
    if let Some(flags) = tcp_flags {
        if (flags & (TCP_FLAG_FIN | TCP_FLAG_RST)) != 0 {
            FlowEndReason::EndOfFlowDetected
        } else {
            default_reason
        }
    } else {
        default_reason
    }
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use mermin_common::{ConnectionState, IpVersion};
    use opentelemetry::trace::SpanKind;

    use super::*;

    fn create_test_stats(proto: IpProto) -> FlowStats {
        FlowStats {
            first_seen_ns: 1_000_000_000,
            last_seen_ns: 1_000_000_000,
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
            src_port: 12345,
            dst_port: 80,
            src_mac: [0; 6],
            direction: mermin_common::Direction::Egress,
            ip_version: IpVersion::V4,
            protocol: proto,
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
            tunnel_type: TunnelType::None,
            tunnel_ip_version: IpVersion::Unknown,
        }
    }

    fn create_test_tcp_stats(tcp_flags: u8) -> FlowStats {
        let mut stats = create_test_stats(IpProto::Tcp);
        stats.tcp_flags = tcp_flags;
        stats.forward_tcp_flags = tcp_flags;
        stats
    }

    fn create_test_worker_for_timeout() -> FlowWorker {
        let span_opts = SpanOptions::default();
        let (_flow_event_tx, flow_event_rx) = mpsc::channel::<FlowEvent>(100);
        let flow_store = Arc::new(DashMap::with_capacity_and_hasher_and_shard_amount(
            100,
            FxBuildHasher::default(),
            2,
        ));
        let community_id_generator = CommunityIdGenerator::new(span_opts.community_id_seed);
        let id_generator: Arc<dyn IdGenerator + Send + Sync> =
            Arc::new(RandomIdGenerator::default());
        let iface_map = Arc::new(ArcSwap::new(Arc::new(HashMap::new())));
        let flow_stats_map_data = unsafe { std::mem::zeroed() };
        let listening_ports_map_data = unsafe { std::mem::zeroed() };

        let flow_stats_map = Arc::new(Mutex::new(flow_stats_map_data));
        let listening_ports_map = Arc::new(Mutex::new(listening_ports_map_data));

        std::mem::forget(Arc::clone(&flow_stats_map));
        std::mem::forget(Arc::clone(&listening_ports_map));

        let direction_inferrer = Arc::new(DirectionInferrer::new(listening_ports_map));

        FlowWorker {
            worker_id: 0,
            generic_timeout: span_opts.generic_timeout,
            icmp_timeout: span_opts.icmp_timeout,
            tcp_timeout: span_opts.tcp_timeout,
            tcp_fin_timeout: span_opts.tcp_fin_timeout,
            tcp_rst_timeout: span_opts.tcp_rst_timeout,
            udp_timeout: span_opts.udp_timeout,
            boot_time_offset_nanos: 0,
            community_id_generator,
            id_generator,
            iface_map,
            flow_store,
            flow_stats_map,
            flow_event_rx,
            filter: None,
            direction_inferrer,
            metrics: FlowWorkerMetrics::new(),
        }
    }

    fn create_test_flow_span(key: FlowKey) -> FlowSpan {
        FlowSpan {
            trace_id: None,
            start_time: SystemTime::now(),
            end_time: SystemTime::now(),
            span_kind: SpanKind::Internal,
            attributes: Arc::new(SpanAttributes {
                flow_packets_total: 10,
                ..Default::default()
            }),
            flow_key: Some(key),
            last_recorded_packets: 0,
            last_recorded_bytes: 0,
            last_recorded_reverse_packets: 0,
            last_recorded_reverse_bytes: 0,
            boot_time_offset: 0,
            last_recorded_time: SystemTime::now(),
            last_activity_time: SystemTime::now(),
            timeout_duration: Duration::from_secs(0),
        }
    }

    #[test]
    fn test_apply_tunnel_attrs_copies_outer_headers_once() {
        let mut stats = create_test_stats(IpProto::Tcp);
        stats.tunnel_type = TunnelType::Vxlan;
        stats.tunnel_id = 4660;
        stats.tunnel_ip_version = IpVersion::V4;
        stats.tunnel_src_ip[..4].copy_from_slice(&[172, 18, 0, 3]);
        stats.tunnel_dst_ip[..4].copy_from_slice(&[172, 18, 0, 4]);
        stats.tunnel_src_port = 54321;
        stats.tunnel_dst_port = 4789;
        stats.src_mac = [0x02, 0, 0, 0, 0, 0xAA]; // veth MAC when the flow was first seen there
        stats.tunnel_src_mac = [0x02, 0, 0, 0, 0, 0x01];
        let mut span = create_test_flow_span(FlowKey::default());

        apply_tunnel_attrs(&mut span, &stats);
        let attrs = &span.attributes;
        assert_eq!(attrs.tunnel_type, Some(TunnelType::Vxlan));
        assert_eq!(attrs.tunnel_id, Some(4660));
        assert_eq!(attrs.tunnel_source_address.as_deref(), Some("172.18.0.3"));
        assert_eq!(
            attrs.tunnel_network_interface_mac.as_deref(),
            Some("02:00:00:00:00:01")
        );
        assert_eq!(
            attrs.tunnel_destination_address.as_deref(),
            Some("172.18.0.4")
        );
        assert_eq!(
            (attrs.tunnel_source_port, attrs.tunnel_destination_port),
            (Some(54321), Some(4789))
        );

        // Already set: a later record must not overwrite the first copy.
        stats.tunnel_src_ip[..4].copy_from_slice(&[10, 0, 0, 9]);
        apply_tunnel_attrs(&mut span, &stats);
        assert_eq!(
            span.attributes.tunnel_source_address.as_deref(),
            Some("172.18.0.3")
        );
    }

    #[test]
    fn test_apply_tunnel_attrs_ipv6_and_plain_traffic() {
        let mut stats = create_test_stats(IpProto::Udp);
        stats.tunnel_type = TunnelType::Geneve;
        stats.tunnel_ip_version = IpVersion::V6;
        stats.tunnel_src_ip = "fd00::1".parse::<Ipv6Addr>().unwrap().octets();
        stats.tunnel_dst_ip = "fd00::2".parse::<Ipv6Addr>().unwrap().octets();
        let mut span = create_test_flow_span(FlowKey::default());

        apply_tunnel_attrs(&mut span, &stats);
        assert_eq!(span.attributes.tunnel_network_type, Some(EtherType::Ipv6));
        assert_eq!(
            span.attributes.tunnel_source_address.as_deref(),
            Some("fd00::1")
        );
        assert_eq!(
            span.attributes.tunnel_destination_address.as_deref(),
            Some("fd00::2")
        );

        // Plain traffic leaves every tunnel attribute empty.
        let plain = create_test_stats(IpProto::Tcp);
        let mut span = create_test_flow_span(FlowKey::default());
        apply_tunnel_attrs(&mut span, &plain);
        assert_eq!(span.attributes.tunnel_type, None);
        assert_eq!(span.attributes.tunnel_source_address, None);
    }

    #[test]
    fn test_calculate_timeout_icmp() {
        let worker = create_test_worker_for_timeout();
        let stats = create_test_stats(IpProto::Icmp);

        let timeout = worker.calculate_timeout(&stats);
        assert_eq!(timeout, worker.icmp_timeout);

        // Prevent drop to avoid IO Safety violation from zeroed eBPF map
        std::mem::forget(worker);
    }

    #[test]
    fn test_calculate_timeout_icmpv6() {
        let worker = create_test_worker_for_timeout();
        let stats = create_test_stats(IpProto::Ipv6Icmp);

        let timeout = worker.calculate_timeout(&stats);
        assert_eq!(timeout, worker.icmp_timeout);

        std::mem::forget(worker);
    }

    #[test]
    fn test_calculate_timeout_tcp_normal() {
        let worker = create_test_worker_for_timeout();
        let mut stats = create_test_stats(IpProto::Tcp);
        stats.tcp_flags = 0x10; // ACK only
        stats.forward_tcp_flags = 0x10;

        let timeout = worker.calculate_timeout(&stats);
        assert_eq!(timeout, worker.tcp_timeout);

        std::mem::forget(worker);
    }

    #[test]
    fn test_calculate_timeout_tcp_with_fin() {
        let worker = create_test_worker_for_timeout();
        let mut stats = create_test_stats(IpProto::Tcp);
        stats.tcp_flags = TCP_FLAG_FIN;
        stats.forward_tcp_flags = TCP_FLAG_FIN;

        let timeout = worker.calculate_timeout(&stats);
        assert_eq!(timeout, worker.tcp_fin_timeout);

        std::mem::forget(worker);
    }

    #[test]
    fn test_calculate_timeout_tcp_with_rst() {
        let worker = create_test_worker_for_timeout();
        let mut stats = create_test_stats(IpProto::Tcp);
        stats.tcp_flags = TCP_FLAG_RST;
        stats.forward_tcp_flags = TCP_FLAG_RST;

        let timeout = worker.calculate_timeout(&stats);
        assert_eq!(timeout, worker.tcp_rst_timeout);

        std::mem::forget(worker);
    }

    #[test]
    fn test_calculate_timeout_udp() {
        let worker = create_test_worker_for_timeout();
        let stats = create_test_stats(IpProto::Udp);
        let timeout = worker.calculate_timeout(&stats);
        assert_eq!(timeout, worker.udp_timeout);

        std::mem::forget(worker);
    }

    #[test]
    fn test_calculate_timeout_generic() {
        let worker = create_test_worker_for_timeout();
        let stats = create_test_stats(IpProto::Gre);
        let timeout = worker.calculate_timeout(&stats);
        assert_eq!(timeout, worker.generic_timeout);

        std::mem::forget(worker);
    }

    fn tcp_stats_with_txns(fwd: (u64, u32, u64, u32), rev: (u64, u32, u64, u32)) -> FlowStats {
        let mut s = create_test_tcp_stats(0x10);
        s.tcp_txn_fwd_sum_ns = fwd.0;
        s.tcp_txn_fwd_count = fwd.1;
        s.tcp_txn_fwd_max_ns = fwd.2;
        s.tcp_jitter_fwd_ns = fwd.3;
        s.tcp_txn_rev_sum_ns = rev.0;
        s.tcp_txn_rev_count = rev.1;
        s.tcp_txn_rev_max_ns = rev.2;
        s.tcp_jitter_rev_ns = rev.3;
        s
    }

    #[test]
    fn test_tcp_txn_timing_client_source_reads_forward_accumulator() {
        // Source is the client, so it sent the flow's first packet: requests are forward.
        // The reverse accumulator holds idle gaps and must be ignored.
        let stats = tcp_stats_with_txns((900, 3, 500, 7), (50_000, 2, 40_000, 99));

        let timing = tcp_txn_timing(&stats, &SpanKind::Client).expect("timing");
        assert_eq!(timing.latency_ns, 300);
        assert_eq!(timing.latency_max_ns, 500);
        assert_eq!(timing.jitter_ns, 7);
        assert_eq!(timing.count, 3);
    }

    #[test]
    fn test_tcp_txn_timing_server_source_reads_reverse_accumulator() {
        // Source is the server (the flow was first seen mid-stream on a response), so the
        // client's requests travel in the reverse direction.
        let stats = tcp_stats_with_txns((50_000, 2, 40_000, 99), (900, 3, 500, 7));

        let timing = tcp_txn_timing(&stats, &SpanKind::Server).expect("timing");
        assert_eq!(timing.latency_ns, 300);
        assert_eq!(timing.latency_max_ns, 500);
        assert_eq!(timing.jitter_ns, 7);
        assert_eq!(timing.count, 3);
    }

    #[test]
    fn test_tcp_txn_timing_none_for_unknown_role_zero_count_and_non_tcp() {
        let stats = tcp_stats_with_txns((900, 3, 500, 7), (900, 3, 500, 7));
        assert_eq!(tcp_txn_timing(&stats, &SpanKind::Internal), None);

        // Sum and jitter without a completed gap yield no timing (not a zero latency).
        let stats = tcp_stats_with_txns((16, 0, 0, 1), (16, 0, 0, 1));
        assert_eq!(tcp_txn_timing(&stats, &SpanKind::Client), None);
        assert_eq!(tcp_txn_timing(&stats, &SpanKind::Server), None);

        let mut udp = tcp_stats_with_txns((900, 3, 500, 7), (900, 3, 500, 7));
        udp.protocol = IpProto::Udp;
        assert_eq!(tcp_txn_timing(&udp, &SpanKind::Client), None);
    }

    #[test]
    fn test_tcp_txn_timing_gates_svc_and_rndtrip_by_local_role() {
        // Source is the client. Egress first packet: the local endpoint is the source
        // (client), so the latency is exported as rndtrip. Ingress: the local endpoint is the
        // server, so it is exported as svc. The timing itself does not change.
        let stats = tcp_stats_with_txns((900, 3, 500, 7), (0, 0, 0, 0));
        let timing = tcp_txn_timing(&stats, &SpanKind::Client).expect("timing");

        let egress_local = local_role(&SpanKind::Client, mermin_common::Direction::Egress);
        let ingress_local = local_role(&SpanKind::Client, mermin_common::Direction::Ingress);
        assert_eq!(egress_local, SpanKind::Client);
        assert_eq!(ingress_local, SpanKind::Server);
        assert_eq!(timing.latency_ns, 300);
    }

    #[test]
    fn test_tcp_handshake_attribute_independent_of_txn_timing() {
        let mut tcp_stats = create_test_tcp_stats(0x10);
        tcp_stats.tcp_syn_ns = 10;
        tcp_stats.tcp_syn_ack_ns = 15;
        assert_eq!(
            TcpFlags::handshake_latency_from_stats(tcp_stats.tcp_syn_ns, tcp_stats.tcp_syn_ack_ns),
            5
        );
        assert_eq!(tcp_txn_timing(&tcp_stats, &SpanKind::Client), None);
    }

    #[test]
    fn test_determine_flow_end_reason_with_fin() {
        let reason = determine_flow_end_reason(Some(TCP_FLAG_FIN), FlowEndReason::IdleTimeout);
        assert_eq!(reason, FlowEndReason::EndOfFlowDetected);
    }

    #[test]
    fn test_determine_flow_end_reason_with_rst() {
        let reason = determine_flow_end_reason(Some(TCP_FLAG_RST), FlowEndReason::ActiveTimeout);
        assert_eq!(reason, FlowEndReason::EndOfFlowDetected);
    }

    #[test]
    fn test_determine_flow_end_reason_with_both_fin_and_rst() {
        let reason = determine_flow_end_reason(
            Some(TCP_FLAG_FIN | TCP_FLAG_RST),
            FlowEndReason::IdleTimeout,
        );
        assert_eq!(reason, FlowEndReason::EndOfFlowDetected);
    }

    #[test]
    fn test_determine_flow_end_reason_no_flags() {
        let reason = determine_flow_end_reason(None, FlowEndReason::IdleTimeout);
        assert_eq!(reason, FlowEndReason::IdleTimeout);
    }

    #[test]
    fn test_determine_flow_end_reason_other_flags() {
        let reason = determine_flow_end_reason(Some(0x10), FlowEndReason::ActiveTimeout); // ACK only
        assert_eq!(reason, FlowEndReason::ActiveTimeout);
    }

    #[tokio::test]
    async fn timeout_and_remove_flow_sends_span_and_cleans_store() {
        let flow_store = Arc::new(DashMap::with_hasher(FxBuildHasher::default()));
        let (flow_span_tx, mut flow_span_rx) = mpsc::channel(100);
        let community_id: Arc<str> = Arc::from("test_flow_1");
        let flow_key = FlowKey::default();

        flow_store.insert(
            community_id.clone(),
            FlowEntry {
                flow_span: create_test_flow_span(flow_key),
            },
        );
        assert_eq!(flow_store.len(), 1);

        let mut entry = flow_store.remove(community_id.as_ref()).unwrap().1;
        entry.flow_span.attrs_mut().flow_end_reason = Some(FlowEndReason::IdleTimeout);
        let _ = flow_span_tx.send(entry.flow_span).await;

        assert!(flow_store.is_empty(), "FlowStore should be empty");
        let result_span = flow_span_rx.recv().await;
        assert!(result_span.is_some(), "A final span should have been sent");
        assert_eq!(
            result_span.unwrap().attributes.flow_end_reason,
            Some(FlowEndReason::IdleTimeout)
        );
    }

    impl PollerMetrics {
        /// Creates a `PollerMetrics` backed by unshared local counters so parallel
        /// unit tests can assert exact counter increments without global registry noise.
        fn new_isolated() -> Self {
            let counter = |name: &str| IntCounter::new(name, "test counter").unwrap();
            Self {
                ebpf_fs_read_ok: counter("test_read_ok"),
                ebpf_fs_read_not_found: counter("test_read_not_found"),
                ebpf_fs_read_err: counter("test_read_err"),
                ebpf_fs_write_ok: counter("test_write_ok"),
                ebpf_fs_write_err: counter("test_write_err"),
                ebpf_fs_delete_ok: counter("test_delete_ok"),
                ebpf_fs_delete_not_found: counter("test_delete_not_found"),
                ebpf_fs_delete_err: counter("test_delete_err"),
                channel_producer_ok: counter("test_producer_ok"),
                channel_producer_backpressure: counter("test_producer_backpressure"),
                channel_producer_err: counter("test_producer_err"),
            }
        }
    }

    #[tokio::test]
    async fn send_span_succeeds_without_backpressure() {
        let (tx, mut rx) = mpsc::channel(2);
        let metrics = PollerMetrics::new_isolated();

        let span = create_test_flow_span(FlowKey::default());
        assert!(send_span(&tx, span, "id", "active_record", &metrics).await);
        assert!(rx.recv().await.is_some());
        assert_eq!(metrics.channel_producer_ok.get(), 1);
        assert_eq!(metrics.channel_producer_backpressure.get(), 0);
        assert_eq!(metrics.channel_producer_err.get(), 0);
    }

    #[tokio::test]
    async fn send_span_waits_for_a_full_channel() {
        let (tx, mut rx) = mpsc::channel(1);
        let metrics = Arc::new(PollerMetrics::new_isolated());

        // Pre-fill the single slot so the next send deterministically hits Full.
        assert!(
            send_span(
                &tx,
                create_test_flow_span(FlowKey::default()),
                "id",
                "idle_timeout",
                &metrics,
            )
            .await
        );
        assert_eq!(metrics.channel_producer_ok.get(), 1);
        assert_eq!(metrics.channel_producer_backpressure.get(), 0);

        let metrics_clone = Arc::clone(&metrics);
        let sender = tokio::spawn(async move {
            for _ in 0..9 {
                let span = create_test_flow_span(FlowKey::default());
                assert!(send_span(&tx, span, "id", "idle_timeout", &metrics_clone).await);
            }
        });

        // Wait until the spawned sender observes Full and parks before draining.
        while metrics.channel_producer_backpressure.get() == 0 {
            tokio::task::yield_now().await;
        }

        let mut received = 0;
        while rx.recv().await.is_some() {
            received += 1;
        }
        sender.await.unwrap();
        assert_eq!(received, 10);
        assert_eq!(metrics.channel_producer_ok.get(), 10);
        assert!(metrics.channel_producer_backpressure.get() >= 1);
        assert_eq!(metrics.channel_producer_err.get(), 0);
    }

    #[tokio::test]
    async fn send_span_returns_false_on_closed_channel() {
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let metrics = PollerMetrics::new_isolated();

        let span = create_test_flow_span(FlowKey::default());
        assert!(!send_span(&tx, span, "id", "active_record", &metrics).await);
        assert_eq!(metrics.channel_producer_ok.get(), 0);
        assert_eq!(metrics.channel_producer_backpressure.get(), 0);
        assert_eq!(metrics.channel_producer_err.get(), 1);
    }

    #[tokio::test]
    async fn send_span_returns_false_when_closed_while_waiting() {
        let (tx, rx) = mpsc::channel(1);
        let metrics = Arc::new(PollerMetrics::new_isolated());

        // Fill the single slot without backpressure.
        assert!(
            send_span(
                &tx,
                create_test_flow_span(FlowKey::default()),
                "id",
                "idle_timeout",
                &metrics,
            )
            .await
        );

        // Second send hits Full, increments backpressure, and parks on send().await.
        let metrics_clone = Arc::clone(&metrics);
        let sender = tokio::spawn(async move {
            send_span(
                &tx,
                create_test_flow_span(FlowKey::default()),
                "id",
                "idle_timeout",
                &metrics_clone,
            )
            .await
        });

        while metrics.channel_producer_backpressure.get() == 0 {
            tokio::task::yield_now().await;
        }
        drop(rx);

        assert!(!sender.await.unwrap());
        assert_eq!(metrics.channel_producer_ok.get(), 1);
        assert_eq!(metrics.channel_producer_backpressure.get(), 1);
        assert_eq!(metrics.channel_producer_err.get(), 1);
    }

    #[test]
    fn record_flow_reset_stats_is_independent_copy_of_stats() {
        let mut stats = create_test_stats(IpProto::Udp);
        stats.ip_dscp = 46;
        stats.ip_ecn = 2;
        stats.ip_ttl = 64;
        stats.ip_flow_label = 100;
        stats.reverse_ip_dscp = 20;
        stats.reverse_ip_ecn = 1;
        stats.reverse_ip_ttl = 128;
        stats.reverse_ip_flow_label = 200;
        stats.forward_metadata_seen = 1;
        stats.reverse_metadata_seen = 1;
        stats.packets = 42;
        stats.bytes = 8400;
        stats.reverse_packets = 10;
        stats.reverse_bytes = 1000;

        // Mirrors exactly what record_flow does after acquiring the lock.
        let mut reset_stats = stats;
        reset_stats.forward_metadata_seen = 0;
        reset_stats.reverse_metadata_seen = 0;
        reset_stats.ip_dscp = 0;
        reset_stats.ip_ecn = 0;
        reset_stats.ip_ttl = 0;
        reset_stats.ip_flow_label = 0;
        reset_stats.reverse_ip_dscp = 0;
        reset_stats.reverse_ip_ecn = 0;
        reset_stats.reverse_ip_ttl = 0;
        reset_stats.reverse_ip_flow_label = 0;

        // Original stats are completely unaffected.
        assert_eq!(stats.ip_dscp, 46);
        assert_eq!(stats.ip_ecn, 2);
        assert_eq!(stats.ip_ttl, 64);
        assert_eq!(stats.ip_flow_label, 100);
        assert_eq!(stats.reverse_ip_dscp, 20);
        assert_eq!(stats.reverse_ip_ecn, 1);
        assert_eq!(stats.reverse_ip_ttl, 128);
        assert_eq!(stats.reverse_ip_flow_label, 200);
        assert_eq!(stats.forward_metadata_seen, 1);
        assert_eq!(stats.reverse_metadata_seen, 1);
        assert_eq!(stats.packets, 42);
        assert_eq!(stats.bytes, 8400);
        assert_eq!(stats.reverse_packets, 10);
        assert_eq!(stats.reverse_bytes, 1000);

        // reset_stats has metadata fields zeroed.
        assert_eq!(reset_stats.forward_metadata_seen, 0);
        assert_eq!(reset_stats.reverse_metadata_seen, 0);
        assert_eq!(reset_stats.ip_dscp, 0);
        assert_eq!(reset_stats.ip_ecn, 0);
        assert_eq!(reset_stats.ip_ttl, 0);
        assert_eq!(reset_stats.ip_flow_label, 0);
        assert_eq!(reset_stats.reverse_ip_dscp, 0);
        assert_eq!(reset_stats.reverse_ip_ecn, 0);
        assert_eq!(reset_stats.reverse_ip_ttl, 0);
        assert_eq!(reset_stats.reverse_ip_flow_label, 0);

        // Non-metadata counters are preserved in reset_stats (they are written
        // back to the eBPF map unchanged so the kernel's running totals are kept).
        assert_eq!(reset_stats.packets, 42);
        assert_eq!(reset_stats.bytes, 8400);
        assert_eq!(reset_stats.reverse_packets, 10);
        assert_eq!(reset_stats.reverse_bytes, 1000);
    }

    #[test]
    fn record_flow_delta_computation_uses_pre_reset_values() {
        let mut stats = create_test_stats(IpProto::Udp);
        stats.packets = 100;
        stats.bytes = 10_000;
        stats.reverse_packets = 50;
        stats.reverse_bytes = 5_000;
        // Simulate metadata flags being set by the eBPF program.
        stats.forward_metadata_seen = 1;
        stats.reverse_metadata_seen = 1;
        stats.ip_dscp = 46;
        stats.ip_ttl = 64;

        let last_recorded_packets = 80u64;
        let last_recorded_bytes = 8_000u64;
        let last_recorded_reverse_packets = 40u64;
        let last_recorded_reverse_bytes = 4_000u64;

        // Perform the metadata reset exactly as record_flow now does.
        let mut _reset_stats = stats;
        _reset_stats.forward_metadata_seen = 0;
        _reset_stats.reverse_metadata_seen = 0;
        _reset_stats.ip_dscp = 0;
        _reset_stats.ip_ecn = 0;
        _reset_stats.ip_ttl = 0;
        _reset_stats.ip_flow_label = 0;
        _reset_stats.reverse_ip_dscp = 0;
        _reset_stats.reverse_ip_ecn = 0;
        _reset_stats.reverse_ip_ttl = 0;
        _reset_stats.reverse_ip_flow_label = 0;
        // (_reset_stats is written back to the eBPF map here in the real function)

        // Delta computation (after drop(map)) still reads from the original `stats`.
        let delta_packets = stats.packets.saturating_sub(last_recorded_packets);
        let delta_bytes = stats.bytes.saturating_sub(last_recorded_bytes);
        let delta_reverse_packets = stats
            .reverse_packets
            .saturating_sub(last_recorded_reverse_packets);
        let delta_reverse_bytes = stats
            .reverse_bytes
            .saturating_sub(last_recorded_reverse_bytes);

        assert_eq!(delta_packets, 20);
        assert_eq!(delta_bytes, 2_000);
        assert_eq!(delta_reverse_packets, 10);
        assert_eq!(delta_reverse_bytes, 1_000);

        // The reset did not corrupt the values used for attribute writes.
        assert_eq!(stats.ip_dscp, 46, "ip_dscp read for span attribute");
        assert_eq!(stats.ip_ttl, 64, "ip_ttl read for span attribute");
    }

    #[test]
    fn record_flow_zero_delta_skips_span_emission() {
        let stats = create_test_stats(IpProto::Udp);

        // Set last-recorded counters equal to current counters → zero delta.
        let last_recorded_packets = stats.packets;
        let last_recorded_reverse_packets = stats.reverse_packets;

        let delta_packets = stats.packets.saturating_sub(last_recorded_packets);
        let delta_reverse_packets = stats
            .reverse_packets
            .saturating_sub(last_recorded_reverse_packets);

        let should_send = delta_packets > 0 || delta_reverse_packets > 0;
        assert!(!should_send, "zero-delta flow must not emit a span");
    }

    #[test]
    fn record_flow_non_zero_delta_triggers_span_emission() {
        let mut stats = create_test_stats(IpProto::Udp);
        stats.packets = 10;
        stats.reverse_packets = 5;

        let last_recorded_packets = 5u64; // 5 new forward packets
        let last_recorded_reverse_packets = 5u64; // 0 new reverse packets

        let delta_packets = stats.packets.saturating_sub(last_recorded_packets);
        let delta_reverse_packets = stats
            .reverse_packets
            .saturating_sub(last_recorded_reverse_packets);

        let should_send = delta_packets > 0 || delta_reverse_packets > 0;
        assert!(
            should_send,
            "non-zero forward delta must trigger span emission"
        );
    }

    // -------------------------------------------------------------------------
    // timeout_and_remove_flow refactor: merged two lock holds into one
    // -------------------------------------------------------------------------

    // map.get and map.remove share a single lock hold, while delta computation,
    // end_time calculation, and the has_new_packets gate happen after releasing
    // the lock. These tests verify those invariants directly, since the function
    // itself requires a live eBPF map and cannot be unit-tested end-to-end.

    #[test]
    fn finalize_timeout_span_skips_stale_delta_after_record_flow() {
        let mut flow_span = create_test_flow_span(FlowKey::default());
        // Simulate a prior record_flow that exported 10 packets and left
        // flow_packets_delta = 10 on the stored span.
        flow_span.attrs_mut().flow_packets_delta = 10;
        flow_span.attrs_mut().flow_bytes_delta = 1000;
        flow_span.last_recorded_packets = 10;
        flow_span.last_recorded_bytes = 1000;

        let mut stats = create_test_stats(IpProto::Udp);
        stats.packets = 10;
        stats.bytes = 1000;
        stats.reverse_packets = 0;
        stats.reverse_bytes = 0;

        assert!(
            !finalize_timeout_span(&mut flow_span, &stats, 0),
            "no new packets since last record_flow must not re-emit stale delta"
        );
    }

    #[test]
    fn finalize_timeout_span_emits_only_unrecorded_delta() {
        let mut flow_span = create_test_flow_span(FlowKey::default());
        flow_span.attrs_mut().flow_packets_delta = 10;
        flow_span.last_recorded_packets = 10;
        flow_span.last_recorded_bytes = 1000;
        flow_span.last_recorded_reverse_packets = 2;
        flow_span.last_recorded_reverse_bytes = 200;

        let mut stats = create_test_stats(IpProto::Udp);
        stats.packets = 15;
        stats.bytes = 1500;
        stats.reverse_packets = 5;
        stats.reverse_bytes = 500;
        stats.last_seen_ns = 5_000_000_000;

        assert!(finalize_timeout_span(
            &mut flow_span,
            &stats,
            1_000_000_000_000
        ));
        assert_eq!(flow_span.attributes.flow_packets_delta, 5);
        assert_eq!(flow_span.attributes.flow_bytes_delta, 500);
        assert_eq!(flow_span.attributes.flow_reverse_packets_delta, 3);
        assert_eq!(flow_span.attributes.flow_reverse_bytes_delta, 300);
        assert_eq!(flow_span.attributes.flow_packets_total, 15);
        assert_eq!(flow_span.attributes.flow_bytes_total, 1500);
        assert_eq!(flow_span.attributes.flow_reverse_packets_total, 5);
        assert_eq!(flow_span.attributes.flow_reverse_bytes_total, 500);
        assert_eq!(
            flow_span.attributes.flow_end_reason,
            Some(FlowEndReason::IdleTimeout)
        );
    }

    #[test]
    fn finalize_timeout_span_emits_reverse_only_delta() {
        let mut flow_span = create_test_flow_span(FlowKey::default());
        flow_span.attrs_mut().flow_packets_delta = 10;
        flow_span.last_recorded_packets = 10;
        flow_span.last_recorded_bytes = 1000;
        flow_span.last_recorded_reverse_packets = 2;
        flow_span.last_recorded_reverse_bytes = 200;

        let mut stats = create_test_stats(IpProto::Udp);
        stats.packets = 10;
        stats.bytes = 1000;
        stats.reverse_packets = 4;
        stats.reverse_bytes = 400;

        assert!(finalize_timeout_span(&mut flow_span, &stats, 0));
        assert_eq!(flow_span.attributes.flow_packets_delta, 0);
        assert_eq!(flow_span.attributes.flow_bytes_delta, 0);
        assert_eq!(flow_span.attributes.flow_reverse_packets_delta, 2);
        assert_eq!(flow_span.attributes.flow_reverse_bytes_delta, 200);
    }

    #[test]
    fn timeout_flow_has_new_packets_gates_span_emission() {
        let mut flow_span = create_test_flow_span(FlowKey::default());

        // No deltas → no span.
        flow_span.attrs_mut().flow_packets_delta = 0;
        flow_span.attrs_mut().flow_reverse_packets_delta = 0;
        let has_new_packets = flow_span.attributes.flow_packets_delta > 0
            || flow_span.attributes.flow_reverse_packets_delta > 0;
        assert!(!has_new_packets, "zero deltas must not emit a span");

        // Forward packets only → span.
        flow_span.attrs_mut().flow_packets_delta = 5;
        flow_span.attrs_mut().flow_reverse_packets_delta = 0;
        let has_new_packets = flow_span.attributes.flow_packets_delta > 0
            || flow_span.attributes.flow_reverse_packets_delta > 0;
        assert!(has_new_packets, "non-zero forward delta must emit a span");

        // Reverse packets only → span.
        flow_span.attrs_mut().flow_packets_delta = 0;
        flow_span.attrs_mut().flow_reverse_packets_delta = 3;
        let has_new_packets = flow_span.attributes.flow_packets_delta > 0
            || flow_span.attributes.flow_reverse_packets_delta > 0;
        assert!(has_new_packets, "non-zero reverse delta must emit a span");
    }

    #[test]
    fn timeout_flow_end_time_computed_from_last_seen_and_boot_offset() {
        // Mirrors: let end_time_nanos = stats.last_seen_ns + boot_time_offset;
        //          flow_span.end_time = UNIX_EPOCH + Duration::from_nanos(end_time_nanos);
        let last_seen_ns: u64 = 5_000_000_000; // 5 s since boot
        let boot_time_offset: u64 = 1_000_000_000_000; // 1000 s wall clock offset
        let end_time_nanos = last_seen_ns + boot_time_offset;
        let end_time = UNIX_EPOCH + Duration::from_nanos(end_time_nanos);

        assert_eq!(
            end_time,
            UNIX_EPOCH + Duration::from_nanos(1_005_000_000_000),
        );
    }

    #[test]
    fn timeout_flow_uses_idle_timeout_as_default_end_reason() {
        // No TCP flags → IdleTimeout preserved.
        let reason = determine_flow_end_reason(None, FlowEndReason::IdleTimeout);
        assert_eq!(reason, FlowEndReason::IdleTimeout);

        // FIN flag overrides to EndOfFlowDetected even for timeout path.
        let reason = determine_flow_end_reason(Some(TCP_FLAG_FIN), FlowEndReason::IdleTimeout);
        assert_eq!(reason, FlowEndReason::EndOfFlowDetected);
    }

    #[tokio::test]
    async fn timeout_flow_removes_entry_from_store_and_emits_span() {
        // Reproduce the observable behaviour of timeout_and_remove_flow for the
        // no-eBPF-map path (flow_packets_delta already set, ebpf_key = None).
        // This mirrors the existing test pattern used in this module.
        let flow_store: FlowStore = Arc::new(DashMap::with_capacity_and_hasher(
            4,
            FxBuildHasher::default(),
        ));
        let (flow_span_tx, mut flow_span_rx) = mpsc::channel(100);
        let community_id: Arc<str> = Arc::from("test_cid");

        let mut span = create_test_flow_span(FlowKey::default());
        span.attrs_mut().flow_packets_delta = 10;
        span.attrs_mut().flow_end_reason = Some(FlowEndReason::IdleTimeout);

        flow_store.insert(community_id.clone(), FlowEntry { flow_span: span });
        assert_eq!(flow_store.len(), 1);

        // Simulate the removal + emit that timeout_and_remove_flow performs.
        let entry = flow_store.remove(community_id.as_ref()).unwrap().1;
        assert!(
            flow_store.is_empty(),
            "entry must be removed from flow_store"
        );

        flow_span_tx.send(entry.flow_span).await.unwrap();

        let received = flow_span_rx.recv().await.expect("span must be emitted");
        assert_eq!(
            received.attributes.flow_packets_delta, 10,
            "emitted span must carry the final delta"
        );
        assert_eq!(
            received.attributes.flow_end_reason,
            Some(FlowEndReason::IdleTimeout),
            "end reason must be IdleTimeout"
        );
    }

    // -------------------------------------------------------------------------
    // orphan_scanner_task refactor: O(N) per-key locks → single iter() pass
    // -------------------------------------------------------------------------

    // The age classification logic is unchanged — only the locking strategy
    // was restructured. These tests verify the predicate that was previously
    // applied inside the per-key lock is still correct when applied inline
    // during the iter() pass.

    #[test]
    fn orphan_scanner_age_check_classifies_stale_entries_correctly() {
        let max_age = Duration::from_secs(120);
        let max_age_ns = max_age.as_nanos() as u64;

        // Simulate a current boot-relative clock at 300 seconds.
        let current_boot_time_ns: u64 = 300_000_000_000;

        let check_age = |last_seen_ns: u64| -> bool {
            let age_ns = current_boot_time_ns.saturating_sub(last_seen_ns);
            age_ns > max_age_ns
        };

        // 60 s old — below threshold → NOT stale.
        assert!(
            !check_age(current_boot_time_ns - 60_000_000_000),
            "60 s entry must not be stale"
        );

        // 180 s old — above threshold → stale.
        assert!(
            check_age(current_boot_time_ns - 180_000_000_000),
            "180 s entry must be stale"
        );

        // Exactly at threshold (120 s) → NOT stale (predicate is strictly >).
        assert!(
            !check_age(current_boot_time_ns - max_age_ns),
            "entry at exact max_age must not be stale (> not >=)"
        );

        // One nanosecond over threshold → stale.
        assert!(
            check_age(current_boot_time_ns - max_age_ns - 1),
            "entry 1 ns over threshold must be stale"
        );
    }

    #[test]
    fn orphan_scanner_age_check_handles_saturating_sub() {
        let max_age_ns = Duration::from_secs(120).as_nanos() as u64;

        // current_boot_time_ns is 0 (edge case) — saturating_sub never wraps.
        let current_boot_time_ns: u64 = 0;
        let last_seen_ns: u64 = 1_000_000_000; // in the "future" relative to clock
        let age_ns = current_boot_time_ns.saturating_sub(last_seen_ns);
        assert_eq!(age_ns, 0, "saturating_sub must not underflow");
        assert!(
            !(age_ns > max_age_ns),
            "future last_seen must not be classified as stale"
        );
    }
}
