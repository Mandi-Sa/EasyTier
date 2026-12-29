use std::{
    collections::VecDeque,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicUsize, Ordering},
    },
    time::Duration,
};

use futures::SinkExt;
use parking_lot::Mutex;
use tokio::{
    sync::{
        Notify, OwnedSemaphorePermit, Semaphore,
        mpsc::{Receiver, Sender, channel, error::TrySendError},
    },
    task::JoinHandle,
};

use std::net::IpAddr;

use crate::{
    foundation::time::{Instant, timeout},
    packet::{
        PacketType, ZCPacket,
        ip::{IP_PROTO_TCP, parse_ip_packet},
    },
    peers::traffic_metrics::{TrafficKind, traffic_kind},
    proto::common::TunnelInfo,
    tunnel::{Tunnel, TunnelError, ZCPacketSink, ZCPacketStream},
};

#[derive(Clone, Copy, PartialEq, Eq)]
struct PureTcpAckInfo {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
}

/// Strictly match a pure cumulative TCP ACK carrying zero payload, zero TCP
/// options (so SACK blocks and TCP timestamps are never dropped), and only the
/// ACK flag (never touching SYN/FIN/RST/PSH/URG/ECE/CWR).
fn parse_pure_tcp_ack(packet: &ZCPacket) -> Option<PureTcpAckInfo> {
    packet.flow_hash?;
    let hdr = packet.peer_manager_header()?;
    if hdr.packet_type != PacketType::Data as u8 || hdr.is_encrypted() {
        return None;
    }
    let ip = parse_ip_packet(packet.payload())?;
    if ip.is_fragment || !ip.has_valid_length || ip.protocol != IP_PROTO_TCP {
        return None;
    }
    let tcp = ip.transport_payload;
    if tcp.len() != 20 {
        // Rejects both non-empty payloads and packets with TCP options (e.g. SACK/TS).
        return None;
    }
    let doff = ((tcp[12] >> 4) as usize) * 4;
    if doff != 20 || tcp[13] != 0x10 {
        return None;
    }
    Some(PureTcpAckInfo {
        src_ip: ip.src_ip,
        dst_ip: ip.dst_ip,
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
    })
}

fn can_coalesce_pure_ack(older: &ZCPacket, newer: &ZCPacket) -> bool {
    if older.flow_hash != newer.flow_hash {
        return false;
    }
    let (Some(old), Some(new)) = (parse_pure_tcp_ack(older), parse_pure_tcp_ack(newer)) else {
        return false;
    };
    old.src_ip == new.src_ip
        && old.dst_ip == new.dst_ip
        && old.src_port == new.src_port
        && old.dst_port == new.dst_port
        && old.seq == new.seq
        && (new.ack.wrapping_sub(old.ack) as i32) > 0
}

const ORDINARY_QUEUE_CAPACITY: usize = 32;
pub(crate) const NETWORK_QUEUE_SLOTS: usize = 480;

#[cfg(feature = "test-utils")]
thread_local! {
    static QUEUE_CLOCK: std::cell::Cell<fn() -> Instant> = const { std::cell::Cell::new(Instant::now) };
}

/// Override only packet age on a current-thread test runtime, including its spawned writers.
#[cfg(feature = "test-utils")]
#[doc(hidden)]
#[must_use]
pub fn use_queue_clock_for_test(now: fn() -> Instant) -> impl Drop {
    let previous = QUEUE_CLOCK.replace(now);
    guarden::guard::ContextGuard::new(previous, |clock| QUEUE_CLOCK.set(clock))
}

fn queue_now() -> Instant {
    #[cfg(feature = "test-utils")]
    {
        QUEUE_CLOCK.get()()
    }
    #[cfg(not(feature = "test-utils"))]
    Instant::now()
}

struct QueuedPacket {
    packet: ZCPacket,
    _slot: Option<OwnedSemaphorePermit>,
    enqueued_at: Option<Instant>,
}

pub(crate) fn is_heartbeat(packet: &ZCPacket) -> bool {
    packet.peer_manager_header().is_some_and(|header| {
        header.packet_type == PacketType::Ping as u8 || header.packet_type == PacketType::Pong as u8
    })
}

fn can_expire(packet: &ZCPacket) -> bool {
    let Some(header) = packet.peer_manager_header() else {
        return false;
    };
    if header.packet_type == PacketType::ForeignNetworkPacket as u8 {
        return !header.is_encrypted()
            && packet
                .foreign_network_inner_packet_type()
                .is_some_and(|kind| traffic_kind(kind) == TrafficKind::Data);
    }
    traffic_kind(header.packet_type) == TrafficKind::Data
}

const CONTROL_BUCKET: usize = 0;
const UNHASHED_DATA_BUCKET: usize = 1;
const FLOW_HASH_BUCKETS: usize = 128;
const TOTAL_FAIR_BUCKETS: usize = UNHASHED_DATA_BUCKET + 1 + FLOW_HASH_BUCKETS;
/// RFC 8290 FQ-CoDel default DRR quantum (1 Ethernet MTU).
const DRR_QUANTUM_BYTES: i32 = 1514;
const MIN_PACKET_CHARGE_BYTES: usize = 64;

fn flow_bucket_for(packet: &ZCPacket) -> usize {
    if !can_expire(packet) {
        return CONTROL_BUCKET;
    }
    match packet.flow_hash {
        Some(hash) => {
            UNHASHED_DATA_BUCKET + 1 + (hash.as_u64() as usize % FLOW_HASH_BUCKETS)
        }
        None => UNHASHED_DATA_BUCKET,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FlowList {
    Inactive,
    New,
    Old,
}

struct FlowBucket {
    queue: VecDeque<QueuedPacket>,
    deficit: i32,
    list: FlowList,
}

impl FlowBucket {
    fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            deficit: 0,
            list: FlowList::Inactive,
        }
    }
}

struct FairQueueInner {
    buckets: Vec<FlowBucket>,
    new_flows: VecDeque<u16>,
    old_flows: VecDeque<u16>,
    len: usize,
    closed: bool,
    senders_closed: bool,
}

impl FairQueueInner {
    fn new() -> Self {
        let mut buckets = Vec::with_capacity(TOTAL_FAIR_BUCKETS);
        for _ in 0..TOTAL_FAIR_BUCKETS {
            buckets.push(FlowBucket::new());
        }
        Self {
            buckets,
            new_flows: VecDeque::new(),
            old_flows: VecDeque::new(),
            len: 0,
            closed: false,
            senders_closed: false,
        }
    }

    fn pop_from_list(&mut self, from_new: bool) -> Option<QueuedPacket> {
        loop {
            let bucket_id = if from_new {
                self.new_flows.pop_front()
            } else {
                self.old_flows.pop_front()
            }?;
            let idx = bucket_id as usize;
            let bucket = &mut self.buckets[idx];
            if bucket.queue.is_empty() {
                if from_new {
                    // RFC 8290 §4.1: move drained new flow to old_flows so a
                    // bursty flow cannot repeatedly reclaim new-flow priority.
                    bucket.list = FlowList::Old;
                    self.old_flows.push_back(bucket_id);
                } else {
                    bucket.list = FlowList::Inactive;
                    bucket.deficit = 0;
                }
                continue;
            }
            if bucket.deficit <= 0 {
                bucket.deficit += DRR_QUANTUM_BYTES;
                bucket.list = FlowList::Old;
                self.old_flows.push_back(bucket_id);
                continue;
            }
            let item = bucket.queue.pop_front().unwrap();
            self.len -= 1;
            let charge = item.packet.buf_len().max(MIN_PACKET_CHARGE_BYTES) as i32;
            bucket.deficit -= charge;
            if bucket.queue.is_empty() {
                if from_new {
                    bucket.list = FlowList::Old;
                    self.old_flows.push_back(bucket_id);
                } else {
                    bucket.list = FlowList::Inactive;
                    bucket.deficit = 0;
                }
            } else if bucket.deficit > 0 {
                if from_new {
                    self.new_flows.push_front(bucket_id);
                } else {
                    self.old_flows.push_front(bucket_id);
                }
            } else {
                bucket.deficit += DRR_QUANTUM_BYTES;
                bucket.list = FlowList::Old;
                self.old_flows.push_back(bucket_id);
            }
            return Some(item);
        }
    }

    fn pop(&mut self) -> Option<QueuedPacket> {
        self.pop_from_list(true).or_else(|| self.pop_from_list(false))
    }
}

struct FairQueue {
    inner: Mutex<FairQueueInner>,
    len: AtomicUsize,
    notify: Notify,
}

impl FairQueue {
    fn new() -> Self {
        Self {
            inner: Mutex::new(FairQueueInner::new()),
            len: AtomicUsize::new(0),
            notify: Notify::new(),
        }
    }

    fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }

    fn is_closed(&self) -> bool {
        self.inner.lock().closed
    }

    fn try_push(&self, item: QueuedPacket) -> Result<(), TrySendError<QueuedPacket>> {
        let bucket_idx = flow_bucket_for(&item.packet);
        let mut inner = self.inner.lock();
        if inner.closed {
            return Err(TrySendError::Closed(item));
        }
        let mut coalesced = false;
        let became_active = {
            let bucket = &mut inner.buckets[bucket_idx];
            if let Some(tail) = bucket.queue.back_mut()
                && can_coalesce_pure_ack(&tail.packet, &item.packet)
            {
                // Replace the superseded pure cumulative ACK in place while
                // releasing the incoming semaphore permit immediately.
                tail.packet = item.packet;
                coalesced = true;
                false
            } else {
                bucket.queue.push_back(item);
                if bucket.list == FlowList::Inactive {
                    bucket.list = FlowList::New;
                    bucket.deficit = DRR_QUANTUM_BYTES;
                    true
                } else {
                    false
                }
            }
        };
        if !coalesced {
            if became_active {
                inner.new_flows.push_back(bucket_idx as u16);
            }
            inner.len += 1;
            self.len.store(inner.len, Ordering::Relaxed);
        }
        drop(inner);
        self.notify.notify_one();
        Ok(())
    }

    /// RFC 8290 §4.2 drop-from-longest-flow: when the connection send budget is
    /// exhausted, evict the head droppable data packet from the longest other
    /// flow bucket and reuse its semaphore permit so a single bulk elephant
    /// flow cannot tail-drop sparse interactive flows or control traffic.
    fn evict_longest_for(&self, incoming: &ZCPacket) -> Option<OwnedSemaphorePermit> {
        if incoming.batch_len() > 1 {
            return None;
        }
        let target_idx = flow_bucket_for(incoming);
        let evicted = {
            let mut inner = self.inner.lock();
            if inner.closed {
                return None;
            }
            let target_len = inner.buckets[target_idx].queue.len();
            let mut fat_idx = None;
            let mut fat_len = target_len + 1;
            for (idx, bucket) in inner.buckets.iter().enumerate() {
                if idx == target_idx || idx == CONTROL_BUCKET {
                    continue;
                }
                if bucket.queue.len() > fat_len {
                    fat_len = bucket.queue.len();
                    fat_idx = Some(idx);
                }
            }
            let fat_idx = fat_idx?;
            let bucket = &mut inner.buckets[fat_idx];
            let pos = bucket.queue.iter().position(|item| can_expire(&item.packet))?;
            let evicted = bucket.queue.remove(pos)?;
            inner.len -= 1;
            self.len.store(inner.len, Ordering::Relaxed);
            evicted
        };
        tracing::trace!(target_idx, "evicted head packet from longest flow bucket");
        evicted._slot
    }

    fn try_pop(&self) -> Option<QueuedPacket> {
        let mut inner = self.inner.lock();
        let item = inner.pop()?;
        self.len.store(inner.len, Ordering::Relaxed);
        Some(item)
    }

    async fn recv(&self) -> Option<QueuedPacket> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(item) = self.try_pop() {
                return Some(item);
            }
            {
                let inner = self.inner.lock();
                if inner.len == 0 && (inner.closed || inner.senders_closed) {
                    return None;
                }
            }
            notified.await;
        }
    }

    fn close_receiver(&self) {
        let drained: Vec<QueuedPacket> = {
            let mut inner = self.inner.lock();
            inner.closed = true;
            let mut out = Vec::with_capacity(inner.len);
            for bucket in &mut inner.buckets {
                out.extend(bucket.queue.drain(..));
                bucket.list = FlowList::Inactive;
                bucket.deficit = 0;
            }
            inner.new_flows.clear();
            inner.old_flows.clear();
            inner.len = 0;
            self.len.store(0, Ordering::Relaxed);
            out
        };
        self.notify.notify_waiters();
        drop(drained);
    }

    fn close_senders(&self) {
        self.inner.lock().senders_closed = true;
        self.notify.notify_waiters();
    }
}

struct FairSenderGuard(Arc<FairQueue>);

impl Drop for FairSenderGuard {
    fn drop(&mut self) {
        self.0.close_senders();
    }
}

enum OutboundQueue<'a> {
    Mpsc(&'a Sender<QueuedPacket>),
    Fair(&'a FairQueue),
}

impl OutboundQueue<'_> {
    fn try_send(&self, item: QueuedPacket) -> Result<(), TrySendError<QueuedPacket>> {
        match self {
            OutboundQueue::Mpsc(sender) => sender.try_send(item),
            OutboundQueue::Fair(fair) => fair.try_push(item),
        }
    }

    async fn send(&self, item: QueuedPacket) -> Result<(), TunnelError> {
        match self {
            OutboundQueue::Mpsc(sender) => match sender.try_send(item) {
                Ok(()) => Ok(()),
                Err(TrySendError::Full(item)) => {
                    sender.send(item).await.map_err(|_| TunnelError::Shutdown)
                }
                Err(TrySendError::Closed(_)) => Err(TunnelError::Shutdown),
            },
            OutboundQueue::Fair(fair) => fair.try_push(item).map_err(|e| match e {
                TrySendError::Full(_) => TunnelError::BufferFull,
                TrySendError::Closed(_) => TunnelError::Shutdown,
            }),
        }
    }
}

#[derive(Clone)]
pub struct MpscTunnelSender {
    sender: Sender<QueuedPacket>,
    fair_queue: Option<Arc<FairSenderGuard>>,
    heartbeat: Option<Sender<QueuedPacket>>,
    base_slots: Option<Arc<Semaphore>>,
    network_slots: Option<Arc<Semaphore>>,
    max_queue_delay_us: Option<Arc<AtomicU32>>,
}

impl MpscTunnelSender {
    pub(crate) fn set_network_slots(&mut self, slots: Arc<Semaphore>) {
        self.network_slots = Some(slots);
    }

    pub(crate) fn set_max_queue_delay_us(&self, delay: u32) {
        if let Some(max_queue_delay_us) = &self.max_queue_delay_us {
            max_queue_delay_us.store(delay, Ordering::Relaxed);
        }
    }

    fn prepare(&self, packet: ZCPacket) -> Result<(OutboundQueue<'_>, QueuedPacket), TunnelError> {
        if let Some(heartbeat) = &self.heartbeat
            && is_heartbeat(&packet)
        {
            return Ok((
                OutboundQueue::Mpsc(heartbeat),
                QueuedPacket {
                    packet,
                    _slot: None,
                    enqueued_at: None,
                },
            ));
        }
        if let Some(fair) = &self.fair_queue {
            if fair.0.is_closed() {
                return Err(TunnelError::Shutdown);
            }
        } else if self.sender.is_closed() {
            return Err(TunnelError::Shutdown);
        }
        let slot = if let Some(base_slots) = &self.base_slots {
            Some(
                base_slots
                    .clone()
                    .try_acquire_owned()
                    .ok()
                    .or_else(|| {
                        self.network_slots
                            .as_ref()?
                            .clone()
                            .try_acquire_owned()
                            .ok()
                    })
                    .or_else(|| self.fair_queue.as_ref()?.0.evict_longest_for(&packet))
                    .ok_or(TunnelError::BufferFull)?,
            )
        } else {
            None
        };
        let enqueued_at = (slot.is_some() && can_expire(&packet)).then(queue_now);
        let queue = match &self.fair_queue {
            Some(fair) => OutboundQueue::Fair(&fair.0),
            None => OutboundQueue::Mpsc(&self.sender),
        };
        Ok((
            queue,
            QueuedPacket {
                packet,
                _slot: slot,
                enqueued_at,
            },
        ))
    }

    pub async fn send(&self, item: ZCPacket) -> Result<(), TunnelError> {
        let (queue, item) = self.prepare(item)?;
        queue.send(item).await
    }

    pub fn try_send(&self, item: ZCPacket) -> Result<(), TunnelError> {
        let (queue, item) = self.prepare(item)?;
        queue.try_send(item).map_err(|e| match e {
            TrySendError::Full(_) => TunnelError::BufferFull,
            TrySendError::Closed(_) => TunnelError::Shutdown,
        })
    }

    pub(crate) fn should_yield_after_send(&self) -> bool {
        // Start the handoff while half the base allowance remains. A
        // producer doing additional asynchronous route lookups can exhaust
        // its cooperative budget before it reaches the full allowance.
        let queued = match &self.fair_queue {
            Some(fair) => fair.0.len(),
            None => self.sender.max_capacity() - self.sender.capacity(),
        };
        queued == ORDINARY_QUEUE_CAPACITY / 2 || queued == ORDINARY_QUEUE_CAPACITY
    }
}

/// Only connection writers expand batches. Internal RPC rings keep one entry
/// per RPC. Ordinary fragments stay FIFO, including pre-encrypted relay traffic.
pub(crate) struct MpscTunnelReceiver {
    receiver: Receiver<QueuedPacket>,
    fair_queue: Option<Arc<FairQueue>>,
    heartbeat: Option<Receiver<QueuedPacket>>,
    max_queue_delay_us: Option<Arc<AtomicU32>>,
    pending: std::vec::IntoIter<ZCPacket>,
}

impl MpscTunnelReceiver {
    pub(crate) fn channel(connection: bool) -> (MpscTunnelSender, Self) {
        let (sender, receiver) = channel(if connection { 1 } else { ORDINARY_QUEUE_CAPACITY });
        let fair_queue = connection.then(|| Arc::new(FairQueue::new()));
        let (heartbeat_tx, heartbeat_rx) = if connection {
            let (tx, rx) = channel(8);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let max_queue_delay_us = connection.then(|| Arc::new(AtomicU32::new(0)));
        (
            MpscTunnelSender {
                sender,
                fair_queue: fair_queue
                    .as_ref()
                    .map(|q| Arc::new(FairSenderGuard(q.clone()))),
                heartbeat: heartbeat_tx,
                base_slots: connection.then(|| Arc::new(Semaphore::new(ORDINARY_QUEUE_CAPACITY))),
                network_slots: None,
                max_queue_delay_us: max_queue_delay_us.clone(),
            },
            Self {
                receiver,
                fair_queue,
                heartbeat: heartbeat_rx,
                max_queue_delay_us,
                pending: Vec::new().into_iter(),
            },
        )
    }

    fn dequeue(&mut self, queued: QueuedPacket) -> Option<ZCPacket> {
        if let Some(enqueued_at) = queued.enqueued_at
            && let Some(max_queue_delay_us) = &self.max_queue_delay_us
        {
            let limit_us = max_queue_delay_us.load(Ordering::Relaxed);
            let age = queue_now().saturating_duration_since(enqueued_at);
            if limit_us != 0 && age > Duration::from_micros(limit_us.into()) {
                tracing::trace!(?age, limit_us, "dropping expired peer send packet");
                return None;
            }
        }

        let QueuedPacket { mut packet, .. } = queued;
        if self.heartbeat.is_some() {
            self.pending = packet.take_batch();
        }
        Some(packet)
    }

    fn try_recv(&mut self) -> Option<ZCPacket> {
        loop {
            if let Some(heartbeat) = &mut self.heartbeat
                && let Ok(packet) = heartbeat.try_recv()
            {
                return Some(packet.packet);
            }
            if let Some(packet) = self.pending.next() {
                if self.pending.as_slice().is_empty() {
                    self.pending = Vec::new().into_iter();
                }
                return Some(packet);
            }
            let queued = match &self.fair_queue {
                Some(fair) => fair.try_pop()?,
                None => self.receiver.try_recv().ok()?,
            };
            if let Some(packet) = self.dequeue(queued) {
                return Some(packet);
            }
        }
    }

    pub(crate) async fn recv(&mut self) -> Option<ZCPacket> {
        loop {
            if let Some(packet) = self.try_recv() {
                return Some(packet);
            }
            let queued = match (&mut self.heartbeat, &self.fair_queue) {
                (Some(heartbeat), Some(fair)) => {
                    tokio::select! {
                        biased;
                        packet = heartbeat.recv() => packet,
                        packet = fair.recv() => packet,
                    }
                }
                (Some(heartbeat), None) => {
                    tokio::select! {
                        biased;
                        packet = heartbeat.recv() => packet,
                        packet = self.receiver.recv() => packet,
                    }
                }
                (None, Some(fair)) => fair.recv().await,
                (None, None) => self.receiver.recv().await,
            }?;
            if let Some(packet) = self.dequeue(queued) {
                return Some(packet);
            }
        }
    }

    pub(crate) fn close(&mut self) {
        self.receiver.close();
        if let Some(fair) = &self.fair_queue {
            fair.close_receiver();
        }
        if let Some(heartbeat) = &mut self.heartbeat {
            heartbeat.close();
        }
    }
}

impl Drop for MpscTunnelReceiver {
    fn drop(&mut self) {
        self.close();
    }
}

pub struct MpscTunnel<T> {
    tx: Option<MpscTunnelSender>,
    tunnel: T,
    stream: Option<Pin<Box<dyn ZCPacketStream>>>,
    task: JoinHandle<()>,
}

impl<T: Tunnel> MpscTunnel<T> {
    pub fn new(tunnel: T, send_timeout: Option<Duration>) -> Self {
        Self::new_inner(tunnel, send_timeout, MpscTunnelReceiver::channel(false))
    }

    pub(crate) fn new_peer_conn(tunnel: T, send_timeout: Duration) -> Self {
        Self::new_inner(
            tunnel,
            Some(send_timeout),
            MpscTunnelReceiver::channel(true),
        )
    }

    fn new_inner(
        tunnel: T,
        send_timeout: Option<Duration>,
        (tx, mut rx): (MpscTunnelSender, MpscTunnelReceiver),
    ) -> Self {
        let (stream, mut sink) = tunnel.split();

        let task = tokio::spawn(async move {
            loop {
                if let Err(e) = Self::forward_one_round(&mut rx, &mut sink, send_timeout).await {
                    tracing::error!(?e, "forward error");
                    break;
                }
            }
            rx.close();
            drop(rx);
            let close_ret = timeout(Duration::from_secs(5), sink.close()).await;
            tracing::warn!(?close_ret, "mpsc close sink");
        });

        Self {
            tx: Some(tx),
            tunnel,
            stream: Some(stream),
            task,
        }
    }

    async fn forward_one_round(
        rx: &mut MpscTunnelReceiver,
        sink: &mut Pin<Box<dyn ZCPacketSink>>,
        send_timeout_ms: Option<Duration>,
    ) -> Result<(), TunnelError> {
        let item = rx.recv().await.ok_or(TunnelError::Shutdown)?;
        if let Some(timeout_ms) = send_timeout_ms {
            Self::forward_one_round_with_timeout(rx, sink, item, timeout_ms).await
        } else {
            Self::forward_one_round_no_timeout(rx, sink, item).await
        }
    }

    async fn forward_one_round_no_timeout(
        rx: &mut MpscTunnelReceiver,
        sink: &mut Pin<Box<dyn ZCPacketSink>>,
        initial_item: ZCPacket,
    ) -> Result<(), TunnelError> {
        let connection = rx.heartbeat.is_some();
        let heartbeat = connection && is_heartbeat(&initial_item);
        sink.feed(initial_item).await?;
        if heartbeat {
            return sink.flush().await;
        }

        // Bound each flush/timeout round; a large RPC must not own one
        // seven-second send future. Check for Ping/Pong between every fragment.
        let limit = if connection { 8 } else { usize::MAX };
        for _ in 1..limit {
            let Some(item) = rx.try_recv() else {
                break;
            };
            let heartbeat = connection && is_heartbeat(&item);
            if let Err(e) = sink.feed(item).await {
                tracing::error!(?e, "feed error");
                return Err(e);
            }
            if heartbeat {
                break;
            }
        }

        sink.flush().await
    }

    async fn forward_one_round_with_timeout(
        rx: &mut MpscTunnelReceiver,
        sink: &mut Pin<Box<dyn ZCPacketSink>>,
        initial_item: ZCPacket,
        timeout_ms: Duration,
    ) -> Result<(), TunnelError> {
        match timeout(timeout_ms, async move {
            Self::forward_one_round_no_timeout(rx, sink, initial_item).await
        })
        .await
        {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => {
                tracing::error!(?e, "forward error");
                Err(e)
            }
            Err(e) => {
                tracing::error!(?e, "forward timeout");
                Err(e.into())
            }
        }
    }

    pub fn get_stream(&mut self) -> Pin<Box<dyn ZCPacketStream>> {
        self.stream.take().unwrap()
    }

    pub fn get_sink(&self) -> MpscTunnelSender {
        self.tx.as_ref().unwrap().clone()
    }

    pub fn close(&mut self) {
        self.tx.take();
        self.task.abort();
    }

    pub fn tunnel_info(&self) -> Option<TunnelInfo> {
        self.tunnel.info()
    }
}

impl<T> Drop for MpscTunnel<T> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sender_falls_back_to_waiting_when_channel_is_full() {
        let (tx, mut rx) = channel(1);
        let sender = MpscTunnelSender {
            sender: tx,
            fair_queue: None,
            heartbeat: None,
            base_slots: None,
            network_slots: None,
            max_queue_delay_us: None,
        };
        sender
            .send(ZCPacket::new_with_payload(b"first"))
            .await
            .unwrap();

        let blocked_send = sender.send(ZCPacket::new_with_payload(b"second"));
        tokio::pin!(blocked_send);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut blocked_send)
                .await
                .is_err()
        );

        assert_eq!(rx.recv().await.unwrap().packet.payload(), b"first");
        tokio::time::timeout(Duration::from_secs(1), &mut blocked_send)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx.recv().await.unwrap().packet.payload(), b"second");
    }
    fn rpc_fragment(payload: &[u8]) -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(payload);
        packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
        packet
    }

    #[tokio::test(start_paused = true)]
    async fn expired_data_releases_shared_slots_and_preserves_control_and_fifo() {
        let network_slots = Arc::new(Semaphore::new(1));
        let (mut sender, mut receiver) = MpscTunnelReceiver::channel(true);
        sender.set_network_slots(network_slots.clone());
        let make_packet = |kind: PacketType, payload: &[u8]| {
            let mut packet = ZCPacket::new_with_payload(payload);
            packet.fill_peer_manager_hdr(1, 2, kind as u8);
            packet
        };
        sender
            .try_send(make_packet(PacketType::Data, b"no RTT sample"))
            .unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(receiver.recv().await.unwrap().payload(), b"no RTT sample");

        sender.set_max_queue_delay_us(50_000);
        sender
            .try_send(ZCPacket::batch(vec![
                rpc_fragment(b"rpc"),
                rpc_fragment(b"tail"),
            ]))
            .unwrap();
        for _ in 1..ORDINARY_QUEUE_CAPACITY {
            sender
                .try_send(make_packet(PacketType::Data, b"expired"))
                .unwrap();
        }
        sender
            .try_send(ZCPacket::batch(vec![
                make_packet(PacketType::Data, b"expired batch head"),
                make_packet(PacketType::Data, b"expired batch tail"),
            ]))
            .unwrap();
        assert_eq!(network_slots.available_permits(), 0);
        sender
            .try_send(make_packet(PacketType::Ping, b"ping"))
            .unwrap();
        tokio::time::advance(Duration::from_millis(51)).await;
        assert_eq!(receiver.recv().await.unwrap().payload(), b"ping");
        assert_eq!(receiver.recv().await.unwrap().payload(), b"rpc");
        assert_eq!(receiver.recv().await.unwrap().payload(), b"tail");

        sender
            .try_send(make_packet(PacketType::Data, b"fresh"))
            .unwrap();
        assert_eq!(receiver.recv().await.unwrap().payload(), b"fresh");
        assert_eq!(network_slots.available_permits(), 1);
        assert!(receiver.try_recv().is_none());
    }

    #[test]
    fn connections_compete_for_shared_slots_and_keep_their_base() {
        let network_slots = Arc::new(Semaphore::new(1));
        let (mut first, first_rx) = MpscTunnelReceiver::channel(true);
        let (mut second, second_rx) = MpscTunnelReceiver::channel(true);
        for sender in [&mut first, &mut second] {
            sender.set_network_slots(network_slots.clone());
            for _ in 0..ORDINARY_QUEUE_CAPACITY {
                sender.try_send(rpc_fragment(b"base")).unwrap();
            }
        }
        assert_eq!(network_slots.available_permits(), 1);

        let barrier = std::sync::Barrier::new(2);
        let send = |sender: &MpscTunnelSender| {
            barrier.wait();
            sender.try_send(rpc_fragment(b"borrow"))
        };
        let (first_result, second_result) = std::thread::scope(|scope| {
            let first = scope.spawn(|| send(&first));
            let second = send(&second);
            (first.join().unwrap(), second)
        });
        let (winner_rx, loser, loser_rx) = match (first_result, second_result) {
            (Ok(()), Err(TunnelError::BufferFull)) => (first_rx, second, second_rx),
            (Err(TunnelError::BufferFull), Ok(())) => (second_rx, first, first_rx),
            results => panic!("expected exactly one borrower, got {results:?}"),
        };
        assert_eq!(network_slots.available_permits(), 0);

        let (mut newcomer, _newcomer_rx) = MpscTunnelReceiver::channel(true);
        newcomer.set_network_slots(network_slots.clone());
        let (mut other, _other_rx) = MpscTunnelReceiver::channel(true);
        other.set_network_slots(Arc::new(Semaphore::new(1)));
        for _ in 0..ORDINARY_QUEUE_CAPACITY {
            newcomer.try_send(rpc_fragment(b"base")).unwrap();
            other.try_send(rpc_fragment(b"base")).unwrap();
        }
        assert!(matches!(
            newcomer.try_send(rpc_fragment(b"borrow")),
            Err(TunnelError::BufferFull)
        ));
        other.try_send(rpc_fragment(b"borrow")).unwrap();

        drop(winner_rx);
        let (channel, queued) = loser.prepare(rpc_fragment(b"borrow")).unwrap();
        assert_eq!(network_slots.available_permits(), 0);
        drop(loser_rx);
        assert!(matches!(
            channel.try_send(queued),
            Err(TrySendError::Closed(_))
        ));
        assert_eq!(network_slots.available_permits(), 1);
        newcomer.try_send(rpc_fragment(b"borrow")).unwrap();
    }

    #[test]
    fn borrowed_rpc_batch_uses_one_slot_and_expands_in_fifo_order() {
        let network_slots = Arc::new(Semaphore::new(1));
        let (mut sender, mut receiver) = MpscTunnelReceiver::channel(true);
        sender.set_network_slots(network_slots.clone());
        for _ in 0..ORDINARY_QUEUE_CAPACITY {
            sender.try_send(rpc_fragment(b"base")).unwrap();
        }

        let batch = ZCPacket::batch(vec![rpc_fragment(b"first"), rpc_fragment(b"last")]);
        sender.try_send(batch).unwrap();
        assert_eq!(network_slots.available_permits(), 0);
        assert!(matches!(
            sender.try_send(rpc_fragment(b"full")),
            Err(TunnelError::BufferFull)
        ));

        for _ in 0..ORDINARY_QUEUE_CAPACITY {
            assert_eq!(receiver.try_recv().unwrap().payload(), b"base");
        }
        assert_eq!(network_slots.available_permits(), 0);
        assert_eq!(receiver.try_recv().unwrap().payload(), b"first");
        assert_eq!(network_slots.available_permits(), 1);
        sender.try_send(rpc_fragment(b"next")).unwrap();
        let mut pong = rpc_fragment(b"pong");
        pong.fill_peer_manager_hdr(1, 2, PacketType::Pong as u8);
        sender.try_send(pong).unwrap();
        assert_eq!(receiver.try_recv().unwrap().payload(), b"pong");
        assert_eq!(receiver.try_recv().unwrap().payload(), b"last");
        assert_eq!(receiver.try_recv().unwrap().payload(), b"next");
    }

    #[tokio::test(start_paused = true)]
    async fn rpc_batch_leaves_room_for_heartbeats_on_slow_connection() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};
        use futures::StreamExt;

        let (local, remote) = create_ring_socket_pair(1);
        let mut tunnel =
            MpscTunnel::new_peer_conn(RingTunnel::new(local, None), Duration::from_secs(7));
        let sender = tunnel.get_sink();
        let (mut received, _) = RingTunnel::new(remote, None).split();
        let packets = (0u32..207)
            .map(|index| {
                let mut packet = ZCPacket::new_with_payload(&index.to_le_bytes());
                packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
                packet
            })
            .collect();
        sender.send(ZCPacket::batch(packets)).await.unwrap();
        // Ring sockets reserve at least eight transport slots. Let the
        // writer fill those slots and wait on the next fragment.
        tokio::task::yield_now().await;
        for kind in [PacketType::Ping, PacketType::Pong] {
            let mut packet = ZCPacket::new_with_payload(b"heartbeat");
            packet.fill_peer_manager_hdr(1, 2, kind as u8);
            sender.send(packet).await.unwrap();
        }
        let mut indexes = Vec::new();
        let mut heartbeats = Vec::new();
        for _ in 0..209 {
            let packet = received.next().await.unwrap().unwrap();
            assert_eq!(packet.batch_len(), 1);
            let kind = packet.peer_manager_header().unwrap().packet_type;
            if kind == PacketType::RpcReq as u8 {
                indexes.push(u32::from_le_bytes(packet.payload().try_into().unwrap()));
            } else {
                heartbeats.push((kind, indexes.len()));
            }
            // About 2.93 KB/s for a normal RPC fragment. The complete batch
            // takes much longer than seven seconds, but each flush progresses.
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
        assert_eq!(indexes, (0..207).collect::<Vec<_>>());
        assert_eq!(heartbeats.len(), 2);
        assert_eq!(heartbeats[0].0, PacketType::Ping as u8);
        assert_eq!(heartbeats[1].0, PacketType::Pong as u8);
        // Eight packets may already be buffered, and one feed may already
        // be waiting when the heartbeats arrive. Neither can be preempted.
        assert!(heartbeats.iter().all(|(_, before)| *before <= 9));
        tunnel.close();
        tokio::task::yield_now().await;
        assert!(matches!(
            sender.send(rpc_fragment(b"closed")).await,
            Err(TunnelError::Shutdown)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_writer_closes_both_queues_and_releases_pending_batch() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        let (local, _remote) = create_ring_socket_pair(1);
        let tunnel =
            MpscTunnel::new_peer_conn(RingTunnel::new(local, None), Duration::from_secs(7));
        let sender = tunnel.get_sink();
        sender
            .send(ZCPacket::batch(
                (0..207).map(|_| rpc_fragment(b"fragment")).collect(),
            ))
            .await
            .unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(8)).await;
        tokio::task::yield_now().await;
        let mut ping = ZCPacket::new_with_payload(b"ping");
        ping.fill_peer_manager_hdr(1, 2, PacketType::Ping as u8);
        assert!(matches!(sender.try_send(ping), Err(TunnelError::Shutdown)));
        assert!(matches!(
            sender.try_send(rpc_fragment(b"data")),
            Err(TunnelError::Shutdown)
        ));
        drop(tunnel);
    }

    #[tokio::test]
    async fn ordinary_batches_remain_fifo_and_control_capacity_is_independent() {
        let (sender, mut receiver) = MpscTunnelReceiver::channel(true);
        for batch in 0u32..32 {
            sender
                .try_send(ZCPacket::batch(
                    (0u32..207)
                        .map(|piece| {
                            rpc_fragment(&[batch.to_le_bytes(), piece.to_le_bytes()].concat())
                        })
                        .collect(),
                ))
                .unwrap();
        }
        assert!(matches!(
            sender.try_send(rpc_fragment(b"full")),
            Err(TunnelError::BufferFull)
        ));
        let mut pong = ZCPacket::new_with_payload(b"pong");
        pong.fill_peer_manager_hdr(1, 2, PacketType::Pong as u8);
        sender.try_send(pong.clone()).unwrap();
        assert_eq!(receiver.recv().await.unwrap().payload(), b"pong");
        for batch in 0u32..32 {
            for piece in 0u32..207 {
                assert_eq!(
                    receiver.recv().await.unwrap().payload(),
                    &[batch.to_le_bytes(), piece.to_le_bytes()].concat()
                );
            }
        }
        for _ in 0..8 {
            sender.try_send(pong.clone()).unwrap();
        }
        assert!(matches!(
            sender.try_send(pong),
            Err(TunnelError::BufferFull)
        ));
    }

    #[tokio::test]
    async fn fair_queue_isolates_sparse_flows_and_evicts_longest_bulk_flow() {
        use crate::packet::flow::{FlowHash, FlowKey};

        let make_data = |flow: Option<FlowHash>, payload: &[u8]| {
            let mut packet = ZCPacket::new_with_payload(payload);
            packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            packet.flow_hash = flow;
            packet
        };
        let flow = |port: u16| {
            FlowHash::from(FlowKey {
                src: format!("10.0.0.1:{port}").parse().unwrap(),
                dst: "10.0.0.2:443".parse().unwrap(),
                protocol: 6,
            })
        };

        let elephant = flow(65201);
        let elephant_bucket = flow_bucket_for(&make_data(Some(elephant), b"x"));
        let ssh = (1u16..)
            .map(flow)
            .find(|f| flow_bucket_for(&make_data(Some(*f), b"x")) != elephant_bucket)
            .unwrap();
        let ssh_bucket = flow_bucket_for(&make_data(Some(ssh), b"x"));
        let dns = (1u16..)
            .map(flow)
            .find(|f| {
                let b = flow_bucket_for(&make_data(Some(*f), b"x"));
                b != elephant_bucket && b != ssh_bucket
            })
            .unwrap();

        let network_slots = Arc::new(Semaphore::new(4));
        let (mut sender, mut receiver) = MpscTunnelReceiver::channel(true);
        sender.set_network_slots(network_slots.clone());

        // Saturate the entire connection send budget (32 base + 4 shared) with one bulk flow.
        let total = (ORDINARY_QUEUE_CAPACITY + 4) as u32;
        for seq in 0..total {
            let mut payload = vec![0u8; 1200];
            payload[..4].copy_from_slice(&seq.to_le_bytes());
            sender
                .try_send(make_data(Some(elephant), &payload))
                .unwrap();
        }
        assert_eq!(network_slots.available_permits(), 0);

        // Another packet from the same saturated elephant flow is rejected honestly.
        assert!(matches!(
            sender.try_send(make_data(Some(elephant), b"overflow")),
            Err(TunnelError::BufferFull)
        ));

        // Dequeue 2 elephant packets so the elephant moves into old_flows (past 1 MTU quantum).
        let first = receiver.recv().await.unwrap();
        assert_eq!(u32::from_le_bytes(first.payload()[..4].try_into().unwrap()), 0);
        let second = receiver.recv().await.unwrap();
        assert_eq!(u32::from_le_bytes(second.payload()[..4].try_into().unwrap()), 1);

        // Refill the elephant back to full capacity (0 permits left).
        for seq in total..total + 2 {
            let mut payload = vec![0u8; 1200];
            payload[..4].copy_from_slice(&seq.to_le_bytes());
            sender
                .try_send(make_data(Some(elephant), &payload))
                .unwrap();
        }
        assert_eq!(network_slots.available_permits(), 0);

        // Sparse flows (SSH, DNS, unhashed ICMP/data, and control RPC) must NOT be dropped:
        // each evicts a head packet from the elephant bucket, preserves permit count, and
        // dequeues immediately ahead of the elephant backlog.
        sender.try_send(make_data(Some(ssh), b"ssh-syn")).unwrap();
        sender.try_send(make_data(Some(dns), b"dns-q")).unwrap();
        sender.try_send(make_data(None, b"unhashed-data")).unwrap();
        sender.try_send(rpc_fragment(b"rpc-ctrl")).unwrap();
        assert_eq!(network_slots.available_permits(), 0);

        assert_eq!(receiver.recv().await.unwrap().payload(), b"ssh-syn");
        assert_eq!(receiver.recv().await.unwrap().payload(), b"dns-q");
        assert_eq!(receiver.recv().await.unwrap().payload(), b"unhashed-data");
        assert_eq!(receiver.recv().await.unwrap().payload(), b"rpc-ctrl");

        // Remaining elephant packets stay strictly in-order (4 head packets evicted: 2..6).
        let mut prev = 5u32;
        let mut remaining = 0usize;
        while let Some(pkt) = receiver.try_recv() {
            let seq = u32::from_le_bytes(pkt.payload()[..4].try_into().unwrap());
            assert_eq!(seq, prev + 1);
            prev = seq;
            remaining += 1;
        }
        assert_eq!(remaining, total as usize - 4);
        assert_eq!(network_slots.available_permits(), 4);
    }

    #[tokio::test]
    async fn fair_queue_drr_shares_bandwidth_fairly_between_bulk_flows() {
        use crate::packet::flow::{FlowHash, FlowKey};

        let make_data = |flow: FlowHash, payload: &[u8]| {
            let mut packet = ZCPacket::new_with_payload(payload);
            packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            packet.flow_hash = Some(flow);
            packet
        };
        let flow_a = FlowHash::from(FlowKey {
            src: "10.0.0.1:10001".parse().unwrap(),
            dst: "10.0.0.2:443".parse().unwrap(),
            protocol: 6,
        });
        let bucket_a = flow_bucket_for(&make_data(flow_a, b"a"));
        let flow_b = (10002u16..)
            .map(|port| {
                FlowHash::from(FlowKey {
                    src: format!("10.0.0.1:{port}").parse().unwrap(),
                    dst: "10.0.0.2:443".parse().unwrap(),
                    protocol: 6,
                })
            })
            .find(|f| flow_bucket_for(&make_data(*f, b"b")) != bucket_a)
            .unwrap();

        let (sender, mut receiver) = MpscTunnelReceiver::channel(true);
        for _ in 0..10 {
            sender.try_send(make_data(flow_a, &[b'A'; 1200])).unwrap();
            sender.try_send(make_data(flow_b, &[b'B'; 1200])).unwrap();
        }
        // Over the first 10 dequeued packets, both bulk flows should be interleaved fairly.
        let mut count_a = 0usize;
        let mut count_b = 0usize;
        for _ in 0..10 {
            let pkt = receiver.recv().await.unwrap();
            match pkt.payload()[0] {
                b'A' => count_a += 1,
                b'B' => count_b += 1,
                other => panic!("unexpected byte {other}"),
            }
        }
        assert!((4..=6).contains(&count_a), "count_a={count_a} count_b={count_b}");
        assert!((4..=6).contains(&count_b), "count_a={count_a} count_b={count_b}");
    }

    #[test]
    fn backlog_pure_tcp_acks_coalesce_monotonically_without_dropping_dupacks_or_sack() {
        use crate::packet::flow::parse_flow_hash;

        let make_ack = |ack: u32, flags: u8, extra_bytes: usize| -> ZCPacket {
            let total_len = 40 + extra_bytes;
            let mut buf = vec![0u8; total_len];
            buf[0] = 0x45;
            buf[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            buf[9] = IP_PROTO_TCP;
            buf[12..16].copy_from_slice(&[10, 0, 0, 1]);
            buf[16..20].copy_from_slice(&[10, 0, 0, 2]);
            buf[20..22].copy_from_slice(&12345u16.to_be_bytes());
            buf[22..24].copy_from_slice(&443u16.to_be_bytes());
            buf[24..28].copy_from_slice(&100u32.to_be_bytes());
            buf[28..32].copy_from_slice(&ack.to_be_bytes());
            buf[32] = 0x50; // doff = 20B (no options)
            buf[33] = flags;
            let mut pkt = ZCPacket::new_with_payload(&buf);
            pkt.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            pkt.flow_hash = parse_flow_hash(&pkt);
            pkt
        };

        let fq = FairQueue::new();
        let push = |p: ZCPacket| {
            fq.try_push(QueuedPacket {
                packet: p,
                _slot: None,
                enqueued_at: None,
            })
            .unwrap()
        };

        // Monotonic pure ACKs coalesce in place.
        push(make_ack(1000, 0x10, 0));
        push(make_ack(2000, 0x10, 0));
        push(make_ack(3000, 0x10, 0));
        assert_eq!(fq.len(), 1);

        // Duplicate ACK (same ack=3000) must NOT coalesce (preserves Fast Retransmit).
        push(make_ack(3000, 0x10, 0));
        assert_eq!(fq.len(), 2);

        // Packet with payload or non-ACK flag (e.g. ECE) must NOT coalesce.
        push(make_ack(4000, 0x10, 12));
        push(make_ack(5000, 0x50, 0));
        assert_eq!(fq.len(), 4);

        let first = fq.try_pop().unwrap().packet;
        assert_eq!(parse_pure_tcp_ack(&first).unwrap().ack, 3000);
    }
}
