use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use futures::{SinkExt, Stream, StreamExt};
use tokio::task::JoinHandle;

use crate::{
    foundation::time::{Duration, Instant, sleep_until, timeout},
    packet::{
        PacketType, ZCPacket,
        ip::{IP_PROTO_ICMP, IP_PROTO_ICMPV6, IP_PROTO_TCP, IP_PROTO_UDP, parse_ip_packet},
    },
    tunnel::{
        StreamItem, Tunnel, TunnelError, ZCPacketSink, ZCPacketStream,
        filter::TunnelFilter,
        mpsc::{MpscTunnelReceiver, MpscTunnelSender},
    },
};

const FLOW_CLASS_SLOTS: usize = 64;
const FLOW_CLASS_WINDOW: Duration = Duration::from_millis(250);
const CRITICAL_SMALL_PAYLOAD_MAX: usize = 256;

#[derive(Clone, Copy)]
struct FlowRateSlot {
    hash: u64,
    win_start: Instant,
    pkts: u16,
}

/// Zero-allocation plaintext packet classifier inspected before compression/encryption.
/// Identifies latency-critical control/interactive traffic (TCP SYN/FIN/RST, ICMP,
/// DNS, SSH/RPC small sparse flows) while keeping pure TCP ACKs and sustained bulk
/// streams in the normal sliding-window RLNC path.
struct OutboundClassifier {
    slots: [Option<FlowRateSlot>; FLOW_CLASS_SLOTS],
}

impl OutboundClassifier {
    fn new() -> Self {
        Self {
            slots: [None; FLOW_CLASS_SLOTS],
        }
    }

    fn is_critical_interactive(&mut self, packet: &ZCPacket, now: Instant) -> bool {
        let Some(hdr) = packet.peer_manager_header() else {
            return false;
        };
        if hdr.packet_type != PacketType::Data as u8 {
            return false;
        }
        let payload = packet.payload();
        let Some(ip) = parse_ip_packet(payload) else {
            return false;
        };
        if ip.is_fragment || !ip.has_valid_length {
            return false;
        }
        match ip.protocol {
            IP_PROTO_ICMP | IP_PROTO_ICMPV6 => payload.len() <= CRITICAL_SMALL_PAYLOAD_MAX,
            IP_PROTO_TCP => {
                if ip.transport_payload.len() < 20 {
                    return false;
                }
                let doff = ((ip.transport_payload[12] >> 4) as usize) * 4;
                if doff < 20 || doff > ip.transport_payload.len() {
                    return false;
                }
                let flags = ip.transport_payload[13];
                let syn_fin_rst = (flags & 0x07) != 0;
                if syn_fin_rst {
                    return true;
                }
                let tcp_data_len = ip.transport_payload.len() - doff;
                if tcp_data_len == 0 {
                    // Pure TCP ACK: let normal batch/ACK coalescing handle it.
                    return false;
                }
                if payload.len() > CRITICAL_SMALL_PAYLOAD_MAX {
                    self.record_flow(packet, now);
                    return false;
                }
                self.record_flow(packet, now) <= 8
            }
            IP_PROTO_UDP => {
                if payload.len() > CRITICAL_SMALL_PAYLOAD_MAX {
                    self.record_flow(packet, now);
                    return false;
                }
                self.record_flow(packet, now) <= 8
            }
            _ => false,
        }
    }

    fn record_flow(&mut self, packet: &ZCPacket, now: Instant) -> u16 {
        let Some(hash) = packet.flow_hash.map(|h| h.as_u64()) else {
            return 1;
        };
        let idx = (hash as usize) % FLOW_CLASS_SLOTS;
        match &mut self.slots[idx] {
            Some(slot)
                if slot.hash == hash
                    && now.saturating_duration_since(slot.win_start) < FLOW_CLASS_WINDOW =>
            {
                slot.pkts = slot.pkts.saturating_add(1);
                slot.pkts
            }
            slot => {
                *slot = Some(FlowRateSlot {
                    hash,
                    win_start: now,
                    pkts: 1,
                });
                1
            }
        }
    }
}

use super::{PeerConnFec, Phase, send::Tx, wire};

pub(crate) struct PeerConnFecIo {
    sender: Option<MpscTunnelSender>,
    stream: Option<Pin<Box<dyn ZCPacketStream>>>,
    task: JoinHandle<()>,
    fec: Arc<PeerConnFec>,
    _tunnel: Box<dyn Tunnel>,
}

struct CloseOnDrop(Arc<PeerConnFec>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl PeerConnFecIo {
    pub(crate) fn new(
        tunnel: Box<dyn Tunnel>,
        filter: impl TunnelFilter + 'static,
        fec: Arc<PeerConnFec>,
    ) -> Self {
        let (stream, sink) = tunnel.split();
        let (sender, receiver) = MpscTunnelReceiver::channel(true);
        let filter = Arc::new(filter);
        let task = tokio::spawn(writer(receiver, sink, filter.clone(), fec.clone()));
        Self {
            sender: Some(sender),
            stream: Some(Box::pin(ReceiveStream {
                stream,
                filter,
                fec: fec.clone(),
            })),
            task,
            fec,
            _tunnel: tunnel,
        }
    }

    pub(crate) fn get_stream(&mut self) -> Pin<Box<dyn ZCPacketStream>> {
        self.stream.take().unwrap()
    }

    pub(crate) fn get_sink(&self) -> MpscTunnelSender {
        self.sender.as_ref().unwrap().clone()
    }

    pub(crate) fn close(&mut self) {
        self.sender.take();
        self.fec.close();
        self.task.abort();
    }
}

impl Drop for PeerConnFecIo {
    fn drop(&mut self) {
        self.close();
    }
}

async fn deadline(at: Option<Instant>) {
    match at {
        Some(at) => sleep_until(at).await,
        None => std::future::pending().await,
    }
}

async fn write_one(
    sink: &mut Pin<Box<dyn ZCPacketSink>>,
    packet: ZCPacket,
    fec: &PeerConnFec,
    tx: &mut Tx,
) -> Result<(), TunnelError> {
    // Preserve one send future across cache-maintenance wakeups. Retrying a
    // partially accepted Sink::send would duplicate the packet.
    let send = timeout(Duration::from_secs(7), sink.send(packet));
    tokio::pin!(send);
    loop {
        tokio::select! {
            result = &mut send => return result?,
            _ = deadline(fec.expiry_deadline().into_iter().chain(tx.expiry_deadline()).min()) => {
                let now = Instant::now();
                fec.expire(now);
                tx.expire(now);
            },
            _ = fec.writer_wake.notified() => {
                if fec.closed() { return Err(TunnelError::Shutdown); }
            }
        }
    }
}

// Disabled is terminal except for close. Keep one close waiter for the
// whole stream instead of scheduling FEC maintenance for each datagram.
async fn write_plain(
    receiver: &mut MpscTunnelReceiver,
    sink: &mut Pin<Box<dyn ZCPacketSink>>,
    filter: &impl TunnelFilter,
    fec: &PeerConnFec,
) -> Result<(), TunnelError> {
    let closed = async {
        while !fec.closed() {
            fec.writer_wake.notified().await;
        }
    };
    let forward = async {
        while let Some(packet) = receiver.recv().await {
            if fec.closed() {
                break;
            }
            if let Some(packet) = filter.before_send(packet) {
                timeout(Duration::from_secs(7), sink.send(packet)).await??;
            }
        }
        Ok(())
    };
    tokio::select! {
        biased;
        _ = closed => Ok(()),
        result = forward => result,
    }
}

async fn writer<F: TunnelFilter + 'static>(
    mut receiver: MpscTunnelReceiver,
    mut sink: Pin<Box<dyn ZCPacketSink>>,
    filter: Arc<F>,
    fec: Arc<PeerConnFec>,
) {
    let _close = CloseOnDrop(fec.clone());
    let mut tx = Tx::new(fec.max_symbol_size());
    let mut classifier = OutboundClassifier::new();
    let result: Result<(), TunnelError> = async {
        loop {
            let phase = fec.state.lock().phase;
            match phase {
                Phase::Closed => return Ok(()),
                Phase::Disabled => {
                    return write_plain(&mut receiver, &mut sink, filter.as_ref(), &fec).await;
                }
                Phase::Waiting | Phase::Active => {}
            }
            let now = Instant::now();
            fec.expire(now);
            tx.expire(now);
            let harq = fec.harq_enabled();
            tx.set_loss_rate_pct(fec.loss_rate_pct());
            tx.set_harq_enabled(harq);
            tx.set_v2_enabled(fec.v2_enabled());
            tx.set_confirmed_clean(fec.confirmed_clean());
            tx.set_max_burst_loss(fec.max_burst_loss());
            tx.set_source_lifetime(fec.source_lifetime());
            fec.set_tx_pps(tx.recent_tx_pps());
            tx.set_harq_timings(fec.harq_timings());
            let (srtt_ms, rttvar_ms) = fec.srtt_and_var_ms();
            tx.set_rtt_ms(srtt_ms, rttvar_ms);
            tx.set_congestion_guarded(fec.congestion_guarded());
            tx.set_bulk_fec_cap_pct(fec.bulk_fec_cap_pct());
            if phase == Phase::Active {
                if harq {
                    for (base_id, bitmap) in fec.take_incoming_nacks() {
                        tx.on_nack(base_id, bitmap, now);
                    }
                    for nack in fec.take_due_nacks(now) {
                        write_one(&mut sink, nack, &fec, &mut tx).await?;
                    }
                }
                for retx in tx.take_retransmits(now) {
                    let bytes = retx.tunnel_payload().len() as u64;
                    write_one(&mut sink, retx, &fec, &mut tx).await?;
                    let mut state = fec.state.lock();
                    state.stats.tx_repairs += 1;
                    state.stats.tx_repair_bytes += bytes;
                    if let Some(metrics) = &state.metrics {
                        metrics.tx_repairs.inc();
                        metrics.tx_repair_bytes.add(bytes);
                    }
                }
                if tx.repairs_due(now) {
                    for repair in tx.take_repairs(now) {
                        let bytes = repair.tunnel_payload().len() as u64;
                        write_one(&mut sink, repair, &fec, &mut tx).await?;
                        let mut state = fec.state.lock();
                        state.stats.tx_repairs += 1;
                        state.stats.tx_repair_bytes += bytes;
                        if let Some(metrics) = &state.metrics {
                            metrics.tx_repairs.inc();
                            metrics.tx_repair_bytes.add(bytes);
                        }
                    }
                }
            }
            let next_deadline = tx.deadline().into_iter().chain(fec.deadline()).min();
            let packet = tokio::select! {
                biased;
                _ = deadline(next_deadline) => continue,
                _ = fec.writer_wake.notified() => continue,
                packet = receiver.recv() => match packet {
                    Some(packet) => packet,
                    None => return Ok(()),
                },
            };
            let pre_send_now = Instant::now();
            let critical_interactive = classifier.is_critical_interactive(&packet, pre_send_now);
            let Some(packet) = filter.before_send(packet) else {
                continue;
            };
            if fec.should_encode(&packet)
                && let Some((id, frame)) = tx.prepare(&packet)
            {
                let bytes = frame.tunnel_payload().len() as u64;
                write_one(&mut sink, frame, &fec, &mut tx).await?;
                let accepted_at = Instant::now();
                tx.accepted_classified(id, packet.tunnel_payload(), critical_interactive, accepted_at);
                let mut state = fec.state.lock();
                state.stats.tx_sources += 1;
                state.stats.tx_source_bytes += bytes;
                state.last_data_at = Some(accepted_at);
                if let Some(metrics) = &state.metrics {
                    metrics.tx_sources.inc();
                    metrics.tx_source_bytes.add(bytes);
                }
            } else {
                write_one(&mut sink, packet, &fec, &mut tx).await?;
            }
        }
    }
    .await;
    if let Err(error) = result {
        tracing::debug!(?error, "UDP FEC writer stopped");
    }
    receiver.close();
    drop(receiver);
    fec.close();
    let _ = timeout(Duration::from_secs(5), sink.close()).await;
}

/// RFC 6040 / RFC 3168 inner-packet ECN CE marking on decrypted tunnel egress.
/// Only marks packets that already advertise ECT(0) or ECT(1); never touches Not-ECT
/// or non-Data packets, and updates the IPv4 header checksum incrementally (RFC 1624).
pub(super) fn try_mark_ip_ecn_ce(packet: &mut ZCPacket) -> bool {
    let Some(hdr) = packet.peer_manager_header() else {
        return false;
    };
    if hdr.packet_type != PacketType::Data as u8 || hdr.is_encrypted() {
        return false;
    }
    let payload = packet.mut_payload();
    let Some(&first) = payload.first() else {
        return false;
    };
    match first >> 4 {
        4 => {
            if payload.len() < 20 {
                return false;
            }
            let old_tos = payload[1];
            let ecn = old_tos & 0x03;
            if ecn != 0x01 && ecn != 0x02 {
                return false;
            }
            let new_tos = old_tos | 0x03;
            payload[1] = new_tos;
            // RFC 1624 incremental 16-bit one's-complement checksum update on bytes [0..2].
            let old_word = u16::from_be_bytes([first, old_tos]);
            let new_word = u16::from_be_bytes([first, new_tos]);
            let old_sum = u16::from_be_bytes([payload[10], payload[11]]);
            let mut sum = (!old_sum as u32) + ((!old_word & 0xffff) as u32) + (new_word as u32);
            while (sum >> 16) != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            let new_sum = !(sum as u16);
            payload[10..12].copy_from_slice(&new_sum.to_be_bytes());
            true
        }
        6 => {
            if payload.len() < 40 {
                return false;
            }
            let ecn = (payload[1] >> 4) & 0x03;
            if ecn != 0x01 && ecn != 0x02 {
                return false;
            }
            payload[1] |= 0x30;
            true
        }
        _ => false,
    }
}

struct ReceiveStream<F> {
    stream: Pin<Box<dyn ZCPacketStream>>,
    filter: Arc<F>,
    fec: Arc<PeerConnFec>,
}

impl<F: TunnelFilter + 'static> Stream for ReceiveStream<F> {
    type Item = StreamItem;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        this.fec.reader_wake.register(cx.waker());
        for _ in 0..64 {
            let phase = this.fec.state.lock().phase;
            if phase == Phase::Closed {
                return Poll::Ready(None);
            }
            let now = Instant::now();
            if phase == Phase::Active
                && let Some(packet) = this.fec.take_received(now)
            {
                if let Some(mut result) = this.filter.after_received(Ok(packet)) {
                    if let Ok(ref mut pkt) = result
                        && this.fec.should_mark_rx_ecn(now)
                    {
                        try_mark_ip_ecn_ce(pkt);
                    }
                    return Poll::Ready(Some(result));
                }
                continue;
            }
            match this.stream.poll_next_unpin(cx) {
                Poll::Ready(Some(Ok(packet))) => {
                    // Classify before any peer filter, even while handshaking.
                    // A framed datagram may overtake the last plain handshake;
                    // changing the parser with activation would misread it.
                    let packet = if wire::classify(&packet) == wire::FrameKind::Plain {
                        Some(packet)
                    } else {
                        this.fec.receive(packet, now)
                    };
                    if let Some(packet) = packet
                        && let Some(mut result) = this.filter.after_received(Ok(packet))
                    {
                        if let Ok(ref mut pkt) = result
                            && this.fec.should_mark_rx_ecn(now)
                        {
                            try_mark_ip_ecn_ce(pkt);
                        }
                        return Poll::Ready(Some(result));
                    }
                }
                Poll::Ready(Some(Err(error))) => {
                    if let Some(result) = this.filter.after_received(Err(error)) {
                        return Poll::Ready(Some(result));
                    }
                }
                Poll::Ready(None) => {
                    this.fec.close();
                    return Poll::Ready(None);
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<F> Drop for ReceiveStream<F> {
    fn drop(&mut self) {
        self.fec.close();
    }
}
