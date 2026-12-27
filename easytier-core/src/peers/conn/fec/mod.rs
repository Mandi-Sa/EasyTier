//! Connection-local UDP erasure recovery. Original data is delivered without
//! waiting for a coding batch; repair packets cover a bounded sliding window.

mod codec;
mod io;
mod send;
mod wire;

#[cfg(all(test, not(target_family = "wasm")))]
mod tests;

#[cfg(test)]
mod bench;

use std::{
    collections::VecDeque,
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
};

use futures::task::AtomicWaker;
use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::{
    foundation::{
        stats::{CounterHandle, LabelSet, LabelType, MetricName, StatsManager},
        time::{Duration, Instant},
    },
    packet::{PacketType, UDP_TUNNEL_HEADER_SIZE, ZCPacket},
    proto::{common::Flags, core_peer::peer::PeerConnFecStats},
    socket::udp::MAX_UDP_SESSION_DATAGRAM_SIZE,
};

pub(crate) use io::PeerConnFecIo;

pub(crate) const FEATURE: &str = "udp-fec-v1";
pub(crate) const FEEDBACK_FEATURE: &str = "udp-fec-feedback-v1";
const ENABLED_FEATURE: &str = "udp-fec-enabled";
const KCP_FEATURE: &str = "udp-fec-kcp";
const QUIC_FEATURE: &str = "udp-fec-quic";
const RX_LOSS_BUCKET: Duration = Duration::from_secs(2);
const FEEDBACK_IDLE_FALLBACK: Duration = Duration::from_secs(6);
const IDLE_FEEDBACK_HOLD: Duration = Duration::from_secs(10);
const SEEN_REPAIR_WINDOW: usize = 512;
const AUDIT_QUEUE_LIMIT: usize = 2048;
const MAX_WIRE_ID_STEP: u64 = 64;
const MAX_AUDIT_ID_STEP: u64 = 128;
// A passive endpoint and forwarded traffic need not use the local TUN MTU.
// Bound the actual frame by the UDP session limit, not by the local MTU.
// This is a datagram limit, not a guarantee about the underlay path MTU.
const MAX_SYMBOL_SIZE: usize =
    MAX_UDP_SESSION_DATAGRAM_SIZE - UDP_TUNNEL_HEADER_SIZE - wire::REPAIR_HEADER_SIZE;
// Bound FakeTCP FEC frames to standard 1500-byte Ethernet MTU (minus IPv6 40B,
// TCP 20B, TCP tunnel header 4B, and repair header 14B) so raw packet sockets
// never hit EMSGSIZE.
pub(crate) const FAKETCP_MAX_SYMBOL_SIZE: usize = 1436 - wire::REPAIR_HEADER_SIZE;

pub(crate) fn max_symbol_size_for_tunnel(tunnel_type: &str) -> Option<usize> {
    if tunnel_type == "udp" {
        Some(MAX_SYMBOL_SIZE)
    } else if tunnel_type == "faketcp" || tunnel_type.starts_with("faketcp_") {
        Some(FAKETCP_MAX_SYMBOL_SIZE)
    } else {
        None
    }
}
const DELIVERY_WINDOW: usize = 2048;
const EARLY_PACKET_LIMIT: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Waiting,
    Active,
    Disabled,
    Closed,
}

struct DeliveryWindow {
    highest: Option<u64>,
    ids: Box<[Option<u64>]>,
}

impl DeliveryWindow {
    fn new() -> Self {
        Self {
            highest: None,
            ids: vec![None; DELIVERY_WINDOW].into_boxed_slice(),
        }
    }

    fn insert(&mut self, id: u64) -> bool {
        if self
            .highest
            .is_some_and(|highest| id < highest.saturating_sub((DELIVERY_WINDOW - 1) as u64))
        {
            return false;
        }
        let slot = id as usize % DELIVERY_WINDOW;
        if self.ids[slot] == Some(id) {
            return false;
        }
        self.ids[slot] = Some(id);
        self.highest = Some(self.highest.map_or(id, |highest| highest.max(id)));
        true
    }

    fn contains(&self, id: u64) -> bool {
        if self
            .highest
            .is_some_and(|highest| id < highest.saturating_sub((DELIVERY_WINDOW - 1) as u64))
        {
            return false;
        }
        self.ids[id as usize % DELIVERY_WINDOW] == Some(id)
    }
}

struct SeenRepairWindow {
    highest: Option<u32>,
    ids: Box<[Option<u32>]>,
}

impl SeenRepairWindow {
    fn new() -> Self {
        Self {
            highest: None,
            ids: vec![None; SEEN_REPAIR_WINDOW].into_boxed_slice(),
        }
    }

    fn insert(&mut self, id: u32) -> bool {
        if let Some(highest) = self.highest {
            let forward = id.wrapping_sub(highest);
            let backward = highest.wrapping_sub(id);
            if forward == 0 || (forward > u32::MAX / 2 && backward >= SEEN_REPAIR_WINDOW as u32) {
                return false;
            }
            if forward <= u32::MAX / 2 {
                self.highest = Some(id);
            }
        } else {
            self.highest = Some(id);
        }
        let slot = id as usize % SEEN_REPAIR_WINDOW;
        if self.ids[slot] == Some(id) {
            return false;
        }
        self.ids[slot] = Some(id);
        true
    }
}

#[derive(Default, Clone, Copy)]
struct LossBucket {
    expected_wire: u64,
    received_wire: u64,
    audited_sources: u64,
    missed_sources: u64,
}

struct RxLossTracker {
    prev: LossBucket,
    curr: LossBucket,
    bucket_started: Instant,
    max_source_id: Option<u64>,
    seen_source_wire: DeliveryWindow,
    seen_repair_wire: SeenRepairWindow,
    pending_audit: VecDeque<(u64, Instant)>,
}

impl RxLossTracker {
    fn new(now: Instant) -> Self {
        Self {
            prev: LossBucket::default(),
            curr: LossBucket::default(),
            bucket_started: now,
            max_source_id: None,
            seen_source_wire: DeliveryWindow::new(),
            seen_repair_wire: SeenRepairWindow::new(),
            pending_audit: VecDeque::new(),
        }
    }

    fn rotate_and_audit(&mut self, now: Instant, delivered: &DeliveryWindow) {
        if now > self.bucket_started {
            let elapsed = now.saturating_duration_since(self.bucket_started);
            if elapsed >= RX_LOSS_BUCKET * 2 {
                self.prev = LossBucket::default();
                self.curr = LossBucket::default();
                self.bucket_started = now;
            } else if elapsed >= RX_LOSS_BUCKET {
                self.prev = self.curr;
                self.curr = LossBucket::default();
                self.bucket_started += RX_LOSS_BUCKET;
            }
        }
        let evict_before = self
            .max_source_id
            .map(|h| h.saturating_sub((codec::RECEIVE_WINDOW - 1) as u64));
        while let Some(&(id, at)) = self.pending_audit.front() {
            let expired = at + codec::RECOVERY_LIFETIME <= now;
            let evicted = evict_before.is_some_and(|min_id| id < min_id);
            if !expired && !evicted {
                break;
            }
            self.pending_audit.pop_front();
            self.curr.audited_sources += 1;
            if !delivered.contains(id) {
                self.curr.missed_sources += 1;
            }
        }
    }

    fn push_audit(&mut self, id: u64, now: Instant) {
        if self.pending_audit.len() >= AUDIT_QUEUE_LIMIT {
            self.pending_audit.pop_front();
        }
        self.pending_audit.push_back((id, now));
    }

    fn advance_source(&mut self, id: u64, now: Instant) {
        match self.max_source_id {
            None => {
                self.max_source_id = Some(id);
                self.curr.expected_wire += 1;
                self.push_audit(id, now);
            }
            Some(prev) if id > prev => {
                let delta = id - prev;
                self.max_source_id = Some(id);
                self.curr.expected_wire += delta.min(MAX_WIRE_ID_STEP);
                let start = if delta > MAX_AUDIT_ID_STEP {
                    id - MAX_AUDIT_ID_STEP + 1
                } else {
                    prev + 1
                };
                for mid in start..=id {
                    self.push_audit(mid, now);
                }
            }
            Some(_) => {}
        }
    }

    fn on_source(
        &mut self,
        id: u64,
        now: Instant,
        delivered: &DeliveryWindow,
        skip_wire_count: bool,
    ) {
        self.rotate_and_audit(now, delivered);
        if skip_wire_count {
            return;
        }
        self.advance_source(id, now);
        if self.seen_source_wire.insert(id) {
            self.curr.received_wire += 1;
        }
    }

    fn on_repair(&mut self, last_source_id: u64, repair_id: u32, now: Instant, delivered: &DeliveryWindow) {
        self.rotate_and_audit(now, delivered);
        self.advance_source(last_source_id, now);
        let prev = self.seen_repair_wire.highest;
        if self.seen_repair_wire.insert(repair_id) {
            match prev {
                None => {
                    self.curr.expected_wire += 1;
                    self.curr.received_wire += 1;
                }
                Some(prev_id) => {
                    let forward = repair_id.wrapping_sub(prev_id);
                    if (1..=MAX_WIRE_ID_STEP as u32).contains(&forward) {
                        self.curr.expected_wire += forward as u64;
                    }
                    self.curr.received_wire += 1;
                }
            }
        }
    }

    fn snapshot(&mut self, now: Instant, delivered: &DeliveryWindow) -> Option<(u8, u8)> {
        self.rotate_and_audit(now, delivered);
        let total_expected = self.prev.expected_wire + self.curr.expected_wire;
        if total_expected < 8 {
            return None;
        }
        let total_received = self.prev.received_wire + self.curr.received_wire;
        let wire_loss_pct = ((total_expected.saturating_sub(total_received)) * 100 / total_expected)
            .min(100) as u8;
        let total_audited = self.prev.audited_sources + self.curr.audited_sources;
        let total_missed = self.prev.missed_sources + self.curr.missed_sources;
        let residual_loss_pct = if total_audited >= 4 {
            (total_missed * 100 / total_audited).min(100) as u8
        } else {
            0
        };
        Some((wire_loss_pct, residual_loss_pct))
    }
}

struct Rx {
    decoder: codec::Decoder,
    delivered: DeliveryWindow,
    early: VecDeque<(Instant, ZCPacket)>,
    loss_tracker: RxLossTracker,
}

impl Rx {
    fn new() -> Self {
        Self {
            decoder: codec::Decoder::new(MAX_SYMBOL_SIZE),
            delivered: DeliveryWindow::new(),
            early: VecDeque::new(),
            loss_tracker: RxLossTracker::new(Instant::now()),
        }
    }
}

struct State {
    phase: Phase,
    rx: Option<Rx>,
    encode_kcp: bool,
    encode_quic: bool,
    baseline_rtt_ms: u32,
    latest_rtt_ms: u32,
    feedback_headroom_pct: u32,
    last_feedback_at: Option<Instant>,
    last_data_at: Option<Instant>,
    prev_feedback: Option<(u8, u8, u32)>,
    backfire_streak: u8,
    guard_clear_streak: u8,
    stats: PeerConnFecStats,
    metrics: Option<PeerConnFecMetrics>,
}

pub(crate) struct PeerConnFecMetrics {
    tx_sources: CounterHandle,
    tx_source_bytes: CounterHandle,
    tx_repairs: CounterHandle,
    tx_repair_bytes: CounterHandle,
    rx_sources: CounterHandle,
    rx_source_bytes: CounterHandle,
    rx_repairs: CounterHandle,
    rx_repair_bytes: CounterHandle,
    recovered: CounterHandle,
}

impl PeerConnFecMetrics {
    pub(crate) fn new(stats_manager: &StatsManager, network_name: String) -> Self {
        let labels = LabelSet::new().with_label_type(LabelType::NetworkName(network_name));
        let counter = |name| stats_manager.get_counter(name, labels.clone());
        Self {
            tx_sources: counter(MetricName::UdpFecSourcePacketsTx),
            tx_source_bytes: counter(MetricName::UdpFecSourceBytesTx),
            tx_repairs: counter(MetricName::UdpFecRepairPacketsTx),
            tx_repair_bytes: counter(MetricName::UdpFecRepairBytesTx),
            rx_sources: counter(MetricName::UdpFecSourcePacketsRx),
            rx_source_bytes: counter(MetricName::UdpFecSourceBytesRx),
            rx_repairs: counter(MetricName::UdpFecRepairPacketsRx),
            rx_repair_bytes: counter(MetricName::UdpFecRepairBytesRx),
            recovered: counter(MetricName::UdpFecPacketsRecovered),
        }
    }
}

pub(crate) struct PeerConnFec {
    state: Mutex<State>,
    writer_wake: Notify,
    reader_wake: AtomicWaker,
    local_features: Vec<String>,
    max_symbol_size: usize,
    loss_rate_pct: AtomicU32,
    srtt_ms: AtomicU32,
    rttvar_ms: AtomicU32,
    tx_pps: AtomicU32,
    feedback_enabled: AtomicBool,
    congestion_guarded: AtomicBool,
}

impl PeerConnFec {
    #[cfg(test)]
    pub(crate) fn new(flags: &Flags, metrics: Option<PeerConnFecMetrics>) -> Self {
        Self::with_max_symbol_size(flags, metrics, MAX_SYMBOL_SIZE)
    }

    pub(crate) fn with_max_symbol_size(
        flags: &Flags,
        metrics: Option<PeerConnFecMetrics>,
        max_symbol_size: usize,
    ) -> Self {
        let mut local_features = vec![FEATURE.to_owned(), FEEDBACK_FEATURE.to_owned()];
        for (enabled, feature) in [
            (flags.enable_udp_fec, ENABLED_FEATURE),
            (flags.enable_udp_fec_kcp, KCP_FEATURE),
            (flags.enable_udp_fec_quic, QUIC_FEATURE),
        ] {
            if enabled {
                local_features.push(feature.to_owned());
            }
        }
        Self {
            state: Mutex::new(State {
                phase: Phase::Waiting,
                // Every datagram connection can negotiate FEC, but ordinary
                // connections do not allocate a decoder or delivery window.
                rx: None,
                encode_kcp: flags.enable_udp_fec_kcp,
                encode_quic: flags.enable_udp_fec_quic,
                baseline_rtt_ms: 0,
                latest_rtt_ms: 0,
                feedback_headroom_pct: 0,
                last_feedback_at: None,
                last_data_at: None,
                prev_feedback: None,
                backfire_streak: 0,
                guard_clear_streak: 0,
                stats: PeerConnFecStats::default(),
                metrics,
            }),
            writer_wake: Notify::new(),
            reader_wake: AtomicWaker::new(),
            local_features,
            max_symbol_size: max_symbol_size.min(MAX_SYMBOL_SIZE),
            loss_rate_pct: AtomicU32::new(0),
            srtt_ms: AtomicU32::new(0),
            rttvar_ms: AtomicU32::new(0),
            tx_pps: AtomicU32::new(0),
            feedback_enabled: AtomicBool::new(false),
            congestion_guarded: AtomicBool::new(false),
        }
    }

    pub(crate) fn max_symbol_size(&self) -> usize {
        self.max_symbol_size
    }

    pub(crate) fn loss_rate_pct(&self) -> u32 {
        self.loss_rate_pct.load(Ordering::Relaxed)
    }

    pub(crate) fn feedback_enabled(&self) -> bool {
        self.feedback_enabled.load(Ordering::Relaxed)
    }

    pub(crate) fn update_rtt_estimate(
        &self,
        srtt_us: u32,
        rttvar_us: u32,
        baseline_us: u32,
        latest_rtt_us: u32,
    ) {
        let srtt_ms = (srtt_us / 1000).clamp(1, 5000);
        let rttvar_ms = (rttvar_us / 1000).min(1000);
        self.srtt_ms.store(srtt_ms, Ordering::Relaxed);
        self.rttvar_ms.store(rttvar_ms, Ordering::Relaxed);
        let mut state = self.state.lock();
        state.baseline_rtt_ms = baseline_us / 1000;
        state.latest_rtt_ms = latest_rtt_us / 1000;
    }

    pub(super) fn set_tx_pps(&self, pps: u32) {
        self.tx_pps.store(pps, Ordering::Relaxed);
    }

    pub(super) fn congestion_guarded(&self) -> bool {
        self.congestion_guarded.load(Ordering::Relaxed)
    }

    pub(crate) fn rx_feedback_snapshot(&self, now: Instant) -> Option<(u8, u8)> {
        let mut state = self.state.lock();
        if state.phase != Phase::Active {
            return None;
        }
        let rx = state.rx.as_mut()?;
        rx.loss_tracker.snapshot(now, &rx.delivered)
    }

    pub(crate) fn apply_remote_feedback(
        &self,
        wire_loss_pct: u8,
        residual_loss_pct: u8,
        now: Instant,
    ) {
        let mut state = self.state.lock();
        if state.phase != Phase::Active {
            return;
        }
        let tx_pps = self.tx_pps.load(Ordering::Relaxed);
        let queue_delay_ms = state.latest_rtt_ms.saturating_sub(state.baseline_rtt_ms);
        let bulk_tx = tx_pps >= 100;
        let severe_bloat = state.baseline_rtt_ms > 0
            && queue_delay_ms >= 150
            && state.latest_rtt_ms >= state.baseline_rtt_ms.saturating_mul(3);
        let moderate_bloat = state.baseline_rtt_ms > 0
            && queue_delay_ms >= 80
            && state.latest_rtt_ms >= state.baseline_rtt_ms.saturating_mul(2);
        let fec_backfired = state.prev_feedback.is_some_and(|(pw, pr, pe)| {
            pe > pw as u32
                && wire_loss_pct >= pw.saturating_add(5)
                && residual_loss_pct >= pr
                && residual_loss_pct > 0
        });
        let policer_cliff = state.prev_feedback.is_some_and(|(pw, _, _)| {
            wire_loss_pct >= 15
                && wire_loss_pct >= pw.saturating_add(8)
                && residual_loss_pct > 0
        });
        if bulk_tx && (fec_backfired || policer_cliff) {
            state.backfire_streak = state.backfire_streak.saturating_add(1);
        } else if !bulk_tx || residual_loss_pct == 0 || wire_loss_pct < 15 {
            state.backfire_streak = 0;
        }
        let shallow_collapse = state.backfire_streak >= 2;
        let was_guarded = self.congestion_guarded.load(Ordering::Relaxed);
        let guarded = if bulk_tx
            && (severe_bloat || (moderate_bloat && fec_backfired) || shallow_collapse)
        {
            state.guard_clear_streak = 0;
            true
        } else if !bulk_tx {
            state.guard_clear_streak = 0;
            false
        } else if !severe_bloat && !shallow_collapse && queue_delay_ms < 60 && residual_loss_pct == 0
        {
            if wire_loss_pct < 15 {
                state.guard_clear_streak = 0;
                false
            } else {
                state.guard_clear_streak = state.guard_clear_streak.saturating_add(1);
                if state.guard_clear_streak >= 3 {
                    state.guard_clear_streak = 0;
                    false
                } else {
                    was_guarded
                }
            }
        } else {
            state.guard_clear_streak = 0;
            was_guarded
        };
        self.congestion_guarded.store(guarded, Ordering::Relaxed);

        let effective = if guarded {
            state.feedback_headroom_pct = 0;
            (wire_loss_pct as u32).min(100)
        } else {
            if residual_loss_pct > 0 {
                let boost = (residual_loss_pct as u32).clamp(3, 10);
                state.feedback_headroom_pct = (state.feedback_headroom_pct + boost).min(15);
            } else {
                state.feedback_headroom_pct = state.feedback_headroom_pct.saturating_sub(3);
            }
            (wire_loss_pct as u32 + state.feedback_headroom_pct).min(100)
        };
        state.prev_feedback = Some((wire_loss_pct, residual_loss_pct, effective));
        state.last_feedback_at = Some(now);
        drop(state);
        self.loss_rate_pct.store(effective, Ordering::Relaxed);
    }

    pub(crate) fn set_ping_loss_rate_pct(&self, ping_loss_pct: u32, now: Instant) {
        let state = self.state.lock();
        let feedback_fresh = state
            .last_feedback_at
            .is_some_and(|last| now.saturating_duration_since(last) <= FEEDBACK_IDLE_FALLBACK);
        if feedback_fresh {
            return;
        }
        drop(state);
        self.loss_rate_pct
            .store(ping_loss_pct.min(100), Ordering::Relaxed);
    }

    pub(crate) fn needs_frequent_feedback(&self, now: Instant) -> bool {
        let state = self.state.lock();
        if state.phase != Phase::Active {
            return false;
        }
        if self.loss_rate_pct() > 0 {
            return true;
        }
        state
            .last_data_at
            .is_some_and(|at| now.saturating_duration_since(at) <= IDLE_FEEDBACK_HOLD)
    }

    #[cfg(test)]
    pub(crate) fn note_data_activity(&self, now: Instant) {
        self.state.lock().last_data_at = Some(now);
    }

    pub(crate) fn is_active(&self) -> bool {
        self.state.lock().phase == Phase::Active
    }

    pub(crate) fn local_features(&self) -> &[String] {
        &self.local_features
    }

    pub(crate) fn set_remote_features(&self, features: &[String]) {
        let mut state = self.state.lock();
        if state.phase != Phase::Waiting {
            return;
        }
        // Capability is independent of policy. Either endpoint can request
        // bidirectional protection, but an older peer must never see FEC frames.
        let supports = features.iter().any(|feature| feature == FEATURE);
        let requested = self
            .local_features
            .iter()
            .chain(features)
            .any(|feature| feature == ENABLED_FEATURE);
        if supports && requested {
            state.phase = Phase::Active;
            state.rx.get_or_insert_with(Rx::new);
            state.encode_kcp |= features.iter().any(|feature| feature == KCP_FEATURE);
            state.encode_quic |= features.iter().any(|feature| feature == QUIC_FEATURE);
            state.stats.active = true;
            let feedback = features.iter().any(|feature| feature == FEEDBACK_FEATURE);
            self.feedback_enabled.store(feedback, Ordering::Relaxed);
        } else {
            state.phase = Phase::Disabled;
            state.rx = None;
            self.feedback_enabled.store(false, Ordering::Relaxed);
        }
        drop(state);
        self.writer_wake.notify_one();
        self.reader_wake.wake();
    }

    pub(crate) fn stats(&self) -> PeerConnFecStats {
        self.state.lock().stats
    }

    fn should_encode(&self, packet: &ZCPacket) -> bool {
        let Some(header) = packet.peer_manager_header() else {
            return false;
        };
        let state = self.state.lock();
        state.phase == Phase::Active
            && match header.packet_type {
                kind if kind == PacketType::Data as u8 => true,
                kind if kind == PacketType::KcpSrc as u8 || kind == PacketType::KcpDst as u8 => {
                    state.encode_kcp
                }
                kind if kind == PacketType::QuicSrc as u8 || kind == PacketType::QuicDst as u8 => {
                    state.encode_quic
                }
                _ => false,
            }
    }

    fn closed(&self) -> bool {
        self.state.lock().phase == Phase::Closed
    }

    fn close(&self) {
        let mut state = self.state.lock();
        state.phase = Phase::Closed;
        state.stats.active = false;
        state.rx = None;
        drop(state);
        self.reader_wake.wake();
        self.writer_wake.notify_one();
    }

    fn deadline(&self) -> Option<Instant> {
        let state = self.state.lock();
        let rx = state.rx.as_ref()?;
        rx.decoder
            .deadline()
            .into_iter()
            .chain(
                rx.early
                    .front()
                    .map(|(at, _)| *at + codec::RECOVERY_LIFETIME),
            )
            .min()
    }

    fn expire(&self, now: Instant) {
        let mut state = self.state.lock();
        if let Some(rx) = state.rx.as_mut() {
            rx.decoder.expire(now);
            while rx
                .early
                .front()
                .is_some_and(|(at, _)| *at + codec::RECOVERY_LIFETIME <= now)
            {
                rx.early.pop_front();
            }
        }
    }

    fn receive(&self, packet: ZCPacket, now: Instant) -> Option<ZCPacket> {
        let mut state = self.state.lock();
        if wire::classify(&packet) == wire::FrameKind::Invalid {
            state.stats.invalid_packets += 1;
            return None;
        }
        let result = match state.phase {
            Phase::Active => Self::decode(&mut state, packet, now),
            Phase::Waiting => {
                // A datagram may overtake the last handshake packet. Keep a
                // bounded queue while allowing handshake/control packets through.
                if packet.tunnel_payload().len()
                    <= MAX_UDP_SESSION_DATAGRAM_SIZE - UDP_TUNNEL_HEADER_SIZE
                {
                    let rx = state.rx.get_or_insert_with(Rx::new);
                    if rx.early.len() < EARLY_PACKET_LIMIT {
                        rx.early.push_back((now, packet));
                    }
                }
                None
            }
            Phase::Disabled | Phase::Closed => None,
        };
        drop(state);
        self.writer_wake.notify_one();
        result
    }

    fn decode(state: &mut State, packet: ZCPacket, now: Instant) -> Option<ZCPacket> {
        let rx = state.rx.as_mut()?;
        rx.decoder.expire(now);
        if wire::classify(&packet) == wire::FrameKind::Source {
            let Some((id, peer)) = wire::parse_source(&packet, MAX_SYMBOL_SIZE) else {
                state.stats.invalid_packets += 1;
                return None;
            };
            state.stats.rx_sources += 1;
            state.last_data_at = Some(now);
            if let Some(metrics) = &state.metrics {
                metrics.rx_sources.inc();
                metrics
                    .rx_source_bytes
                    .add(packet.tunnel_payload().len() as u64);
            }
            rx.loss_tracker.on_source(id, now, &rx.delivered, false);
            rx.decoder.source(id, peer, now);
            if rx.delivered.insert(id) {
                wire::restore_peer(peer)
            } else {
                state.stats.duplicates += 1;
                None
            }
        } else {
            let Some((first, count, repair, symbol)) = wire::parse_repair(&packet, MAX_SYMBOL_SIZE)
            else {
                state.stats.invalid_packets += 1;
                return None;
            };
            state.stats.rx_repairs += 1;
            if let Some(metrics) = &state.metrics {
                metrics.rx_repairs.inc();
                metrics
                    .rx_repair_bytes
                    .add(packet.tunnel_payload().len() as u64);
            }
            let last = first + (count - 1) as u64;
            rx.loss_tracker.on_repair(last, repair, now, &rx.delivered);
            rx.decoder.repair(first, count, repair, symbol, now);
            None
        }
    }

    fn take_received(&self, now: Instant) -> Option<ZCPacket> {
        let mut state = self.state.lock();
        if state.phase != Phase::Active {
            return None;
        }
        loop {
            let rx = state.rx.as_mut()?;
            rx.decoder.expire(now);
            while let Some((id, peer, _)) = rx.decoder.take_recovered() {
                let Some(packet) = wire::restore_peer(peer) else {
                    continue;
                };
                if rx.delivered.insert(id) {
                    state.stats.recovered += 1;
                    if let Some(metrics) = &state.metrics {
                        metrics.recovered.inc();
                    }
                    return Some(packet);
                }
            }
            let (at, packet) = rx.early.pop_front()?;
            if at + codec::RECOVERY_LIFETIME <= now {
                continue;
            }
            if let Some(packet) = Self::decode(&mut state, packet, at) {
                return Some(packet);
            }
        }
    }
}
