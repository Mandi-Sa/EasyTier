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
    collections::{BTreeMap, VecDeque},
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
pub(crate) const HARQ_FEATURE: &str = "udp-fec-harq-v1";
pub(crate) const V2_FEATURE: &str = "udp-fec-v2";
const NACK_COALESCE_INTERVAL: Duration = Duration::from_millis(20);
const NACK_MAX_ROUNDS: u8 = 2;
const NACK_TRACK_LIMIT: usize = 128;
const INCOMING_NACK_LIMIT: usize = 64;
const OWD_BUCKET_DURATION: Duration = Duration::from_secs(30);
const OWD_BUCKETS: usize = 4;
const CLEAN_NACK_QUIET_WINDOW: Duration = Duration::from_secs(6);
const MIN_RTT_REANCHOR_WINDOW: Duration = Duration::from_secs(10);
const UNBOUNDED_BULK_FEC_CAP_PCT: u32 = 250;

/// Active policer system-identification state machine (adapted from tcp_elastic_fec
/// EFEC_GUARD and upgraded with dual-ended exact one-way wire loss & delivery rate).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuardState {
    Normal,
    /// Temporarily drop bulk FEC to 0% for 2 RTT-scaled feedback rounds (with a
    /// bounded wall-clock fail-open ceiling) to separate drop policers from
    /// exogenous backbone loss.
    ProbingPolicer {
        pre_probe_loss: u8,
        rounds: u8,
        started_at: Instant,
    },
    /// Confirmed drop policer or deep standing queue: bound bulk FEC to `bulk_cap_pct`
    /// (0% for clean policers, or Shannon-aware exogenous floor for mixed Soft-QoS)
    /// with exponential re-probe backoff and wave-surge escape.
    PolicerGuarded {
        bulk_cap_pct: u32,
        guarded_exog_loss: u8,
        backoff_rounds: u8,
        rounds_in_guard: u8,
    },
    /// Downward probe confirmed exogenous wire loss on the current RTT/OWD regime;
    /// allow full adaptive RLNC without looping on shifted route baselines.
    ExogenousVerified {
        verified_loss: u8,
        verified_owd_ms: u32,
        rounds_left: u8,
    },
}

/// Decaying peer-level link prior shared across reconnects (120s TTL).
#[derive(Clone, Copy, Debug)]
pub(crate) struct PeerLinkPrior {
    pub wire_loss_pct: u8,
    pub max_burst_loss: u8,
    pub min_rtt_ms: u32,
    pub updated_at: Instant,
}

const LINK_PRIOR_TTL: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RemoteFeedback {
    pub wire_loss_pct: u8,
    pub residual_loss_pct: u8,
    pub max_burst_loss: u8,
    pub owd_queue_ms: u16,
    pub rx_rate_8k: u16,
    pub has_v2: bool,
}

impl RemoteFeedback {
    pub(crate) fn v1(wire_loss_pct: u8, residual_loss_pct: u8) -> Self {
        Self {
            wire_loss_pct,
            residual_loss_pct,
            max_burst_loss: 0,
            owd_queue_ms: 0,
            rx_rate_8k: 0,
            has_v2: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct HarqTimings {
    pub initial_delay: Duration,
    pub retry_delay: Duration,
    pub max_age: Duration,
    pub replay_lifetime: Duration,
    pub retx_dedup: Duration,
    pub max_useful_replay_pps: u32,
}

/// Derive HARQ timers and replay-rate cutoff from live smoothed RTT and jitter
/// so low-RTT LAN/Wi-Fi, medium-RTT links, and high-RTT intercontinental/satellite
/// paths all operate without hardcoded RTT assumptions.
pub(super) fn harq_timings(srtt_ms: u32, rttvar_ms: u32) -> HarqTimings {
    let rtt = if srtt_ms == 0 {
        100
    } else {
        srtt_ms.clamp(5, 1000)
    };
    let var = if srtt_ms == 0 && rttvar_ms == 0 {
        25
    } else {
        rttvar_ms.min(250)
    };
    let init_ms = (35 + var.saturating_mul(3) + rtt / 3).clamp(45, 240);
    let retry_ms = (rtt + rtt / 4 + var.saturating_mul(2) + 30).clamp(60, 800);
    let max_age_ms = (init_ms + retry_ms + rtt + 100).clamp(350, 1800);
    let replay_ms = (max_age_ms + rtt / 2 + 100).clamp(450, 2200);
    let dedup_ms = (rtt / 2).clamp(25, 150);
    let max_useful_replay_pps = (send::REPLAY_LIMIT as u32 * 1000) / rtt.max(20);
    HarqTimings {
        initial_delay: Duration::from_millis(init_ms as u64),
        retry_delay: Duration::from_millis(retry_ms as u64),
        max_age: Duration::from_millis(max_age_ms as u64),
        replay_lifetime: Duration::from_millis(replay_ms as u64),
        retx_dedup: Duration::from_millis(dedup_ms as u64),
        max_useful_replay_pps,
    }
}
const ENABLED_FEATURE: &str = "udp-fec-enabled";
const KCP_FEATURE: &str = "udp-fec-kcp";
const QUIC_FEATURE: &str = "udp-fec-quic";
const RX_LOSS_BUCKET: Duration = Duration::from_secs(1);
const FEEDBACK_IDLE_FALLBACK: Duration = Duration::from_secs(15);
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

/// LEDBAT-style (RFC 6817) clock-offset-free forward one-way queueing delay tracker.
/// Uses 4 x 30s rolling minimum buckets (120s horizon) so crystal drift does not
/// accumulate while standing queues do not immediately poison the propagation floor.
struct OwdTracker {
    anchor_offset: Option<u32>,
    buckets: [Option<(Instant, i32)>; OWD_BUCKETS],
    bucket_idx: usize,
    latest_queue_ms: u16,
    squeue_ms: u32,
    var_ms: u32,
    samples: u32,
    ecn_first_above: Option<Instant>,
    ecn_next_mark: Option<Instant>,
    ecn_count: u32,
}

impl OwdTracker {
    fn new() -> Self {
        Self {
            anchor_offset: None,
            buckets: [None; OWD_BUCKETS],
            bucket_idx: 0,
            latest_queue_ms: 0,
            squeue_ms: 0,
            var_ms: 0,
            samples: 0,
            ecn_first_above: None,
            ecn_next_mark: None,
            ecn_count: 0,
        }
    }

    fn record(&mut self, tx_ts_ms: u32, rx_now_ms: u32, now: Instant) -> u16 {
        let raw_diff = rx_now_ms.wrapping_sub(tx_ts_ms);
        let anchor = *self.anchor_offset.get_or_insert(raw_diff);
        let rel_owd = raw_diff.wrapping_sub(anchor) as i32;

        // Rotate bucket every 30s so slow oscillator drift resets cleanly.
        let rotate = self.buckets[self.bucket_idx]
            .is_some_and(|(started, _)| now.saturating_duration_since(started) >= OWD_BUCKET_DURATION);
        if rotate {
            self.bucket_idx = (self.bucket_idx + 1) % OWD_BUCKETS;
            self.buckets[self.bucket_idx] = Some((now, rel_owd));
        } else {
            match self.buckets[self.bucket_idx] {
                Some((started, min_v)) => {
                    self.buckets[self.bucket_idx] = Some((started, min_v.min(rel_owd)));
                }
                None => {
                    self.buckets[self.bucket_idx] = Some((now, rel_owd));
                }
            }
        }

        let max_age = OWD_BUCKET_DURATION * (OWD_BUCKETS as u32);
        let base_owd = self
            .buckets
            .iter()
            .filter_map(|b| {
                b.and_then(|(started, min_v)| {
                    (now.saturating_duration_since(started) <= max_age).then_some(min_v)
                })
            })
            .min()
            .unwrap_or(rel_owd);

        let queue_ms = (rel_owd - base_owd).clamp(0, u16::MAX as i32) as u16;
        self.latest_queue_ms = queue_ms;
        let q = queue_ms as u32;
        if self.samples == 0 {
            self.squeue_ms = q;
            self.var_ms = (q / 2).min(50);
        } else {
            let diff = self.squeue_ms.abs_diff(q);
            self.var_ms = (self.var_ms.saturating_mul(3).saturating_add(diff)) / 4;
            self.squeue_ms = (self.squeue_ms.saturating_mul(7).saturating_add(q)) / 8;
        }
        self.samples = self.samples.saturating_add(1);
        queue_ms
    }

    fn latest_queue_ms(&self) -> u16 {
        self.latest_queue_ms
    }

    /// CoDel-style (RFC 8289) paced ECN CE trigger driven strictly by forward-path
    /// 3-sigma standing-queue delay (immune to exogenous drops and physical jitter).
    fn should_mark_ecn(&mut self, min_rtt_ms: u32, now: Instant) -> bool {
        if self.samples < 3 {
            return false;
        }
        let thresh = (min_rtt_ms / 2).max(self.var_ms.saturating_mul(3)).max(30);
        let congested = self.squeue_ms > thresh && (self.latest_queue_ms as u32) > thresh;
        if !congested {
            self.ecn_first_above = None;
            self.ecn_next_mark = None;
            self.ecn_count = 0;
            return false;
        }
        let hold = Duration::from_millis((min_rtt_ms / 2).clamp(30, 100) as u64);
        let first = *self.ecn_first_above.get_or_insert(now);
        if now.saturating_duration_since(first) < hold {
            return false;
        }
        if let Some(next_at) = self.ecn_next_mark
            && now < next_at
        {
            return false;
        }
        self.ecn_count = self.ecn_count.saturating_add(1).min(64);
        // Integer sqrt approximation for RFC 8289 100ms / sqrt(count) pacing.
        let mut s = 1u32;
        while (s + 1) * (s + 1) <= self.ecn_count {
            s += 1;
        }
        let interval_ms = (100 / s).max(12) as u64;
        self.ecn_next_mark = Some(now + Duration::from_millis(interval_ms));
        true
    }
}

#[derive(Default, Clone, Copy)]
struct LossBucket {
    expected_wire: u64,
    received_wire: u64,
    rx_bytes: u64,
    audited_sources: u64,
    missed_sources: u64,
    max_burst_loss: u8,
}

struct RxLossTracker {
    prev: LossBucket,
    curr: LossBucket,
    since_last_snap: LossBucket,
    prev_started: Option<Instant>,
    bucket_started: Instant,
    last_snapshot_at: Option<Instant>,
    max_source_id: Option<u64>,
    seen_source_wire: DeliveryWindow,
    seen_repair_wire: SeenRepairWindow,
    pending_audit: VecDeque<(u64, Instant)>,
    curr_wire_miss_streak: u8,
}

impl RxLossTracker {
    fn new(now: Instant) -> Self {
        Self {
            prev: LossBucket::default(),
            curr: LossBucket::default(),
            since_last_snap: LossBucket::default(),
            prev_started: None,
            bucket_started: now,
            last_snapshot_at: None,
            max_source_id: None,
            seen_source_wire: DeliveryWindow::new(),
            seen_repair_wire: SeenRepairWindow::new(),
            pending_audit: VecDeque::new(),
            curr_wire_miss_streak: 0,
        }
    }

    fn rotate_and_audit(
        &mut self,
        now: Instant,
        delivered: &DeliveryWindow,
        audit_lifetime: Duration,
    ) {
        if now > self.bucket_started {
            let elapsed = now.saturating_duration_since(self.bucket_started);
            if elapsed >= RX_LOSS_BUCKET * 2 {
                self.prev = LossBucket::default();
                self.curr = LossBucket::default();
                self.prev_started = None;
                self.bucket_started = now;
                self.curr_wire_miss_streak = 0;
            } else if elapsed >= RX_LOSS_BUCKET {
                self.prev = self.curr;
                self.curr = LossBucket::default();
                self.prev_started = Some(self.bucket_started);
                self.bucket_started += RX_LOSS_BUCKET;
            }
        }
        let evict_before = self
            .max_source_id
            .map(|h| h.saturating_sub((codec::RECEIVE_WINDOW - 1) as u64));
        while let Some(&(id, at)) = self.pending_audit.front() {
            let expired = at + audit_lifetime <= now;
            let evicted = evict_before.is_some_and(|min_id| id < min_id);
            if !expired && !evicted {
                break;
            }
            self.pending_audit.pop_front();
            self.curr.audited_sources += 1;
            self.since_last_snap.audited_sources += 1;
            if !delivered.contains(id) {
                self.curr.missed_sources += 1;
                self.since_last_snap.missed_sources += 1;
            }
            // Measure consecutive raw wire erasures after reordering grace so
            // out-of-order arrivals never fabricate fake burst lengths.
            if !self.seen_source_wire.contains(id) {
                self.curr_wire_miss_streak = self.curr_wire_miss_streak.saturating_add(1);
                self.curr.max_burst_loss =
                    self.curr.max_burst_loss.max(self.curr_wire_miss_streak);
                self.since_last_snap.max_burst_loss = self
                    .since_last_snap
                    .max_burst_loss
                    .max(self.curr_wire_miss_streak);
            } else {
                self.curr_wire_miss_streak = 0;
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
                self.since_last_snap.expected_wire += 1;
                self.push_audit(id, now);
            }
            Some(prev) if id > prev => {
                let delta = id - prev;
                let step = delta.min(MAX_WIRE_ID_STEP);
                self.max_source_id = Some(id);
                self.curr.expected_wire += step;
                self.since_last_snap.expected_wire += step;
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

    fn on_source_sized(
        &mut self,
        id: u64,
        wire_bytes: u64,
        now: Instant,
        delivered: &DeliveryWindow,
        audit_lifetime: Duration,
        skip_wire_count: bool,
    ) {
        self.rotate_and_audit(now, delivered, audit_lifetime);
        if skip_wire_count {
            return;
        }
        self.advance_source(id, now);
        if self.seen_source_wire.insert(id) {
            self.curr.received_wire += 1;
            self.curr.rx_bytes = self.curr.rx_bytes.saturating_add(wire_bytes);
            self.since_last_snap.received_wire += 1;
            self.since_last_snap.rx_bytes =
                self.since_last_snap.rx_bytes.saturating_add(wire_bytes);
        }
    }

    #[cfg(test)]
    fn on_source(
        &mut self,
        id: u64,
        now: Instant,
        delivered: &DeliveryWindow,
        skip_wire_count: bool,
    ) {
        self.on_source_sized(
            id,
            0,
            now,
            delivered,
            codec::RECOVERY_LIFETIME,
            skip_wire_count,
        );
    }

    fn on_repair_sized(
        &mut self,
        last_source_id: u64,
        repair_id: u32,
        wire_bytes: u64,
        now: Instant,
        delivered: &DeliveryWindow,
        audit_lifetime: Duration,
    ) {
        self.rotate_and_audit(now, delivered, audit_lifetime);
        self.advance_source(last_source_id, now);
        let prev = self.seen_repair_wire.highest;
        if self.seen_repair_wire.insert(repair_id) {
            match prev {
                None => {
                    self.curr.expected_wire += 1;
                    self.curr.received_wire += 1;
                    self.since_last_snap.expected_wire += 1;
                    self.since_last_snap.received_wire += 1;
                }
                Some(prev_id) => {
                    let forward = repair_id.wrapping_sub(prev_id);
                    if (1..=MAX_WIRE_ID_STEP as u32).contains(&forward) {
                        self.curr.expected_wire += forward as u64;
                        self.since_last_snap.expected_wire += forward as u64;
                    }
                    self.curr.received_wire += 1;
                    self.since_last_snap.received_wire += 1;
                }
            }
            self.curr.rx_bytes = self.curr.rx_bytes.saturating_add(wire_bytes);
            self.since_last_snap.rx_bytes =
                self.since_last_snap.rx_bytes.saturating_add(wire_bytes);
        }
    }

    #[cfg(test)]
    fn on_repair(
        &mut self,
        last_source_id: u64,
        repair_id: u32,
        now: Instant,
        delivered: &DeliveryWindow,
    ) {
        self.on_repair_sized(
            last_source_id,
            repair_id,
            0,
            now,
            delivered,
            codec::RECOVERY_LIFETIME,
        );
    }

    fn snapshot_v2(
        &mut self,
        now: Instant,
        delivered: &DeliveryWindow,
        audit_lifetime: Duration,
        owd_queue_ms: u16,
    ) -> Option<RemoteFeedback> {
        self.rotate_and_audit(now, delivered, audit_lifetime);
        let snap_dt_ms = self
            .last_snapshot_at
            .map(|t| now.saturating_duration_since(t).as_millis() as u64);
        let use_fast_probe = snap_dt_ms.is_some_and(|dt| (300..=750).contains(&dt))
            && self.since_last_snap.expected_wire >= 48;
        let curr_span_ms = now
            .saturating_duration_since(self.bucket_started)
            .as_millis() as u64;
        let use_fresh_curr = !use_fast_probe && self.curr.expected_wire >= 48 && curr_span_ms >= 400;
        let (total_expected, total_received, total_bytes, span_ms) = if use_fast_probe {
            (
                self.since_last_snap.expected_wire,
                self.since_last_snap.received_wire,
                self.since_last_snap.rx_bytes,
                snap_dt_ms.unwrap_or(250).max(100),
            )
        } else if use_fresh_curr {
            (
                self.curr.expected_wire,
                self.curr.received_wire,
                self.curr.rx_bytes,
                curr_span_ms.max(100),
            )
        } else {
            let span_start = self.prev_started.unwrap_or(self.bucket_started);
            (
                self.prev.expected_wire + self.curr.expected_wire,
                self.prev.received_wire + self.curr.received_wire,
                self.prev.rx_bytes.saturating_add(self.curr.rx_bytes),
                now.saturating_duration_since(span_start)
                    .as_millis()
                    .max(100) as u64,
            )
        };
        if total_expected < 8 {
            return None;
        }
        let wire_loss_pct = ((total_expected.saturating_sub(total_received)) * 100
            / total_expected)
            .min(100) as u8;
        let (total_audited, total_missed) =
            if use_fast_probe && self.since_last_snap.audited_sources >= 16 {
                (
                    self.since_last_snap.audited_sources,
                    self.since_last_snap.missed_sources,
                )
            } else if use_fresh_curr && self.curr.audited_sources >= 32 {
                (self.curr.audited_sources, self.curr.missed_sources)
            } else {
                (
                    self.prev.audited_sources + self.curr.audited_sources,
                    self.prev.missed_sources + self.curr.missed_sources,
                )
            };
        let residual_loss_pct = if total_audited >= 4 {
            (total_missed * 100 / total_audited).min(100) as u8
        } else {
            0
        };
        let max_burst_loss = if use_fast_probe {
            self.since_last_snap.max_burst_loss
        } else if use_fresh_curr {
            self.curr.max_burst_loss
        } else {
            self.prev.max_burst_loss.max(self.curr.max_burst_loss)
        };
        let bytes_per_sec = total_bytes.saturating_mul(1000) / span_ms;
        let rx_rate_8k = (bytes_per_sec / 8192).min(u16::MAX as u64) as u16;
        self.since_last_snap = LossBucket::default();
        self.last_snapshot_at = Some(now);
        Some(RemoteFeedback {
            wire_loss_pct,
            residual_loss_pct,
            max_burst_loss,
            owd_queue_ms,
            rx_rate_8k,
            has_v2: true,
        })
    }

    #[cfg(test)]
    fn snapshot(&mut self, now: Instant, delivered: &DeliveryWindow) -> Option<(u8, u8)> {
        self.snapshot_v2(now, delivered, codec::RECOVERY_LIFETIME, 0)
            .map(|fb| (fb.wire_loss_pct, fb.residual_loss_pct))
    }
}

struct MissingEntry {
    expires_at: Instant,
    next_nack_at: Instant,
    rounds: u8,
}

struct NackTracker {
    highest_seen: Option<u64>,
    missing: BTreeMap<u64, MissingEntry>,
    recently_nacked: DeliveryWindow,
    nacked_first_seen: BTreeMap<u64, Instant>,
    reord_cushion_ms: u32,
    last_reord_decay: Option<Instant>,
    last_emit_at: Option<Instant>,
}

impl NackTracker {
    fn new() -> Self {
        Self {
            highest_seen: None,
            missing: BTreeMap::new(),
            recently_nacked: DeliveryWindow::new(),
            nacked_first_seen: BTreeMap::new(),
            reord_cushion_ms: 0,
            last_reord_decay: None,
            last_emit_at: None,
        }
    }

    /// RACK-style spurious-NACK detector: when an original 0x40 source arrives
    /// after its ID was already NACKed, the link is reordering packets beyond
    /// `initial_delay`. Widen `reord_cushion_ms` to stop firing spurious NACKs.
    fn note_spurious_reordering(&mut self, id: u64, now: Instant) {
        let extra_ms = self
            .nacked_first_seen
            .remove(&id)
            .map(|seen| now.saturating_duration_since(seen).as_millis() as u32)
            .unwrap_or(40);
        self.reord_cushion_ms = self
            .reord_cushion_ms
            .max(extra_ms.clamp(25, 250))
            .min(250);
        self.last_reord_decay = Some(now);
    }

    fn decay_reordering_cushion(&mut self, now: Instant) {
        if self.reord_cushion_ms == 0 {
            return;
        }
        let last = self.last_reord_decay.get_or_insert(now);
        if now.saturating_duration_since(*last) >= Duration::from_secs(2) {
            self.reord_cushion_ms = self.reord_cushion_ms.saturating_sub(15);
            *last = now;
        }
    }

    fn record_missing(
        &mut self,
        id: u64,
        now: Instant,
        delivered: &DeliveryWindow,
        timings: HarqTimings,
    ) {
        if delivered.contains(id) || self.missing.contains_key(&id) {
            return;
        }
        self.decay_reordering_cushion(now);
        while self.missing.len() >= NACK_TRACK_LIMIT {
            let Some(&oldest) = self.missing.keys().next() else {
                break;
            };
            self.missing.remove(&oldest);
        }
        let delay = timings.initial_delay + Duration::from_millis(self.reord_cushion_ms as u64);
        let max_age = timings.max_age + Duration::from_millis(self.reord_cushion_ms as u64);
        self.missing.insert(
            id,
            MissingEntry {
                expires_at: now + max_age,
                next_nack_at: now + delay,
                rounds: 0,
            },
        );
    }

    fn observe_id(
        &mut self,
        id: u64,
        include_self: bool,
        now: Instant,
        delivered: &DeliveryWindow,
        timings: HarqTimings,
    ) {
        match self.highest_seen {
            None => {
                self.highest_seen = Some(id);
                if include_self {
                    self.record_missing(id, now, delivered, timings);
                }
            }
            Some(prev) if id > prev => {
                self.highest_seen = Some(id);
                let start = if id - prev > 64 { id - 64 } else { prev + 1 };
                for mid in start..id {
                    self.record_missing(mid, now, delivered, timings);
                }
                if include_self {
                    self.record_missing(id, now, delivered, timings);
                }
            }
            Some(_) => {
                if include_self {
                    self.record_missing(id, now, delivered, timings);
                }
            }
        }
    }

    fn mark_delivered(&mut self, id: u64) {
        self.missing.remove(&id);
    }

    fn was_nacked(&self, id: u64) -> bool {
        self.recently_nacked.contains(id)
    }

    fn expire(&mut self, now: Instant) {
        self.missing
            .retain(|_, entry| entry.expires_at > now && entry.rounds < NACK_MAX_ROUNDS);
    }

    fn expiry_deadline(&self) -> Option<Instant> {
        self.missing.values().map(|entry| entry.expires_at).min()
    }

    fn next_deadline(&self) -> Option<Instant> {
        let earliest = self
            .missing
            .values()
            .filter(|entry| entry.rounds < NACK_MAX_ROUNDS)
            .map(|entry| entry.next_nack_at)
            .min()?;
        match self.last_emit_at {
            Some(last) => Some(earliest.max(last + NACK_COALESCE_INTERVAL)),
            None => Some(earliest),
        }
    }

    fn take_due_nacks(
        &mut self,
        now: Instant,
        reverse_loss_pct: u32,
        timings: HarqTimings,
    ) -> Vec<ZCPacket> {
        self.expire(now);
        if self
            .last_emit_at
            .is_some_and(|last| last + NACK_COALESCE_INTERVAL > now)
        {
            return Vec::new();
        }
        let due_ids: Vec<u64> = self
            .missing
            .iter()
            .filter(|(_, entry)| entry.next_nack_at <= now && entry.rounds < NACK_MAX_ROUNDS)
            .map(|(&id, _)| id)
            .collect();
        if due_ids.is_empty() {
            return Vec::new();
        }
        self.last_emit_at = Some(now);
        let copies = if reverse_loss_pct >= 15 { 2 } else { 1 };
        let mut frames = Vec::new();
        let mut idx = 0usize;
        while idx < due_ids.len() {
            let base_id = due_ids[idx];
            if base_id == u64::MAX {
                break;
            }
            let mut bitmap = 0u64;
            while idx < due_ids.len() && due_ids[idx] - base_id < 64 {
                let id = due_ids[idx];
                bitmap |= 1u64 << (id - base_id);
                self.recently_nacked.insert(id);
                if self.nacked_first_seen.len() >= NACK_TRACK_LIMIT {
                    if let Some(&oldest) = self.nacked_first_seen.keys().next() {
                        self.nacked_first_seen.remove(&oldest);
                    }
                }
                self.nacked_first_seen.entry(id).or_insert(now);
                if let Some(entry) = self.missing.get_mut(&id) {
                    entry.rounds += 1;
                    if entry.rounds >= NACK_MAX_ROUNDS {
                        self.missing.remove(&id);
                    } else {
                        entry.next_nack_at = now + timings.retry_delay;
                    }
                }
                idx += 1;
            }
            if bitmap != 0 {
                for _ in 0..copies {
                    frames.push(wire::wrap_nack(base_id, bitmap));
                }
            }
        }
        frames
    }
}

struct Rx {
    decoder: codec::Decoder,
    delivered: DeliveryWindow,
    early: VecDeque<(Instant, ZCPacket)>,
    loss_tracker: RxLossTracker,
    nack_tracker: NackTracker,
    owd_tracker: OwdTracker,
}

impl Rx {
    fn new() -> Self {
        Self {
            decoder: codec::Decoder::new(MAX_SYMBOL_SIZE),
            delivered: DeliveryWindow::new(),
            early: VecDeque::new(),
            loss_tracker: RxLossTracker::new(Instant::now()),
            nack_tracker: NackTracker::new(),
            owd_tracker: OwdTracker::new(),
        }
    }
}

struct State {
    phase: Phase,
    rx: Option<Rx>,
    encode_kcp: bool,
    encode_quic: bool,
    harq_enabled: bool,
    v2_enabled: bool,
    harq_timings: HarqTimings,
    baseline_rtt_ms: u32,
    latest_rtt_ms: u32,
    min_rtt_ms: u32,
    min_rtt_updated_at: Option<Instant>,
    owd_squeue_ms: u32,
    owd_var_ms: u32,
    owd_samples: u32,
    rtt_inflated_cnt: u8,
    guard_state: GuardState,
    policer_backoff_level: u8,
    prev_rx_rate_8k: u16,
    feedback_headroom_pct: u32,
    last_feedback_at: Option<Instant>,
    last_data_at: Option<Instant>,
    last_nack_rx_at: Option<Instant>,
    prev_feedback: Option<(u8, u8, u32)>,
    backfire_streak: u8,
    guard_clear_streak: u8,
    incoming_nacks: VecDeque<(u64, u64)>,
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
    max_burst_loss: AtomicU32,
    feedback_enabled: AtomicBool,
    harq_enabled: AtomicBool,
    v2_enabled: AtomicBool,
    confirmed_clean: AtomicBool,
    congestion_guarded: AtomicBool,
    bulk_fec_cap_pct: AtomicU32,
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
        let mut local_features = vec![
            FEATURE.to_owned(),
            FEEDBACK_FEATURE.to_owned(),
            HARQ_FEATURE.to_owned(),
            V2_FEATURE.to_owned(),
        ];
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
                harq_enabled: false,
                v2_enabled: false,
                harq_timings: harq_timings(0, 0),
                baseline_rtt_ms: 0,
                latest_rtt_ms: 0,
                min_rtt_ms: 0,
                min_rtt_updated_at: None,
                owd_squeue_ms: 0,
                owd_var_ms: 0,
                owd_samples: 0,
                rtt_inflated_cnt: 0,
                guard_state: GuardState::Normal,
                policer_backoff_level: 0,
                prev_rx_rate_8k: 0,
                feedback_headroom_pct: 0,
                last_feedback_at: None,
                last_data_at: None,
                last_nack_rx_at: None,
                prev_feedback: None,
                backfire_streak: 0,
                guard_clear_streak: 0,
                incoming_nacks: VecDeque::new(),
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
            max_burst_loss: AtomicU32::new(0),
            feedback_enabled: AtomicBool::new(false),
            harq_enabled: AtomicBool::new(false),
            v2_enabled: AtomicBool::new(false),
            confirmed_clean: AtomicBool::new(false),
            congestion_guarded: AtomicBool::new(false),
            bulk_fec_cap_pct: AtomicU32::new(UNBOUNDED_BULK_FEC_CAP_PCT),
        }
    }

    pub(crate) fn max_symbol_size(&self) -> usize {
        self.max_symbol_size
    }

    pub(crate) fn loss_rate_pct(&self) -> u32 {
        self.loss_rate_pct.load(Ordering::Relaxed)
    }

    /// Raw one-way forward wire loss percentage when feedback is active and fresh,
    /// falling back to the active loss estimate otherwise.
    pub(crate) fn raw_wire_loss_pct(&self) -> Option<u32> {
        let state = self.state.lock();
        if state.phase != Phase::Active {
            return None;
        }
        if let Some((wire_loss, _, _)) = state.prev_feedback {
            return Some(wire_loss as u32);
        }
        let loss = self.loss_rate_pct.load(Ordering::Relaxed);
        (loss > 0).then_some(loss)
    }

    pub(crate) fn feedback_enabled(&self) -> bool {
        self.feedback_enabled.load(Ordering::Relaxed)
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

    pub(crate) fn harq_enabled(&self) -> bool {
        self.harq_enabled.load(Ordering::Relaxed)
    }

    pub(crate) fn v2_enabled(&self) -> bool {
        self.v2_enabled.load(Ordering::Relaxed)
    }

    pub(super) fn confirmed_clean(&self) -> bool {
        self.confirmed_clean.load(Ordering::Relaxed)
    }

    pub(super) fn max_burst_loss(&self) -> u8 {
        self.max_burst_loss.load(Ordering::Relaxed).min(u8::MAX as u32) as u8
    }

    pub(super) fn source_lifetime(&self) -> Duration {
        let srtt_ms = self.srtt_ms.load(Ordering::Relaxed);
        if srtt_ms == 0 {
            Duration::from_millis(100)
        } else {
            // Keep proactive sliding-window coupling strictly sub-RTT (bounded to
            // [80ms, 110ms], still covering intra-flight 65ms geometric burst spacing)
            // so consecutive TCP flights never couple into an under-determined matrix
            // whose earliest-evidence timestamp expires newer equations.
            Duration::from_millis(((srtt_ms.saturating_mul(3)) / 4).clamp(80, 110) as u64)
        }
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
        let recovery_ms = (srtt_ms.saturating_mul(3)).clamp(400, 1200);
        let now = Instant::now();
        let latest_ms = latest_rtt_us / 1000;
        let baseline_ms = baseline_us / 1000;
        let mut state = self.state.lock();
        state.harq_timings = harq_timings(srtt_ms, rttvar_ms);
        state.baseline_rtt_ms = baseline_ms;
        state.latest_rtt_ms = latest_ms;
        // Anti-ratchet min_rtt tracking: always adopt lower propagation floor;
        // only re-anchor upward when the queue is not inflated or after expiry
        // on idle links so sustained standing queues cannot drag min_rtt upward.
        // PeerConnPinger already maintains a 5-minute rolling minimum in baseline_ms;
        // anchor min_rtt_ms to it directly when present (handling real route shifts
        // cleanly without ratcheting under short standing queues), and fall back to a
        // 10s anti-ratchet window only when baseline_ms is unavailable.
        if baseline_ms > 0 {
            state.min_rtt_ms = if latest_ms > 0 {
                baseline_ms.min(latest_ms)
            } else {
                baseline_ms
            };
            state.min_rtt_updated_at = Some(now);
        } else {
            let sample_floor = if latest_ms > 0 { latest_ms } else { srtt_ms };
            let expired = state
                .min_rtt_updated_at
                .is_some_and(|at| now.saturating_duration_since(at) >= MIN_RTT_REANCHOR_WINDOW);
            let idle = self.tx_pps.load(Ordering::Relaxed) < 50;
            if state.min_rtt_ms == 0
                || (sample_floor > 0 && sample_floor <= state.min_rtt_ms)
                || (expired && idle && state.rtt_inflated_cnt == 0 && sample_floor > 0)
            {
                state.min_rtt_ms = sample_floor;
                state.min_rtt_updated_at = Some(now);
            }
        }
        if let Some(rx) = state.rx.as_mut() {
            rx.decoder
                .set_recovery_lifetime(Duration::from_millis(recovery_ms as u64));
        }
    }

    pub(crate) fn apply_link_prior(&self, prior: PeerLinkPrior, now: Instant) {
        let age = now.saturating_duration_since(prior.updated_at);
        if age >= LINK_PRIOR_TTL {
            return;
        }
        let weight_num = LINK_PRIOR_TTL.saturating_sub(age).as_millis() as u64;
        let weight_den = LINK_PRIOR_TTL.as_millis().max(1) as u64;
        let decayed_loss = ((prior.wire_loss_pct as u64) * weight_num / weight_den).min(100) as u32;
        let decayed_burst = ((prior.max_burst_loss as u64) * weight_num / weight_den).min(255) as u32;
        let mut state = self.state.lock();
        if state.last_feedback_at.is_some() {
            return;
        }
        if prior.min_rtt_ms > 0 && state.min_rtt_ms == 0 {
            state.min_rtt_ms = prior.min_rtt_ms;
            state.min_rtt_updated_at = Some(now);
        }
        drop(state);
        if decayed_loss > 0 {
            let _ = self.loss_rate_pct.compare_exchange(
                0,
                decayed_loss,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
            self.confirmed_clean.store(false, Ordering::Relaxed);
        }
        if decayed_burst > 0 {
            self.max_burst_loss.fetch_max(decayed_burst, Ordering::Relaxed);
        }
    }

    pub(crate) fn export_link_prior(&self, now: Instant) -> Option<PeerLinkPrior> {
        let state = self.state.lock();
        if state.phase != Phase::Active || state.last_feedback_at.is_none() {
            return None;
        }
        let wire_loss_pct = state
            .prev_feedback
            .map(|(w, _, _)| w)
            .unwrap_or_else(|| self.loss_rate_pct.load(Ordering::Relaxed).min(100) as u8);
        let max_burst_loss = self.max_burst_loss.load(Ordering::Relaxed).min(255) as u8;
        let min_rtt_ms = state.min_rtt_ms;
        Some(PeerLinkPrior {
            wire_loss_pct,
            max_burst_loss,
            min_rtt_ms,
            updated_at: now,
        })
    }

    pub(crate) fn record_ping_owd(&self, tx_ts_ms: u32, rx_now_ms: u32, now: Instant) {
        let mut state = self.state.lock();
        if state.phase != Phase::Active {
            return;
        }
        if let Some(rx) = state.rx.as_mut() {
            rx.owd_tracker.record(tx_ts_ms, rx_now_ms, now);
        }
    }

    pub(super) fn should_mark_rx_ecn(&self, now: Instant) -> bool {
        if !self.v2_enabled.load(Ordering::Relaxed) {
            return false;
        }
        let mut state = self.state.lock();
        if state.phase != Phase::Active {
            return false;
        }
        let min_rtt_ms = if state.min_rtt_ms > 0 {
            state.min_rtt_ms
        } else {
            state.baseline_rtt_ms
        };
        let Some(rx) = state.rx.as_mut() else {
            return false;
        };
        rx.owd_tracker.should_mark_ecn(min_rtt_ms, now)
    }

    pub(super) fn set_tx_pps(&self, pps: u32) {
        self.tx_pps.store(pps, Ordering::Relaxed);
    }

    pub(super) fn congestion_guarded(&self) -> bool {
        self.congestion_guarded.load(Ordering::Relaxed)
    }

    pub(super) fn bulk_fec_cap_pct(&self) -> u32 {
        self.bulk_fec_cap_pct.load(Ordering::Relaxed)
    }

    pub(super) fn srtt_and_var_ms(&self) -> (u32, u32) {
        (
            self.srtt_ms.load(Ordering::Relaxed),
            self.rttvar_ms.load(Ordering::Relaxed),
        )
    }

    pub(super) fn harq_timings(&self) -> HarqTimings {
        harq_timings(
            self.srtt_ms.load(Ordering::Relaxed),
            self.rttvar_ms.load(Ordering::Relaxed),
        )
    }

    fn take_incoming_nacks(&self) -> Vec<(u64, u64)> {
        let mut state = self.state.lock();
        if state.incoming_nacks.is_empty() {
            return Vec::new();
        }
        state.incoming_nacks.drain(..).collect()
    }

    fn take_due_nacks(&self, now: Instant) -> Vec<ZCPacket> {
        if !self.harq_enabled() {
            return Vec::new();
        }
        let reverse_loss = self.loss_rate_pct();
        let mut state = self.state.lock();
        if state.phase != Phase::Active || !state.harq_enabled {
            return Vec::new();
        }
        let timings = state.harq_timings;
        let Some(rx) = state.rx.as_mut() else {
            return Vec::new();
        };
        rx.nack_tracker.take_due_nacks(now, reverse_loss, timings)
    }

    pub(crate) fn rx_feedback_snapshot_v2(&self, now: Instant) -> Option<RemoteFeedback> {
        let mut state = self.state.lock();
        if state.phase != Phase::Active {
            return None;
        }
        let rx = state.rx.as_mut()?;
        let audit_lifetime = rx.decoder.recovery_lifetime();
        let owd_q = rx.owd_tracker.latest_queue_ms();
        rx.loss_tracker
            .snapshot_v2(now, &rx.delivered, audit_lifetime, owd_q)
    }

    pub(crate) fn rx_feedback_snapshot(&self, now: Instant) -> Option<(u8, u8)> {
        self.rx_feedback_snapshot_v2(now)
            .map(|fb| (fb.wire_loss_pct, fb.residual_loss_pct))
    }

    #[cfg(test)]
    pub(crate) fn apply_remote_feedback(
        &self,
        wire_loss_pct: u8,
        residual_loss_pct: u8,
        now: Instant,
    ) {
        self.apply_remote_feedback_v2(RemoteFeedback::v1(wire_loss_pct, residual_loss_pct), now);
    }

    /// Returns the RTT-scaled fast feedback ping delay while a downward policer
    /// probe is active, allowing 2-round system identification to complete in
    /// ~450-760ms instead of 2s without changing wire format or steady-state cadence.
    pub(crate) fn policer_probe_delay(&self) -> Option<Duration> {
        if !self.v2_enabled() {
            return None;
        }
        let state = self.state.lock();
        if state.phase != Phase::Active
            || !matches!(state.guard_state, GuardState::ProbingPolicer { .. })
        {
            return None;
        }
        let latest = state.latest_rtt_ms;
        drop(state);
        let rtt = self.srtt_ms.load(Ordering::Relaxed).max(latest);
        let delay_ms = if rtt == 0 {
            350
        } else {
            rtt.saturating_mul(4).clamp(350, 600)
        };
        Some(Duration::from_millis(delay_ms as u64))
    }

    /// Bounded timeout for fast probe pings (RFC 6298 jitter-aware) so route-shift
    /// jitter spikes do not falsely time out while lost frames on 55-65% loss never
    /// stall a 0%-bulk-FEC probe for 2+ seconds.
    pub(crate) fn policer_probe_timeout(&self) -> Duration {
        let latest = self.state.lock().latest_rtt_ms;
        let rtt = self.srtt_ms.load(Ordering::Relaxed).max(latest);
        let var = self.rttvar_ms.load(Ordering::Relaxed);
        let ms = if rtt == 0 {
            650
        } else {
            rtt.saturating_mul(3)
                .saturating_add(var.saturating_mul(4))
                .saturating_add(150)
                .clamp(600, 1200)
        };
        Duration::from_millis(ms as u64)
    }

    /// Fail-open safety valve when probe pings time out on extreme exogenous loss:
    /// once wall-clock residence reaches `clamp(6 * rtt + 4 * rttvar, 800ms, 1500ms)`,
    /// exit 0% bulk FEC immediately into `ExogenousVerified` to avoid RTO cascades.
    pub(crate) fn on_probe_ping_timeout(&self, now: Instant) -> bool {
        let mut state = self.state.lock();
        if state.phase != Phase::Active {
            return false;
        }
        let GuardState::ProbingPolicer {
            pre_probe_loss,
            started_at,
            ..
        } = state.guard_state
        else {
            return false;
        };
        let rtt = self.srtt_ms.load(Ordering::Relaxed).max(state.latest_rtt_ms);
        let var = self.rttvar_ms.load(Ordering::Relaxed);
        let max_dur_ms = if rtt == 0 {
            1000
        } else {
            rtt.saturating_mul(6)
                .saturating_add(var.saturating_mul(4))
                .clamp(900, 1600)
        };
        if now.saturating_duration_since(started_at) < Duration::from_millis(max_dur_ms as u64) {
            return false;
        }
        state.policer_backoff_level = 0;
        state.backfire_streak = 0;
        state.guard_state = GuardState::ExogenousVerified {
            verified_loss: pre_probe_loss,
            verified_owd_ms: state.owd_squeue_ms,
            rounds_left: 24,
        };
        drop(state);
        self.congestion_guarded.store(false, Ordering::Relaxed);
        self.bulk_fec_cap_pct
            .store(UNBOUNDED_BULK_FEC_CAP_PCT, Ordering::Relaxed);
        true
    }

    pub(crate) fn apply_remote_feedback_v2(&self, fb: RemoteFeedback, now: Instant) {
        let wire_loss_pct = fb.wire_loss_pct;
        let residual_loss_pct = fb.residual_loss_pct;
        let mut state = self.state.lock();
        if state.phase != Phase::Active {
            return;
        }
        if fb.has_v2 {
            self.max_burst_loss
                .store(fb.max_burst_loss as u32, Ordering::Relaxed);
        }
        let recent_nack = state
            .last_nack_rx_at
            .is_some_and(|at| now.saturating_duration_since(at) <= CLEAN_NACK_QUIET_WINDOW);
        let clean = state.harq_enabled
            && self.feedback_enabled.load(Ordering::Relaxed)
            && wire_loss_pct == 0
            && residual_loss_pct == 0
            && !recent_nack;
        self.confirmed_clean.store(clean, Ordering::Relaxed);
        let tx_pps = self.tx_pps.load(Ordering::Relaxed);
        let srtt_ms = self.srtt_ms.load(Ordering::Relaxed);
        let rttvar_ms = self.rttvar_ms.load(Ordering::Relaxed);
        let min_rtt_ms = if state.min_rtt_ms > 0 {
            state.min_rtt_ms
        } else {
            state.baseline_rtt_ms
        };
        let bulk_tx = tx_pps >= 80;

        // Track forward-only OWD standing queue when v2 telemetry is available.
        if fb.has_v2 {
            let q = fb.owd_queue_ms as u32;
            if state.owd_samples == 0 {
                state.owd_squeue_ms = q;
                state.owd_var_ms = (q / 2).min(50);
            } else {
                let diff = state.owd_squeue_ms.abs_diff(q);
                state.owd_var_ms = (state.owd_var_ms.saturating_mul(3).saturating_add(diff)) / 4;
                state.owd_squeue_ms = (state.owd_squeue_ms.saturating_mul(3).saturating_add(q)) / 4;
            }
            state.owd_samples = state.owd_samples.saturating_add(1);
        }

        // Scale-free 3-sigma standing-queue detector:
        // Random physical delay jitter inflates rttvar/owd_var proportionally so
        // squeue <= 3*var stays FALSE, while a standing bottleneck queue lifts the
        // mean above min_rtt + 3*var and triggers cleanly across LAN..satellite RTTs.
        let rtt_margin = min_rtt_ms
            .max(rttvar_ms.saturating_mul(3))
            .max(50);
        let rtt_3sigma_inflated =
            min_rtt_ms > 0 && srtt_ms > min_rtt_ms.saturating_add(rtt_margin);
        let owd_3sigma_inflated = fb.has_v2 && state.owd_samples >= 2 && {
            let owd_margin = min_rtt_ms
                .max(state.owd_var_ms.saturating_mul(3))
                .max(50);
            state.owd_squeue_ms > owd_margin
        };
        let queue_inflated = if fb.has_v2 && state.owd_samples >= 2 {
            owd_3sigma_inflated
        } else {
            rtt_3sigma_inflated
        };
        if queue_inflated {
            state.rtt_inflated_cnt = state.rtt_inflated_cnt.saturating_add(1).min(7);
        } else {
            state.rtt_inflated_cnt = 0;
        }

        let queue_delay_ms = state.latest_rtt_ms.saturating_sub(min_rtt_ms);
        let severe_bloat = min_rtt_ms > 0
            && queue_delay_ms >= 150
            && state.latest_rtt_ms >= min_rtt_ms.saturating_mul(3)
            && srtt_ms > min_rtt_ms.saturating_add(rttvar_ms.saturating_mul(2));
        let standing_bloat = severe_bloat || state.rtt_inflated_cnt >= 2;
        // Simultaneous standing forward queue and active wire drops reliably identify
        // FIFO/TBF tail-drop bottlenecks (unlike pure random/Gilbert loss or pure jitter).
        let tail_drop_bloat = fb.has_v2
            && state.owd_samples >= 2
            && wire_loss_pct >= 8
            && state.owd_squeue_ms >= (min_rtt_ms / 2).max(40)
            && state.owd_squeue_ms > state.owd_var_ms.saturating_mul(2);

        let fec_backfired = state.prev_feedback.is_some_and(|(pw, pr, pe)| {
            pe > pw as u32
                && wire_loss_pct >= pw.saturating_add(5)
                && residual_loss_pct >= pr
                && residual_loss_pct > 0
        });
        // Relative jump prevents natural Gilbert burst variance (e.g. 24% -> 32%)
        // from tripping policer_cliff while still catching genuine cliffs (0->18%, 10->25%).
        let policer_cliff = state.prev_feedback.is_some_and(|(pw, _, _)| {
            wire_loss_pct >= 15
                && wire_loss_pct >= pw.saturating_add(10)
                && (wire_loss_pct as u32) * 2 >= (pw as u32) * 3
                && residual_loss_pct > 0
        });
        // After an initial cliff/backfire jump, a steady-state FEC-masked policer plateaus
        // instead of rising every round; count persistent elevated loss under active headroom.
        let sustained_backfire_plateau = state.backfire_streak >= 1
            && wire_loss_pct >= 18
            && residual_loss_pct > 0
            && state
                .prev_feedback
                .is_some_and(|(pw, _, pe)| pe > pw as u32);
        let rate_collapsed = fb.has_v2
            && state.prev_rx_rate_8k >= 40
            && fb.rx_rate_8k > 0
            && (fb.rx_rate_8k as u32) * 10 <= (state.prev_rx_rate_8k as u32) * 7
            && wire_loss_pct >= 12;

        if bulk_tx
            && (fec_backfired || policer_cliff || sustained_backfire_plateau || rate_collapsed)
        {
            state.backfire_streak = state.backfire_streak.saturating_add(1).min(7);
        } else if !bulk_tx || (residual_loss_pct == 0 && wire_loss_pct < 15) {
            state.backfire_streak = 0;
        }
        let shallow_collapse = state.backfire_streak >= 2;

        // Active Policer System Identification (v2) + backward-compatible guard (v1).
        // Never abort an in-progress ProbingPolicer on transient rate dips (which happen
        // naturally when an exogenous-loss TCP flow loses cwnd at 0% FEC) so the probe
        // completes and transitions cleanly to ExogenousVerified instead of looping.
        let keep_probing = fb.has_v2
            && matches!(state.guard_state, GuardState::ProbingPolicer { .. })
            && (tx_pps >= 10 || wire_loss_pct > 0);
        let (guarded, bulk_cap_pct) = if !bulk_tx && !keep_probing {
            state.guard_clear_streak = 0;
            if matches!(
                state.guard_state,
                GuardState::ProbingPolicer { .. } | GuardState::PolicerGuarded { .. }
            ) {
                state.guard_state = GuardState::Normal;
            }
            (false, UNBOUNDED_BULK_FEC_CAP_PCT)
        } else if fb.has_v2 {
            match state.guard_state {
                GuardState::ProbingPolicer {
                    pre_probe_loss,
                    rounds,
                    started_at,
                } => {
                    let next_rounds = rounds.saturating_add(1);
                    if next_rounds < 2 {
                        // Round 1 drains in-flight pre-probe FEC and resets the receiver's
                        // fast-probe delta bucket; round 2 reads pure post-probe wire loss.
                        state.guard_state = GuardState::ProbingPolicer {
                            pre_probe_loss,
                            rounds: next_rounds,
                            started_at,
                        };
                        (true, 0)
                    } else if wire_loss_pct < 5
                        || (wire_loss_pct < 8 && wire_loss_pct * 2 <= pre_probe_loss)
                    {
                        // Loss collapsed to ~0 at 0% bulk FEC -> confirmed clean drop policer / tail-drop!
                        state.policer_backoff_level =
                            state.policer_backoff_level.saturating_add(1).min(3);
                        let backoff = 4u8 << state.policer_backoff_level;
                        state.guard_state = GuardState::PolicerGuarded {
                            bulk_cap_pct: 0,
                            guarded_exog_loss: wire_loss_pct,
                            backoff_rounds: backoff,
                            rounds_in_guard: 0,
                        };
                        state.backfire_streak = 0;
                        (true, 0)
                    } else if (pre_probe_loss < 50
                        && wire_loss_pct.saturating_add(10) <= pre_probe_loss
                        && (wire_loss_pct as u32) * 10 <= (pre_probe_loss as u32) * 6)
                        || (pre_probe_loss >= 50
                            && wire_loss_pct.saturating_add(15) <= pre_probe_loss
                            && (wire_loss_pct as u32) * 10 <= (pre_probe_loss as u32) * 7)
                    {
                        // Mixed policer / Soft-QoS + exogenous loss (e.g. 30M+10% or 6M+35%):
                        // require >=10pp AND >=30% relative drop so high-baseline Soft-QoS
                        // (55% -> 35%) is caught cleanly, and bound bulk FEC to a Shannon-aware
                        // exogenous floor: 1.20 * p/(1-p) + 5% (10%->19%, 20%->35%, 35%->70%, 40%->85%).
                        let p_exog = (wire_loss_pct as u32).min(45);
                        let exog_cap = ((p_exog * 120).div_ceil(100 - p_exog) + 5).min(95);
                        state.policer_backoff_level =
                            state.policer_backoff_level.saturating_add(1).min(3);
                        let backoff = 6u8 << state.policer_backoff_level;
                        state.guard_state = GuardState::PolicerGuarded {
                            bulk_cap_pct: exog_cap,
                            guarded_exog_loss: wire_loss_pct,
                            backoff_rounds: backoff,
                            rounds_in_guard: 0,
                        };
                        state.backfire_streak = 0;
                        (true, exog_cap)
                    } else {
                        // Loss stayed high at 0% bulk FEC -> confirmed exogenous backbone loss!
                        state.policer_backoff_level = 0;
                        state.backfire_streak = 0;
                        state.guard_state = GuardState::ExogenousVerified {
                            verified_loss: wire_loss_pct,
                            verified_owd_ms: state.owd_squeue_ms,
                            rounds_left: 24,
                        };
                        (false, UNBOUNDED_BULK_FEC_CAP_PCT)
                    }
                }
                GuardState::PolicerGuarded {
                    bulk_cap_pct,
                    guarded_exog_loss,
                    backoff_rounds,
                    rounds_in_guard,
                } => {
                    let next_r = rounds_in_guard.saturating_add(1);
                    let rate_not_rising = state.prev_rx_rate_8k == 0
                        || fb.rx_rate_8k == 0
                        || fb.rx_rate_8k <= state.prev_rx_rate_8k;
                    let wave_surged = bulk_cap_pct > 0
                        && wire_loss_pct >= 45
                        && wire_loss_pct >= guarded_exog_loss.saturating_add(25)
                        && residual_loss_pct >= 20
                        && rate_not_rising;
                    if wave_surged {
                        // Exogenous loss surged well above the guarded Soft-QoS baseline
                        // (e.g. wave 25% -> 55%); re-probe quickly instead of starving decode.
                        state.guard_clear_streak = 0;
                        state.guard_state = GuardState::ProbingPolicer {
                            pre_probe_loss: wire_loss_pct,
                            rounds: 0,
                            started_at: now,
                        };
                        (true, 0)
                    } else if standing_bloat {
                        state.guard_clear_streak = 0;
                        let cap = if wire_loss_pct == 0 {
                            0
                        } else {
                            bulk_cap_pct.min(20)
                        };
                        state.guard_state = GuardState::PolicerGuarded {
                            bulk_cap_pct: cap,
                            guarded_exog_loss,
                            backoff_rounds,
                            rounds_in_guard: 0,
                        };
                        (true, cap)
                    } else if wire_loss_pct < 3 && residual_loss_pct == 0 && !queue_inflated {
                        state.guard_clear_streak = state.guard_clear_streak.saturating_add(1);
                        if state.guard_clear_streak >= 2 {
                            state.guard_clear_streak = 0;
                            state.guard_state = GuardState::Normal;
                            (false, UNBOUNDED_BULK_FEC_CAP_PCT)
                        } else {
                            (true, bulk_cap_pct)
                        }
                    } else if next_r >= backoff_rounds {
                        state.guard_clear_streak = 0;
                        if bulk_cap_pct > 0
                            && wire_loss_pct >= guarded_exog_loss.saturating_sub(5)
                            && state.policer_backoff_level >= 2
                        {
                            // Soft-QoS overshoot damping: baseline loss is still present on a
                            // repeatedly confirmed Soft-QoS policer; extend guarded state rather
                            // than slamming 200% FEC back into the policer cliff.
                            state.guard_state = GuardState::PolicerGuarded {
                                bulk_cap_pct,
                                guarded_exog_loss,
                                backoff_rounds,
                                rounds_in_guard: backoff_rounds / 2,
                            };
                            (true, bulk_cap_pct)
                        } else {
                            state.guard_state = GuardState::Normal;
                            (false, UNBOUNDED_BULK_FEC_CAP_PCT)
                        }
                    } else {
                        state.guard_clear_streak = 0;
                        state.guard_state = GuardState::PolicerGuarded {
                            bulk_cap_pct,
                            guarded_exog_loss,
                            backoff_rounds,
                            rounds_in_guard: next_r,
                        };
                        (true, bulk_cap_pct)
                    }
                }
                GuardState::ExogenousVerified {
                    verified_loss,
                    verified_owd_ms,
                    rounds_left,
                } => {
                    // Only interrupt ExogenousVerified when queue or loss worsens clearly
                    // beyond the already-verified baseline (prevents 2-minute re-probe loops
                    // after a +100ms route/queue degradation shift on high-loss links).
                    let owd_worsened = state.owd_squeue_ms
                        >= verified_owd_ms.saturating_add((min_rtt_ms / 2).max(40));
                    let loss_worsened = wire_loss_pct >= verified_loss.saturating_add(12);
                    if (tail_drop_bloat || (standing_bloat && wire_loss_pct >= 5)) && owd_worsened {
                        state.guard_state = GuardState::ProbingPolicer {
                            pre_probe_loss: wire_loss_pct,
                            rounds: 0,
                            started_at: now,
                        };
                        (true, 0)
                    } else if standing_bloat && wire_loss_pct < 5 && owd_worsened {
                        state.guard_state = GuardState::PolicerGuarded {
                            bulk_cap_pct: 0,
                            guarded_exog_loss: wire_loss_pct,
                            backoff_rounds: 6,
                            rounds_in_guard: 0,
                        };
                        (true, 0)
                    } else if (rate_collapsed || shallow_collapse) && loss_worsened {
                        state.guard_state = GuardState::ProbingPolicer {
                            pre_probe_loss: wire_loss_pct,
                            rounds: 0,
                            started_at: now,
                        };
                        (true, 0)
                    } else if rounds_left <= 1 {
                        state.guard_state = GuardState::Normal;
                        (false, UNBOUNDED_BULK_FEC_CAP_PCT)
                    } else {
                        state.guard_state = GuardState::ExogenousVerified {
                            verified_loss,
                            verified_owd_ms,
                            rounds_left: rounds_left - 1,
                        };
                        (false, UNBOUNDED_BULK_FEC_CAP_PCT)
                    }
                }
                GuardState::Normal => {
                    // Policer fixed-point breaker (mirrors tcp_elastic_fec v1.1.3):
                    // if unverified high bulk loss persists (including 2-6 Mbps Soft-QoS
                    // where source pps is 80-170), run one fast RTT-scaled downward probe.
                    let unverified_high_bulk_loss = tx_pps >= 180
                        && wire_loss_pct >= 28
                        && residual_loss_pct >= 5
                        && state.prev_feedback.is_some();
                    if tail_drop_bloat || (standing_bloat && wire_loss_pct >= 5) {
                        state.guard_state = GuardState::ProbingPolicer {
                            pre_probe_loss: wire_loss_pct,
                            rounds: 0,
                            started_at: now,
                        };
                        (true, 0)
                    } else if standing_bloat {
                        state.guard_state = GuardState::PolicerGuarded {
                            bulk_cap_pct: 0,
                            guarded_exog_loss: wire_loss_pct,
                            backoff_rounds: 6,
                            rounds_in_guard: 0,
                        };
                        (true, 0)
                    } else if shallow_collapse || rate_collapsed || unverified_high_bulk_loss {
                        state.guard_state = GuardState::ProbingPolicer {
                            pre_probe_loss: wire_loss_pct,
                            rounds: 0,
                            started_at: now,
                        };
                        (true, 0)
                    } else {
                        if state.policer_backoff_level > 0 && residual_loss_pct == 0 {
                            state.policer_backoff_level -= 1;
                        }
                        (false, UNBOUNDED_BULK_FEC_CAP_PCT)
                    }
                }
            }
        } else {
            // v1 fallback (no OWD/rx_rate telemetry): use 3-sigma + severe_bloat + 2-streak backfire.
            let was_guarded = self.congestion_guarded.load(Ordering::Relaxed);
            let g = if severe_bloat || (standing_bloat && fec_backfired) || shallow_collapse {
                state.guard_clear_streak = 0;
                true
            } else if !severe_bloat && !shallow_collapse && !queue_inflated && residual_loss_pct == 0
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
            (g, if g { 30 } else { UNBOUNDED_BULK_FEC_CAP_PCT })
        };

        if fb.has_v2 && fb.rx_rate_8k > 0 {
            state.prev_rx_rate_8k = fb.rx_rate_8k;
        }
        self.congestion_guarded.store(guarded, Ordering::Relaxed);
        self.bulk_fec_cap_pct.store(bulk_cap_pct, Ordering::Relaxed);

        let effective = if guarded {
            state.feedback_headroom_pct = 0;
            (wire_loss_pct as u32).min(100)
        } else {
            if residual_loss_pct > 0 {
                let boost = (residual_loss_pct as u32).clamp(2, 5);
                state.feedback_headroom_pct = (state.feedback_headroom_pct + boost).min(8);
            } else {
                state.feedback_headroom_pct = state.feedback_headroom_pct.saturating_sub(2);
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
        if ping_loss_pct > 0 {
            self.confirmed_clean.store(false, Ordering::Relaxed);
        }
        self.loss_rate_pct
            .store(ping_loss_pct.min(100), Ordering::Relaxed);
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
            let harq = features.iter().any(|feature| feature == HARQ_FEATURE);
            state.harq_enabled = harq;
            self.harq_enabled.store(harq, Ordering::Relaxed);
            let v2 = harq && feedback && features.iter().any(|feature| feature == V2_FEATURE);
            state.v2_enabled = v2;
            self.v2_enabled.store(v2, Ordering::Relaxed);
        } else {
            state.phase = Phase::Disabled;
            state.rx = None;
            state.harq_enabled = false;
            state.v2_enabled = false;
            self.feedback_enabled.store(false, Ordering::Relaxed);
            self.harq_enabled.store(false, Ordering::Relaxed);
            self.v2_enabled.store(false, Ordering::Relaxed);
            self.confirmed_clean.store(false, Ordering::Relaxed);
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

    fn expiry_deadline(&self) -> Option<Instant> {
        let state = self.state.lock();
        let rx = state.rx.as_ref()?;
        let nack_expiry = if state.harq_enabled {
            rx.nack_tracker.expiry_deadline()
        } else {
            None
        };
        rx.decoder
            .deadline()
            .into_iter()
            .chain(
                rx.early
                    .front()
                    .map(|(at, _)| *at + codec::RECOVERY_LIFETIME),
            )
            .chain(nack_expiry)
            .min()
    }

    fn deadline(&self) -> Option<Instant> {
        let state = self.state.lock();
        let rx = state.rx.as_ref()?;
        let (nack_expiry, nack_next) = if state.harq_enabled {
            (
                rx.nack_tracker.expiry_deadline(),
                rx.nack_tracker.next_deadline(),
            )
        } else {
            (None, None)
        };
        rx.decoder
            .deadline()
            .into_iter()
            .chain(
                rx.early
                    .front()
                    .map(|(at, _)| *at + codec::RECOVERY_LIFETIME),
            )
            .chain(nack_expiry)
            .chain(nack_next)
            .min()
    }

    fn expire(&self, now: Instant) {
        let mut state = self.state.lock();
        if let Some(rx) = state.rx.as_mut() {
            rx.decoder.expire(now);
            rx.nack_tracker.expire(now);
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
        let kind = wire::classify(&packet);
        if kind == wire::FrameKind::Invalid
            || (kind == wire::FrameKind::Nack && !state.harq_enabled)
            || ((kind == wire::FrameKind::RetxSource || kind == wire::FrameKind::CodedHarq)
                && !state.v2_enabled)
        {
            state.stats.invalid_packets += 1;
            return None;
        }
        let wake_clean_on_nack = kind == wire::FrameKind::Nack && state.phase == Phase::Active;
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
        if wake_clean_on_nack {
            // Sudden drop on a previously confirmed-clean link: wake proactive FEC in 1 RTT.
            self.confirmed_clean.store(false, Ordering::Relaxed);
            let _ = self
                .loss_rate_pct
                .compare_exchange(0, 5, Ordering::Relaxed, Ordering::Relaxed);
        }
        self.writer_wake.notify_one();
        result
    }

    fn decode(state: &mut State, packet: ZCPacket, now: Instant) -> Option<ZCPacket> {
        let kind = wire::classify(&packet);
        if kind == wire::FrameKind::Nack {
            if !state.harq_enabled {
                return None;
            }
            let Some((base_id, bitmap)) = wire::parse_nack(&packet) else {
                state.stats.invalid_packets += 1;
                return None;
            };
            state.last_nack_rx_at = Some(now);
            if state.incoming_nacks.len() < INCOMING_NACK_LIMIT {
                state.incoming_nacks.push_back((base_id, bitmap));
            }
            return None;
        }
        let harq_enabled = state.harq_enabled;
        let v2_enabled = state.v2_enabled;
        let timings = state.harq_timings;
        let rx = state.rx.as_mut()?;
        rx.decoder.expire(now);
        rx.nack_tracker.expire(now);
        let audit_lifetime = rx.decoder.recovery_lifetime();
        if kind == wire::FrameKind::Source || kind == wire::FrameKind::RetxSource {
            let is_retx = kind == wire::FrameKind::RetxSource;
            let parsed = if is_retx {
                wire::parse_retx_source(&packet, MAX_SYMBOL_SIZE)
            } else {
                wire::parse_source(&packet, MAX_SYMBOL_SIZE)
            };
            let Some((id, peer)) = parsed else {
                state.stats.invalid_packets += 1;
                return None;
            };
            let wire_bytes = packet.tunnel_payload().len() as u64;
            state.stats.rx_sources += 1;
            state.last_data_at = Some(now);
            if let Some(metrics) = &state.metrics {
                metrics.rx_sources.inc();
                metrics.rx_source_bytes.add(wire_bytes);
            }
            let was_nacked = harq_enabled && rx.nack_tracker.was_nacked(id);
            if v2_enabled && !is_retx && was_nacked {
                // Original packet arrived after we already sent a NACK: proven reordering!
                rx.nack_tracker.note_spurious_reordering(id, now);
            }
            let skip_wire_count = if v2_enabled { is_retx } else { was_nacked };
            rx.loss_tracker.on_source_sized(
                id,
                wire_bytes,
                now,
                &rx.delivered,
                audit_lifetime,
                skip_wire_count,
            );
            rx.decoder.source(id, peer, now);
            let is_new = rx.delivered.insert(id);
            if harq_enabled {
                rx.nack_tracker
                    .observe_id(id, false, now, &rx.delivered, timings);
                rx.nack_tracker.mark_delivered(id);
            }
            if is_new {
                wire::restore_peer(peer)
            } else {
                state.stats.duplicates += 1;
                None
            }
        } else if kind == wire::FrameKind::CodedHarq {
            let Some((base_id, bitmap, repair, symbol)) =
                wire::parse_coded_harq(&packet, MAX_SYMBOL_SIZE)
            else {
                state.stats.invalid_packets += 1;
                return None;
            };
            let wire_bytes = packet.tunnel_payload().len() as u64;
            state.stats.rx_repairs += 1;
            if let Some(metrics) = &state.metrics {
                metrics.rx_repairs.inc();
                metrics.rx_repair_bytes.add(wire_bytes);
            }
            // Coded HARQ repairs are selective retransmissions, so do NOT count them
            // in raw wire loss accounting (avoids biasing wire loss downward).
            rx.decoder.repair_bitmap(base_id, bitmap, repair, symbol, now);
            None
        } else {
            let Some((first, count, repair, symbol)) = wire::parse_repair(&packet, MAX_SYMBOL_SIZE)
            else {
                state.stats.invalid_packets += 1;
                return None;
            };
            let wire_bytes = packet.tunnel_payload().len() as u64;
            state.stats.rx_repairs += 1;
            if let Some(metrics) = &state.metrics {
                metrics.rx_repairs.inc();
                metrics.rx_repair_bytes.add(wire_bytes);
            }
            let last = first + (count - 1) as u64;
            rx.loss_tracker.on_repair_sized(
                last,
                repair,
                wire_bytes,
                now,
                &rx.delivered,
                audit_lifetime,
            );
            rx.decoder.repair(first, count, repair, symbol, now);
            if harq_enabled {
                rx.nack_tracker
                    .observe_id(last, true, now, &rx.delivered, timings);
            }
            None
        }
    }

    fn take_received(&self, now: Instant) -> Option<ZCPacket> {
        let mut state = self.state.lock();
        if state.phase != Phase::Active {
            return None;
        }
        let harq_enabled = state.harq_enabled;
        loop {
            let rx = state.rx.as_mut()?;
            rx.decoder.expire(now);
            while let Some((id, peer, _)) = rx.decoder.take_recovered() {
                let Some(packet) = wire::restore_peer(peer) else {
                    continue;
                };
                if rx.delivered.insert(id) {
                    if harq_enabled {
                        rx.nack_tracker.mark_delivered(id);
                    }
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
