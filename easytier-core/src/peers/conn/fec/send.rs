use std::collections::VecDeque;

use crate::{
    foundation::time::{Duration, Instant},
    packet::ZCPacket,
};

use super::{codec, wire};

const BATCH_SIZE: usize = 10;
const BATCH_DELAY: Duration = Duration::from_millis(20);
const SPARSE_TAIL_MAX_SOURCES: usize = 2;
const SPARSE_TAIL_STEP: Duration = Duration::from_millis(15);
const SOURCE_LIFETIME: Duration = Duration::from_millis(160);

/// Target repair percentage relative to source packets (`20` = 20% = 2 repairs per 10 sources).
/// At low loss (`<= 5%`), stays at the upstream 20% baseline. Above 5%, scales above
/// the theoretical erasure limit `p / (1 - p)` with finite-window headroom, capped at 200%.
pub(super) fn adaptive_repair_pct(loss_pct: u32) -> usize {
    if loss_pct <= 5 {
        return 20;
    }
    let p = (loss_pct as usize).min(65);
    let raw = (p * 150).div_ceil(100 - p) + 20;
    (raw.div_ceil(10) * 10).min(200)
}

struct Source {
    id: u64,
    symbol: Vec<u8>,
    accepted_at: Instant,
}

pub(super) struct Tx {
    max_symbol_len: usize,
    sources: VecDeque<Source>,
    congestion_guarded: bool,
    tx_pps_window_start: Option<Instant>,
    tx_pps_count: u32,
    recent_tx_pps: u32,
    next_source: u64,
    next_repair: u32,
    exhausted: bool,
    batch_sources: usize,
    batch_repairs: usize,
    batch_started: Option<Instant>,
    next_tail_repair: Option<Instant>,
    loss_rate_pct: u32,
}

impl Tx {
    pub fn new(max_symbol_len: usize) -> Self {
        Self {
            max_symbol_len: max_symbol_len.min(u16::MAX as usize + 2),
            sources: VecDeque::with_capacity(codec::WINDOW),
            congestion_guarded: false,
            tx_pps_window_start: None,
            tx_pps_count: 0,
            recent_tx_pps: 0,
            next_source: 0,
            next_repair: 0,
            exhausted: false,
            batch_sources: 0,
            batch_repairs: 0,
            batch_started: None,
            next_tail_repair: None,
            loss_rate_pct: 0,
        }
    }

    pub fn set_loss_rate_pct(&mut self, loss_rate_pct: u32) {
        self.loss_rate_pct = loss_rate_pct.min(100);
    }

    pub fn set_congestion_guarded(&mut self, guarded: bool) {
        self.congestion_guarded = guarded;
    }

    pub fn recent_tx_pps(&self) -> u32 {
        self.recent_tx_pps.max(self.tx_pps_count)
    }

    fn note_tx_rate(&mut self, now: Instant) {
        match self.tx_pps_window_start {
            None => {
                self.tx_pps_window_start = Some(now);
                self.tx_pps_count = 1;
            }
            Some(start) if now.saturating_duration_since(start) >= Duration::from_secs(1) => {
                self.recent_tx_pps = self.tx_pps_count;
                self.tx_pps_window_start = Some(now);
                self.tx_pps_count = 1;
            }
            Some(_) => {
                self.tx_pps_count = self.tx_pps_count.saturating_add(1);
            }
        }
    }

    fn is_sparse_paced(&self) -> bool {
        self.batch_sources > 0
            && self.batch_sources <= SPARSE_TAIL_MAX_SOURCES
            && self.loss_rate_pct >= 15
    }

    fn tail_deadline(&self) -> Option<Instant> {
        let start = self.batch_started?;
        if self.is_sparse_paced() {
            self.next_tail_repair.or(Some(start + SPARSE_TAIL_STEP))
        } else {
            Some(start + BATCH_DELAY)
        }
    }

    fn reset_batch(&mut self) {
        self.batch_sources = 0;
        self.batch_repairs = 0;
        self.batch_started = None;
        self.next_tail_repair = None;
    }

    fn repair_targets(&self) -> (usize, usize) {
        let n = self.batch_sources;
        if n == 0 {
            return (0, 0);
        }
        let mut pct = adaptive_repair_pct(self.loss_rate_pct);
        if self.congestion_guarded && n > SPARSE_TAIL_MAX_SOURCES {
            pct = pct.min(30);
        }
        let mut early = (n * pct) / 100;
        let mut tail = (n * pct).div_ceil(100);
        // Protect sparse interactive bursts under heavy loss without inflating
        // bulk transfer overhead.
        if n <= SPARSE_TAIL_MAX_SOURCES && self.loss_rate_pct >= 15 {
            let floor = if self.loss_rate_pct >= 40 {
                5
            } else if self.loss_rate_pct >= 25 {
                4
            } else {
                3
            };
            tail = tail.max(floor);
            early = early.max(1);
        } else if n < BATCH_SIZE && self.loss_rate_pct >= 15 {
            let p = (self.loss_rate_pct.min(60) as f64) / 100.0;
            let q = 1.0 - p;
            let nf = n as f64;
            let binom_tail = ((nf * p + 2.0 * (nf * p * q).sqrt()) / q).ceil() as usize;
            tail = tail.max(binom_tail).min((n * 200).div_ceil(100));
        } else if self.loss_rate_pct >= 35 {
            tail = tail.max(3);
        } else if self.loss_rate_pct >= 20 {
            tail = tail.max(2);
        }
        if self.congestion_guarded && n > SPARSE_TAIL_MAX_SOURCES {
            tail = tail.min((n * 30).div_ceil(100));
        }
        // Keep at least one repair for the batch deadline on partial bursts so a
        // short micro-burst cannot drop every copy at once.
        if n < BATCH_SIZE && tail > 1 {
            early = early.min(tail - 1);
        }
        (early, tail)
    }

    /// Preparing a source does not consume its ID or repair allowance. The
    /// writer commits it only after the underlying sink accepts the frame.
    pub fn prepare(&self, packet: &ZCPacket) -> Option<(u64, ZCPacket)> {
        packet.peer_manager_header()?;
        let peer = packet.tunnel_payload();
        if self.exhausted
            || self.next_source == u64::MAX
            || peer.len() + 2 > self.max_symbol_len
            || !wire::eligible_peer(peer)
        {
            return None;
        }
        Some((
            self.next_source,
            wire::wrap_source(self.next_source, packet),
        ))
    }

    pub fn accepted(&mut self, id: u64, peer: &[u8], now: Instant) {
        debug_assert_eq!(id, self.next_source);
        debug_assert!(self.batch_sources < BATCH_SIZE);
        self.expire(now);
        let mut symbol = Vec::with_capacity(peer.len() + 2);
        symbol.extend_from_slice(&(peer.len() as u16).to_le_bytes());
        symbol.extend_from_slice(peer);
        if self.sources.len() == codec::WINDOW {
            self.sources.pop_front();
        }
        self.sources.push_back(Source {
            id,
            symbol,
            accepted_at: now,
        });
        self.note_tx_rate(now);
        self.next_source = id + 1;
        // If a new packet arrives after paced tail repairs have already begun for an
        // earlier sparse packet, start a fresh sparse batch so the newcomer gets full
        // time-spread coverage (while self.sources keeps both in the sliding window).
        if self.is_sparse_paced()
            && self.batch_repairs > 0
            && self
                .batch_started
                .is_some_and(|start| start + SPARSE_TAIL_STEP <= now)
        {
            self.reset_batch();
        }
        self.batch_sources += 1;
        if self.batch_started.is_none() {
            self.batch_started = Some(now);
            self.next_tail_repair = Some(
                now + if self.is_sparse_paced() {
                    SPARSE_TAIL_STEP
                } else {
                    BATCH_DELAY
                },
            );
        }
    }

    pub fn repairs_due(&self, now: Instant) -> bool {
        let (early, _) = self.repair_targets();
        self.batch_sources == BATCH_SIZE
            || early > self.batch_repairs
            || self.tail_deadline().is_some_and(|at| at <= now)
    }

    pub fn take_repairs(&mut self, now: Instant) -> Vec<ZCPacket> {
        self.expire(now);
        if !self.repairs_due(now) {
            return Vec::new();
        }
        let (early, tail) = self.repair_targets();
        let full_batch = self.batch_sources == BATCH_SIZE;
        let tail_due = self.tail_deadline().is_some_and(|at| at <= now);
        let (total, finished) = if full_batch {
            (tail, true)
        } else if tail_due {
            if self.is_sparse_paced() {
                if self.batch_repairs >= tail {
                    (tail, true)
                } else {
                    // Pace one repair per SPARSE_TAIL_STEP so a 15-45ms router queue
                    // micro-burst cannot drop all copies at once.
                    let next_total = (self.batch_repairs + 1).min(tail);
                    let done = next_total >= tail;
                    if !done {
                        self.next_tail_repair = Some(now + SPARSE_TAIL_STEP);
                    }
                    (next_total, done)
                }
            } else {
                (tail, true)
            }
        } else {
            // Spend each whole repair allowance as soon as it is available.
            (early, false)
        };
        let count = total.saturating_sub(self.batch_repairs);
        self.batch_repairs = self.batch_repairs.max(total);
        if finished {
            self.reset_batch();
        }
        if count == 0 {
            return Vec::new();
        }
        let Some(first) = self.sources.front().map(|source| source.id) else {
            return Vec::new();
        };
        let Some(next_repair) = self.next_repair.checked_add(count as u32) else {
            self.exhausted = true;
            self.sources.clear();
            self.reset_batch();
            return Vec::new();
        };
        let mut repairs = Vec::with_capacity(count);
        for repair in self.next_repair..next_repair {
            let symbol = codec::encode_repair(
                repair,
                self.sources.iter().map(|source| source.symbol.as_slice()),
            );
            repairs.push(wire::wrap_repair(
                first,
                self.sources.len(),
                repair,
                &symbol,
            ));
        }
        self.next_repair = next_repair;
        repairs
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.tail_deadline()
            .into_iter()
            .chain(
                self.sources
                    .front()
                    .map(|source| source.accepted_at + SOURCE_LIFETIME),
            )
            .min()
    }

    pub fn expiry_deadline(&self) -> Option<Instant> {
        self.sources
            .front()
            .map(|source| source.accepted_at + SOURCE_LIFETIME)
    }

    pub fn expire(&mut self, now: Instant) {
        while self
            .sources
            .front()
            .is_some_and(|source| source.accepted_at + SOURCE_LIFETIME <= now)
        {
            self.sources.pop_front();
        }
        if self
            .tx_pps_window_start
            .is_some_and(|start| now.saturating_duration_since(start) >= Duration::from_secs(2))
        {
            self.tx_pps_window_start = None;
            self.tx_pps_count = 0;
            self.recent_tx_pps = 0;
        }
    }

    #[cfg(test)]
    pub fn cached_bytes(&self) -> usize {
        self.sources
            .iter()
            .map(|source| source.symbol.capacity())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::PacketType;

    fn source(value: u8) -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(&[value; 32]);
        packet.fill_peer_manager_hdr(11, 22, PacketType::Data as u8);
        packet
    }

    fn accept(tx: &mut Tx, value: u8, now: Instant) {
        let packet = source(value);
        let (id, _) = tx.prepare(&packet).unwrap();
        tx.accepted(id, packet.tunnel_payload(), now);
    }

    #[test]
    fn source_is_immediate_and_batch_deadline_does_not_slide() {
        let mut tx = Tx::new(1400);
        let now = Instant::now();
        let packet = source(1);
        let (id, frame) = tx.prepare(&packet).unwrap();
        assert_eq!(
            wire::parse_source(&frame, 1400).unwrap(),
            (id, packet.tunnel_payload())
        );
        assert_eq!(tx.deadline(), None);
        assert_eq!(tx.prepare(&packet).unwrap().0, id);
        tx.accepted(id, packet.tunnel_payload(), now);
        accept(&mut tx, 2, now + Duration::from_millis(19));
        assert_eq!(tx.deadline(), Some(now + BATCH_DELAY));
        assert!(tx.take_repairs(now + Duration::from_millis(19)).is_empty());
        assert_eq!(tx.take_repairs(now + BATCH_DELAY).len(), 1);
        assert!(tx.take_repairs(now + BATCH_DELAY).is_empty());
        assert!(tx.take_repairs(now + Duration::from_millis(99)).is_empty());
    }

    #[test]
    fn new_sources_determine_repair_count_while_windows_overlap() {
        let mut tx = Tx::new(1400);
        let now = Instant::now();
        for batch in 0..3 {
            for index in 0..BATCH_SIZE {
                accept(&mut tx, (batch * BATCH_SIZE + index) as u8, now);
            }
            let repairs = tx.take_repairs(now);
            assert_eq!(repairs.len(), 2);
            for repair in repairs {
                let (first, count, _, _) = wire::parse_repair(&repair, 1400).unwrap();
                assert_eq!(count, ((batch + 1) * BATCH_SIZE).min(codec::WINDOW));
                assert_eq!(
                    first,
                    ((batch + 1) * BATCH_SIZE).saturating_sub(codec::WINDOW) as u64
                );
            }
        }
        accept(&mut tx, 31, now);
        let repairs = tx.take_repairs(now + BATCH_DELAY);
        assert_eq!(repairs.len(), 1);
        assert_eq!(
            wire::parse_repair(&repairs[0], 1400).unwrap().1,
            codec::WINDOW
        );
    }

    #[test]
    fn expiry_limits_history_and_does_not_create_idle_repairs() {
        let mut tx = Tx::new(1400);
        let now = Instant::now();
        accept(&mut tx, 1, now);
        assert_eq!(tx.take_repairs(now + BATCH_DELAY).len(), 1);
        tx.expire(now + SOURCE_LIFETIME);
        assert_eq!(tx.cached_bytes(), 0);
        assert_eq!(tx.deadline(), None);
        assert!(tx.take_repairs(now + SOURCE_LIFETIME).is_empty());
        accept(&mut tx, 2, now + SOURCE_LIFETIME);
        let repair = tx.take_repairs(now + SOURCE_LIFETIME + BATCH_DELAY);
        assert_eq!(wire::parse_repair(&repair[0], 1400).unwrap().0, 1);
        assert_eq!(wire::parse_repair(&repair[0], 1400).unwrap().1, 1);
    }

    #[test]
    fn repair_recovers_before_the_batch_is_full_at_the_same_total_cost() {
        let mut tx = Tx::new(1400);
        let mut rx = codec::Decoder::new(1400);
        let now = Instant::now();
        let mut sent = 0;
        for id in 0..BATCH_SIZE {
            let at = now + Duration::from_millis(id as u64);
            let packet = source(id as u8);
            tx.accepted(id as u64, packet.tunnel_payload(), at);
            if id != 0 {
                rx.source(id as u64, packet.tunnel_payload(), at);
            }
            let repairs = tx.take_repairs(at);
            assert_eq!(repairs.len(), usize::from(id == 4 || id == 9));
            sent += repairs.len();
            for repair in repairs {
                let (first, count, sequence, symbol) = wire::parse_repair(&repair, 1400).unwrap();
                rx.repair(first, count, sequence, symbol, at);
            }
            if id == 4 {
                let (recovered, peer, _) = rx.take_recovered().unwrap();
                assert_eq!(recovered, 0);
                assert_eq!(peer, source(0).tunnel_payload());
            } else {
                assert!(rx.take_recovered().is_none());
            }
        }
        assert_eq!(sent, 2);
        assert!(tx.take_repairs(now + BATCH_DELAY).is_empty());
    }

    #[test]
    fn timeout_only_completes_the_unsent_tail_allowance() {
        for sources in 1..BATCH_SIZE {
            let mut tx = Tx::new(1400);
            let now = Instant::now();
            let mut sent = 0;
            for id in 0..sources {
                let at = now + Duration::from_millis(id as u64);
                accept(&mut tx, id as u8, at);
                sent += tx.take_repairs(at).len();
            }
            assert_eq!(sent, sources / 5);
            sent += tx.take_repairs(now + BATCH_DELAY).len();
            assert_eq!(sent, sources.div_ceil(5));
            assert_eq!(tx.batch_sources, 0);
            assert!(tx.take_repairs(now + BATCH_DELAY * 2).is_empty());
        }
    }

    #[test]
    fn early_repair_id_exhaustion_clears_the_pending_batch() {
        let mut tx = Tx::new(1400);
        let now = Instant::now();
        tx.next_repair = u32::MAX;
        for id in 0..5 {
            accept(&mut tx, id, now);
        }
        assert!(tx.take_repairs(now).is_empty());
        assert!(tx.exhausted);
        assert_eq!(tx.cached_bytes(), 0);
        assert_eq!(tx.deadline(), None);
        assert!(tx.prepare(&source(6)).is_none());
    }

    #[test]
    fn delayed_writer_drops_expired_work_and_never_wraps_source_ids() {
        let mut tx = Tx::new(1400);
        let now = Instant::now();
        accept(&mut tx, 1, now);
        assert!(tx.take_repairs(now + SOURCE_LIFETIME).is_empty());
        assert_eq!(tx.deadline(), None);
        tx.next_source = u64::MAX - 1;
        accept(&mut tx, 2, now + SOURCE_LIFETIME);
        assert!(tx.prepare(&source(3)).is_none());
        assert_eq!(
            tx.take_repairs(now + SOURCE_LIFETIME + BATCH_DELAY).len(),
            1
        );
    }

    #[test]
    fn partial_batch_rounding_and_exhausted_repair_ids_are_bounded() {
        let now = Instant::now();
        let mut tx = Tx::new(1400);
        for value in 0..6 {
            accept(&mut tx, value, now);
        }
        assert_eq!(tx.take_repairs(now + BATCH_DELAY).len(), 2);
        assert!(tx.take_repairs(now + BATCH_DELAY).is_empty());

        tx.next_repair = u32::MAX;
        accept(&mut tx, 7, now + BATCH_DELAY);
        assert!(tx.take_repairs(now + BATCH_DELAY + BATCH_DELAY).is_empty());
        assert_eq!(tx.cached_bytes(), 0);
        assert_eq!(tx.deadline(), None);
        assert!(tx.prepare(&source(8)).is_none());
    }

    #[test]
    fn oversized_and_control_packets_do_not_consume_source_ids() {
        let packet = source(1);
        let tx = Tx::new(packet.tunnel_payload().len() + 1);
        assert!(tx.prepare(&packet).is_none());
        let tx = Tx::new(1400);
        let mut control = packet;
        control.mut_peer_manager_header().unwrap().packet_type = PacketType::Ping as u8;
        assert!(tx.prepare(&control).is_none());
        assert_eq!(tx.prepare(&source(2)).unwrap().0, 0);
    }

    #[test]
    fn adaptive_repair_pct_scales_with_loss_and_stays_bounded() {
        assert_eq!(adaptive_repair_pct(0), 20);
        assert_eq!(adaptive_repair_pct(5), 20);
        assert_eq!(adaptive_repair_pct(20), 60);
        assert_eq!(adaptive_repair_pct(30), 90);
        assert_eq!(adaptive_repair_pct(40), 120);
        assert_eq!(adaptive_repair_pct(45), 150);
        assert_eq!(adaptive_repair_pct(65), 200);
        assert_eq!(adaptive_repair_pct(100), 200);
    }

    #[test]
    fn adaptive_tx_protects_sparse_and_heavy_loss_without_underflow() {
        let mut tx = Tx::new(1400);
        let now = Instant::now();
        tx.set_loss_rate_pct(45);

        accept(&mut tx, 1, now);
        assert_eq!(tx.take_repairs(now).len(), 1);
        for step in 1..=4 {
            let at = now + SPARSE_TAIL_STEP * step;
            assert_eq!(tx.take_repairs(at).len(), 1, "step {step}");
        }
        assert!(tx.take_repairs(now + SPARSE_TAIL_STEP * 5).is_empty());

        let mut tx_mid = Tx::new(1400);
        tx_mid.set_loss_rate_pct(25);
        accept(&mut tx_mid, 1, now);
        assert_eq!(tx_mid.take_repairs(now).len(), 1);
        for step in 1..=3 {
            assert_eq!(tx_mid.take_repairs(now + SPARSE_TAIL_STEP * step).len(), 1);
        }
        assert!(tx_mid.take_repairs(now + SPARSE_TAIL_STEP * 4).is_empty());

        let t1 = now + Duration::from_millis(50);
        for id in 0..4 {
            accept(&mut tx, id, t1);
            let _ = tx.take_repairs(t1);
        }
        tx.set_loss_rate_pct(0);
        accept(&mut tx, 5, t1);
        assert!(tx.take_repairs(t1).is_empty());
        assert!(tx.take_repairs(t1 + BATCH_DELAY).is_empty());

        let mut tx = Tx::new(1400);
        let mut rx = codec::Decoder::new(1400);
        tx.set_loss_rate_pct(45);
        let t2 = Instant::now();
        let mut delivered = std::collections::BTreeSet::new();
        for id in 0..20usize {
            let at = t2 + Duration::from_millis(id as u64);
            let pkt = source(id as u8);
            tx.accepted(id as u64, pkt.tunnel_payload(), at);
            if id % 5 >= 2 {
                rx.source(id as u64, pkt.tunnel_payload(), at);
                delivered.insert(id as u64);
            }
            for (r_idx, repair) in tx.take_repairs(at).into_iter().enumerate() {
                if (id + r_idx) % 5 >= 2 {
                    let (first, count, sequence, symbol) = wire::parse_repair(&repair, 1400).unwrap();
                    rx.repair(first, count, sequence, symbol, at);
                }
            }
            while let Some((rec_id, _, _)) = rx.take_recovered() {
                delivered.insert(rec_id);
            }
        }
        assert_eq!(delivered.len(), 20);
    }

    #[test]
    fn partial_batches_use_monotonic_binomial_tail_and_wider_source_lifetime() {
        let mut tx = Tx::new(1400);
        assert_eq!(SOURCE_LIFETIME, Duration::from_millis(160));
        let now = Instant::now();
        accept(&mut tx, 0, now);
        assert_eq!(tx.expiry_deadline(), Some(now + Duration::from_millis(160)));
        tx.expire(now + Duration::from_millis(159));
        assert_eq!(tx.sources.len(), 1);
        tx.expire(now + Duration::from_millis(160));
        assert!(tx.sources.is_empty());

        for loss in [30u32, 45u32] {
            tx.set_loss_rate_pct(loss);
            let mut prev_tail = 0usize;
            for n in 3..=9usize {
                tx.batch_sources = n;
                let (early, tail) = tx.repair_targets();
                assert!(tail >= prev_tail, "loss={loss} n={n}: {tail} < {prev_tail}");
                assert!(tail <= (n * 200).div_ceil(100), "loss={loss} n={n}: tail={tail}");
                assert!(early < tail, "loss={loss} n={n}: early={early} tail={tail}");
                prev_tail = tail;
            }
        }
    }
}
