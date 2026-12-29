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
pub(super) const REPLAY_LIMIT: usize = 1024;
const REPLAY_ALWAYS_ON_PPS: u32 = 200;
const RECENT_NACK_WINDOW: Duration = Duration::from_secs(10);
const RETX_STEP: Duration = Duration::from_millis(12);
const RETX_QUEUE_LIMIT: usize = 128;

/// Target repair percentage relative to source packets (`20` = 20% = 2 repairs per 10 sources).
/// At low loss (`<= 5%`), stays at the upstream 20% baseline (callers override to `0` on
/// confirmed-clean HARQ+feedback links, or `10%` for 1-2% loss with HARQ). Above 5%, scales
/// above the theoretical erasure limit `p / (1 - p)` with finite-window headroom, capped at 200%.
pub(super) fn adaptive_repair_pct(loss_pct: u32) -> usize {
    if loss_pct <= 5 {
        return 20;
    }
    let p = (loss_pct as usize).min(65);
    let raw = (p * 150).div_ceil(100 - p) + 20;
    (raw.div_ceil(10) * 10).min(250)
}

/// Non-uniform geometric time-diversity offset from batch/retransmit start (adapted from
/// tcp_elastic_fec v1.1.0). Copy 1 fires at +0.75*dt for fast random-loss recovery; copy 2
/// fires at +2.5*dt normally, or stretches adaptively up to `min(srtt + 20ms, 65ms)` when
/// correlated burst blackouts (`max_burst_loss >= 3`) are observed so it bridges 50ms fades.
pub(super) fn geometric_copy_offset(
    copy_idx: usize,
    srtt_ms: u32,
    rttvar_ms: u32,
    max_burst_loss: u8,
) -> Duration {
    if copy_idx == 0 {
        return Duration::ZERO;
    }
    let srtt = if srtt_ms == 0 { 80 } else { srtt_ms.clamp(2, 1000) };
    let var = rttvar_ms.min(250);
    let upper = (srtt / 3).min(15).max(2);
    let lower = (srtt / 6).min(2).max(1).min(upper);
    let dt = (srtt / 12).max(var / 2).clamp(lower, upper);
    let base_span = (srtt / 3).clamp(4, 30);
    let off1 = ((dt * 3) / 4).clamp(1, (base_span / 2).max(1));

    let burst_level = if max_burst_loss >= 6 {
        3u32
    } else if max_burst_loss >= 3 {
        2u32
    } else if max_burst_loss >= 2 {
        1u32
    } else {
        0u32
    };

    let off_ms = if copy_idx == 1 {
        off1
    } else if copy_idx == 2 {
        if burst_level > 0 && srtt >= 20 {
            let burst_cap = (srtt + 20).min(65);
            let target = ((dt * 5) / 2) + burst_level * 24;
            target.clamp(off1 + 2, base_span.max(burst_cap).max(off1 + 2))
        } else {
            ((dt * 5) / 2).clamp(off1 + 1, base_span.max(off1 + 1))
        }
    } else {
        let prev = if burst_level > 0 && srtt >= 20 {
            let burst_cap = (srtt + 20).min(65);
            (((dt * 5) / 2) + burst_level * 24)
                .clamp(off1 + 2, base_span.max(burst_cap).max(off1 + 2))
        } else {
            ((dt * 5) / 2).clamp(off1 + 1, base_span.max(off1 + 1))
        };
        let extra = ((copy_idx - 2) as u32).saturating_mul(dt.max(4));
        (prev + extra).min(80)
    };
    Duration::from_millis(off_ms as u64)
}

/// Closed-form binomial sparse repair solver: minimal `r in 0..=max_r` such that
/// `(loss_pct / 100)^(1 + r) <= eps_pm / 1000`. Eliminates arbitrary loss cliffs.
pub(super) fn sparse_copies_for_target(loss_pct: u32, eps_pm: u32, max_r: usize) -> usize {
    if max_r == 0 || loss_pct == 0 {
        return 0;
    }
    let p = loss_pct.min(85) as u64;
    let eps = eps_pm as u64;
    let mut num = p * 10; // permille for 0 repairs (1 total transmission)
    let mut den = 1000u64;
    for r in 0..=max_r {
        if num <= eps * den / 1000 {
            return r;
        }
        num = num.saturating_mul(p);
        den = den.saturating_mul(100);
    }
    max_r
}

struct Source {
    id: u64,
    symbol: Vec<u8>,
    accepted_at: Instant,
}

struct ReplayEntry {
    id: u64,
    peer: Vec<u8>,
    accepted_at: Instant,
    last_retx: Option<Instant>,
}

struct PendingRetx {
    id: u64,
    started_at: Instant,
    sent: u8,
    remaining: u8,
    next_at: Instant,
}

struct PendingCodedHarq {
    base_id: u64,
    bitmap: u64,
    started_at: Instant,
    immediate: u8,
    sent: u8,
    remaining: u8,
    next_at: Instant,
}

struct PendingCritical {
    id: u64,
    symbol: Vec<u8>,
    started_at: Instant,
    sent: u8,
    remaining: u8,
    next_at: Instant,
}

const CODED_HARQ_QUEUE_LIMIT: usize = 32;
const CODED_HARQ_MAX_GROUP: usize = 12;
const CRITICAL_QUEUE_LIMIT: usize = 64;
const BULK_HARQ_PAYLOAD_MIN: usize = 300;
const FADE_DECAY_INTERVAL: Duration = Duration::from_secs(4);

pub(super) struct Tx {
    max_symbol_len: usize,
    sources: VecDeque<Source>,
    replay: VecDeque<ReplayEntry>,
    pending_retx: VecDeque<PendingRetx>,
    pending_coded_harq: VecDeque<PendingCodedHarq>,
    pending_critical: VecDeque<PendingCritical>,
    harq_enabled: bool,
    v2_enabled: bool,
    confirmed_clean: bool,
    congestion_guarded: bool,
    bulk_fec_cap_pct: u32,
    srtt_ms: u32,
    rttvar_ms: u32,
    max_burst_loss: u8,
    burst_fade_level: u8,
    last_fade_at: Option<Instant>,
    source_lifetime: Duration,
    harq_timings: super::HarqTimings,
    tx_pps_window_start: Option<Instant>,
    tx_pps_count: u32,
    recent_tx_pps: u32,
    bulk_harq_win_start: Option<Instant>,
    bulk_harq_sent_win: u32,
    last_nack_at: Option<Instant>,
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
            replay: VecDeque::new(),
            pending_retx: VecDeque::new(),
            pending_coded_harq: VecDeque::new(),
            pending_critical: VecDeque::new(),
            harq_enabled: false,
            v2_enabled: false,
            confirmed_clean: false,
            congestion_guarded: false,
            bulk_fec_cap_pct: super::UNBOUNDED_BULK_FEC_CAP_PCT,
            srtt_ms: 0,
            rttvar_ms: 0,
            max_burst_loss: 0,
            burst_fade_level: 0,
            last_fade_at: None,
            source_lifetime: SOURCE_LIFETIME,
            harq_timings: super::harq_timings(0, 0),
            tx_pps_window_start: None,
            tx_pps_count: 0,
            recent_tx_pps: 0,
            bulk_harq_win_start: None,
            bulk_harq_sent_win: 0,
            last_nack_at: None,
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
        let next = loss_rate_pct.min(100);
        if next >= self.loss_rate_pct.saturating_add(15) && !self.sources.is_empty() {
            self.sources.clear();
            self.reset_batch();
        }
        self.loss_rate_pct = next;
    }

    pub fn set_harq_enabled(&mut self, enabled: bool) {
        if self.harq_enabled && !enabled {
            self.replay.clear();
            self.pending_retx.clear();
            self.pending_coded_harq.clear();
        }
        self.harq_enabled = enabled;
    }

    pub fn set_harq_timings(&mut self, timings: super::HarqTimings) {
        self.harq_timings = timings;
    }

    pub fn set_v2_enabled(&mut self, enabled: bool) {
        self.v2_enabled = enabled;
    }

    pub fn set_confirmed_clean(&mut self, clean: bool) {
        self.confirmed_clean = clean;
    }

    pub fn set_max_burst_loss(&mut self, burst: u8) {
        self.max_burst_loss = burst;
    }

    fn effective_burst_loss(&self) -> u8 {
        let fade_burst = match self.burst_fade_level {
            0 => 0,
            1 => 2,
            2 => 4,
            _ => 6,
        };
        self.max_burst_loss.max(fade_burst)
    }

    fn note_fade_decay(&mut self, now: Instant) {
        if self.burst_fade_level == 0 {
            return;
        }
        let last = self.last_fade_at.get_or_insert(now);
        if now.saturating_duration_since(*last) >= FADE_DECAY_INTERVAL {
            self.burst_fade_level -= 1;
            *last = now;
        }
    }

    fn bulk_harq_budget_remaining(&mut self, now: Instant) -> u32 {
        match self.bulk_harq_win_start {
            Some(start) if now.saturating_duration_since(start) >= Duration::from_secs(1) => {
                self.bulk_harq_win_start = Some(now);
                self.bulk_harq_sent_win = 0;
            }
            None => {
                self.bulk_harq_win_start = Some(now);
                self.bulk_harq_sent_win = 0;
            }
            _ => {}
        }
        // Cap bulk HARQ retransmits to <= 25% of bulk source rate (min 40 pps) so
        // bulk HARQ complements proactive RLNC instead of double-billing wire bytes.
        let cap = (self.recent_tx_pps() / 3).max(60);
        cap.saturating_sub(self.bulk_harq_sent_win)
    }

    pub fn set_source_lifetime(&mut self, lifetime: Duration) {
        self.source_lifetime = lifetime;
    }

    pub fn set_congestion_guarded(&mut self, guarded: bool) {
        self.congestion_guarded = guarded;
        if guarded && self.bulk_fec_cap_pct > 30 {
            self.bulk_fec_cap_pct = 30;
        } else if !guarded && self.bulk_fec_cap_pct < super::UNBOUNDED_BULK_FEC_CAP_PCT {
            self.bulk_fec_cap_pct = super::UNBOUNDED_BULK_FEC_CAP_PCT;
        }
    }

    pub fn set_bulk_fec_cap_pct(&mut self, cap_pct: u32) {
        self.bulk_fec_cap_pct = cap_pct.min(super::UNBOUNDED_BULK_FEC_CAP_PCT);
    }

    pub fn set_rtt_ms(&mut self, srtt_ms: u32, rttvar_ms: u32) {
        self.srtt_ms = srtt_ms;
        self.rttvar_ms = rttvar_ms;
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

    fn should_buffer_replay(&self, now: Instant) -> bool {
        if !self.harq_enabled {
            return false;
        }
        let eff_pps = self.recent_tx_pps();
        if eff_pps > self.harq_timings.max_useful_replay_pps {
            return false;
        }
        if self.loss_rate_pct > 0
            || self
                .last_nack_at
                .is_some_and(|at| now.saturating_duration_since(at) <= RECENT_NACK_WINDOW)
        {
            return true;
        }
        eff_pps <= REPLAY_ALWAYS_ON_PPS
    }

    pub fn on_nack(&mut self, base_id: u64, bitmap: u64, now: Instant) {
        if !self.harq_enabled || self.exhausted {
            return;
        }
        self.last_nack_at = Some(now);
        self.expire(now);
        let bulk_flow = self.recent_tx_pps() >= 80;
        let mut eligible: Vec<(u64, u64, usize, usize)> = Vec::new();
        for bit in 0..64u64 {
            if (bitmap >> bit) & 1 == 0 {
                continue;
            }
            let Some(id) = base_id.checked_add(bit) else {
                continue;
            };
            if self.pending_retx.iter().any(|entry| entry.id == id) {
                continue;
            }
            let Ok(idx) = self.replay.binary_search_by_key(&id, |entry| entry.id) else {
                continue;
            };
            if self.replay[idx]
                .last_retx
                .is_some_and(|at| now.saturating_duration_since(at) < self.harq_timings.retx_dedup)
            {
                continue;
            }
            let peer_len = self.replay[idx].peer.len();
            // During active policer probing or policer/bloat guard on a bulk stream,
            // pause bulk (>300B) HARQ retransmits so wire rate drops cleanly to 1.0x
            // and inner TCP sees real policer congestion, while keeping <=300B
            // interactive/control packets 100% HARQ-protected.
            if self.congestion_guarded && bulk_flow && peer_len > BULK_HARQ_PAYLOAD_MIN {
                continue;
            }
            eligible.push((bit, id, idx, peer_len));
        }
        if eligible.is_empty() {
            return;
        }

        // A NACK on a non-congested link where proactive repairs were already enabled
        // (or on a sparse flow where both original + short-spaced tail were dropped)
        // proves a correlated burst/blackout fade -> widen geometric copy #2 horizon!
        if !self.congestion_guarded {
            self.burst_fade_level = self.burst_fade_level.saturating_add(1).min(4);
            self.last_fade_at = Some(now);
        }

        // Under udp-fec-v2, when >= 2 length-similar packets are missing in one NACK
        // burst, emit linearly independent GF(2^8) coded HARQ repairs instead of
        // duplicating every missing source 2-3x. Any k arrivals recover all k drops.
        let max_coded_sym = self
            .max_symbol_len
            .saturating_sub(wire::CODED_HARQ_EXTRA_HEADER);
        let mut fallback: Vec<(u64, u64, usize, usize)> = Vec::new();
        if self.v2_enabled && eligible.len() >= 2 {
            for chunk in eligible.chunks(CODED_HARQ_MAX_GROUP) {
                let max_len = chunk.iter().map(|e| e.3).max().unwrap_or(0);
                let min_len = chunk.iter().map(|e| e.3).min().unwrap_or(0);
                let is_bulk_chunk = bulk_flow && max_len > BULK_HARQ_PAYLOAD_MIN;
                if chunk.len() >= 2
                    && self.pending_coded_harq.len() < CODED_HARQ_QUEUE_LIMIT
                    && max_len + 2 <= max_coded_sym
                    && max_len <= min_len.saturating_mul(3) + 128
                {
                    let k = chunk.len() as u32;
                    let total_coded = if self.congestion_guarded {
                        k
                    } else if is_bulk_chunk {
                        // On bulk streams where proactive RLNC is already running, still
                        // scale HARQ coded frames by 1/(1-p) under the rate budget: sending
                        // only k+1 frames at 45-55% loss delivers <k equations and fails rank.
                        let budget = self.bulk_harq_budget_remaining(now);
                        if budget < k {
                            continue;
                        }
                        let p = self.loss_rate_pct.min(60);
                        let scaled = (k * 100).div_ceil(100 - p);
                        let margin = if p >= 25 { 1 } else { 0 };
                        let target = (scaled + margin).min(k * 2 + 2).max(k);
                        let n = target.min(budget);
                        if n.saturating_mul(100 - p) < k.saturating_mul(80) {
                            continue;
                        }
                        self.bulk_harq_sent_win = self.bulk_harq_sent_win.saturating_add(n);
                        n
                    } else {
                        let p = self.loss_rate_pct.min(60);
                        let scaled = (k * 100).div_ceil(100 - p);
                        let margin = if p >= 20 { 1 } else { 0 };
                        let hi = (k * 2 + 2).min(24).max(k);
                        (scaled + margin).clamp(k, hi)
                    };
                    let mut hit_bitmap = 0u64;
                    for &(bit, _, idx, _) in chunk {
                        hit_bitmap |= 1u64 << bit;
                        self.replay[idx].last_retx = Some(now);
                    }
                    self.pending_coded_harq.push_back(PendingCodedHarq {
                        base_id,
                        bitmap: hit_bitmap,
                        started_at: now,
                        immediate: total_coded
                            .saturating_sub(if total_coded > k + 2 { 2 } else { 0 })
                            .max(k)
                            .min(u8::MAX as u32) as u8,
                        sent: 0,
                        remaining: total_coded.min(u8::MAX as u32) as u8,
                        next_at: now,
                    });
                } else {
                    fallback.extend_from_slice(chunk);
                }
            }
            if fallback.is_empty() {
                return;
            }
        } else {
            fallback = eligible;
        }
        let eligible = fallback;

        let copies: u8 = if self.congestion_guarded {
            1
        } else if self.loss_rate_pct >= 35 {
            3
        } else if self.loss_rate_pct >= 15 {
            2
        } else {
            1
        };
        for (_, id, idx, peer_len) in eligible {
            if self.pending_retx.len() >= RETX_QUEUE_LIMIT {
                break;
            }
            let c = if bulk_flow && peer_len > BULK_HARQ_PAYLOAD_MIN {
                let budget = self.bulk_harq_budget_remaining(now);
                if budget == 0 {
                    continue;
                }
                self.bulk_harq_sent_win = self.bulk_harq_sent_win.saturating_add(1);
                1
            } else {
                copies
            };
            self.replay[idx].last_retx = Some(now);
            self.pending_retx.push_back(PendingRetx {
                id,
                started_at: now,
                sent: 0,
                remaining: c,
                next_at: now,
            });
        }
    }

    pub fn take_retransmits(&mut self, now: Instant) -> Vec<ZCPacket> {
        if self.pending_retx.is_empty()
            && self.pending_coded_harq.is_empty()
            && self.pending_critical.is_empty()
        {
            return Vec::new();
        }
        self.expire(now);
        let mut frames = Vec::new();

        // 1. Isolated critical/interactive single-packet repairs (never bloated to 1400B
        //    and immune to bulk policer throttling).
        let crit_len = self.pending_critical.len();
        for _ in 0..crit_len {
            let Some(mut item) = self.pending_critical.pop_front() else {
                break;
            };
            if item.next_at > now {
                self.pending_critical.push_back(item);
                continue;
            }
            let Some(repair_id) = self.next_repair.checked_add(1).map(|next| {
                let curr = self.next_repair;
                self.next_repair = next;
                curr
            }) else {
                self.exhausted = true;
                self.pending_critical.clear();
                break;
            };
            let symbol = codec::encode_repair(repair_id, std::iter::once(item.symbol.as_slice()));
            frames.push(wire::wrap_repair(item.id, 1, repair_id, &symbol));
            item.sent = item.sent.saturating_add(1);
            item.remaining -= 1;
            if item.remaining > 0 {
                let off = geometric_copy_offset(
                    item.sent as usize,
                    self.srtt_ms,
                    self.rttvar_ms,
                    self.effective_burst_loss(),
                );
                item.next_at = (item.started_at + off).max(now + Duration::from_millis(1));
                self.pending_critical.push_back(item);
            }
        }

        if !self.harq_enabled {
            return frames;
        }

        // 2. Coded HARQ repairs over NACK bitmaps (GF(2^8) linear combinations).
        let coded_len = self.pending_coded_harq.len();
        for _ in 0..coded_len {
            let Some(mut item) = self.pending_coded_harq.pop_front() else {
                break;
            };
            if item.next_at > now {
                self.pending_coded_harq.push_back(item);
                continue;
            }
            // Gather all symbols still in replay for this bitmap.
            let mut syms: Vec<(usize, Vec<u8>)> = Vec::new();
            let mut actual_bitmap = 0u64;
            let mut mask = item.bitmap;
            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                if let Some(id) = item.base_id.checked_add(bit as u64)
                    && let Ok(idx) = self.replay.binary_search_by_key(&id, |e| e.id)
                {
                    let peer = &self.replay[idx].peer;
                    let mut sym = Vec::with_capacity(peer.len() + 2);
                    sym.extend_from_slice(&(peer.len() as u16).to_le_bytes());
                    sym.extend_from_slice(peer);
                    syms.push((bit, sym));
                    actual_bitmap |= 1u64 << bit;
                }
            }
            if syms.is_empty() {
                continue;
            }
            // Emit all immediate degrees-of-freedom at once (zero decode delay),
            // then geometrically pace the extra burst-resilience coded repairs.
            let burst_emit = if item.sent < item.immediate {
                (item.immediate - item.sent).min(item.remaining)
            } else {
                1
            };
            for _ in 0..burst_emit {
                if syms.len() == 1 {
                    let id = item.base_id + syms[0].0 as u64;
                    let peer = &syms[0].1[2..];
                    frames.push(wire::wrap_retx_source_bytes(id, peer));
                } else {
                    let Some(repair_id) = self.next_repair.checked_add(1).map(|next| {
                        let curr = self.next_repair;
                        self.next_repair = next;
                        curr
                    }) else {
                        self.exhausted = true;
                        self.pending_coded_harq.clear();
                        break;
                    };
                    let coded = codec::encode_bitmap_repair(
                        repair_id,
                        syms.iter().map(|(bit, sym)| (*bit, sym.as_slice())),
                    );
                    frames.push(wire::wrap_coded_harq(
                        item.base_id,
                        actual_bitmap,
                        repair_id,
                        &coded,
                    ));
                }
                item.sent = item.sent.saturating_add(1);
                item.remaining -= 1;
            }
            if item.remaining > 0 && !self.exhausted {
                let extra_idx = item.sent.saturating_sub(item.immediate).max(1) as usize;
                let off = geometric_copy_offset(
                    extra_idx,
                    self.srtt_ms,
                    self.rttvar_ms,
                    self.effective_burst_loss(),
                );
                item.next_at = (item.started_at + off).max(now + Duration::from_millis(1));
                self.pending_coded_harq.push_back(item);
            }
        }

        // 3. Single-packet HARQ retransmissions.
        let pending_len = self.pending_retx.len();
        for _ in 0..pending_len {
            let Some(mut item) = self.pending_retx.pop_front() else {
                break;
            };
            if item.next_at > now {
                self.pending_retx.push_back(item);
                continue;
            }
            let Ok(idx) = self.replay.binary_search_by_key(&item.id, |entry| entry.id) else {
                continue;
            };
            if self.v2_enabled {
                frames.push(wire::wrap_retx_source_bytes(item.id, &self.replay[idx].peer));
            } else {
                frames.push(wire::wrap_source_bytes(item.id, &self.replay[idx].peer));
            }
            item.sent = item.sent.saturating_add(1);
            item.remaining -= 1;
            if item.remaining > 0 {
                let next_offset = if self.v2_enabled || self.srtt_ms > 0 {
                    geometric_copy_offset(
                        item.sent as usize,
                        self.srtt_ms,
                        self.rttvar_ms,
                        self.effective_burst_loss(),
                    )
                } else {
                    RETX_STEP * item.sent as u32
                };
                item.next_at = (item.started_at + next_offset).max(now + Duration::from_millis(1));
                self.pending_retx.push_back(item);
            }
        }
        frames
    }

    fn is_sparse_paced(&self) -> bool {
        self.batch_sources > 0
            && self.batch_sources <= SPARSE_TAIL_MAX_SOURCES
            && self.loss_rate_pct >= 3
            && !self.is_zero_redundancy()
            && self.recent_tx_pps() < 20
    }

    fn is_zero_redundancy(&self) -> bool {
        self.confirmed_clean && self.loss_rate_pct == 0 && self.harq_enabled
    }

    fn sparse_offset_for(&self, paced_index: usize) -> Duration {
        if self.v2_enabled || self.srtt_ms > 0 {
            geometric_copy_offset(
                paced_index,
                self.srtt_ms,
                self.rttvar_ms,
                self.effective_burst_loss(),
            )
        } else {
            SPARSE_TAIL_STEP * paced_index as u32
        }
    }

    fn tail_deadline(&self) -> Option<Instant> {
        let start = self.batch_started?;
        if self.is_sparse_paced() {
            self.next_tail_repair
                .or(Some(start + self.sparse_offset_for(1)))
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
        if n == 0 || self.is_zero_redundancy() {
            return (0, 0);
        }
        let mut pct = if self.harq_enabled && (1..=2).contains(&self.loss_rate_pct) {
            10
        } else {
            adaptive_repair_pct(self.loss_rate_pct)
        };
        let bulk_bounded = self.bulk_fec_cap_pct < super::UNBOUNDED_BULK_FEC_CAP_PCT
            && (n > SPARSE_TAIL_MAX_SOURCES || self.recent_tx_pps() >= 40);
        if bulk_bounded {
            pct = pct.min(self.bulk_fec_cap_pct as usize);
        }
        let mut early = (n * pct) / 100;
        let mut tail = (n * pct).div_ceil(100);
        // Protect sparse interactive bursts (Ping/SSH/RPC) and unbounded small-cwnd
        // flights via closed-form binomial target failure probability without overriding
        // active policer probes / Soft-QoS caps on bulk streams (critical <=300B packets
        // stay protected via pending_critical).
        if !bulk_bounded && n <= SPARSE_TAIL_MAX_SOURCES && self.loss_rate_pct >= 3 {
            let (eps_pm, max_r) = if self.harq_enabled {
                (20, if self.loss_rate_pct >= 45 { 5 } else { 4 })
            } else {
                (10, 5)
            };
            let mut floor = sparse_copies_for_target(self.loss_rate_pct, eps_pm, max_r);
            let eff_burst = self.effective_burst_loss();
            if eff_burst >= 2 && self.loss_rate_pct >= 5 {
                // Ensure at least 2 paced tail copies (so copy #2 bridges 50-65ms fades!)
                // in addition to 1 immediate repair when correlated fades are active.
                floor = floor.max(3);
            }
            // For multi-packet small blocks (n = 2..=4, e.g. TCP slow-start or post-RTO
            // cwnd=2..4 recovery) at high loss, sparse_copies_for_target only solves n=1;
            // apply the 2-sigma finite-block binomial upper bound so small-cwnd flows can
            // decode cleanly and climb into full sliding-window RLNC without stalling.
            if n >= 2 && self.loss_rate_pct >= 15 {
                let p = (self.loss_rate_pct.min(60) as f64) / 100.0;
                let q = 1.0 - p;
                let nf = n as f64;
                let binom_tail = ((nf * p + 2.0 * (nf * p * q).sqrt()) / q).ceil() as usize;
                let cap = ((n * 300).div_ceil(100)).min(n + 8);
                floor = floor.max(binom_tail.min(cap));
            }
            tail = tail.max(floor);
            if floor >= 2 {
                early = early.max(1);
            }
        } else if !bulk_bounded && n < BATCH_SIZE && self.loss_rate_pct >= 15 {
            let p = (self.loss_rate_pct.min(60) as f64) / 100.0;
            let q = 1.0 - p;
            let nf = n as f64;
            let binom_tail = ((nf * p + 2.0 * (nf * p * q).sqrt()) / q).ceil() as usize;
            let cap = if self.loss_rate_pct >= 45 {
                (n * 240).div_ceil(100)
            } else {
                (n * 200).div_ceil(100)
            };
            tail = tail.max(binom_tail).min(cap);
        } else if !bulk_bounded && self.loss_rate_pct >= 35 {
            tail = tail.max(3);
        } else if !bulk_bounded && self.loss_rate_pct >= 20 {
            tail = tail.max(2);
        }
        if bulk_bounded {
            let cap = self.bulk_fec_cap_pct as usize;
            tail = tail.min((n * cap).div_ceil(100));
            early = early.min(tail);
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

    #[cfg(test)]
    pub fn accepted(&mut self, id: u64, peer: &[u8], now: Instant) {
        self.accepted_classified(id, peer, false, now);
    }

    pub fn accepted_classified(
        &mut self,
        id: u64,
        peer: &[u8],
        critical_interactive: bool,
        now: Instant,
    ) {
        debug_assert_eq!(id, self.next_source);
        debug_assert!(self.batch_sources < BATCH_SIZE);
        self.expire(now);
        let mut symbol = Vec::with_capacity(peer.len() + 2);
        symbol.extend_from_slice(&(peer.len() as u16).to_le_bytes());
        symbol.extend_from_slice(peer);
        // When a critical interactive small packet (SYN/FIN/SSH/RPC <= 300B) shares
        // a lossy tunnel with concurrent bulk traffic, schedule dedicated single-symbol
        // time-diversified repairs instead of letting it mix into 1400B bulk coding
        // batches or get throttled by bulk policer guards.
        let isolate_critical = critical_interactive
            && self.loss_rate_pct >= 3
            && !self.is_zero_redundancy()
            && self.recent_tx_pps() >= 30
            && self.pending_critical.len() < CRITICAL_QUEUE_LIMIT;
        if isolate_critical {
            let (eps_pm, max_r) = if self.harq_enabled { (20, 3) } else { (10, 4) };
            let mut copies = sparse_copies_for_target(self.loss_rate_pct, eps_pm, max_r);
            if self.effective_burst_loss() >= 3 && self.loss_rate_pct >= 5 {
                copies = copies.max(2);
            }
            if copies > 0 {
                let first_off = geometric_copy_offset(
                    1,
                    self.srtt_ms,
                    self.rttvar_ms,
                    self.effective_burst_loss(),
                );
                self.pending_critical.push_back(PendingCritical {
                    id,
                    symbol: symbol.clone(),
                    started_at: now,
                    sent: 0,
                    remaining: copies as u8,
                    next_at: now + first_off,
                });
            }
        }
        // Always preserve strict contiguity in self.sources (sources[i].id == first + i):
        // wrap_repair encodes a contiguous ID span [first, first + len), so skipping an
        // isolated critical packet would shift every subsequent symbol ID by -1 and
        // poison bulk Gaussian elimination on the receiver. Isolated critical packets
        // still get dedicated small single-symbol repairs via pending_critical and do
        // not trigger bulk batch emissions.
        if self.sources.len() == codec::WINDOW {
            self.sources.pop_front();
        }
        self.sources.push_back(Source {
            id,
            symbol,
            accepted_at: now,
        });
        self.note_tx_rate(now);
        if self.should_buffer_replay(now) {
            if self.replay.len() == REPLAY_LIMIT {
                self.replay.pop_front();
            }
            self.replay.push_back(ReplayEntry {
                id,
                peer: peer.to_vec(),
                accepted_at: now,
                last_retx: None,
            });
        }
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
            let (_, cur_tail) = self.repair_targets();
            if self.batch_repairs >= cur_tail {
                self.reset_batch();
            }
        }
        if self.is_zero_redundancy() || isolate_critical {
            if self.is_zero_redundancy() {
                self.reset_batch();
            }
            return;
        }
        self.batch_sources += 1;
        if self.batch_started.is_none() {
            self.batch_started = Some(now);
            self.next_tail_repair = Some(
                now + if self.is_sparse_paced() {
                    self.sparse_offset_for(1)
                } else {
                    BATCH_DELAY
                },
            );
        }
    }

    pub fn repairs_due(&self, now: Instant) -> bool {
        if self.is_zero_redundancy() {
            return false;
        }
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
                    // Pace tail repairs with non-uniform geometric time diversity so
                    // early copy repairs random drops fast while later copies bridge
                    // 30-65ms correlated burst blackouts.
                    let next_total = (self.batch_repairs + 1).min(tail);
                    let done = next_total >= tail;
                    if !done {
                        let paced_idx = next_total.saturating_sub(early).max(1) + 1;
                        let anchor = self.batch_started.unwrap_or(now);
                        let target = anchor + self.sparse_offset_for(paced_idx);
                        self.next_tail_repair = Some(target.max(now + Duration::from_millis(1)));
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
        debug_assert!(self
            .sources
            .iter()
            .enumerate()
            .all(|(i, source)| source.id == first + i as u64));
        let Some(next_repair) = self.next_repair.checked_add(count as u32) else {
            self.exhausted = true;
            self.sources.clear();
            self.replay.clear();
            self.pending_retx.clear();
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
        let tail = if self.is_zero_redundancy() {
            None
        } else {
            self.tail_deadline()
        };
        let src_life = self.source_lifetime;
        tail.into_iter()
            .chain(
                self.sources
                    .front()
                    .map(|source| source.accepted_at + src_life),
            )
            .chain(self.pending_retx.iter().map(|entry| entry.next_at))
            .chain(self.pending_coded_harq.iter().map(|entry| entry.next_at))
            .chain(self.pending_critical.iter().map(|entry| entry.next_at))
            .min()
    }

    pub fn expiry_deadline(&self) -> Option<Instant> {
        let src_life = self.source_lifetime;
        self.sources
            .front()
            .map(|source| source.accepted_at + src_life)
            .into_iter()
            .chain(
                self.replay
                    .front()
                    .map(|entry| entry.accepted_at + self.harq_timings.replay_lifetime),
            )
            .min()
    }

    pub fn expire(&mut self, now: Instant) {
        self.note_fade_decay(now);
        let src_life = self.source_lifetime;
        while self
            .sources
            .front()
            .is_some_and(|source| source.accepted_at + src_life <= now)
        {
            self.sources.pop_front();
        }
        let mut evicted_replay = false;
        if self
            .tx_pps_window_start
            .is_some_and(|start| now.saturating_duration_since(start) >= Duration::from_secs(2))
        {
            self.tx_pps_window_start = None;
            self.tx_pps_count = 0;
            self.recent_tx_pps = 0;
        }
        let replay_lifetime = self.harq_timings.replay_lifetime;
        while self
            .replay
            .front()
            .is_some_and(|entry| entry.accepted_at + replay_lifetime <= now)
        {
            self.replay.pop_front();
            evicted_replay = true;
        }
        if evicted_replay {
            let min_id = self.replay.front().map(|entry| entry.id);
            if !self.pending_retx.is_empty() {
                self.pending_retx
                    .retain(|item| min_id.is_some_and(|m| item.id >= m));
            }
            if !self.pending_coded_harq.is_empty() {
                self.pending_coded_harq.retain(|item| {
                    min_id.is_some_and(|m| item.base_id.saturating_add(63) >= m)
                });
            }
        }
        self.pending_critical
            .retain(|item| item.started_at + src_life > now);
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
        assert_eq!(adaptive_repair_pct(55), 210);
        assert_eq!(adaptive_repair_pct(65), 250);
        assert_eq!(adaptive_repair_pct(100), 250);
    }

    #[test]
    fn adaptive_tx_protects_sparse_and_heavy_loss_without_underflow() {
        let mut tx = Tx::new(1400);
        let now = Instant::now();
        tx.set_loss_rate_pct(45);

        // Single sparse packet (Ping/SSH) at 45% loss: 1 immediate repair + 4 time-spread
        // repairs spaced by SPARSE_TAIL_STEP (15/30/45/60ms) to resist micro-bursts.
        accept(&mut tx, 1, now);
        assert_eq!(tx.take_repairs(now).len(), 1);
        for step in 1..=4 {
            let at = now + SPARSE_TAIL_STEP * step;
            assert_eq!(tx.take_repairs(at).len(), 1, "step {step}");
        }
        assert!(tx.take_repairs(now + SPARSE_TAIL_STEP * 5).is_empty());

        // Mid-tier loss (25% without HARQ, eps=10‰): 0.25^4 = 3.9‰ <= 10‰ -> 3 repairs
        // (1 immediate + 2 paced tail repairs).
        let mut tx_mid = Tx::new(1400);
        tx_mid.set_loss_rate_pct(25);
        accept(&mut tx_mid, 1, now);
        assert_eq!(tx_mid.take_repairs(now).len(), 1);
        for step in 1..=2 {
            assert_eq!(tx_mid.take_repairs(now + SPARSE_TAIL_STEP * step).len(), 1);
        }
        assert!(tx_mid.take_repairs(now + SPARSE_TAIL_STEP * 3).is_empty());

        // Mid-batch loss recovery (45% -> 0%) must not underflow.
        let t1 = now + Duration::from_millis(50);
        for id in 0..4 {
            accept(&mut tx, id, t1);
            let _ = tx.take_repairs(t1);
        }
        tx.set_loss_rate_pct(0);
        accept(&mut tx, 5, t1);
        assert!(tx.take_repairs(t1).is_empty());
        assert!(tx.take_repairs(t1 + BATCH_DELAY).is_empty());

        // Continuous 20-source stream at 45% loss recovers dropped frames with standard Decoder.
        let mut tx = Tx::new(1400);
        let mut rx = codec::Decoder::new(1400);
        tx.set_loss_rate_pct(45);
        let t2 = Instant::now();
        let mut delivered = std::collections::BTreeSet::new();
        for id in 0..20usize {
            let at = t2 + Duration::from_millis(id as u64);
            let pkt = source(id as u8);
            tx.accepted(id as u64, pkt.tunnel_payload(), at);
            // Drop ~40% of originals deterministically (ids where id % 5 < 2).
            if id % 5 >= 2 {
                rx.source(id as u64, pkt.tunnel_payload(), at);
                delivered.insert(id as u64);
            }
            for (r_idx, repair) in tx.take_repairs(at).into_iter().enumerate() {
                // Also drop ~40% of repairs.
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

    #[test]
    fn nack_replays_paced_copies_and_deduplicates_within_window() {
        let mut tx = Tx::new(1400);
        tx.set_harq_enabled(true);
        tx.set_loss_rate_pct(40);
        let now = Instant::now();
        accept(&mut tx, 0, now);
        accept(&mut tx, 1, now);
        tx.on_nack(0, 0b10, now);
        // Duplicate NACK inside RETX_DEDUP_WINDOW is ignored.
        tx.on_nack(0, 0b10, now + Duration::from_millis(10));
        let first = tx.take_retransmits(now);
        assert_eq!(first.len(), 1);
        assert_eq!(wire::parse_source(&first[0], 1400).unwrap().0, 1);
        assert!(tx.take_retransmits(now + Duration::from_millis(5)).is_empty());
        assert_eq!(tx.take_retransmits(now + RETX_STEP).len(), 1);
        assert_eq!(tx.take_retransmits(now + RETX_STEP * 2).len(), 1);
        assert!(tx.take_retransmits(now + RETX_STEP * 3).is_empty());

        // After adaptive retx_dedup passes, a retry NACK is honored.
        let retry_at = now + tx.harq_timings.retx_dedup;
        tx.on_nack(0, 0b10, retry_at);
        assert_eq!(tx.take_retransmits(retry_at).len(), 1);
    }

    #[test]
    fn replay_ring_respects_lifetime_and_capacity() {
        let mut tx = Tx::new(1400);
        tx.set_harq_enabled(true);
        tx.set_loss_rate_pct(20);
        let now = Instant::now();
        for id in 0..(REPLAY_LIMIT as u64 + 10) {
            accept(&mut tx, id as u8, now);
            let _ = tx.take_repairs(now);
        }
        assert_eq!(tx.replay.len(), REPLAY_LIMIT);
        // Oldest 10 IDs were evicted.
        tx.on_nack(0, 0b1111_1111_11, now);
        assert!(tx.take_retransmits(now).is_empty());
        tx.on_nack(10, 0b1, now);
        assert_eq!(tx.take_retransmits(now).len(), 1);

        tx.expire(now + tx.harq_timings.replay_lifetime);
        assert!(tx.replay.is_empty());
        assert!(tx.pending_retx.is_empty());
    }

    #[test]
    fn harq_timings_scales_across_lan_wifi_163_and_satellite_rtts() {
        for (srtt, var) in [(5, 1), (20, 5), (120, 10), (180, 35), (250, 20), (400, 40)] {
            let t = super::super::harq_timings(srtt, var);
            assert!(t.retry_delay > Duration::from_millis(srtt as u64));
            let round2_arrival = t.initial_delay + t.retry_delay + Duration::from_millis((srtt / 2) as u64);
            assert!(
                round2_arrival < t.replay_lifetime,
                "rtt={srtt} var={var}: round2={round2_arrival:?} >= replay={:?}",
                t.replay_lifetime
            );
        }
        // Low-RTT Wi-Fi reacts much faster than high-RTT satellite.
        let wifi = super::super::harq_timings(20, 5);
        let sat = super::super::harq_timings(400, 40);
        assert!(wifi.initial_delay < sat.initial_delay);
        assert!(wifi.retry_delay < sat.retry_delay);
    }

    #[test]
    fn replay_buffer_bypasses_clean_high_rate_and_overspeed_links() {
        let now = Instant::now();
        // Clean link (0% loss): buffers interactive <=200 pps, bypasses >200 pps.
        let mut clean = Tx::new(1400);
        clean.set_harq_enabled(true);
        for id in 0..250u64 {
            accept(&mut clean, id as u8, now);
            let _ = clean.take_repairs(now);
        }
        assert_eq!(clean.replay.len(), REPLAY_ALWAYS_ON_PPS as usize);

        // Lossy high-RTT link exceeding max_useful_replay_pps skips replay churn.
        let mut fast = Tx::new(1400);
        fast.set_harq_enabled(true);
        fast.set_loss_rate_pct(20);
        let sat = super::super::harq_timings(400, 20);
        fast.set_harq_timings(sat);
        fast.recent_tx_pps = sat.max_useful_replay_pps + 500;
        accept(&mut fast, 0, now);
        assert!(fast.replay.is_empty());
    }

    #[test]
    fn harq_assisted_sparse_floor_trims_overhead_while_preserving_legacy() {
        let mut legacy = Tx::new(1400);
        let mut harq = Tx::new(1400);
        harq.set_harq_enabled(true);
        // Closed-form binomial p^(1+r) <= eps (10‰ legacy, 20‰ HARQ) across 5%..45%.
        for (loss, exp_legacy, exp_harq) in [(5, 1, 1), (10, 1, 1), (15, 2, 2), (25, 3, 2), (40, 5, 4)] {
            legacy.set_loss_rate_pct(loss);
            harq.set_loss_rate_pct(loss);
            legacy.batch_sources = 1;
            harq.batch_sources = 1;
            assert_eq!(legacy.repair_targets().1, exp_legacy, "legacy loss={loss}");
            assert_eq!(harq.repair_targets().1, exp_harq, "harq loss={loss}");
        }
        // Correlated burst uplift ensures 1 immediate + 2 burst-spanning paced repairs.
        harq.set_loss_rate_pct(10);
        harq.set_max_burst_loss(4);
        harq.batch_sources = 1;
        assert_eq!(harq.repair_targets().1, 3);
    }

    #[test]
    fn congestion_guard_caps_bulk_fec_and_harq_copies_only() {
        let mut tx = Tx::new(1400);
        tx.set_harq_enabled(true);
        tx.set_loss_rate_pct(45);
        tx.set_congestion_guarded(true);

        // Bulk batch capped at 30% (3 repairs per 10 sources instead of 15).
        tx.batch_sources = BATCH_SIZE;
        assert_eq!(tx.repair_targets().1, 3);
        tx.batch_sources = 5;
        assert_eq!(tx.repair_targets().1, 2);

        // HARQ NACK replay capped to 1 copy under self-congestion.
        tx.batch_sources = 0;
        let now = Instant::now();
        accept(&mut tx, 0, now);
        tx.on_nack(0, 0b1, now);
        assert_eq!(tx.take_retransmits(now).len(), 1);
        assert!(tx.take_retransmits(now + RETX_STEP).is_empty());
    }
}
