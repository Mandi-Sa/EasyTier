use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::Duration,
};

use rand::{Rng, thread_rng};
use tokio::{
    sync::{broadcast, mpsc::error::TrySendError},
    task::JoinSet,
};

use std::sync::LazyLock;

use crate::{
    config::PeerId,
    foundation::time::{Instant, Interval, interval, timeout},
    packet::{PacketType, ZCPacket},
    peers::{
        conn::{
            fec::{PeerConnFec, RemoteFeedback},
            peer_conn_liveness::PeerConnLiveness,
        },
        context::ArcPeerContext,
        error::Error,
    },
    tunnel::{
        mpsc::MpscTunnelSender,
        stats::{Throughput, WindowLatency},
    },
};

#[derive(Debug)]
enum PingResponse {
    Pong(u128, Option<RemoteFeedback>),
    LivenessEcho,
}

pub(super) const FEC_FEEDBACK_MAGIC: [u8; 2] = [0xFE, 0xC1];
pub(super) const FEC_FEEDBACK_V2_MAGIC: [u8; 2] = [0xFE, 0xC2];

pub(super) fn monotonic_ms_now() -> u32 {
    static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);
    EPOCH.elapsed().as_millis() as u32
}

pub(super) fn parse_ping_tx_ts_ms(payload: &[u8]) -> Option<u32> {
    if payload.len() >= 10 && payload[4..6] == FEC_FEEDBACK_V2_MAGIC {
        Some(u32::from_le_bytes(payload[6..10].try_into().ok()?))
    } else {
        None
    }
}

fn parse_pong_feedback(payload: &[u8]) -> Option<RemoteFeedback> {
    if payload.len() >= 13 && payload[4..6] == FEC_FEEDBACK_V2_MAGIC && payload[6] <= 100 {
        Some(RemoteFeedback {
            wire_loss_pct: payload[6],
            residual_loss_pct: payload[7].min(100),
            max_burst_loss: payload[8],
            owd_queue_ms: u16::from_le_bytes([payload[9], payload[10]]),
            rx_rate_8k: u16::from_le_bytes([payload[11], payload[12]]),
            has_v2: true,
        })
    } else if payload.len() >= 8 && payload[4..6] == FEC_FEEDBACK_MAGIC && payload[6] <= 100 {
        Some(RemoteFeedback::v1(payload[6], payload[7].min(100)))
    } else {
        None
    }
}

const QUEUE_RTT_WINDOW: Duration = Duration::from_secs(5 * 60);
const QUEUE_RTT_MULTIPLIER: u32 = 2;
const MIN_QUEUE_DELAY_US: u32 = 50_000;
const DEFAULT_MAX_CONSECUTIVE_PING_LOSS: u32 = 5;
// Control pings intentionally bypass FEC so PeerConnPinger observes raw underlay
// loss. On a 40-50% loss datagram link protected by active FEC, 5 consecutive
// unprotected ping drops happen routinely by chance; 15 cuts false disconnects
// while still detecting a genuinely dead peer in ~15s.
const FEC_ACTIVE_MAX_CONSECUTIVE_PING_LOSS: u32 = 15;
const FEC_EXTREME_LOSS_MAX_CONSECUTIVE_PING_LOSS: u32 = 25;
// Keep probing at least every 2s while FEC is active so adaptive redundancy
// observes raw loss promptly instead of stalling at 32s backoff.
const FEC_ACTIVE_MAX_PING_INTERVAL: Duration = Duration::from_secs(2);

/// Only unprobed Ping/Pong rounds are unbiased raw-loss samples; when a
/// liveness probe is armed, active business traffic can satisfy the wait via
/// `LivenessEcho` before a lost Pong times out, censoring failures and biasing
/// adaptive FEC loss downward.
fn fec_loss_sample(liveness_probed: bool, ret: &Result<PingResponse, Error>) -> Option<u32> {
    if liveness_probed {
        return None;
    }
    match ret {
        Ok(PingResponse::Pong(..)) => Some(0),
        Ok(PingResponse::LivenessEcho) => None,
        Err(_) => Some(1),
    }
}

fn effective_max_ping_interval(
    base: Duration,
    fast_ping: bool,
    fec: Option<&PeerConnFec>,
    now: Instant,
) -> Duration {
    if fast_ping {
        Duration::from_secs(1)
    } else if fec.is_some_and(|fec| fec.feedback_enabled() && fec.needs_frequent_feedback(now)) {
        base.min(Duration::from_secs(1))
    } else if fec.is_some_and(|fec| fec.is_active() && fec.needs_frequent_feedback(now)) {
        base.min(FEC_ACTIVE_MAX_PING_INTERVAL)
    } else {
        base
    }
}

#[derive(Default)]
struct QueueDelayEstimate {
    samples: VecDeque<(Instant, u32)>,
    baseline_us: Option<u32>,
    srtt_us: Option<u32>,
    rttvar_us: u32,
}

impl QueueDelayEstimate {
    fn record(&mut self, now: Instant, rtt_us: u32) -> u32 {
        while self
            .samples
            .front()
            .is_some_and(|(time, _)| now.duration_since(*time) >= QUEUE_RTT_WINDOW)
        {
            self.samples.pop_front();
        }
        self.samples.push_back((now, rtt_us));

        match self.srtt_us {
            None => {
                self.srtt_us = Some(rtt_us);
                self.rttvar_us = (rtt_us / 4).min(50_000);
            }
            Some(srtt) => {
                let diff = srtt.abs_diff(rtt_us);
                self.rttvar_us = (self.rttvar_us.saturating_mul(3).saturating_add(diff)) / 4;
                self.srtt_us = Some((srtt.saturating_mul(7).saturating_add(rtt_us)) / 8);
            }
        }

        let minimum_us = self
            .samples
            .iter()
            .map(|(_, sample)| *sample)
            .min()
            .unwrap();
        let baseline_us = match self.baseline_us {
            Some(previous) if minimum_us > previous => {
                previous + (minimum_us - previous).div_ceil(8)
            }
            _ => minimum_us,
        };
        self.baseline_us = Some(baseline_us);
        baseline_us
            .saturating_mul(QUEUE_RTT_MULTIPLIER)
            .max(MIN_QUEUE_DELAY_US)
    }

    fn srtt_us(&self) -> u32 {
        self.srtt_us.unwrap_or(0)
    }

    fn rttvar_us(&self) -> u32 {
        self.rttvar_us
    }

    fn baseline_us(&self) -> u32 {
        self.baseline_us.unwrap_or(0)
    }
}

struct PingIntervalController {
    throughput: Arc<Throughput>,
    loss_counter: Arc<AtomicU32>,

    interval: Interval,
    max_interval: Duration,

    logic_time: u64,
    last_send_logic_time: u64,

    backoff_idx: i32,
    max_backoff_idx: i32,

    last_throughput: Throughput,
}

impl std::fmt::Debug for PingIntervalController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PingIntervalController")
            .field("throughput", &self.throughput)
            .field("loss_counter", &self.loss_counter)
            .field("logic_time", &self.logic_time)
            .field("last_send_logic_time", &self.last_send_logic_time)
            .field("backoff_idx", &self.backoff_idx)
            .field("max_backoff_idx", &self.max_backoff_idx)
            .field("max_interval", &self.max_interval)
            .field("last_throughput", &self.last_throughput)
            .finish()
    }
}

impl PingIntervalController {
    fn new(
        throughput: Arc<Throughput>,
        loss_counter: Arc<AtomicU32>,
        max_interval: Duration,
    ) -> Self {
        let last_throughput = (*throughput).clone();

        Self {
            throughput,
            loss_counter,
            interval: interval(Duration::from_secs(1)),
            max_interval,
            logic_time: 0,
            last_send_logic_time: 0,

            backoff_idx: 0,
            max_backoff_idx: 5,

            last_throughput,
        }
    }

    async fn tick(&mut self) {
        self.interval.tick().await;
        self.logic_time += 1;
    }

    fn tx_increase(&self) -> bool {
        self.throughput.tx_packets() > self.last_throughput.tx_packets()
    }

    fn rx_increase(&self) -> bool {
        self.throughput.rx_packets() > self.last_throughput.rx_packets()
    }

    fn should_send_ping(&mut self) -> bool {
        if self.loss_counter.load(Ordering::Relaxed) > 0 {
            self.backoff_idx = 0;
        } else if self.tx_increase() && !self.rx_increase() {
            // if tx increase but rx not increase, we should do pingpong more frequently
            self.backoff_idx = 0;
        }

        self.last_throughput = (*self.throughput).clone();

        let send_interval = Duration::from_secs(1 << self.backoff_idx).min(self.max_interval);
        if Duration::from_secs(self.logic_time - self.last_send_logic_time) < send_interval {
            return false;
        }

        self.backoff_idx = std::cmp::min(self.backoff_idx + 1, self.max_backoff_idx);

        // use this makes two peers not pingpong at the same time
        if self.backoff_idx > self.max_backoff_idx - 2 && thread_rng().gen_bool(0.2) {
            self.backoff_idx -= 1;
        }

        self.last_send_logic_time = self.logic_time;
        true
    }
}

pub struct PeerConnPinger {
    pub(super) fast_ping: Arc<AtomicBool>,
    my_peer_id: PeerId,
    peer_id: PeerId,
    sink: MpscTunnelSender,
    ctrl_sender: broadcast::Sender<ZCPacket>,
    latency_stats: Arc<WindowLatency>,
    loss_rate_stats: Arc<AtomicU32>,
    throughput_stats: Arc<Throughput>,
    context: ArcPeerContext,
    network_name: String,
    liveness: PeerConnLiveness,
    max_interval: Duration,
    fec: Option<Arc<PeerConnFec>>,
}

impl std::fmt::Debug for PeerConnPinger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConnPinger")
            .field("my_peer_id", &self.my_peer_id)
            .field("peer_id", &self.peer_id)
            .finish()
    }
}

impl PeerConnPinger {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        my_peer_id: PeerId,
        peer_id: PeerId,
        sink: MpscTunnelSender,
        ctrl_sender: broadcast::Sender<ZCPacket>,
        latency_stats: Arc<WindowLatency>,
        loss_rate_stats: Arc<AtomicU32>,
        throughput_stats: Arc<Throughput>,
        context: ArcPeerContext,
        network_name: String,
        liveness: PeerConnLiveness,
        max_interval: Duration,
    ) -> Self {
        Self {
            my_peer_id,
            fast_ping: Arc::new(AtomicBool::new(false)),
            peer_id,
            sink,
            latency_stats,
            ctrl_sender,
            loss_rate_stats,
            throughput_stats,
            context,
            network_name,
            liveness,
            max_interval,
            fec: None,
        }
    }

    pub(super) fn set_fec(&mut self, fec: Arc<PeerConnFec>) {
        self.fec = Some(fec);
    }

    fn max_consecutive_loss(&self) -> u32 {
        if let Some(fec) = self.fec.as_ref().filter(|fec| fec.is_active()) {
            if fec.loss_rate_pct() >= 45 {
                FEC_EXTREME_LOSS_MAX_CONSECUTIVE_PING_LOSS
            } else {
                FEC_ACTIVE_MAX_CONSECUTIVE_PING_LOSS
            }
        } else {
            DEFAULT_MAX_CONSECUTIVE_PING_LOSS
        }
    }

    fn new_ping_packet(
        my_node_id: PeerId,
        peer_id: PeerId,
        seq: u32,
        include_v2_ts: bool,
    ) -> ZCPacket {
        let mut packet = if include_v2_ts {
            let mut buf = [0u8; 10];
            buf[..4].copy_from_slice(&seq.to_le_bytes());
            buf[4..6].copy_from_slice(&FEC_FEEDBACK_V2_MAGIC);
            buf[6..10].copy_from_slice(&monotonic_ms_now().to_le_bytes());
            ZCPacket::new_with_payload(&buf)
        } else {
            ZCPacket::new_with_payload(&seq.to_le_bytes())
        };
        packet.fill_peer_manager_hdr(my_node_id, peer_id, PacketType::Ping as u8);
        packet
    }

    async fn do_pingpong_once(
        &self,
        receiver: &mut broadcast::Receiver<ZCPacket>,
        seq: u32,
        liveness_token: Option<u8>,
    ) -> Result<PingResponse, Error> {
        self.do_pingpong_with_timeout(receiver, seq, liveness_token, Duration::from_secs(2))
            .await
    }

    async fn do_pingpong_with_timeout(
        &self,
        receiver: &mut broadcast::Receiver<ZCPacket>,
        seq: u32,
        liveness_token: Option<u8>,
        wait_timeout: Duration,
    ) -> Result<PingResponse, Error> {
        let now = Instant::now();
        let include_v2_ts = self.fec.as_ref().is_some_and(|fec| fec.v2_enabled());
        // should add seq here. so latency can be calculated more accurately
        let req = Self::new_ping_packet(self.my_peer_id, self.peer_id, seq, include_v2_ts);
        let req_len = req.buf_len() as u64;
        self.sink.send(req).await?;
        self.context.record_control_tx(&self.network_name, req_len);

        let wait_for_pong = async {
            loop {
                match receiver.recv().await {
                    Ok(p) => {
                        let payload = p.payload();
                        let Some(seq_bytes) = payload.get(..4) else {
                            tracing::debug!("pingpong recv invalid packet, continue");
                            continue;
                        };
                        let resp_seq = u32::from_le_bytes(seq_bytes.try_into().unwrap());
                        if resp_seq == seq {
                            return Ok(parse_pong_feedback(payload));
                        }
                    }
                    Err(e) => {
                        return Err(Error::WaitRespError(format!(
                            "wait ping response error: {:?}",
                            e
                        )));
                    }
                }
            }
        };
        let resp = timeout(wait_timeout, async {
            if let Some(token) = liveness_token {
                tokio::select! {
                    ret = wait_for_pong => ret.map(|fb| PingResponse::Pong(now.elapsed().as_micros(), fb)),
                    () = self.liveness.wait_for_echo(token) => Ok(PingResponse::LivenessEcho),
                }
            } else {
                wait_for_pong
                    .await
                    .map(|fb| PingResponse::Pong(now.elapsed().as_micros(), fb))
            }
        })
        .await;

        tracing::trace!(?resp, "wait ping response done");

        if resp.is_err() {
            return Err(Error::WaitRespError(
                "wait ping response timeout".to_owned(),
            ));
        }

        resp.unwrap()
    }

    pub async fn pingpong(&mut self) {
        let my_node_id = self.my_peer_id;

        // one with 1% precision
        let loss_rate_stats_1 = WindowLatency::new(100);
        // Faster 12-sample window for fallback FEC redundancy tracking when idle or on legacy peers.
        let fec_loss_window = WindowLatency::new(12);
        // disconnect the connection if lost 5 pingpong consecutively
        let loss_counter = Arc::new(AtomicU32::new(0));

        let (trigger_sender, mut trigger_receiver) = tokio::sync::mpsc::channel(1);
        let mut controller_tasks = JoinSet::new();
        let throughput = self.throughput_stats.clone();
        let controller_loss_counter = loss_counter.clone();
        let max_interval = self.max_interval;
        let fast_ping = self.fast_ping.clone();
        let controller_fec = self.fec.clone();
        controller_tasks.spawn(async move {
            let mut controller =
                PingIntervalController::new(throughput, controller_loss_counter, max_interval);
            loop {
                controller.tick().await;
                controller.max_interval = effective_max_ping_interval(
                    max_interval,
                    fast_ping.load(Ordering::Relaxed),
                    controller_fec.as_deref(),
                    Instant::now(),
                );
                if !controller.should_send_ping() {
                    continue;
                }
                match trigger_sender.try_send(()) {
                    Ok(()) | Err(TrySendError::Full(())) => {}
                    Err(TrySendError::Closed(())) => break,
                }
            }
        });

        let mut req_seq = 0u32;
        let mut queue_delay_estimate = QueueDelayEstimate::default();
        while trigger_receiver.recv().await.is_some() {
            tracing::debug!(
                "pingpong controller send pingpong task, seq: {}, node_id: {}",
                req_seq,
                my_node_id,
            );

            let liveness_token = (loss_counter.load(Ordering::Relaxed) > 0)
                .then(|| self.liveness.start_probe())
                .flatten();
            let mut receiver = self.ctrl_sender.subscribe();
            let ret = self
                .do_pingpong_once(&mut receiver, req_seq, liveness_token)
                .await;
            req_seq = req_seq.wrapping_add(1);

            if let Some(sample) = fec_loss_sample(liveness_token.is_some(), &ret) {
                fec_loss_window.record_latency(sample);
            }

            if let Ok(response) = &ret {
                // A liveness echo proves reachability, not prompt delivery of a
                // queued packet. Only a matching Pong supplies an RTT sample.
                if let PingResponse::Pong(lat, _) = response {
                    let rtt_us = *lat as u32;
                    self.latency_stats.record_latency(rtt_us);
                    let max_delay_us = queue_delay_estimate.record(Instant::now(), rtt_us);
                    self.sink.set_max_queue_delay_us(max_delay_us);
                    if let Some(fec) = &self.fec {
                        fec.update_rtt_estimate(
                            queue_delay_estimate.srtt_us(),
                            queue_delay_estimate.rttvar_us(),
                            queue_delay_estimate.baseline_us(),
                            rtt_us,
                        );
                    }
                }
                if let Some(token) = liveness_token {
                    self.liveness.finish_probe(token);
                }
                loss_rate_stats_1.record_latency(0);
                loss_counter.store(0, Ordering::Relaxed);
            } else {
                loss_rate_stats_1.record_latency(1);
                loss_counter.fetch_add(1, Ordering::Relaxed);
            }

            if let Some(fec) = &self.fec {
                let now = Instant::now();
                if let Ok(PingResponse::Pong(_, Some(fb))) = &ret {
                    fec.apply_remote_feedback_v2(*fb, now);
                } else {
                    fec.on_probe_ping_timeout(now);
                    let recent_loss =
                        (fec_loss_window.get_latency_us::<f64>() * 100.0).round() as u32;
                    fec.set_ping_loss_rate_pct(recent_loss, now);
                }

                // While active policer identification (ProbingPolicer) is running, drive
                // up to 3 bounded RTT-scaled fast feedback rounds (~220-380ms each) so
                // 0%-bulk-FEC verification finishes in ~450-800ms instead of 2+ seconds.
                for _ in 0..3 {
                    let Some(probe_wait) = fec.policer_probe_delay() else {
                        break;
                    };
                    crate::foundation::time::sleep(probe_wait).await;
                    if fec.policer_probe_delay().is_none() {
                        break;
                    }
                    let mut probe_rx = self.ctrl_sender.subscribe();
                    let probe_ret = self
                        .do_pingpong_with_timeout(
                            &mut probe_rx,
                            req_seq,
                            None,
                            fec.policer_probe_timeout(),
                        )
                        .await;
                    req_seq = req_seq.wrapping_add(1);
                    let probe_now = Instant::now();
                    match probe_ret {
                        Ok(PingResponse::Pong(lat, Some(fb))) => {
                            let rtt_us = lat as u32;
                            self.latency_stats.record_latency(rtt_us);
                            let max_delay_us = queue_delay_estimate.record(probe_now, rtt_us);
                            self.sink.set_max_queue_delay_us(max_delay_us);
                            fec.update_rtt_estimate(
                                queue_delay_estimate.srtt_us(),
                                queue_delay_estimate.rttvar_us(),
                                queue_delay_estimate.baseline_us(),
                                rtt_us,
                            );
                            fec.apply_remote_feedback_v2(fb, probe_now);
                            loss_counter.store(0, Ordering::Relaxed);
                        }
                        Ok(_) => {
                            fec.on_probe_ping_timeout(probe_now);
                        }
                        Err(_) => {
                            if fec.on_probe_ping_timeout(probe_now) {
                                break;
                            }
                        }
                    }
                }
            }

            let loss_rate_1: f64 = loss_rate_stats_1.get_latency_us();

            tracing::trace!(
                ?ret,
                ?self,
                ?loss_rate_1,
                "pingpong task recv pingpong_once result"
            );

            tracing::debug!(
                "loss_counter: {:?}, loss_rate_1: {}, node_id: {}",
                loss_counter,
                loss_rate_1,
                my_node_id
            );

            if loss_counter.load(Ordering::Relaxed) >= self.max_consecutive_loss() {
                tracing::warn!(
                    ?ret,
                    ?self,
                    ?loss_rate_1,
                    ?loss_counter,
                    "too many consecutive pingpong failures, closing the connection",
                );
                break;
            }

            self.loss_rate_stats
                .store((loss_rate_1 * 100.0) as u32, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use futures::{SinkExt, StreamExt};

    use super::*;
    use crate::{
        packet::PacketType,
        peers::conn::peer_conn_liveness::PeerConnLiveness,
        peers::test_support::NoopPeerContext,
        tunnel::{
            Tunnel, filter::TunnelWithFilter, mpsc::MpscTunnel, ring::create_ring_tunnel_pair,
        },
    };

    #[test]
    fn queue_delay_uses_recent_minimum_and_adapts_upward_gradually() {
        let start = Instant::now();
        let mut estimate = QueueDelayEstimate::default();
        assert_eq!(estimate.record(start, 90_000), 180_000);
        assert_eq!(
            estimate.record(start + Duration::from_secs(1), 400_000),
            180_000
        );
        assert_eq!(estimate.record(start + QUEUE_RTT_WINDOW, 400_000), 257_500);
        assert_eq!(
            estimate.record(start + QUEUE_RTT_WINDOW + Duration::from_secs(1), 10_000),
            MIN_QUEUE_DELAY_US
        );
    }
    #[tokio::test]
    async fn pong_latency_includes_waiting_for_send_queue_capacity() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        let (left, right) = create_ring_socket_pair(1);
        let tunnel = MpscTunnel::new(RingTunnel::new(left, None), None);
        let remote = RingTunnel::new(right, None);
        let (mut stream, _sink) = remote.split();
        let sender = tunnel.get_sink();
        // Fill both the underlying ring and the MPSC queue without draining.
        assert!(
            timeout(Duration::from_millis(10), async {
                loop {
                    sender
                        .send(ZCPacket::new_with_payload(b"queued business"))
                        .await
                        .unwrap();
                }
            })
            .await
            .is_err()
        );

        let (ctrl_sender, mut receiver) = broadcast::channel(16);
        let pinger = PeerConnPinger::new(
            1,
            2,
            sender,
            ctrl_sender.clone(),
            Arc::new(WindowLatency::new(15)),
            Arc::new(AtomicU32::new(0)),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(1),
        );
        let probe = pinger.do_pingpong_once(&mut receiver, 1, None);
        tokio::pin!(probe);
        assert!(
            timeout(Duration::from_millis(50), &mut probe)
                .await
                .is_err()
        );
        let reply = tokio::spawn(async move {
            while let Some(Ok(packet)) = stream.next().await {
                if packet.peer_manager_header().unwrap().packet_type == PacketType::Ping as u8 {
                    ctrl_sender.send(packet).unwrap();
                    return;
                }
            }
            panic!("queued Ping was not delivered");
        });
        let PingResponse::Pong(rtt, _) = timeout(Duration::from_secs(1), probe)
            .await
            .unwrap()
            .unwrap()
        else {
            panic!("expected a measured Pong");
        };
        assert!(rtt >= 50_000, "send queue wait was excluded: {rtt} us");
        reply.await.unwrap();
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn one_second_limit_disables_ping_backoff() {
        let mut controller = PingIntervalController::new(
            Arc::new(Throughput::new()),
            Arc::new(AtomicU32::new(0)),
            Duration::from_secs(1),
        );

        let started_at = tokio::time::Instant::now();
        for second in 0..100 {
            controller.tick().await;
            assert_eq!(started_at.elapsed(), Duration::from_secs(second));
            assert!(controller.should_send_ping());
            assert!(!controller.should_send_ping());
        }
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn ping_backoff_respects_non_power_of_two_limit() {
        let mut controller = PingIntervalController::new(
            Arc::new(Throughput::new()),
            Arc::new(AtomicU32::new(0)),
            Duration::from_secs(3),
        );

        for tick in 1..=100 {
            controller.tick().await;
            assert_eq!(controller.should_send_ping(), tick == 1 || tick % 3 == 0);
        }
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn default_limit_preserves_backoff_and_loss_retries() {
        let loss_counter = Arc::new(AtomicU32::new(0));
        let mut controller = PingIntervalController::new(
            Arc::new(Throughput::new()),
            loss_counter.clone(),
            Duration::from_secs(32),
        );

        for second in 1..=14 {
            controller.tick().await;
            assert_eq!(controller.should_send_ping(), matches!(second, 1 | 3 | 7));
        }

        loss_counter.store(1, Ordering::Relaxed);
        for _ in 0..3 {
            controller.tick().await;
            assert!(controller.should_send_ping());
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ingress_traffic_does_not_mask_failed_round_trips() {
        let (local_tunnel, _remote_tunnel) = create_ring_tunnel_pair();
        let tunnel = MpscTunnel::new(local_tunnel, None);
        let (ctrl_sender, _) = broadcast::channel(16);
        let throughput = Arc::new(Throughput::new());
        let mut pinger = PeerConnPinger::new(
            1,
            2,
            tunnel.get_sink(),
            ctrl_sender,
            Arc::new(WindowLatency::new(15)),
            Arc::new(AtomicU32::new(0)),
            throughput.clone(),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(32),
        );

        let ingress = tokio::spawn(async move {
            loop {
                crate::foundation::time::sleep(Duration::from_millis(100)).await;
                throughput.record_rx_bytes(1);
            }
        });

        let result = timeout(Duration::from_secs(12), pinger.pingpong()).await;
        ingress.abort();

        assert!(
            result.is_ok(),
            "unrelated ingress traffic kept a failed round-trip alive"
        );
    }

    #[cfg_attr(
        not(target_os = "wasi"),
        tokio::test(flavor = "multi_thread", worker_threads = 2)
    )]
    #[cfg_attr(target_os = "wasi", tokio::test)]
    async fn echoed_business_traffic_keeps_connection_alive_when_pongs_are_lost() {
        let local_liveness = PeerConnLiveness::new();
        let remote_liveness = PeerConnLiveness::new();
        local_liveness.set_enabled(true);
        remote_liveness.set_enabled(true);

        let (local_transport, remote_transport) = create_ring_tunnel_pair();
        let local_transport = TunnelWithFilter::new(local_transport, local_liveness.clone());
        let mut local_tunnel = MpscTunnel::new(local_transport, None);
        let mut local_stream = local_tunnel.get_stream();
        let local_reader =
            tokio::spawn(async move { while local_stream.next().await.is_some() {} });

        let remote_transport = TunnelWithFilter::new(remote_transport, remote_liveness);
        let (mut remote_stream, mut remote_sink) = remote_transport.split();
        let remote = tokio::spawn(async move {
            while let Some(Ok(_packet)) = remote_stream.next().await {
                let mut reply = ZCPacket::new_with_payload(b"business traffic");
                reply.fill_peer_manager_hdr(2, 1, PacketType::Data as u8);
                remote_sink.send(reply).await.unwrap();
            }
        });

        let (ctrl_sender, _) = broadcast::channel(16);
        let mut pinger = PeerConnPinger::new(
            1,
            2,
            local_tunnel.get_sink(),
            ctrl_sender,
            Arc::new(WindowLatency::new(15)),
            Arc::new(AtomicU32::new(0)),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            local_liveness,
            Duration::from_secs(32),
        );

        let result = timeout(Duration::from_secs(12), pinger.pingpong()).await;
        remote.abort();
        local_reader.abort();

        assert!(
            result.is_err(),
            "matching business-packet echoes did not keep the connection alive"
        );
    }

    #[tokio::test]
    async fn active_fec_raises_consecutive_ping_loss_limit() {
        use crate::peers::conn::fec;
        use crate::proto::common::Flags;

        let (local_transport, _remote_transport) = create_ring_tunnel_pair();
        let local_tunnel = MpscTunnel::new(local_transport, None);
        let (ctrl_sender, _) = broadcast::channel(16);
        let mut pinger = PeerConnPinger::new(
            1,
            2,
            local_tunnel.get_sink(),
            ctrl_sender,
            Arc::new(WindowLatency::new(15)),
            Arc::new(AtomicU32::new(0)),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(32),
        );
        assert_eq!(
            pinger.max_consecutive_loss(),
            DEFAULT_MAX_CONSECUTIVE_PING_LOSS
        );

        let fec_state = Arc::new(PeerConnFec::new(
            &Flags {
                enable_udp_fec: true,
                ..Default::default()
            },
            None,
        ));
        pinger.set_fec(fec_state.clone());
        // Before FEC negotiates active, keep the default threshold.
        assert_eq!(
            pinger.max_consecutive_loss(),
            DEFAULT_MAX_CONSECUTIVE_PING_LOSS
        );

        fec_state.set_remote_features(&[fec::FEATURE.to_owned()]);
        assert_eq!(
            pinger.max_consecutive_loss(),
            FEC_ACTIVE_MAX_CONSECUTIVE_PING_LOSS
        );
    }

    #[test]
    fn active_fec_caps_ping_backoff_interval() {
        use crate::peers::conn::fec;
        use crate::proto::common::Flags;

        let base = Duration::from_secs(32);
        let now = Instant::now();
        assert_eq!(effective_max_ping_interval(base, false, None, now), base);
        assert_eq!(
            effective_max_ping_interval(base, true, None, now),
            Duration::from_secs(1)
        );

        let fec_state = PeerConnFec::new(
            &Flags {
                enable_udp_fec: true,
                ..Default::default()
            },
            None,
        );
        // Inactive FEC does not alter ping backoff.
        assert_eq!(
            effective_max_ping_interval(base, false, Some(&fec_state), now),
            base
        );

        // Active but idle with zero loss preserves normal exponential backoff for battery/scale.
        fec_state.set_remote_features(&[fec::FEATURE.to_owned()]);
        assert_eq!(
            effective_max_ping_interval(base, false, Some(&fec_state), now),
            base
        );

        // Recent traffic caps legacy FEC probing to 2s, then relaxes after idle hold.
        fec_state.note_data_activity(now);
        assert_eq!(
            effective_max_ping_interval(base, false, Some(&fec_state), now),
            FEC_ACTIVE_MAX_PING_INTERVAL
        );
        assert_eq!(
            effective_max_ping_interval(
                base,
                false,
                Some(&fec_state),
                now + Duration::from_secs(11),
            ),
            base
        );

        // Non-zero loss keeps probing active even while idle until loss clears.
        fec_state.set_ping_loss_rate_pct(15, now + Duration::from_secs(11));
        assert_eq!(
            effective_max_ping_interval(
                base,
                false,
                Some(&fec_state),
                now + Duration::from_secs(12),
            ),
            FEC_ACTIVE_MAX_PING_INTERVAL
        );
        assert_eq!(
            effective_max_ping_interval(Duration::from_secs(1), false, Some(&fec_state), now),
            Duration::from_secs(1)
        );
    }

    #[test]
    fn fec_loss_sample_skips_liveness_probed_rounds() {
        let pong = Ok(PingResponse::Pong(120_000, None));
        let echo = Ok(PingResponse::LivenessEcho);
        let timeout_err = Err(Error::WaitRespError("timeout".to_owned()));

        assert_eq!(fec_loss_sample(false, &pong), Some(0));
        assert_eq!(fec_loss_sample(false, &echo), None);
        assert_eq!(fec_loss_sample(false, &timeout_err), Some(1));

        // Probed rounds are skipped so LivenessEcho cannot censor losses while
        // still counting Pong wins.
        assert_eq!(fec_loss_sample(true, &pong), None);
        assert_eq!(fec_loss_sample(true, &echo), None);
        assert_eq!(fec_loss_sample(true, &timeout_err), None);
    }

    #[test]
    fn pong_feedback_parsing_and_interval_cap() {
        use crate::peers::conn::fec;
        use crate::proto::common::Flags;

        // Legacy 4-byte pong, idle marker (0xFF), and bad magic are ignored.
        assert_eq!(parse_pong_feedback(&[1, 2, 3, 4]), None);
        assert_eq!(parse_pong_feedback(&[1, 2, 3, 4, 0xFE, 0xC1, 0xFF, 0]), None);
        assert_eq!(parse_pong_feedback(&[1, 2, 3, 4, 0x00, 0x00, 20, 5]), None);
        assert_eq!(
            parse_pong_feedback(&[1, 2, 3, 4, 0xFE, 0xC1, 35, 12]),
            Some(RemoteFeedback::v1(35, 12))
        );
        assert_eq!(
            parse_pong_feedback(&[1, 2, 3, 4, 0xFE, 0xC1, 35, 150]),
            Some(RemoteFeedback::v1(35, 100))
        );
        let mut v2 = [0u8; 13];
        v2[..4].copy_from_slice(&7u32.to_le_bytes());
        v2[4..6].copy_from_slice(&FEC_FEEDBACK_V2_MAGIC);
        v2[6] = 22;
        v2[7] = 4;
        v2[8] = 6;
        v2[9..11].copy_from_slice(&48u16.to_le_bytes());
        v2[11..13].copy_from_slice(&320u16.to_le_bytes());
        assert_eq!(
            parse_pong_feedback(&v2),
            Some(RemoteFeedback {
                wire_loss_pct: 22,
                residual_loss_pct: 4,
                max_burst_loss: 6,
                owd_queue_ms: 48,
                rx_rate_8k: 320,
                has_v2: true,
            })
        );
        assert_eq!(parse_ping_tx_ts_ms(&[1, 2, 3, 4]), None);
        let mut ping_v2 = [0u8; 10];
        ping_v2[4..6].copy_from_slice(&FEC_FEEDBACK_V2_MAGIC);
        ping_v2[6..10].copy_from_slice(&123456u32.to_le_bytes());
        assert_eq!(parse_ping_tx_ts_ms(&ping_v2), Some(123456));

        let fec_state = PeerConnFec::new(
            &Flags {
                enable_udp_fec: true,
                ..Default::default()
            },
            None,
        );
        fec_state.set_remote_features(&[
            fec::FEATURE.to_owned(),
            fec::FEEDBACK_FEATURE.to_owned(),
        ]);
        assert!(fec_state.feedback_enabled());
        let now = Instant::now();
        // Idle zero-loss feedback peer backs off normally until traffic or loss arrives.
        assert_eq!(
            effective_max_ping_interval(Duration::from_secs(32), false, Some(&fec_state), now),
            Duration::from_secs(32)
        );
        fec_state.note_data_activity(now);
        assert_eq!(
            effective_max_ping_interval(Duration::from_secs(32), false, Some(&fec_state), now),
            Duration::from_secs(1)
        );
    }
}
