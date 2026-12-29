use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};

use async_trait::async_trait;
use futures::{Sink, SinkExt, StreamExt, task::AtomicWaker};

use crate::{
    config::{
        peers::PeerRuntimeSnapshot,
        runtime::{CoreRuntimeConfig, CoreRuntimeConfigStore},
    },
    foundation::time::{Duration, Instant, sleep, timeout},
    packet::{PacketType, ZCPacket},
    peers::context::{CorePeerContext, CorePeerContextAdapters, PeerContext},
    proto::common::{Flags, TunnelInfo},
    socket::udp::{UdpSession, UdpSessionKind, VirtualUdpSocket},
    tunnel::{
        SplitTunnel, StreamItem, Tunnel, TunnelError, ZCPacketStream,
        filter::{EmptyFilter, TunnelFilter, TunnelWithFilter},
        udp::UdpTunnelUpgrader,
    },
};

use super::{ENABLED_FEATURE, FEATURE, MAX_SYMBOL_SIZE, PeerConnFec, PeerConnFecIo, codec, wire};

struct LoopbackSocket(tokio::net::UdpSocket);

#[async_trait]
impl VirtualUdpSocket for LoopbackSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
        self.0.send_to(data, addr).await
    }

    async fn recv_from(&self, data: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.0.recv_from(data).await
    }
}

async fn udp_pair() -> (Box<dyn Tunnel>, Box<dyn Tunnel>) {
    let left = Arc::new(LoopbackSocket(
        tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ));
    let right = Arc::new(LoopbackSocket(
        tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ));
    let left_addr = left.local_addr().unwrap();
    let right_addr = right.local_addr().unwrap();
    let make = |socket, remote| {
        let session =
            UdpSession::identity_standalone(socket, remote, UdpSessionKind::Quic).unwrap();
        UdpTunnelUpgrader::new(TunnelInfo {
            tunnel_type: "udp".to_owned(),
            ..Default::default()
        })
        .upgrade(session)
        .unwrap()
    };
    (make(left, right_addr), make(right, left_addr))
}

fn active_io(tunnel: Box<dyn Tunnel>) -> (PeerConnFecIo, Arc<PeerConnFec>) {
    let fec = Arc::new(PeerConnFec::new(
        &Flags {
            enable_udp_fec: true,
            ..Default::default()
        },
        None,
    ));
    fec.set_remote_features(&[FEATURE.to_owned()]);
    (PeerConnFecIo::new(tunnel, EmptyFilter, fec.clone()), fec)
}

fn source(id: u8, len: usize) -> ZCPacket {
    let mut packet = ZCPacket::new_with_payload(&vec![id; len]);
    packet.fill_peer_manager_hdr(11, 22, PacketType::Data as u8);
    packet
}

fn marker() -> ZCPacket {
    let mut packet = ZCPacket::new_with_payload(b"end");
    packet.fill_peer_manager_hdr(11, 22, PacketType::Ping as u8);
    packet
}

async fn next(stream: &mut Pin<Box<dyn ZCPacketStream>>) -> ZCPacket {
    timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("UDP delivery did not complete")
        .expect("UDP receive stream closed")
        .unwrap()
}

async fn wait_until(mut ready: impl FnMut() -> bool) {
    timeout(Duration::from_secs(2), async {
        while !ready() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("FEC state did not reach the expected condition");
}

struct DropSources(Vec<u64>);

impl TunnelFilter for DropSources {
    type FilterOutput = ();

    fn before_send(&self, packet: ZCPacket) -> Option<ZCPacket> {
        if let Some((id, _)) = wire::parse_source(&packet, MAX_SYMBOL_SIZE)
            && self.0.contains(&id)
        {
            return None;
        }
        Some(packet)
    }

    fn filter_output(&self) {}
}

#[tokio::test]
async fn udp_tail_repair_recovers_an_isolated_complete_peer_packet() {
    let (left, right) = udp_pair().await;
    let left = Box::new(TunnelWithFilter::new(left, DropSources(vec![0])));
    let (left_io, left_fec) = active_io(left);
    let (mut right_io, right_fec) = active_io(right);
    let mut stream = right_io.get_stream();
    let mut original = source(37, 73);
    original
        .mut_peer_manager_header()
        .unwrap()
        .set_encrypted(true);
    original.mut_peer_manager_header().unwrap().len.set(51);
    left_io.get_sink().send(original.clone()).await.unwrap();

    assert_eq!(
        next(&mut stream).await.tunnel_payload(),
        original.tunnel_payload()
    );
    assert_eq!(right_fec.stats().rx_sources, 0);
    assert_eq!(right_fec.stats().recovered, 1);
    wait_until(|| left_fec.stats().tx_repairs == 1).await;
    assert_eq!(left_fec.stats().tx_sources, 1);
}

#[tokio::test]
async fn udp_fec_metrics_accumulate_across_connections() {
    let contexts = ["fec-left", "fec-right"].map(|network_name| {
        let mut snapshot = PeerRuntimeSnapshot::default();
        snapshot.runtime.network_identity.network_name = network_name.to_owned();
        CorePeerContext::new(
            CoreRuntimeConfigStore::new(CoreRuntimeConfig::default(), Arc::new(snapshot)),
            Arc::new(()),
            CorePeerContextAdapters {
                stun_info_source: None,
                events: Arc::new(()),
                credential_storage: None,
            },
        )
    });
    let snapshot = |context: &CorePeerContext| {
        let expected_labels = crate::foundation::stats::LabelSet::new()
            .with_label("network_name", context.network_name());
        context
            .stats_manager()
            .get_all_metrics()
            .into_iter()
            .map(|metric| {
                assert_eq!(metric.labels, expected_labels);
                (metric.name_str(), metric.value)
            })
            .collect::<BTreeMap<_, _>>()
    };
    let original = source(37, 73);
    let peer_bytes = original.tunnel_payload().len() as u64;
    let source_bytes = peer_bytes + wire::SOURCE_HEADER_SIZE as u64;
    let repair_bytes = peer_bytes + 2 + wire::REPAIR_HEADER_SIZE as u64;
    let mut accepted_repairs = 0;

    for round in 1..=2 {
        let (left, right) = udp_pair().await;
        let left = Box::new(TunnelWithFilter::new(left, DropSources(vec![0])));
        let [left_fec, right_fec] = contexts.each_ref().map(|context| {
            let fec = Arc::new(PeerConnFec::new(
                &Flags {
                    enable_udp_fec: true,
                    ..Default::default()
                },
                context.udp_fec_metrics(),
            ));
            fec.set_remote_features(&[FEATURE.to_owned()]);
            fec
        });
        let left_io = PeerConnFecIo::new(left, EmptyFilter, left_fec.clone());
        let mut right_io = PeerConnFecIo::new(right, EmptyFilter, right_fec.clone());
        let mut stream = right_io.get_stream();

        left_io.get_sink().send(original.clone()).await.unwrap();
        assert_eq!(
            next(&mut stream).await.tunnel_payload(),
            original.tunnel_payload()
        );
        left_io.get_sink().send(original.clone()).await.unwrap();
        assert_eq!(
            next(&mut stream).await.tunnel_payload(),
            original.tunnel_payload()
        );
        wait_until(|| left_fec.stats().tx_sources == 2).await;
        accepted_repairs += left_fec.stats().tx_repairs;

        let [left_metrics, right_metrics] = contexts.each_ref().map(snapshot);
        assert_eq!(left_metrics.len(), 9);
        assert_eq!(right_metrics.len(), 9);
        assert_eq!(left_metrics["udp_fec_source_packets_tx"], 2 * round);
        assert_eq!(
            left_metrics["udp_fec_source_bytes_tx"],
            2 * round * source_bytes
        );
        assert_eq!(left_metrics["udp_fec_repair_packets_tx"], accepted_repairs);
        assert_eq!(
            left_metrics["udp_fec_repair_bytes_tx"],
            accepted_repairs * repair_bytes
        );
        assert_eq!(left_metrics["udp_fec_source_packets_rx"], 0);
        assert_eq!(left_metrics["udp_fec_packets_recovered"], 0);
        assert_eq!(right_metrics["udp_fec_source_packets_tx"], 0);
        assert_eq!(right_metrics["udp_fec_source_packets_rx"], round);
        assert_eq!(
            right_metrics["udp_fec_source_bytes_rx"],
            round * source_bytes
        );
        assert_eq!(right_metrics["udp_fec_repair_packets_rx"], round);
        assert_eq!(
            right_metrics["udp_fec_repair_bytes_rx"],
            round * repair_bytes
        );
        assert_eq!(right_metrics["udp_fec_packets_recovered"], round);
        drop((stream, left_io, right_io, left_fec, right_fec));
        assert_eq!(snapshot(&contexts[0]), left_metrics);
        assert_eq!(snapshot(&contexts[1]), right_metrics);
        assert!(contexts[1].stats_manager().export_prometheus().contains(
            format!("udp_fec_packets_recovered{{network_name=\"fec-right\"}} {round}").as_str()
        ));
    }
}

#[tokio::test]
async fn udp_framed_data_can_overtake_plain_handshake_without_changing_the_parser() {
    for requested in [false, true] {
        let (left, right) = udp_pair().await;
        let (_left_stream, mut sink) = left.split();
        let fec = Arc::new(PeerConnFec::new(&Flags::default(), None));
        assert!(fec.state.lock().rx.is_none());
        let mut io = PeerConnFecIo::new(right, EmptyFilter, fec.clone());
        let mut stream = io.get_stream();
        let original = source(42, 80);
        let mut handshake = marker();
        handshake.mut_peer_manager_header().unwrap().packet_type = PacketType::HandShake as u8;
        // Model reordering across the final handshake. While waiting, the FEC
        // frame must be queued and the plain handshake must pass unchanged.
        sink.send(wire::wrap_source(0, &original)).await.unwrap();
        sink.send(handshake.clone()).await.unwrap();
        assert_eq!(
            next(&mut stream).await.tunnel_payload(),
            handshake.tunnel_payload()
        );
        assert_eq!(fec.state.lock().rx.as_ref().unwrap().early.len(), 1);
        let mut features = vec![FEATURE.to_owned()];
        if requested {
            features.push(ENABLED_FEATURE.to_owned());
        }
        fec.set_remote_features(&features);
        assert_eq!(fec.stats().active, requested);
        if requested {
            assert_eq!(
                next(&mut stream).await.tunnel_payload(),
                original.tunnel_payload()
            );
        } else {
            assert!(fec.state.lock().rx.is_none());
        }
        // A late plain handshake is still plain after activation or rejection.
        sink.send(handshake.clone()).await.unwrap();
        assert_eq!(
            next(&mut stream).await.tunnel_payload(),
            handshake.tunnel_payload()
        );
        let mut invalid = marker();
        invalid.mut_peer_manager_header().unwrap().packet_type = 0xc0;
        sink.send(invalid).await.unwrap();
        sink.send(marker()).await.unwrap();
        assert_eq!(
            next(&mut stream).await.tunnel_payload(),
            marker().tunnel_payload()
        );
        assert_eq!(fec.stats().invalid_packets, 1);
        assert_eq!(fec.stats().rx_sources, u64::from(requested));
    }
}

#[tokio::test]
async fn udp_recovery_accepts_the_largest_symbol_that_fits_the_session() {
    let (left, right) = udp_pair().await;
    let left = Box::new(TunnelWithFilter::new(left, DropSources(vec![0])));
    let (left_io, left_fec) = active_io(left);
    let (mut right_io, right_fec) = active_io(right);
    let mut stream = right_io.get_stream();
    let original = source(
        63,
        MAX_SYMBOL_SIZE - 2 - crate::packet::PEER_MANAGER_HEADER_SIZE,
    );
    left_io.get_sink().send(original.clone()).await.unwrap();
    assert_eq!(
        next(&mut stream).await.tunnel_payload(),
        original.tunnel_payload()
    );
    assert_eq!(right_fec.stats().recovered, 1);
    wait_until(|| left_fec.stats().tx_repairs == 1).await;
    assert_eq!(
        left_fec.stats().tx_repair_bytes as usize,
        MAX_SYMBOL_SIZE + wire::REPAIR_HEADER_SIZE
    );
}

#[tokio::test]
async fn udp_continuous_sources_recover_losses_across_overlapping_windows() {
    let (left, right) = udp_pair().await;
    // The first full batch has more losses than its two repairs can recover.
    // Repairs covering the next batch must still include these older sources.
    let left = Box::new(TunnelWithFilter::new(left, DropSources(vec![0, 1, 2, 20])));
    let (left_io, left_fec) = active_io(left);
    let (mut right_io, right_fec) = active_io(right);
    let mut stream = right_io.get_stream();
    let originals: BTreeMap<_, _> = (0..30u8)
        .map(|id| (id, source(id, 40 + usize::from(id) * 7)))
        .collect();
    for packet in originals.values() {
        left_io.get_sink().send(packet.clone()).await.unwrap();
    }
    let mut received = BTreeMap::new();
    for _ in 0..originals.len() {
        let packet = next(&mut stream).await;
        let id = packet.payload()[0];
        assert!(
            received.insert(id, packet).is_none(),
            "duplicate delivery {id}"
        );
    }
    for (id, packet) in received {
        assert_eq!(packet.tunnel_payload(), originals[&id].tunnel_payload());
    }
    assert_eq!(right_fec.stats().recovered, 4);
    wait_until(|| left_fec.stats().tx_sources == 30 && left_fec.stats().tx_repairs >= 6).await;
    assert!(left_fec.stats().tx_repairs <= 30);
}

#[tokio::test]
async fn udp_reordered_originals_and_late_recovered_duplicates_deliver_once() {
    let (left, right) = udp_pair().await;
    let (_left_stream, mut sink) = left.split();
    let (mut right_io, fec) = active_io(right);
    let mut stream = right_io.get_stream();
    let originals: Vec<_> = (0..3u8)
        .map(|id| source(id, 50 + usize::from(id)))
        .collect();
    let symbols: Vec<_> = originals
        .iter()
        .map(|packet| {
            let peer = packet.tunnel_payload();
            let mut symbol = (peer.len() as u16).to_le_bytes().to_vec();
            symbol.extend_from_slice(peer);
            symbol
        })
        .collect();
    sink.send(wire::wrap_source(2, &originals[2]))
        .await
        .unwrap();
    sink.send(wire::wrap_source(1, &originals[1]))
        .await
        .unwrap();
    let repair = codec::encode_repair(7, symbols.iter().map(Vec::as_slice));
    sink.send(wire::wrap_repair(0, 3, 7, &repair))
        .await
        .unwrap();
    sink.send(wire::wrap_source(0, &originals[0]))
        .await
        .unwrap();
    sink.send(wire::wrap_source(1, &originals[1]))
        .await
        .unwrap();
    sink.send(marker()).await.unwrap();

    let mut seen = [false; 3];
    for _ in 0..3 {
        let packet = next(&mut stream).await;
        let id = usize::from(packet.payload()[0]);
        assert!(!seen[id], "source {id} delivered twice");
        seen[id] = true;
        assert_eq!(packet.tunnel_payload(), originals[id].tunnel_payload());
    }
    assert_eq!(
        next(&mut stream).await.tunnel_payload(),
        marker().tunnel_payload()
    );
    assert_eq!(seen, [true; 3]);
    assert_eq!(fec.stats().recovered, 1);
    assert_eq!(fec.stats().duplicates, 2);
}

#[tokio::test]
async fn udp_receive_cache_expires_while_downstream_stops_polling() {
    let (left, right) = udp_pair().await;
    let (_left_stream, mut sink) = left.split();
    let (mut right_io, fec) = active_io(right);
    let mut stream = right_io.get_stream();
    let original = source(1, 64);
    sink.send(wire::wrap_source(1, &original)).await.unwrap();
    assert_eq!(
        next(&mut stream).await.tunnel_payload(),
        original.tunnel_payload()
    );
    assert_eq!(
        fec.state
            .lock()
            .rx
            .as_ref()
            .unwrap()
            .decoder
            .active_symbols(),
        1
    );

    // No receive polling is needed for the writer's maintenance timer.
    wait_until(|| {
        fec.state
            .lock()
            .rx
            .as_ref()
            .unwrap()
            .decoder
            .active_symbols()
            == 0
    })
    .await;
    assert!(fec.deadline().is_none());
    right_io.close();
    assert!(
        timeout(Duration::from_secs(2), stream.next())
            .await
            .unwrap()
            .is_none()
    );
    assert!(fec.state.lock().rx.is_none());
    assert!(!fec.stats().active);
}

#[derive(Default)]
struct WriteGate {
    started: AtomicUsize,
    released: AtomicBool,
    waker: AtomicWaker,
}

struct ControlledTunnel {
    gate: Arc<WriteGate>,
    fail: bool,
}

struct ControlledSink {
    gate: Arc<WriteGate>,
    fail: bool,
}

impl Sink<ZCPacket> for ControlledSink {
    type Error = TunnelError;

    fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), TunnelError>> {
        Poll::Ready(Ok(()))
    }

    fn start_send(self: Pin<&mut Self>, _: ZCPacket) -> Result<(), TunnelError> {
        self.gate.started.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err(TunnelError::Shutdown)
        } else {
            Ok(())
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), TunnelError>> {
        self.gate.waker.register(cx.waker());
        if self.gate.released.load(Ordering::SeqCst) {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), TunnelError>> {
        Poll::Ready(Ok(()))
    }
}

impl Tunnel for ControlledTunnel {
    fn split(&self) -> SplitTunnel {
        (
            Box::pin(futures::stream::pending::<StreamItem>()),
            Box::pin(ControlledSink {
                gate: self.gate.clone(),
                fail: self.fail,
            }),
        )
    }

    fn info(&self) -> Option<TunnelInfo> {
        None
    }
}

#[tokio::test]
async fn blocked_flush_maintains_receive_cache_without_repeating_start_send() {
    let gate = Arc::new(WriteGate::default());
    let (mut io, fec) = active_io(Box::new(ControlledTunnel {
        gate: gate.clone(),
        fail: false,
    }));
    assert!(
        fec.receive(wire::wrap_source(0, &source(9, 32)), Instant::now())
            .is_some()
    );
    io.get_sink().send(source(1, 32)).await.unwrap();
    wait_until(|| gate.started.load(Ordering::SeqCst) == 1).await;
    wait_until(|| {
        fec.state
            .lock()
            .rx
            .as_ref()
            .unwrap()
            .decoder
            .active_symbols()
            == 0
    })
    .await;
    assert_eq!(gate.started.load(Ordering::SeqCst), 1);
    assert_eq!(fec.stats().tx_sources, 0);

    gate.released.store(true, Ordering::SeqCst);
    gate.waker.wake();
    wait_until(|| fec.stats().tx_sources == 1).await;
    io.close();
    assert!(fec.state.lock().rx.is_none());
}

#[tokio::test]
async fn disabled_writer_interrupts_a_blocked_flush_when_reader_closes() {
    let gate = Arc::new(WriteGate::default());
    let fec = Arc::new(PeerConnFec::new(&Flags::default(), None));
    fec.set_remote_features(&[]);
    let mut io = PeerConnFecIo::new(
        Box::new(ControlledTunnel {
            gate: gate.clone(),
            fail: false,
        }),
        EmptyFilter,
        fec.clone(),
    );
    let sender = io.get_sink();
    sender.send(source(1, 32)).await.unwrap();
    wait_until(|| gate.started.load(Ordering::SeqCst) == 1).await;

    // An unexpected framed datagram may wake the writer but cannot
    // re-enable FEC or cause a partially accepted packet to be resent.
    fec.receive(wire::wrap_source(0, &source(9, 32)), Instant::now());
    tokio::task::yield_now().await;
    drop(io.get_stream());
    wait_until(|| matches!(sender.try_send(source(2, 32)), Err(TunnelError::Shutdown))).await;
    assert_eq!(gate.started.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn failed_write_closes_receive_stream_and_does_not_commit_source() {
    let gate = Arc::new(WriteGate::default());
    let (mut io, fec) = active_io(Box::new(ControlledTunnel {
        gate: gate.clone(),
        fail: true,
    }));
    let mut stream = io.get_stream();
    let sender = io.get_sink();
    sender.send(source(1, 32)).await.unwrap();
    assert!(
        timeout(Duration::from_secs(2), stream.next())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(gate.started.load(Ordering::SeqCst), 1);
    assert_eq!(fec.stats().tx_sources, 0);
    assert!(fec.state.lock().rx.is_none());
    assert!(sender.send(source(2, 32)).await.is_err());
}

#[test]
fn rx_loss_tracker_measures_one_way_wire_and_residual_loss() {
    use super::{DeliveryWindow, RxLossTracker};
    let now = Instant::now();
    let mut delivered = DeliveryWindow::new();
    let mut tracker = RxLossTracker::new(now);
    // Receive 60 of 100 sources (40% drop), mark 70 of 100 delivered (30% residual after audit).
    for id in 0..100u64 {
        if id % 5 >= 2 {
            delivered.insert(id);
            tracker.on_source(id, now, &delivered, false);
        } else if id % 10 == 0 {
            // Simulate recovered source that never arrived raw on wire.
            delivered.insert(id);
        }
    }
    let (wire_before, _) = tracker.snapshot(now, &delivered).unwrap();
    assert!((38..=42).contains(&wire_before), "wire_before={wire_before}");
    // Wait past RECOVERY_LIFETIME so pending audit resolves.
    let (wire_after, residual_after) = tracker
        .snapshot(now + codec::RECOVERY_LIFETIME, &delivered)
        .unwrap();
    assert!((38..=42).contains(&wire_after), "wire_after={wire_after}");
    // First source seen on wire is id=2 (98 audited ids: 29 missed -> 29%).
    assert_eq!(residual_after, 29);

    // Confirm out-of-order repair frames never inflate wire loss.
    let mut rt = RxLossTracker::new(now);
    let d = DeliveryWindow::new();
    rt.on_repair(0, 10, now, &d);
    rt.on_repair(0, 9, now, &d);
    rt.on_repair(0, 11, now, &d);
    rt.on_repair(0, 12, now, &d);
    assert!(rt.seen_repair_wire.highest == Some(12));
}

#[test]
fn closed_loop_feedback_adjusts_headroom_and_falls_back_when_idle() {
    let fec = PeerConnFec::new(
        &Flags {
            enable_udp_fec: true,
            ..Default::default()
        },
        None,
    );
    fec.set_remote_features(&[FEATURE.to_owned(), super::FEEDBACK_FEATURE.to_owned()]);
    let t0 = Instant::now();
    // Residual loss boosts headroom gently without exploding p/(1-p).
    fec.apply_remote_feedback(30, 5, t0);
    assert_eq!(fec.loss_rate_pct(), 35);
    // Clean feedback decays headroom smoothly by 2% per report.
    fec.apply_remote_feedback(30, 0, t0 + Duration::from_secs(1));
    assert_eq!(fec.loss_rate_pct(), 33);
    // Fresh feedback suppresses stale ping loss updates.
    fec.set_ping_loss_rate_pct(80, t0 + Duration::from_secs(3));
    assert_eq!(fec.loss_rate_pct(), 33);
    // After 15s idle fallback window, ping loss resumes control.
    fec.set_ping_loss_rate_pct(12, t0 + Duration::from_secs(17));
    assert_eq!(fec.loss_rate_pct(), 12);
}

struct DropFilterSink {
    inner: Pin<Box<dyn Sink<ZCPacket, Error = TunnelError> + Send>>,
    drop_pred: Arc<dyn Fn(&ZCPacket) -> bool + Send + Sync>,
    saw_nack: Arc<AtomicBool>,
}

impl Sink<ZCPacket> for DropFilterSink {
    type Error = TunnelError;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.as_mut().poll_ready(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, item: ZCPacket) -> Result<(), Self::Error> {
        if wire::classify(&item) == wire::FrameKind::Nack {
            self.saw_nack.store(true, Ordering::Relaxed);
        }
        if (self.drop_pred)(&item) {
            return Ok(());
        }
        self.inner.as_mut().start_send(item)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.as_mut().poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.as_mut().poll_close(cx)
    }
}

struct DropFilterTunnel {
    pair: std::sync::Mutex<Option<SplitTunnel>>,
    info: Option<TunnelInfo>,
}

impl Tunnel for DropFilterTunnel {
    fn split(&self) -> SplitTunnel {
        self.pair.lock().unwrap().take().unwrap()
    }

    fn info(&self) -> Option<TunnelInfo> {
        self.info.clone()
    }
}

#[tokio::test(start_paused = true)]
async fn harq_nack_recovers_dropped_source_and_all_repairs_once() {
    use crate::tunnel::ring::create_ring_tunnel_pair;

    let (raw_tx, raw_rx) = create_ring_tunnel_pair();
    let (tx_stream, tx_sink) = raw_tx.split();
    let (rx_stream, rx_sink) = raw_rx.split();

    let dropped_once = Arc::new(AtomicBool::new(false));
    let dropped_once_clone = dropped_once.clone();
    let saw_nack_from_tx = Arc::new(AtomicBool::new(false));
    let saw_nack_from_rx = Arc::new(AtomicBool::new(false));

    let tx_tun = Box::new(DropFilterTunnel {
        pair: std::sync::Mutex::new(Some((
            tx_stream,
            Box::pin(DropFilterSink {
                inner: tx_sink,
                drop_pred: Arc::new(move |pkt| match wire::classify(pkt) {
                    wire::FrameKind::Repair => true,
                    wire::FrameKind::Source => {
                        wire::parse_source(pkt, MAX_SYMBOL_SIZE).is_some_and(|(id, _)| {
                            id == 1 && !dropped_once_clone.swap(true, Ordering::Relaxed)
                        })
                    }
                    _ => false,
                }),
                saw_nack: saw_nack_from_tx,
            }),
        ))),
        info: Some(TunnelInfo {
            tunnel_type: "udp".to_owned(),
            ..Default::default()
        }),
    });
    let rx_tun = Box::new(DropFilterTunnel {
        pair: std::sync::Mutex::new(Some((
            rx_stream,
            Box::pin(DropFilterSink {
                inner: rx_sink,
                drop_pred: Arc::new(|_| false),
                saw_nack: saw_nack_from_rx.clone(),
            }),
        ))),
        info: Some(TunnelInfo {
            tunnel_type: "udp".to_owned(),
            ..Default::default()
        }),
    });

    let make_harq = |tun| {
        let fec = Arc::new(PeerConnFec::new(
            &Flags {
                enable_udp_fec: true,
                ..Default::default()
            },
            None,
        ));
        fec.set_remote_features(&[
            FEATURE.to_owned(),
            super::FEEDBACK_FEATURE.to_owned(),
            super::HARQ_FEATURE.to_owned(),
        ]);
        (PeerConnFecIo::new(tun, EmptyFilter, fec.clone()), fec)
    };
    let (mut tx_io, tx_fec) = make_harq(tx_tun);
    let (mut rx_io, _rx_fec) = make_harq(rx_tun);
    let mut tx_in = tx_io.get_stream();
    let tx_drain = tokio::spawn(async move { while tx_in.next().await.is_some() {} });
    let mut rx_in = rx_io.get_stream();
    let tx_out = tx_io.get_sink();

    tx_out.send(source(0, 64)).await.unwrap();
    tx_out.send(source(1, 64)).await.unwrap();
    tx_out.send(source(2, 64)).await.unwrap();
    assert_eq!(next(&mut rx_in).await.payload()[0], 0);
    assert_eq!(next(&mut rx_in).await.payload()[0], 2);

    // Advance virtual time past NACK_INITIAL_DELAY so receiver NACKs missing id=1.
    tokio::time::advance(super::harq_timings(0, 0).initial_delay + Duration::from_millis(25)).await;
    let recovered = next(&mut rx_in).await;
    assert_eq!(recovered.payload()[0], 1);
    assert!(saw_nack_from_rx.load(Ordering::Relaxed));
    assert!(tx_fec.stats().tx_repairs >= 1);

    // Extra copies must be deduplicated cleanly.
    tokio::time::advance(Duration::from_millis(50)).await;
    assert!(timeout(Duration::from_millis(20), rx_in.next()).await.is_err());

    // Legacy peer without HARQ_FEATURE emits zero NACK frames.
    let (leg_a, leg_b) = create_ring_tunnel_pair();
    let (leg_a_s, leg_a_k) = leg_a.split();
    let (leg_b_s, leg_b_k) = leg_b.split();
    let leg_saw_nack = Arc::new(AtomicBool::new(false));
    let leg_rx_tun = Box::new(DropFilterTunnel {
        pair: std::sync::Mutex::new(Some((
            leg_b_s,
            Box::pin(DropFilterSink {
                inner: leg_b_k,
                drop_pred: Arc::new(|_| false),
                saw_nack: leg_saw_nack.clone(),
            }),
        ))),
        info: Some(TunnelInfo {
            tunnel_type: "udp".to_owned(),
            ..Default::default()
        }),
    });
    let leg_tx_tun = Box::new(DropFilterTunnel {
        pair: std::sync::Mutex::new(Some((
            leg_a_s,
            Box::pin(DropFilterSink {
                inner: leg_a_k,
                drop_pred: Arc::new(|pkt| {
                    wire::parse_source(pkt, MAX_SYMBOL_SIZE).is_some_and(|(id, _)| id == 1)
                        || wire::classify(pkt) == wire::FrameKind::Repair
                }),
                saw_nack: Arc::new(AtomicBool::new(false)),
            }),
        ))),
        info: Some(TunnelInfo {
            tunnel_type: "udp".to_owned(),
            ..Default::default()
        }),
    });
    let (leg_tx_io, _) = active_io(leg_tx_tun);
    let (mut leg_rx_io, _) = active_io(leg_rx_tun);
    let mut leg_in = leg_rx_io.get_stream();
    let leg_out = leg_tx_io.get_sink();
    leg_out.send(source(0, 64)).await.unwrap();
    leg_out.send(source(1, 64)).await.unwrap();
    leg_out.send(source(2, 64)).await.unwrap();
    assert_eq!(next(&mut leg_in).await.payload()[0], 0);
    assert_eq!(next(&mut leg_in).await.payload()[0], 2);
    tokio::time::advance(Duration::from_millis(300)).await;
    assert!(!leg_saw_nack.load(Ordering::Relaxed));
    tx_drain.abort();
}

#[test]
fn self_congestion_guard_distinguishes_bottleneck_bloat_from_exogenous_loss() {
    let fec = PeerConnFec::new(
        &Flags {
            enable_udp_fec: true,
            ..Default::default()
        },
        None,
    );
    fec.set_remote_features(&[
        FEATURE.to_owned(),
        super::FEEDBACK_FEATURE.to_owned(),
        super::HARQ_FEATURE.to_owned(),
    ]);
    let t0 = Instant::now();

    // 1. Exogenous backbone evening peak (baseline 115ms -> 220ms = 1.9x, residual drops to 0):
    // must NOT trip congestion guard.
    fec.set_tx_pps(500);
    fec.update_rtt_estimate(200_000, 30_000, 115_000, 220_000);
    fec.apply_remote_feedback(40, 0, t0);
    assert!(!fec.congestion_guarded());
    assert_eq!(fec.loss_rate_pct(), 40);

    // 2. Narrow-band access bottleneck (baseline 30ms -> 250ms = 8.3x, bulk TX):
    // must trip guard and suppress headroom amplification.
    fec.update_rtt_estimate(220_000, 40_000, 30_000, 250_000);
    fec.apply_remote_feedback(25, 8, t0 + Duration::from_secs(1));
    assert!(fec.congestion_guarded());
    assert_eq!(fec.loss_rate_pct(), 25);

    // 3. Drop to interactive rate (<100 pps): guard clears immediately so SSH/Ping keep protection.
    fec.set_tx_pps(30);
    fec.apply_remote_feedback(25, 5, t0 + Duration::from_secs(2));
    assert!(!fec.congestion_guarded());
    assert!(fec.loss_rate_pct() > 25);

    // 4. Bulk rate resumes and queue drains (30ms -> 45ms): guard stays clear.
    fec.set_tx_pps(400);
    fec.update_rtt_estimate(45_000, 5_000, 30_000, 45_000);
    fec.apply_remote_feedback(20, 0, t0 + Duration::from_secs(3));
    assert!(!fec.congestion_guarded());

    // 5. Shallow-buffer policer collapse (RTT rises only +25ms, no deep bloat,
    // but boosting FEC makes wire loss climb twice in a row with persistent residual):
    // must engage congestion guard on the 2nd consecutive backfire, then clear once loss settles.
    fec.update_rtt_estimate(135_000, 10_000, 110_000, 135_000);
    fec.apply_remote_feedback(10, 4, t0 + Duration::from_secs(4));
    assert!(!fec.congestion_guarded());
    fec.apply_remote_feedback(20, 6, t0 + Duration::from_secs(5));
    assert!(!fec.congestion_guarded());
    fec.apply_remote_feedback(32, 10, t0 + Duration::from_secs(6));
    assert!(fec.congestion_guarded());
    assert_eq!(fec.loss_rate_pct(), 32);
    fec.apply_remote_feedback(6, 0, t0 + Duration::from_secs(7));
    assert!(!fec.congestion_guarded());
}

#[test]
fn rx_loss_tracker_uses_fresh_bulk_bucket_without_stale_pre_probe_smearing() {
    use super::{DeliveryWindow, RxLossTracker};
    let t0 = Instant::now();
    let mut delivered = DeliveryWindow::new();
    let mut tracker = RxLossTracker::new(t0);

    // Pre-probe bucket (t0..t0+1s): 200 bulk packets with 40% loss.
    for id in 0..200u64 {
        if id % 5 >= 2 {
            delivered.insert(id);
            tracker.on_source_sized(id, 1300, t0 + Duration::from_millis(650), &delivered, codec::RECOVERY_LIFETIME, false);
        }
    }
    let pre = tracker
        .snapshot_v2(t0 + Duration::from_millis(900), &delivered, codec::RECOVERY_LIFETIME, 0)
        .unwrap();
    assert!((39..=40).contains(&pre.wire_loss_pct));

    // Post-probe fresh bucket (t0+1.0s..t0+1.6s): 100 bulk packets with 10% loss.
    for id in 200..300u64 {
        if id % 10 != 0 {
            delivered.insert(id);
            tracker.on_source_sized(id, 1300, t0 + Duration::from_millis(1500), &delivered, codec::RECOVERY_LIFETIME, false);
        }
    }
    let post = tracker
        .snapshot_v2(t0 + Duration::from_millis(1600), &delivered, codec::RECOVERY_LIFETIME, 0)
        .unwrap();
    assert!((9..=11).contains(&post.wire_loss_pct));
}

#[test]
fn v2_reordering_never_fabricates_wire_loss_and_widens_nack_cushion() {
    let fec = PeerConnFec::new(
        &Flags {
            enable_udp_fec: true,
            ..Default::default()
        },
        None,
    );
    fec.set_remote_features(&[
        FEATURE.to_owned(),
        super::FEEDBACK_FEATURE.to_owned(),
        super::HARQ_FEATURE.to_owned(),
        super::V2_FEATURE.to_owned(),
    ]);
    assert!(fec.v2_enabled());

    let t0 = Instant::now();
    // Arrive IDs 0..=15 with ID 5 delayed past initial NACK delay (pure reordering, 0% drop).
    for id in 0..=15u64 {
        if id == 5 {
            continue;
        }
        let pkt = wire::wrap_source(id, &source(id as u8, 64));
        assert!(fec.receive(pkt, t0).is_some());
    }
    // Receiver NACKs ID 5 after initial_delay.
    let nacks = fec.take_due_nacks(t0 + super::harq_timings(0, 0).initial_delay + Duration::from_millis(10));
    assert!(!nacks.is_empty());

    // Now the delayed ORIGINAL 0x40 ID 5 arrives: must still be counted on wire (0% loss!)
    // and trigger RACK-style reordering cushion widening.
    let delayed = wire::wrap_source(5, &source(5, 64));
    assert!(fec.receive(delayed, t0 + Duration::from_millis(180)).is_some());

    // A HARQ 0x41 retransmit for ID 5 must NOT double-count wire receipts.
    let retx = wire::wrap_retx_source_bytes(5, source(5, 64).tunnel_payload());
    assert!(fec.receive(retx, t0 + Duration::from_millis(200)).is_none());

    let fb = fec
        .rx_feedback_snapshot_v2(t0 + Duration::from_millis(650))
        .unwrap();
    assert_eq!(fb.wire_loss_pct, 0);
    assert_eq!(fb.residual_loss_pct, 0);
    assert_eq!(fb.max_burst_loss, 0);
    assert!(fec.state.lock().rx.as_ref().unwrap().nack_tracker.reord_cushion_ms >= 25);
}

#[test]
fn v2_owd_tracker_is_offset_free_and_tracks_forward_queue() {
    let mut owd = super::OwdTracker::new();
    let t0 = Instant::now();
    // Arbitrary huge clock skew between sender and receiver (~1000s offset)
    let base_rx = 900_000_000u32;
    let base_tx = 123_456u32;
    assert_eq!(owd.record(base_tx, base_rx, t0), 0);
    // 45ms forward standing queue develops
    assert_eq!(owd.record(base_tx + 1000, base_rx + 1045, t0 + Duration::from_secs(1)), 45);
    // Queue drains back to baseline
    assert_eq!(owd.record(base_tx + 2000, base_rx + 2000, t0 + Duration::from_secs(2)), 0);
}

#[test]
fn clean_link_drops_proactive_fec_to_zero_and_wakes_on_nack() {
    let fec = PeerConnFec::new(
        &Flags {
            enable_udp_fec: true,
            ..Default::default()
        },
        None,
    );
    fec.set_remote_features(&[
        FEATURE.to_owned(),
        super::FEEDBACK_FEATURE.to_owned(),
        super::HARQ_FEATURE.to_owned(),
        super::V2_FEATURE.to_owned(),
    ]);
    let t0 = Instant::now();
    assert!(!fec.confirmed_clean());
    fec.apply_remote_feedback_v2(
        super::RemoteFeedback {
            wire_loss_pct: 0,
            residual_loss_pct: 0,
            max_burst_loss: 0,
            owd_queue_ms: 0,
            rx_rate_8k: 100,
            has_v2: true,
        },
        t0,
    );
    assert!(fec.confirmed_clean());

    let mut tx = super::send::Tx::new(1400);
    tx.set_harq_enabled(true);
    tx.set_v2_enabled(true);
    tx.set_confirmed_clean(true);
    tx.set_loss_rate_pct(0);
    for i in 0..10u8 {
        let pkt = source(i, 128);
        let (id, _) = tx.prepare(&pkt).unwrap();
        tx.accepted(id, pkt.tunnel_payload(), t0);
    }
    assert!(!tx.repairs_due(t0 + Duration::from_millis(50)));
    assert!(tx.take_repairs(t0 + Duration::from_millis(50)).is_empty());

    // Incoming NACK wakes clean state immediately in 1 RTT.
    let nack = wire::wrap_nack(0, 1);
    let _ = fec.receive(nack, t0 + Duration::from_millis(100));
    assert!(!fec.confirmed_clean());
    assert!(fec.loss_rate_pct() >= 5);
}

#[test]
fn v2_active_policer_identification_separates_policer_mixed_and_exogenous() {
    let make_v2 = || {
        let fec = PeerConnFec::new(
            &Flags {
                enable_udp_fec: true,
                ..Default::default()
            },
            None,
        );
        fec.set_remote_features(&[
            FEATURE.to_owned(),
            super::FEEDBACK_FEATURE.to_owned(),
            super::HARQ_FEATURE.to_owned(),
            super::V2_FEATURE.to_owned(),
        ]);
        fec.set_tx_pps(400);
        fec.update_rtt_estimate(60_000, 5_000, 55_000, 60_000);
        fec
    };
    let t0 = Instant::now();

    // Case A: Clean drop policer (E9) -> 0% bulk FEC after 2-round probe collapses loss.
    let fec_policer = make_v2();
    fec_policer.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 5, residual_loss_pct: 2, max_burst_loss: 2, owd_queue_ms: 4, rx_rate_8k: 400, has_v2: true },
        t0,
    );
    // Rate collapses & loss spikes -> triggers ProbingPolicer (bulk cap = 0%)
    fec_policer.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 30, residual_loss_pct: 12, max_burst_loss: 4, owd_queue_ms: 6, rx_rate_8k: 180, has_v2: true },
        t0 + Duration::from_secs(1),
    );
    assert!(fec_policer.congestion_guarded());
    assert_eq!(fec_policer.bulk_fec_cap_pct(), 0);
    // Round 1 drain + Round 2 clean measurement -> wire loss collapses to 2% -> confirmed policer!
    fec_policer.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 8, residual_loss_pct: 2, max_burst_loss: 1, owd_queue_ms: 3, rx_rate_8k: 180, has_v2: true },
        t0 + Duration::from_secs(2),
    );
    fec_policer.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 2, residual_loss_pct: 0, max_burst_loss: 0, owd_queue_ms: 2, rx_rate_8k: 185, has_v2: true },
        t0 + Duration::from_secs(3),
    );
    assert!(fec_policer.congestion_guarded());
    assert_eq!(fec_policer.bulk_fec_cap_pct(), 0);

    // Case B: Mixed policer + 10% exogenous loss (E4) -> loss drops 42% -> 10% during probe
    // -> caps bulk FEC tightly to exogenous floor (<= 25%) instead of 100% or 0%.
    let fec_mixed = make_v2();
    fec_mixed.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 10, residual_loss_pct: 2, max_burst_loss: 2, owd_queue_ms: 5, rx_rate_8k: 350, has_v2: true },
        t0,
    );
    fec_mixed.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 42, residual_loss_pct: 14, max_burst_loss: 5, owd_queue_ms: 8, rx_rate_8k: 210, has_v2: true },
        t0 + Duration::from_secs(1),
    );
    assert_eq!(fec_mixed.bulk_fec_cap_pct(), 0);
    fec_mixed.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 15, residual_loss_pct: 3, max_burst_loss: 2, owd_queue_ms: 4, rx_rate_8k: 240, has_v2: true },
        t0 + Duration::from_secs(2),
    );
    fec_mixed.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 10, residual_loss_pct: 1, max_burst_loss: 1, owd_queue_ms: 4, rx_rate_8k: 245, has_v2: true },
        t0 + Duration::from_secs(3),
    );
    assert!(fec_mixed.congestion_guarded());
    assert!((10..=25).contains(&fec_mixed.bulk_fec_cap_pct()));

    // Case C: Pure exogenous backbone loss (E5) -> stays 28% at 0% bulk FEC -> ExogenousVerified
    // immediately restores unbounded RLNC!
    let fec_exog = make_v2();
    fec_exog.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 12, residual_loss_pct: 3, max_burst_loss: 3, owd_queue_ms: 5, rx_rate_8k: 400, has_v2: true },
        t0,
    );
    fec_exog.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 30, residual_loss_pct: 10, max_burst_loss: 6, owd_queue_ms: 6, rx_rate_8k: 250, has_v2: true },
        t0 + Duration::from_secs(1),
    );
    assert_eq!(fec_exog.bulk_fec_cap_pct(), 0);
    fec_exog.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 28, residual_loss_pct: 28, max_burst_loss: 6, owd_queue_ms: 5, rx_rate_8k: 240, has_v2: true },
        t0 + Duration::from_secs(2),
    );
    fec_exog.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 27, residual_loss_pct: 27, max_burst_loss: 6, owd_queue_ms: 5, rx_rate_8k: 240, has_v2: true },
        t0 + Duration::from_secs(3),
    );
    assert!(!fec_exog.congestion_guarded());
    assert_eq!(fec_exog.bulk_fec_cap_pct(), super::UNBOUNDED_BULK_FEC_CAP_PCT);
}

#[test]
fn policer_probe_handles_plateau_tail_drop_and_mid_probe_rate_dip() {
    let make_v2 = || {
        let fec = PeerConnFec::new(
            &Flags {
                enable_udp_fec: true,
                ..Default::default()
            },
            None,
        );
        fec.set_remote_features(&[
            FEATURE.to_owned(),
            super::FEEDBACK_FEATURE.to_owned(),
            super::HARQ_FEATURE.to_owned(),
            super::V2_FEATURE.to_owned(),
        ]);
        fec.set_tx_pps(400);
        fec.update_rtt_estimate(80_000, 5_000, 80_000, 80_000);
        fec
    };
    let t0 = Instant::now();

    // 1. Single cliff (10% -> 28%) followed by a 28% plateau must trigger ProbingPolicer
    // on the plateau round rather than getting stuck at backfire_streak == 1.
    let fec_plateau = make_v2();
    fec_plateau.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 10, residual_loss_pct: 2, max_burst_loss: 1, owd_queue_ms: 4, rx_rate_8k: 300, has_v2: true },
        t0,
    );
    fec_plateau.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 28, residual_loss_pct: 5, max_burst_loss: 2, owd_queue_ms: 5, rx_rate_8k: 300, has_v2: true },
        t0 + Duration::from_secs(1),
    );
    fec_plateau.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 28, residual_loss_pct: 4, max_burst_loss: 2, owd_queue_ms: 5, rx_rate_8k: 300, has_v2: true },
        t0 + Duration::from_secs(2),
    );
    assert!(fec_plateau.congestion_guarded());
    assert_eq!(fec_plateau.bulk_fec_cap_pct(), 0);

    // 2. If tx_pps dips below 80 mid-probe on a 25% exogenous link, the probe must still
    // finish and unlock ExogenousVerified instead of resetting to Normal in a loop.
    let fec_dip = make_v2();
    fec_dip.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 10, residual_loss_pct: 2, max_burst_loss: 2, owd_queue_ms: 4, rx_rate_8k: 300, has_v2: true },
        t0,
    );
    fec_dip.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 35, residual_loss_pct: 12, max_burst_loss: 5, owd_queue_ms: 5, rx_rate_8k: 180, has_v2: true },
        t0 + Duration::from_secs(1),
    );
    assert_eq!(fec_dip.bulk_fec_cap_pct(), 0);
    // TCP RTO dips tx_pps below 80 during probe rounds 1 and 2 while 25% exogenous loss persists.
    fec_dip.set_tx_pps(30);
    fec_dip.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 26, residual_loss_pct: 24, max_burst_loss: 5, owd_queue_ms: 4, rx_rate_8k: 40, has_v2: true },
        t0 + Duration::from_secs(2),
    );
    fec_dip.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 25, residual_loss_pct: 24, max_burst_loss: 5, owd_queue_ms: 4, rx_rate_8k: 40, has_v2: true },
        t0 + Duration::from_secs(3),
    );
    assert!(!fec_dip.congestion_guarded());
    assert_eq!(fec_dip.bulk_fec_cap_pct(), super::UNBOUNDED_BULK_FEC_CAP_PCT);

    // 3. Simultaneous standing forward queue + wire drops (tail-drop bottleneck) probes to 0%
    // and locks bulk_cap_pct == 0 once tail-drop loss collapses.
    let fec_td = make_v2();
    fec_td.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 0, residual_loss_pct: 0, max_burst_loss: 0, owd_queue_ms: 95, rx_rate_8k: 500, has_v2: true },
        t0,
    );
    fec_td.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 18, residual_loss_pct: 4, max_burst_loss: 3, owd_queue_ms: 105, rx_rate_8k: 480, has_v2: true },
        t0 + Duration::from_secs(1),
    );
    assert_eq!(fec_td.bulk_fec_cap_pct(), 0);
    fec_td.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 4, residual_loss_pct: 0, max_burst_loss: 1, owd_queue_ms: 40, rx_rate_8k: 480, has_v2: true },
        t0 + Duration::from_secs(2),
    );
    fec_td.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 0, residual_loss_pct: 0, max_burst_loss: 0, owd_queue_ms: 10, rx_rate_8k: 490, has_v2: true },
        t0 + Duration::from_secs(3),
    );
    assert!(fec_td.congestion_guarded());
    assert_eq!(fec_td.bulk_fec_cap_pct(), 0);
}

#[test]
fn three_sigma_queue_ignores_physical_jitter_and_geometric_spacing_stretches_on_bursts() {
    let fec = PeerConnFec::new(
        &Flags {
            enable_udp_fec: true,
            ..Default::default()
        },
        None,
    );
    fec.set_remote_features(&[
        FEATURE.to_owned(),
        super::FEEDBACK_FEATURE.to_owned(),
        super::HARQ_FEATURE.to_owned(),
        super::V2_FEATURE.to_owned(),
    ]);
    fec.set_tx_pps(400);
    // High physical jitter (min=30ms, srtt=110ms, rttvar=50ms -> 3*var=150ms > 80ms excess):
    // must NOT falsely trip standing-queue congestion guard!
    fec.update_rtt_estimate(110_000, 50_000, 30_000, 140_000);
    let t0 = Instant::now();
    for i in 0..4u64 {
        let q = if i % 2 == 0 { 10 } else { 110 };
        fec.apply_remote_feedback_v2(
            super::RemoteFeedback { wire_loss_pct: 0, residual_loss_pct: 0, max_burst_loss: 0, owd_queue_ms: q, rx_rate_8k: 300, has_v2: true },
            t0 + Duration::from_secs(i),
        );
    }
    assert!(!fec.congestion_guarded());

    // Geometric spacing: compact on LAN/normal, stretches >= 50ms under burst blackout.
    let lan_1 = super::send::geometric_copy_offset(1, 2, 1, 0);
    assert!(lan_1 <= Duration::from_millis(2));
    let wan_norm_2 = super::send::geometric_copy_offset(2, 60, 5, 1);
    let wan_burst_2 = super::send::geometric_copy_offset(2, 60, 5, 8);
    assert!(wan_norm_2 <= Duration::from_millis(20));
    assert!(wan_burst_2 >= Duration::from_millis(50), "wan_burst_2={wan_burst_2:?}");
}

#[test]
fn coded_harq_recovers_multi_packet_nack_burst_with_fewer_frames() {
    let mut tx = super::send::Tx::new(1400);
    let mut rx = codec::Decoder::new(1400);
    tx.set_harq_enabled(true);
    tx.set_v2_enabled(true);
    tx.set_loss_rate_pct(35);
    tx.set_rtt_ms(100, 10);

    let t0 = Instant::now();
    let mut originals = Vec::new();
    for id in 0..8u8 {
        let pkt = source(id + 10, 400);
        let (sid, _) = tx.prepare(&pkt).unwrap();
        tx.accepted(sid, pkt.tunnel_payload(), t0);
        originals.push(pkt.clone());
        // Deliver ids 0,1,6,7 to receiver; drop 2,3,4,5 (4-packet burst!)
        if !(2..=5).contains(&id) {
            rx.source(sid, pkt.tunnel_payload(), t0);
        }
    }
    // Receiver NACKs ids 2,3,4,5 (bitmap 0b1111 at base_id=2)
    tx.on_nack(2, 0b1111, t0 + Duration::from_millis(60));
    let mut coded_frames = Vec::new();
    for step in 0..10u64 {
        let at = t0 + Duration::from_millis(60 + step * 15);
        coded_frames.extend(tx.take_retransmits(at));
    }
    // Uncoded 35% HARQ would have sent 4 * 3 = 12 frames; coded HARQ sends 7-8.
    assert!(
        (6..=9).contains(&coded_frames.len()),
        "coded_frames={}",
        coded_frames.len()
    );
    assert!(coded_frames
        .iter()
        .all(|f| wire::classify(f) == wire::FrameKind::CodedHarq));

    // Drop 2 of the coded frames arbitrarily: any 4 surviving coded frames must recover ALL 4!
    for f in coded_frames.iter().skip(2).take(4) {
        let (base_id, bitmap, repair_id, sym) = wire::parse_coded_harq(f, 1400).unwrap();
        rx.repair_bitmap(base_id, bitmap, repair_id, sym, t0 + Duration::from_millis(120));
    }
    let mut recovered = BTreeMap::new();
    while let Some((id, peer, _)) = rx.take_recovered() {
        recovered.insert(id, peer.to_vec());
    }
    assert_eq!(recovered.len(), 4);
    for id in 2..=5usize {
        assert_eq!(recovered[&(id as u64)], originals[id].tunnel_payload());
    }
}

#[test]
fn critical_interactive_isolation_avoids_bulk_bloat_and_policer_starvation() {
    let mut tx = super::send::Tx::new(1400);
    tx.set_harq_enabled(true);
    tx.set_v2_enabled(true);
    tx.set_loss_rate_pct(20);
    tx.set_rtt_ms(100, 10);
    // Bulk traffic is under 0% policer guard!
    tx.set_bulk_fec_cap_pct(0);
    let t0 = Instant::now();
    // Simulate concurrent bulk rate (>= 30 pps)
    for i in 0..40u8 {
        let bulk = source(i, 1200);
        let (id, _) = tx.prepare(&bulk).unwrap();
        tx.accepted_classified(id, bulk.tunnel_payload(), false, t0);
        let _ = tx.take_repairs(t0);
    }
    // Now a 64B critical interactive packet (e.g. TCP SYN / SSH keystroke) arrives:
    let small = source(99, 64);
    let (sid, _) = tx.prepare(&small).unwrap();
    tx.accepted_classified(sid, small.tunnel_payload(), true, t0);
    // Must produce compact (~90B, NOT 1200B!) repairs despite bulk_fec_cap_pct == 0!
    let mut crit_repairs = Vec::new();
    for step in 1..=10u64 {
        crit_repairs.extend(tx.take_retransmits(t0 + Duration::from_millis(step * 10)));
    }
    assert!(crit_repairs.len() >= 2, "got {}", crit_repairs.len());
    for r in &crit_repairs {
        assert!(
            r.tunnel_payload().len() < 160,
            "repair bloated to {} bytes!",
            r.tunnel_payload().len()
        );
    }
}

#[test]
fn peer_link_prior_seeds_cold_connection_and_decays_with_ttl() {
    let fec = PeerConnFec::new(
        &Flags {
            enable_udp_fec: true,
            ..Default::default()
        },
        None,
    );
    let t0 = Instant::now();
    let prior = super::PeerLinkPrior {
        wire_loss_pct: 40,
        max_burst_loss: 6,
        min_rtt_ms: 110,
        updated_at: t0,
    };
    // At half TTL (60s), loss prior decays linearly to ~20%.
    fec.apply_link_prior(prior, t0 + Duration::from_secs(60));
    assert!((19..=21).contains(&fec.loss_rate_pct()));
    assert!(fec.max_burst_loss() >= 2);
    // Expired prior (>= 120s) is ignored on a fresh connection.
    let fresh = PeerConnFec::new(&Flags { enable_udp_fec: true, ..Default::default() }, None);
    fresh.apply_link_prior(prior, t0 + Duration::from_secs(125));
    assert_eq!(fresh.loss_rate_pct(), 0);
}

#[test]
fn receiver_ecn_marking_updates_ect_ipv4_checksum_and_ipv6_and_skips_not_ect() {
    // Build a valid 20B IPv4 header with ECT(0) = 0x02
    let mut ipv4 = vec![0u8; 40];
    ipv4[0] = 0x45;
    ipv4[1] = 0x02; // ECT(0)
    ipv4[2..4].copy_from_slice(&40u16.to_be_bytes());
    ipv4[8] = 64;
    ipv4[9] = 6;
    ipv4[12..16].copy_from_slice(&[10, 0, 0, 1]);
    ipv4[16..20].copy_from_slice(&[10, 0, 0, 2]);
    let checksum = |hdr: &[u8]| -> u16 {
        let mut s = 0u32;
        for chunk in hdr.chunks_exact(2) {
            s += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        while (s >> 16) != 0 {
            s = (s & 0xffff) + (s >> 16);
        }
        !(s as u16)
    };
    let csum = checksum(&ipv4[..20]);
    ipv4[10..12].copy_from_slice(&csum.to_be_bytes());
    assert_eq!(checksum(&ipv4[..20]), 0);

    let mut pkt = ZCPacket::new_with_payload(&ipv4);
    pkt.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
    assert!(super::io::try_mark_ip_ecn_ce(&mut pkt));
    assert_eq!(pkt.payload()[1] & 0x03, 0x03);
    assert_eq!(checksum(&pkt.payload()[..20]), 0);

    // Not-ECT IPv4 must never be modified.
    let mut not_ect = ipv4.clone();
    not_ect[1] = 0x00;
    let mut pkt_ne = ZCPacket::new_with_payload(&not_ect);
    pkt_ne.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
    assert!(!super::io::try_mark_ip_ecn_ce(&mut pkt_ne));
    assert_eq!(pkt_ne.payload()[1], 0x00);

    // IPv6 ECT(1) -> CE
    let mut ipv6 = vec![0u8; 40];
    ipv6[0] = 0x60;
    ipv6[1] = 0x10; // ECN = 0b01 (ECT(1))
    let mut pkt6 = ZCPacket::new_with_payload(&ipv6);
    pkt6.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
    assert!(super::io::try_mark_ip_ecn_ce(&mut pkt6));
    assert_eq!((pkt6.payload()[1] >> 4) & 0x03, 0x03);
}

#[test]
fn coded_harq_chunks_large_24_packet_nack_burst_without_panicking() {
    let mut tx = super::send::Tx::new(1400);
    let mut rx = codec::Decoder::new(1400);
    tx.set_harq_enabled(true);
    tx.set_v2_enabled(true);
    tx.set_loss_rate_pct(35);
    tx.set_rtt_ms(100, 10);

    let t0 = Instant::now();
    let mut originals = Vec::new();
    for id in 0..28u8 {
        let pkt = source(id, 400);
        let (sid, _) = tx.prepare(&pkt).unwrap();
        tx.accepted(sid, pkt.tunnel_payload(), t0);
        let _ = tx.take_repairs(t0);
        originals.push(pkt.clone());
        if id >= 24 {
            rx.source(sid, pkt.tunnel_payload(), t0);
        }
    }
    // 24 consecutive dropped packets in one NACK bitmap (previously panicked clamp(24, 16)!)
    tx.on_nack(0, (1u64 << 24) - 1, t0 + Duration::from_millis(60));
    let mut frames = Vec::new();
    for step in 0..10u64 {
        frames.extend(tx.take_retransmits(t0 + Duration::from_millis(60 + step * 15)));
    }
    assert!(frames.len() >= 24);
    for f in &frames {
        if let Some((base_id, bitmap, repair_id, sym)) = wire::parse_coded_harq(f, 1400) {
            rx.repair_bitmap(base_id, bitmap, repair_id, sym, t0 + Duration::from_millis(120));
        }
    }
    let mut recovered = BTreeMap::new();
    while let Some((id, peer, _)) = rx.take_recovered() {
        recovered.insert(id, peer.to_vec());
    }
    assert_eq!(recovered.len(), 24);
}

#[test]
fn fast_probe_bucket_soft_qos_route_shift_and_timeout_fail_open() {
    use super::{DeliveryWindow, RxLossTracker};
    let t0 = Instant::now();

    // 1. Fast-probe delta bucket isolates [250ms, 500ms] post-probe traffic cleanly.
    let mut delivered = DeliveryWindow::new();
    let mut tracker = RxLossTracker::new(t0);
    for id in 0..80u64 {
        if id % 2 == 0 {
            delivered.insert(id);
            tracker.on_source_sized(id, 1300, t0 + Duration::from_millis(200), &delivered, codec::RECOVERY_LIFETIME, false);
        }
    }
    // Round 1 drain snap resets since_last_snap at +250ms.
    let r1 = tracker
        .snapshot_v2(t0 + Duration::from_millis(250), &delivered, codec::RECOVERY_LIFETIME, 0)
        .unwrap();
    assert!((48..=52).contains(&r1.wire_loss_pct));
    // Post-probe packets between +250ms and +500ms have only 10% loss.
    for id in 80..140u64 {
        if id % 10 != 0 {
            delivered.insert(id);
            tracker.on_source_sized(id, 1300, t0 + Duration::from_millis(600), &delivered, codec::RECOVERY_LIFETIME, false);
        }
    }
    let r2 = tracker
        .snapshot_v2(t0 + Duration::from_millis(650), &delivered, codec::RECOVERY_LIFETIME, 0)
        .unwrap();
    assert!((8..=12).contains(&r2.wire_loss_pct));

    let make_v2 = || {
        let fec = PeerConnFec::new(
            &Flags {
                enable_udp_fec: true,
                ..Default::default()
            },
            None,
        );
        fec.set_remote_features(&[
            FEATURE.to_owned(),
            super::FEEDBACK_FEATURE.to_owned(),
            super::HARQ_FEATURE.to_owned(),
            super::V2_FEATURE.to_owned(),
        ]);
        fec.set_tx_pps(220);
        fec.update_rtt_estimate(125_000, 10_000, 120_000, 125_000);
        fec
    };

    // 2. Soft-QoS (55% pre-probe -> 35% post-probe, -20pp / -36% rel) must enter
    // PolicerGuarded with Shannon-aware cap (~70%, strictly above 54% capacity) and
    // escape immediately if an exogenous wave jumps to 55%+.
    let fec_soft = make_v2();
    fec_soft.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 35, residual_loss_pct: 4, max_burst_loss: 3, owd_queue_ms: 8, rx_rate_8k: 120, has_v2: true },
        t0,
    );
    fec_soft.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 55, residual_loss_pct: 12, max_burst_loss: 4, owd_queue_ms: 10, rx_rate_8k: 110, has_v2: true },
        t0 + Duration::from_secs(1),
    );
    assert!(fec_soft.policer_probe_delay().is_some());
    fec_soft.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 40, residual_loss_pct: 10, max_burst_loss: 3, owd_queue_ms: 6, rx_rate_8k: 95, has_v2: true },
        t0 + Duration::from_millis(1260),
    );
    fec_soft.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 35, residual_loss_pct: 8, max_burst_loss: 2, owd_queue_ms: 5, rx_rate_8k: 95, has_v2: true },
        t0 + Duration::from_millis(1520),
    );
    assert!(fec_soft.congestion_guarded());
    assert!((65..=75).contains(&fec_soft.bulk_fec_cap_pct()));
    // Mild policer-cliff bump (+15pp) while rx_rate stays high must NOT break PolicerGuarded.
    fec_soft.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 50, residual_loss_pct: 16, max_burst_loss: 4, owd_queue_ms: 6, rx_rate_8k: 105, has_v2: true },
        t0 + Duration::from_millis(2520),
    );
    assert!(fec_soft.congestion_guarded());
    assert!(fec_soft.policer_probe_delay().is_none());
    // Genuine extreme wave surge (+25pp to 60%) with falling rx_rate triggers re-probe.
    fec_soft.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 60, residual_loss_pct: 24, max_burst_loss: 5, owd_queue_ms: 6, rx_rate_8k: 55, has_v2: true },
        t0 + Duration::from_millis(3520),
    );
    assert!(fec_soft.policer_probe_delay().is_some());

    // 3. Route-shift (+115ms OWD + 45% exogenous loss): ExogenousVerified must NOT
    // re-enter ProbingPolicer on the already-verified shifted OWD baseline.
    let fec_shift = make_v2();
    fec_shift.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 15, residual_loss_pct: 1, max_burst_loss: 1, owd_queue_ms: 5, rx_rate_8k: 300, has_v2: true },
        t0,
    );
    fec_shift.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 45, residual_loss_pct: 12, max_burst_loss: 4, owd_queue_ms: 115, rx_rate_8k: 180, has_v2: true },
        t0 + Duration::from_secs(1),
    );
    assert!(fec_shift.policer_probe_delay().is_some());
    fec_shift.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 45, residual_loss_pct: 20, max_burst_loss: 4, owd_queue_ms: 115, rx_rate_8k: 140, has_v2: true },
        t0 + Duration::from_millis(1260),
    );
    fec_shift.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 44, residual_loss_pct: 22, max_burst_loss: 4, owd_queue_ms: 115, rx_rate_8k: 130, has_v2: true },
        t0 + Duration::from_millis(1520),
    );
    assert!(!fec_shift.congestion_guarded());
    // Subsequent ticks on the SAME shifted +115ms OWD baseline must stay ExogenousVerified!
    for sec in 2..=5u64 {
        fec_shift.apply_remote_feedback_v2(
            super::RemoteFeedback { wire_loss_pct: 45, residual_loss_pct: 3, max_burst_loss: 4, owd_queue_ms: 115, rx_rate_8k: 260, has_v2: true },
            t0 + Duration::from_secs(sec),
        );
        assert!(!fec_shift.congestion_guarded(), "looped back at sec {sec}");
    }

    // 4. Probe ping timeout fail-open: if pings time out past max probe residence,
    // immediately exit 0% bulk FEC into ExogenousVerified.
    let fec_to = make_v2();
    fec_to.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 20, residual_loss_pct: 2, max_burst_loss: 2, owd_queue_ms: 5, rx_rate_8k: 300, has_v2: true },
        t0,
    );
    fec_to.apply_remote_feedback_v2(
        super::RemoteFeedback { wire_loss_pct: 58, residual_loss_pct: 18, max_burst_loss: 5, owd_queue_ms: 6, rx_rate_8k: 120, has_v2: true },
        t0 + Duration::from_secs(1),
    );
    assert!(fec_to.policer_probe_delay().is_some());
    assert!(!fec_to.on_probe_ping_timeout(t0 + Duration::from_millis(1400)));
    assert!(fec_to.on_probe_ping_timeout(t0 + Duration::from_millis(2100)));
    assert!(!fec_to.congestion_guarded());
    assert_eq!(fec_to.bulk_fec_cap_pct(), super::UNBOUNDED_BULK_FEC_CAP_PCT);
}

#[test]
fn small_block_binomial_escapes_extreme_loss_cwnd_trap() {
    let mut tx = super::send::Tx::new(1400);
    tx.set_harq_enabled(true);
    tx.set_v2_enabled(true);
    tx.set_loss_rate_pct(55);
    let now = Instant::now();
    // 3 source packets (small cwnd=3 post-RTO burst) at 55% loss must emit >= 8 repairs
    // via the 2-sigma finite-block binomial upper bound rather than stopping at 6.
    for id in 0..3u64 {
        let pkt = source(id as u8, 1200);
        tx.accepted(id, pkt.tunnel_payload(), now);
    }
    let mut repairs = tx.take_repairs(now).len();
    for step in 1..=12 {
        repairs += tx.take_repairs(now + Duration::from_millis(step * 15)).len();
    }
    assert!(repairs >= 8, "expected >= 8 binomial repairs for n=3 at 55% loss, got {repairs}");
}

#[test]
fn isolated_critical_packet_mid_bulk_never_corrupts_sliding_window_repairs() {
    let mut tx = super::send::Tx::new(1400);
    tx.set_harq_enabled(true);
    tx.set_v2_enabled(true);
    tx.set_loss_rate_pct(35);
    let mut rx = codec::Decoder::new(1400);
    let now = Instant::now();

    // Prime tx_pps >= 30 so critical_interactive isolation actually activates.
    let mut originals = Vec::new();
    for id in 0..40u64 {
        let is_crit = id == 35;
        let pkt = source(id as u8, if is_crit { 64 } else { 1200 });
        tx.accepted_classified(id, pkt.tunnel_payload(), is_crit, now);
        originals.push((id, pkt));
        if id < 30 {
            let _ = tx.take_repairs(now);
            let _ = tx.take_retransmits(now);
            rx.source(id, originals[id as usize].1.tunnel_payload(), now);
        }
    }

    // Collect all bulk sliding-window repairs + isolated critical repairs for ids 30..40.
    let mut bulk_repairs = tx.take_repairs(now);
    let mut crit_repairs = tx.take_retransmits(now);
    for step in 1..=8 {
        let t = now + Duration::from_millis(step * 15);
        bulk_repairs.extend(tx.take_repairs(t));
        crit_repairs.extend(tx.take_retransmits(t));
    }
    assert!(!bulk_repairs.is_empty());
    assert!(!crit_repairs.is_empty());

    // Drop bulk ids 33, 36, 37 AND critical id 35; deliver the rest of 30..40.
    for id in 30..40u64 {
        if matches!(id, 33 | 35 | 36 | 37) {
            continue;
        }
        rx.source(id, originals[id as usize].1.tunnel_payload(), now);
    }
    // Feed both critical single-symbol repairs and bulk sliding-window repairs.
    for frame in crit_repairs.into_iter().chain(bulk_repairs.into_iter()) {
        if let Some((first, count, repair_id, symbol)) = wire::parse_repair(&frame, 1400) {
            rx.repair(first, count, repair_id, symbol, now);
        }
    }
    let mut recovered = std::collections::BTreeMap::new();
    while let Some((rid, data, _)) = rx.take_recovered() {
        recovered.insert(rid, data.to_vec());
    }
    for dropped in [33u64, 35, 36, 37] {
        let got = recovered.get(&dropped).unwrap_or_else(|| panic!("failed to recover id {dropped}"));
        let expected = originals[dropped as usize].1.tunnel_payload();
        assert_eq!(got.as_slice(), expected, "corrupted recovery for id {dropped}");
    }
}

#[test]
fn paced_low_cwnd_keeps_full_repairs_and_policer_cap_applies_to_small_batches() {
    let mut tx = super::send::Tx::new(1400);
    tx.set_harq_enabled(true);
    tx.set_v2_enabled(true);
    tx.set_loss_rate_pct(55);
    let t0 = Instant::now();
    // Warm tx_pps >= 40 so flow is classified as active paced TCP (not lone sparse Ping).
    for i in 0..45u64 {
        let at = t0 + Duration::from_millis(i * 10);
        let pkt = source(i as u8, 1000);
        let (id, _) = tx.prepare(&pkt).unwrap();
        tx.accepted(id, pkt.tunnel_payload(), at);
        let _ = tx.take_repairs(at);
        let _ = tx.take_repairs(at + Duration::from_millis(20));
    }
    // Now simulate cwnd=4 paced at 1 packet every 25ms at 55% loss:
    // each single-packet batch must emit full 5 repairs within 8ms BATCH_DELAY
    // instead of being truncated to 1-2 repairs by sparse reset_batch().
    let mut emitted_total = 0usize;
    let base = t0 + Duration::from_millis(650);
    for j in 0..4u64 {
        let at = base + Duration::from_millis(j * 25);
        let pkt = source((100 + j) as u8, 1000);
        let (id, _) = tx.prepare(&pkt).unwrap();
        tx.accepted(id, pkt.tunnel_payload(), at);
        emitted_total += tx.take_repairs(at).len();
        emitted_total += tx.take_repairs(at + Duration::from_millis(20)).len();
    }
    assert!(
        emitted_total >= 16,
        "paced cwnd=4 at 55% loss must emit >=4 repairs/pkt, got {emitted_total}"
    );

    // When ProbingPolicer drops bulk_fec_cap_pct to 0 on an active stream (>=40 pps),
    // even n=1..4 batches must drop bulk repairs to 0 (no sparse-floor bypass).
    tx.set_bulk_fec_cap_pct(0);
    let p_at = base + Duration::from_millis(120);
    let pkt = source(201u8, 1000);
    let (id, _) = tx.prepare(&pkt).unwrap();
    tx.accepted(id, pkt.tunnel_payload(), p_at);
    assert_eq!(tx.take_repairs(p_at).len(), 0);
    assert_eq!(tx.take_repairs(p_at + Duration::from_millis(25)).len(), 0);
}
