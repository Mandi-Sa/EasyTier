//! A minimum, userspace TCP based datagram stack
//!
//! # Overview
//!
//! `fake-tcp` is a reusable library that implements a minimum TCP stack in
//! user space using the Tun interface. It allows programs to send datagrams
//! as if they are part of a TCP connection. `fake-tcp` has been tested to
//! be able to pass through a variety of NAT and stateful firewalls while
//! fully preserves certain desirable behavior such as out of order delivery
//! and no congestion/flow controls.
//!
//! # Core Concepts
//!
//! The core of the `fake-tcp` crate compose of two structures. [`Stack`] and
//! [`Socket`].
//!
//! ## [`Stack`]
//!
//! [`Stack`] represents a virtual TCP stack that operates at
//! Layer 3. It is responsible for:
//!
//! * TCP active and passive open and handshake
//! * `RST` handling
//! * Interact with the Tun interface at Layer 3
//! * Distribute incoming datagrams to corresponding [`Socket`]
//!
//! ## [`Socket`]
//!
//! [`Socket`] represents a TCP connection. It registers the identifying
//! tuple `(src_ip, src_port, dest_ip, dest_port)` inside the [`Stack`] so
//! so that incoming packets can be distributed to the right [`Socket`] with
//! using a channel. It is also what the client should use for
//! sending/receiving datagrams.
//!
//! # Examples
//!
//! Please see [`client.rs`](https://github.com/dndx/phantun/blob/main/phantun/src/bin/client.rs)
//! and [`server.rs`](https://github.com/dndx/phantun/blob/main/phantun/src/bin/server.rs) files
//! from the `phantun` crate for how to use this library in client/server mode, respectively.

use super::packet::*;
use bytes::{Bytes, BytesMut};
use crossbeam::atomic::AtomicCell;
use std::collections::HashMap;
use std::fmt;
#[cfg(test)]
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicBool, AtomicU32, Ordering},
};
use tokio::sync::broadcast;
use tokio::time;
use tokio_util::task::AbortOnDropHandle;
use tracing::{error, info, trace, warn};

const TIMEOUT: time::Duration = time::Duration::from_secs(1);
const MPMC_BUFFER_LEN: usize = 512;
const TCP_OPTION_END: u8 = 0;
const TCP_OPTION_NOP: u8 = 1;
const TCP_OPTION_SACK: u8 = 5;
const SACK_FILL_MAX_LEN: u32 = 1360;
const SACK_FILL_COOLDOWN: std::time::Duration = std::time::Duration::from_millis(50);

fn advance_seq_monotonic(counter: &AtomicU32, initialized: &AtomicBool, candidate: u32) {
    if !initialized.swap(true, Ordering::AcqRel) {
        counter.store(candidate, Ordering::Relaxed);
        return;
    }
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        if (candidate.wrapping_sub(current) as i32) <= 0 {
            return;
        }
        match counter.compare_exchange_weak(
            current,
            candidate,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

struct TcpOptionIter<'a> {
    remaining: &'a [u8],
}

impl<'a> TcpOptionIter<'a> {
    fn new(options: &'a [u8]) -> Self {
        Self { remaining: options }
    }
}

impl<'a> Iterator for TcpOptionIter<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let kind = *self.remaining.first()?;
        if kind == TCP_OPTION_END {
            self.remaining = &[];
            return None;
        }
        if kind == TCP_OPTION_NOP {
            self.remaining = &self.remaining[1..];
            return Some((kind, &[]));
        }
        let Some(&length) = self.remaining.get(1) else {
            self.remaining = &[];
            return None;
        };
        let length = usize::from(length);
        if length < 2 || length > self.remaining.len() {
            self.remaining = &[];
            return None;
        }
        let payload = &self.remaining[2..length];
        self.remaining = &self.remaining[length..];
        Some((kind, payload))
    }
}

#[async_trait::async_trait]
pub trait Tun: Send + Sync + 'static {
    async fn recv(&self, packet: &mut BytesMut) -> Result<usize, std::io::Error>;
    fn try_send(&self, packet: &Bytes) -> Result<(), std::io::Error>;
    fn driver_type(&self) -> &'static str;
}

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
struct AddrTuple {
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
}

impl AddrTuple {
    fn new(local_addr: SocketAddr, remote_addr: SocketAddr) -> AddrTuple {
        AddrTuple {
            local_addr,
            remote_addr,
        }
    }
}

#[derive(Default)]
struct StackState {
    tuples: HashMap<AddrTuple, flume::Sender<Bytes>>,
    closed: bool,
}

struct Shared {
    state: RwLock<StackState>,
    tun: Arc<dyn Tun>,
    tuples_purge: broadcast::Sender<AddrTuple>,
}

impl Shared {
    fn is_closed(&self) -> bool {
        self.state.read().unwrap().closed
    }

    fn mark_closed_and_clear_tuples(&self) -> usize {
        let mut state = self.state.write().unwrap();
        state.closed = true;
        let len = state.tuples.len();
        state.tuples.clear();
        len
    }
}

pub struct Stack {
    shared: Arc<Shared>,
    local_mac: MacAddr,
    reader_task: AbortOnDropHandle<()>,
}

#[derive(Hash, Eq, PartialEq, Clone, Copy, Debug)]
pub enum State {
    Idle,
    SynSent,
    Established,
}

pub struct Socket {
    shared: Arc<Shared>,
    tun: Arc<dyn Tun>,
    incoming: flume::Receiver<Bytes>,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    local_mac: MacAddr,
    remote_mac: AtomicCell<Option<MacAddr>>,
    seq: AtomicU32,
    seq_initialized: AtomicBool,
    ack: AtomicU32,
    ack_initialized: AtomicBool,
    last_ack: AtomicU32,
    last_sack_fill: Mutex<Option<(u32, usize, std::time::Instant)>>,
    state: AtomicCell<State>,
}

/// A socket that represents a unique TCP connection between a server and client.
///
/// The `Socket` object itself satisfies `Sync` and `Send`, which means it can
/// be safely called within an async future.
///
/// To close a TCP connection that is no longer needed, simply drop this object
/// out of scope.
impl Socket {
    #[allow(clippy::too_many_arguments)]
    fn new(
        shared: Arc<Shared>,
        tun: Arc<dyn Tun>,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        local_mac: MacAddr,
        remote_mac: Option<MacAddr>,
        ack: Option<u32>,
        state: State,
    ) -> (Socket, flume::Sender<Bytes>) {
        let (incoming_tx, incoming_rx) = flume::bounded(MPMC_BUFFER_LEN);

        (
            Socket {
                shared,
                tun,
                incoming: incoming_rx,
                local_addr,
                remote_addr,
                local_mac,
                remote_mac: AtomicCell::new(remote_mac),
                seq: AtomicU32::new(0),
                seq_initialized: AtomicBool::new(false),
                ack: AtomicU32::new(ack.unwrap_or(0)),
                ack_initialized: AtomicBool::new(false),
                last_ack: AtomicU32::new(ack.unwrap_or(0)),
                last_sack_fill: Mutex::new(None),
                state: AtomicCell::new(state),
            },
            incoming_tx,
        )
    }

    fn build_tcp_packet_with_seq(&self, seq: u32, flags: u8, payload: Option<&[u8]>) -> Bytes {
        let ack = self.ack.load(Ordering::Relaxed);
        self.last_ack.store(ack, Ordering::Relaxed);

        build_tcp_packet(
            self.local_mac,
            self.remote_mac.load().unwrap_or_default(),
            self.local_addr,
            self.remote_addr,
            seq,
            ack,
            flags,
            payload,
        )
    }

    fn build_tcp_packet(&self, flags: u8, payload: Option<&[u8]>) -> Bytes {
        self.build_tcp_packet_with_seq(self.seq.load(Ordering::Relaxed), flags, payload)
    }

    /// Sends a datagram to the other end.
    ///
    /// This method takes `&self`, and it can be called safely by multiple threads
    /// at the same time.
    ///
    /// A return of `None` means the Tun socket returned an error
    /// and this socket must be closed.
    pub fn try_send(&self, payload: &[u8]) -> Option<()> {
        match self.state.load() {
            State::Established => {
                let seq = self.seq.fetch_add(payload.len() as u32, Ordering::Relaxed);
                let buf = self.build_tcp_packet_with_seq(
                    seq,
                    TCP_FLAG_PSH | TCP_FLAG_ACK,
                    Some(payload),
                );
                self.tun.try_send(&buf).ok().and(Some(()))
            }
            _ => unreachable!(),
        }
    }

    pub fn close(&self) {
        if self.state.load() != State::Idle {
            let buf = self.build_tcp_packet(TCP_FLAG_RST, None);
            let _ = self.tun.try_send(&buf);
            self.state.store(State::Idle);
        }
    }

    /// Attempt to receive a datagram from the other end.
    ///
    /// This method takes `&self`, and it can be called safely by multiple threads
    /// at the same time.
    ///
    /// A return of `None` means the TCP connection is broken
    /// and this socket must be closed.
    pub async fn recv(&self, buf: &mut BytesMut) -> Option<usize> {
        tracing::trace!(
            "Socket recv called, local_addr: {:?}, remote_addr: {:?}",
            self.local_addr,
            self.remote_addr
        );
        loop {
            match self.state.load() {
                State::Established => {
                    let Ok(raw_buf) = self.incoming.recv_async().await else {
                        info!("Connection {} recv error", self);
                        return None;
                    };

                    let Some((src_mac, dst_mac, _v4_packet, tcp_packet)) =
                        parse_ip_packet(&raw_buf)
                    else {
                        trace!("Dropping malformed fake tcp packet for established socket");
                        continue;
                    };

                    tracing::trace!(
                        "Socket received TCP packet from {}({:?}) to {}({:?}): {:?}",
                        self.remote_addr,
                        src_mac,
                        self.local_addr,
                        dst_mac,
                        tcp_packet
                    );

                    self.remote_mac.store(Some(src_mac));

                    if tcp_packet.rst() {
                        info!("Connection {} reset by peer", self);
                        return None;
                    }

                    if tcp_packet.ack() {
                        advance_seq_monotonic(
                            &self.seq,
                            &self.seq_initialized,
                            tcp_packet.ack_number().0 as u32,
                        );
                    }

                    let payload = tcp_packet.payload();

                    let new_ack =
                        (tcp_packet.seq_number().0 as u32).wrapping_add(payload.len() as u32);
                    advance_seq_monotonic(&self.ack, &self.ack_initialized, new_ack);

                    for (kind, option_payload) in TcpOptionIter::new(tcp_packet.options()) {
                        if kind == TCP_OPTION_SACK {
                            // SACK 选项类型为 5
                            for chunk in option_payload.chunks(8) {
                                if chunk.len() != 8 {
                                    continue;
                                }
                                let left = tcp_packet.ack_number().0 as u32;
                                let right = u32::from_be_bytes(chunk[0..4].try_into().unwrap());
                                let len = right.wrapping_sub(left);

                                let sack_end = u32::from_be_bytes(chunk[4..8].try_into().unwrap());
                                if (len as i32) <= 0
                                    || (sack_end.wrapping_sub(right) as i32) <= 0
                                {
                                    continue;
                                }

                                let send_len = std::cmp::min(len, SACK_FILL_MAX_LEN) as usize;
                                let now = std::time::Instant::now();
                                {
                                    let mut last = self.last_sack_fill.lock().unwrap();
                                    if let Some((prev_left, prev_len, prev_at)) = *last
                                        && prev_left == left
                                        && prev_len == send_len
                                        && now.duration_since(prev_at) < SACK_FILL_COOLDOWN
                                    {
                                        break;
                                    }
                                    *last = Some((left, send_len, now));
                                }
                                let data = vec![0u8; send_len];

                                let buf = build_tcp_packet(
                                    self.local_mac,
                                    self.remote_mac.load().unwrap_or_default(),
                                    self.local_addr,
                                    self.remote_addr,
                                    left,
                                    self.ack.load(Ordering::Relaxed),
                                    TCP_FLAG_ACK,
                                    Some(&data),
                                );

                                if let Err(e) = self.tun.try_send(&buf) {
                                    tracing::error!("Failed to send SACK response: {}", e);
                                }
                                break;
                            }
                        }
                    }

                    // Drop empty ACKs and all-zero SACK hole-filler segments so they
                    // never leak into FramedReader and tear down the tunnel.
                    if payload.is_empty() || payload.iter().all(|&b| b == 0) {
                        continue;
                    }

                    buf.extend_from_slice(payload);

                    return Some(payload.len());
                }
                State::SynSent => {
                    let Ok(Ok(buf)) = time::timeout(TIMEOUT, self.incoming.recv_async()).await
                    else {
                        info!("Waiting for client SYN + ACK timed out");
                        return None;
                    };
                    let Some((src_mac, _dst_mac, _v4_packet, tcp_packet)) = parse_ip_packet(&buf)
                    else {
                        trace!("Dropping malformed fake tcp packet during handshake");
                        continue;
                    };

                    if tcp_packet.rst() {
                        tracing::trace!("Connection {} reset by peer", self);
                        return None;
                    }

                    if tcp_packet.syn() && tcp_packet.ack() {
                        // found our SYN + ACK
                        advance_seq_monotonic(
                            &self.seq,
                            &self.seq_initialized,
                            tcp_packet.ack_number().0 as u32,
                        );
                        advance_seq_monotonic(
                            &self.ack,
                            &self.ack_initialized,
                            (tcp_packet.seq_number().0 as u32).wrapping_add(1),
                        );
                        self.remote_mac.store(Some(src_mac));
                        self.state.store(State::Established);
                        return Some(0);
                    }
                }

                _ => unreachable!(),
            }
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }
}

impl Drop for Socket {
    /// Drop the socket and close the TCP connection
    fn drop(&mut self) {
        let tuple = AddrTuple::new(self.local_addr, self.remote_addr);
        // dissociates ourself from the dispatch map
        let (removed, closed) = {
            let mut state = self.shared.state.write().unwrap();
            (state.tuples.remove(&tuple).is_some(), state.closed)
        };
        if !removed {
            if closed {
                trace!(?tuple, "Fake TCP tuple already removed after stack closed");
            } else {
                warn!(?tuple, "Fake TCP tuple missing while dropping socket");
            }
        }
        // purge cache
        let _ = self.shared.tuples_purge.send(tuple);

        let buf = build_tcp_packet(
            self.local_mac,
            self.remote_mac.load().unwrap_or_default(),
            self.local_addr,
            self.remote_addr,
            self.seq.load(Ordering::Relaxed),
            0,
            TCP_FLAG_RST,
            None,
        );
        if let Err(e) = self.tun.try_send(&buf) {
            warn!("Unable to send RST to remote end: {}", e);
        }

        info!("Fake TCP connection to {} closed", self);
    }
}

impl fmt::Display for Socket {
    /// User-friendly string representation of the socket
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "(Fake TCP connection from {} to {})",
            self.local_addr, self.remote_addr
        )
    }
}

/// A userspace TCP state machine
impl Stack {
    /// Create a new stack, `tun` is an array of [`Tun`](tokio_tun::Tun).
    /// When more than one [`Tun`](tokio_tun::Tun) object is passed in, same amount
    /// of reader will be spawned later. This allows user to utilize the performance
    /// benefit of Multiqueue Tun support on machines with SMP.
    pub fn new(tun: Arc<dyn Tun>, local_mac: Option<MacAddr>) -> Stack {
        let (tuples_purge_tx, _tuples_purge_rx) = broadcast::channel(16);
        let shared = Arc::new(Shared {
            state: RwLock::new(StackState::default()),
            tun: tun.clone(),
            tuples_purge: tuples_purge_tx.clone(),
        });

        let t = tokio::spawn(Stack::reader_task(
            tun,
            shared.clone(),
            tuples_purge_tx.subscribe(),
        ));

        Stack {
            shared,
            local_mac: local_mac.unwrap_or_default(),
            reader_task: AbortOnDropHandle::new(t),
        }
    }

    /// Returns the driver type of the stack.
    pub fn driver_type(&self) -> &'static str {
        self.shared.tun.driver_type()
    }

    pub fn is_closed(&self) -> bool {
        self.shared.is_closed() || self.reader_task.is_finished()
    }

    pub fn try_alloc_established_socket(
        &self,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        state: State,
    ) -> Option<Socket> {
        let tuple = AddrTuple::new(local_addr, remote_addr);
        let mut stack_state = self.shared.state.write().unwrap();
        if stack_state.closed || self.reader_task.is_finished() {
            stack_state.closed = true;
            warn!(
                ?tuple,
                "fake_tcp stack is closed, refusing to allocate socket"
            );
            return None;
        }
        let (sock, incoming) = Socket::new(
            self.shared.clone(),
            // self.shared.tun.choose(&mut rng).unwrap().clone(),
            self.shared.tun.clone(), // Simplification: just use the first tun
            local_addr,
            remote_addr,
            self.local_mac,
            None,
            Some(0), // Initial ACK
            state,
        );
        assert!(stack_state.tuples.insert(tuple, incoming).is_none());
        Some(sock)
    }

    async fn reader_task(
        tun: Arc<dyn Tun>,
        shared: Arc<Shared>,
        mut tuples_purge: broadcast::Receiver<AddrTuple>,
    ) {
        let mut tuples: HashMap<AddrTuple, flume::Sender<Bytes>> = HashMap::new();

        loop {
            let mut buf = BytesMut::new();

            tokio::select! {
                size = tun.recv(&mut buf) => {
                    let size = match size {
                        Ok(size) => size,
                        Err(e) => {
                            let shared_tuple_count = shared.mark_closed_and_clear_tuples();
                            let cached_tuple_count = tuples.len();
                            tuples.clear();
                            error!(
                                ?e,
                                driver_type = tun.driver_type(),
                                shared_tuple_count,
                                cached_tuple_count,
                                "fake_tcp tun recv failed, reader_task exiting"
                            );
                            break;
                        }
                    };
                    tracing::trace!(len = size, ?buf, "PnetTun received packet");
                    let buf = buf.split().freeze();

                    match parse_ip_packet(&buf) {
                        Some((_src_mac, _dst_mac, ip_packet, tcp_packet)) => {
                            let local_addr = SocketAddr::new(
                                ip_packet.get_destination(),
                                tcp_packet.dst_port(),
                            );
                            let remote_addr = SocketAddr::new(
                                ip_packet.get_source(),
                                tcp_packet.src_port(),
                            );

                            let tuple = AddrTuple::new(local_addr, remote_addr);
                            if let Some(c) = tuples.get(&tuple) {
                                if c.send_async(buf).await.is_err() {
                                    trace!("Cache hit, but receiver already closed, dropping packet");
                                }

                                continue;

                                // If not Ok, receiver has been closed and just fall through to the slow
                                // path below
                            } else {
                                trace!("Cache miss, checking the shared tuples table for connection");
                                let sender = {
                                    let state = shared.state.read().unwrap();
                                    state.tuples.get(&tuple).cloned()
                                };

                                if let Some(c) = sender {
                                    trace!("Storing connection information into local tuples");
                                    tuples.insert(tuple, c.clone());
                                    if let Err(e) = c.send_async(buf).await {
                                        trace!("Error sending packet to connection: {:?}", e);
                                    }
                                    continue;
                                }
                            }

                            if tcp_packet.rst() {
                                info!("Unknown RST TCP packet from {}, ignoring", remote_addr);
                                continue;
                            } else {
                                trace!("Unknown TCP packet from {}, ignoring", remote_addr);
                                continue;
                            }
                        }
                        None => {
                            trace!("Dropping packet with no IP/TCP header");
                            continue;
                        }
                    }
                },
                tuple = tuples_purge.recv() => {
                    match tuple {
                        Ok(tuple) => {
                            tuples.remove(&tuple);
                            trace!("Removed cached tuple: {:?}", tuple);
                        }
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            let cached_tuple_count = tuples.len();
                            tuples.clear();
                            warn!(
                                skipped,
                                cached_tuple_count,
                                "fake_tcp tuples purge receiver lagged, cleared local cache"
                            );
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            let shared_tuple_count = shared.mark_closed_and_clear_tuples();
                            let cached_tuple_count = tuples.len();
                            tuples.clear();
                            warn!(
                                shared_tuple_count,
                                cached_tuple_count,
                                "fake_tcp tuples purge channel closed, reader_task exiting"
                            );
                            break;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use tokio::{
        sync::Notify,
        time::{Duration, timeout},
    };

    #[test]
    fn tcp_option_iterator_preserves_all_sack_blocks() {
        for block_count in 1..=4_u32 {
            let mut options = vec![TCP_OPTION_NOP, TCP_OPTION_SACK, (2 + block_count * 8) as u8];
            for block in 0..block_count {
                options.extend_from_slice(&(100 + block * 10).to_be_bytes());
                options.extend_from_slice(&(110 + block * 10).to_be_bytes());
            }
            options.push(TCP_OPTION_END);

            let parsed = TcpOptionIter::new(&options).collect::<Vec<_>>();
            assert_eq!(parsed[0], (TCP_OPTION_NOP, &[][..]));
            assert_eq!(parsed[1].0, TCP_OPTION_SACK);
            assert_eq!(parsed[1].1.len(), block_count as usize * 8);
            let last = parsed[1].1.len() - 8;
            assert_eq!(
                u32::from_be_bytes(parsed[1].1[last..last + 4].try_into().unwrap()),
                100 + (block_count - 1) * 10
            );
            assert_eq!(
                u32::from_be_bytes(parsed[1].1[last + 4..last + 8].try_into().unwrap()),
                110 + (block_count - 1) * 10
            );
        }
    }

    #[test]
    fn tcp_option_iterator_stops_at_end_or_malformed_length() {
        assert_eq!(
            TcpOptionIter::new(&[TCP_OPTION_END, TCP_OPTION_SACK, 2]).count(),
            0
        );
        assert_eq!(TcpOptionIter::new(&[TCP_OPTION_SACK]).count(), 0);
        assert_eq!(TcpOptionIter::new(&[TCP_OPTION_SACK, 1]).count(), 0);
        assert_eq!(TcpOptionIter::new(&[TCP_OPTION_SACK, 10, 0, 0]).count(), 0);
    }

    #[derive(Default)]
    struct FailingTun {
        fail: Notify,
    }

    impl FailingTun {
        fn fail(&self) {
            self.fail.notify_one();
        }
    }

    #[async_trait::async_trait]
    impl Tun for FailingTun {
        async fn recv(&self, _packet: &mut BytesMut) -> Result<usize, io::Error> {
            self.fail.notified().await;
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "test tun closed"))
        }

        fn try_send(&self, _packet: &Bytes) -> Result<(), io::Error> {
            Ok(())
        }

        fn driver_type(&self) -> &'static str {
            "test"
        }
    }

    #[tokio::test]
    async fn reader_task_closes_sockets_on_tun_recv_error() {
        let tun = Arc::new(FailingTun::default());
        let mut stack = Stack::new(tun.clone(), None);
        let socket = stack
            .try_alloc_established_socket(
                SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 10_000),
                SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 20_000),
                State::Established,
            )
            .expect("socket allocation should succeed before tun failure");

        tun.fail();

        let join_result = timeout(Duration::from_secs(1), &mut stack.reader_task)
            .await
            .expect("reader task should exit after tun recv error");
        assert!(join_result.is_ok());
        assert!(stack.is_closed());

        let mut buf = BytesMut::new();
        let recv_result = timeout(Duration::from_secs(1), socket.recv(&mut buf))
            .await
            .expect("socket recv should not hang after reader task exits");
        assert_eq!(recv_result, None);

        let new_socket = stack.try_alloc_established_socket(
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 10_001),
            SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 20_001),
            State::Established,
        );
        assert!(new_socket.is_none());

        drop(socket);
    }

    struct MockTun {
        inbound_rx: Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<Bytes>>>,
        sent: Mutex<Vec<Bytes>>,
    }

    impl MockTun {
        fn new() -> (Arc<Self>, tokio::sync::mpsc::UnboundedSender<Bytes>) {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            (
                Arc::new(Self {
                    inbound_rx: Mutex::new(Some(rx)),
                    sent: Mutex::new(Vec::new()),
                }),
                tx,
            )
        }

        fn take_sent(&self) -> Vec<Bytes> {
            std::mem::take(&mut *self.sent.lock().unwrap())
        }
    }

    #[async_trait::async_trait]
    impl Tun for MockTun {
        async fn recv(&self, packet: &mut BytesMut) -> Result<usize, io::Error> {
            let mut rx = self.inbound_rx.lock().unwrap().take().unwrap();
            let result = match rx.recv().await {
                Some(data) => {
                    packet.extend_from_slice(&data);
                    Ok(data.len())
                }
                None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "mock closed")),
            };
            *self.inbound_rx.lock().unwrap() = Some(rx);
            result
        }

        fn try_send(&self, packet: &Bytes) -> Result<(), io::Error> {
            self.sent.lock().unwrap().push(packet.clone());
            Ok(())
        }

        fn driver_type(&self) -> &'static str {
            "mock"
        }
    }

    fn build_tcp_with_options(
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        seq: u32,
        ack: u32,
        flags: u8,
        options: &[u8],
        payload: &[u8],
    ) -> Bytes {
        assert_eq!(options.len() % 4, 0);
        let base = build_tcp_packet(
            MacAddr::default(),
            MacAddr::default(),
            remote_addr,
            local_addr,
            seq,
            ack,
            flags,
            Some(payload),
        )
        .to_vec();
        if options.is_empty() {
            return Bytes::from(base);
        }
        let eth_len = 14;
        let ip_len = 20;
        let tcp_hdr_start = eth_len + ip_len;
        let old_tcp_hdr_len = 20;
        let new_tcp_hdr_len = old_tcp_hdr_len + options.len();
        let mut out = Vec::with_capacity(base.len() + options.len());
        out.extend_from_slice(&base[..tcp_hdr_start + old_tcp_hdr_len]);
        out.extend_from_slice(options);
        out.extend_from_slice(&base[tcp_hdr_start + old_tcp_hdr_len..]);
        // Update IPv4 total length & header checksum
        let total_ip_len = (ip_len + new_tcp_hdr_len + payload.len()) as u16;
        out[eth_len + 2..eth_len + 4].copy_from_slice(&total_ip_len.to_be_bytes());
        out[eth_len + 10..eth_len + 12].copy_from_slice(&[0, 0]);
        let mut ip_pkt = smoltcp::wire::Ipv4Packet::new_unchecked(&mut out[eth_len..eth_len + total_ip_len as usize]);
        ip_pkt.fill_checksum();
        let src_ip = smoltcp::wire::IpAddress::Ipv4(ip_pkt.src_addr());
        let dst_ip = smoltcp::wire::IpAddress::Ipv4(ip_pkt.dst_addr());
        // Update TCP data offset & checksum
        out[tcp_hdr_start + 12] = ((new_tcp_hdr_len / 4) as u8) << 4;
        let mut tcp_pkt = smoltcp::wire::TcpPacket::new_unchecked(
            &mut out[tcp_hdr_start..eth_len + total_ip_len as usize],
        );
        tcp_pkt.fill_checksum(&src_ip, &dst_ip);
        Bytes::from(out)
    }

    #[tokio::test]
    async fn server_seq_initializes_from_data_ack_and_stays_monotonic() {
        let local = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 11044);
        let remote = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 10).into(), 40000);
        let (tun, tx) = MockTun::new();
        let stack = Stack::new(tun.clone(), None);
        let socket = stack
            .try_alloc_established_socket(local, remote, State::Established)
            .unwrap();

        // First client data packet carries server ISN+1 in ack_number.
        tx.send(build_tcp_with_options(
            local,
            remote,
            100,
            50_000,
            TCP_FLAG_PSH | TCP_FLAG_ACK,
            &[],
            b"hello",
        ))
        .unwrap();

        let mut buf = BytesMut::new();
        assert_eq!(timeout(Duration::from_secs(1), socket.recv(&mut buf)).await.unwrap(), Some(5));
        assert_eq!(&buf[..], b"hello");

        // Sending advances seq from 50_000 and marks PSH|ACK.
        assert!(socket.try_send(b"world!").is_some());
        let sent = tun.take_sent();
        assert_eq!(sent.len(), 1);
        let (_, _, _, tcp) = parse_ip_packet(&sent[0]).unwrap();
        assert_eq!(tcp.seq_number().0 as u32, 50_000);
        assert!(tcp.psh() && tcp.ack());

        // A stale pure ACK must NOT rewind seq back to 50_000.
        tx.send(build_tcp_with_options(local, remote, 105, 50_000, TCP_FLAG_ACK, &[], &[]))
            .unwrap();
        // Follow with a real packet so recv() processes the ACK first.
        tx.send(build_tcp_with_options(
            local,
            remote,
            105,
            50_000,
            TCP_FLAG_PSH | TCP_FLAG_ACK,
            &[],
            b"next",
        ))
        .unwrap();
        buf.clear();
        assert_eq!(timeout(Duration::from_secs(1), socket.recv(&mut buf)).await.unwrap(), Some(4));
        assert_eq!(&buf[..], b"next");

        assert!(socket.try_send(b"more").is_some());
        let sent = tun.take_sent();
        assert_eq!(sent.len(), 1);
        let (_, _, _, tcp) = parse_ip_packet(&sent[0]).unwrap();
        assert_eq!(tcp.seq_number().0 as u32, 50_006);

        drop(socket);
    }

    #[tokio::test]
    async fn sack_zero_fill_packets_are_filtered_and_rate_limited() {
        let local = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 11045);
        let remote = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 11).into(), 40001);
        let (tun, tx) = MockTun::new();
        let stack = Stack::new(tun.clone(), None);
        let socket = stack
            .try_alloc_established_socket(local, remote, State::Established)
            .unwrap();

        // Receive two identical DupACK+SACK packets back-to-back: hole [1000..1500], sack [1500..2000].
        let mut sack_opts = vec![TCP_OPTION_NOP, TCP_OPTION_NOP, TCP_OPTION_SACK, 10];
        sack_opts.extend_from_slice(&1500u32.to_be_bytes());
        sack_opts.extend_from_slice(&2000u32.to_be_bytes());
        for _ in 0..2 {
            tx.send(build_tcp_with_options(
                local,
                remote,
                200,
                1000,
                TCP_FLAG_ACK,
                &sack_opts,
                &[],
            ))
            .unwrap();
        }
        // Receive an incoming all-zero SACK filler packet followed by a real payload.
        tx.send(build_tcp_with_options(
            local,
            remote,
            200,
            1000,
            TCP_FLAG_ACK,
            &[],
            &[0u8; 500],
        ))
        .unwrap();
        tx.send(build_tcp_with_options(
            local,
            remote,
            700,
            1000,
            TCP_FLAG_PSH | TCP_FLAG_ACK,
            &[],
            b"real-frame",
        ))
        .unwrap();

        let mut buf = BytesMut::new();
        assert_eq!(
            timeout(Duration::from_secs(1), socket.recv(&mut buf)).await.unwrap(),
            Some(10)
        );
        assert_eq!(&buf[..], b"real-frame");

        // Only ONE zero-fill response should have been emitted (second DupACK rate-limited).
        let sent = tun.take_sent();
        assert_eq!(sent.len(), 1);
        let (_, _, _, tcp) = parse_ip_packet(&sent[0]).unwrap();
        assert_eq!(tcp.seq_number().0 as u32, 1000);
        assert_eq!(tcp.payload().len(), 500);
        assert!(tcp.payload().iter().all(|&b| b == 0));
        assert!(!tcp.psh());

        drop(socket);
    }
}
