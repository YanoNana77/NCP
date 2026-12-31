//! Real UDP socket I/O for the node (design §6.1, §6.3).
//!
//! This is the one place in `ncp-node` that touches the network: a tokio
//! [`UdpSocket`] that reads datagrams, decodes them into [`Frame`]s (buffering
//! partial datagrams), hands the resulting [`Wire`] messages to the [`NodeCore`],
//! and flushes the core's replies back out.
//!
//! The DHT/transport protocol is datagram-oriented; reliability (ack/retransmit)
//! is layered on top at the application level via the [`AppPing`/`AppPong`]
//! keepalive in the core. This runner deliberately stays close to the metal so
//! the same core logic can be driven either here (under a real socket) or in a
//! unit test (through an in-memory router).
//!
//! NAT hole-punching (STUN warm-up, simultaneous-open) is intentionally *not*
//! wired here yet — it is deferred per the project plan. The relay fallback and
//! IPv6 direct paths are what this runner exercises.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ncp_types::error::NcpResult;
use ncp_types::wire::Wire;
use ncp_transport::framing::{self, Frame};

use crate::node::{NodeCore, Outgoing};

/// How much of a datagram we buffer before it is complete. UDP datagrams are
/// atomic, so a single `recv` yields a whole datagram; we keep a small buffer
/// per sender to be robust against a datagram split across reads (rare but
/// possible on some stacks).
const MAX_DATAGRAM: usize = framing::MAX_PAYLOAD + framing::HEADER_LEN;

/// A per-sender reassembly buffer.
struct RxBuffer {
    buf: Vec<u8>,
}

impl RxBuffer {
    fn new() -> Self {
        RxBuffer { buf: Vec::new() }
    }

    /// Append a freshly received datagram and return any complete frames.
    fn push(&mut self, datagram: &[u8]) -> NcpResult<Vec<(Frame, usize)>> {
        self.buf.extend_from_slice(datagram);
        let mut out = Vec::new();
        loop {
            match Frame::decode(&self.buf)? {
                Some((frame, consumed)) => {
                    out.push((frame, consumed));
                    self.buf.drain(..consumed);
                }
                None => break,
            }
        }
        Ok(out)
    }
}

/// The UDP transport: owns the socket, the rx buffers, and drives the core.
pub struct UdpTransport {
    socket: tokio::net::UdpSocket,
    core: Arc<std::sync::Mutex<NodeCore>>,
    /// Per-sender reassembly buffers.
    rx: std::collections::HashMap<SocketAddr, RxBuffer>,
}

impl UdpTransport {
    /// Bind a UDP socket to `bind` (e.g. `0.0.0.0:5000`) and attach a core.
    pub async fn bind(
        bind: SocketAddr,
        core: Arc<std::sync::Mutex<NodeCore>>,
    ) -> NcpResult<Self> {
        let socket = tokio::net::UdpSocket::bind(bind).await?;
        Ok(UdpTransport {
            socket,
            core,
            rx: std::collections::HashMap::new(),
        })
    }

    /// The local address the socket is bound to (useful when binding to `:0`).
    pub fn local_addr(&self) -> SocketAddr {
        self.socket
            .local_addr()
            .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap())
    }

    /// Send a single frame to `addr`.
    pub async fn send(&self, addr: SocketAddr, wire: &Wire) -> NcpResult<()> {
        let frame = Frame::from_wire(wire)?;
        let bytes = frame.encode();
        self.socket.send_to(&bytes, addr).await?;
        Ok(())
    }

    /// Send a batch of outgoing messages produced by the core.
    pub async fn send_all(&self, outs: Vec<Outgoing>) -> NcpResult<usize> {
        let mut sent = 0;
        for o in outs {
            if let Err(e) = self.send(o.addr, &o.wire).await {
                tracing::trace!(target: "ncp", addr = %o.addr, "send failed: {e}");
                continue;
            }
            sent += 1;
        }
        Ok(sent)
    }

    /// Receive one datagram and return the decoded frame + sender, if any.
    /// Returns `Ok(None)` on a transient error (retry) and `Ok(Some(_))` once a
    /// frame is ready.
    pub async fn recv_frame(&mut self) -> NcpResult<Option<(SocketAddr, Frame)>> {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        loop {
            match self.socket.recv_from(&mut buf).await {
                Ok((len, src)) => {
                    let datagram = &buf[..len];
                    let rx = self.rx.entry(src).or_insert_with(RxBuffer::new);
                    let frames = rx.push(datagram)?;
                    if let Some((frame, _)) = frames.into_iter().next() {
                        return Ok(Some((src, frame)));
                    }
                    // No complete frame yet (shouldn't happen for atomic UDP, but
                    // be defensive).
                    return Ok(None);
                }
                Err(e) if is_transient(&e) => {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Process a single received frame: decode → feed the core → send replies.
    pub async fn tick(&mut self) -> NcpResult<()> {
        match self.recv_frame().await? {
            Some((src, frame)) => {
                let wire = frame.to_wire()?;
                let mut core = self.core.lock().unwrap();
                let outs = core.on_frame(src, wire);
                drop(core);
                self.send_all(outs).await?;
            }
            None => {}
        }
        Ok(())
    }
}

fn is_transient(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
    )
}

/// Run the node's main loop until the shutdown flag is set. This is the
/// production entry point for `ncpd`: bind, then loop `tick`.
pub async fn run_node(
    bind: SocketAddr,
    core: Arc<std::sync::Mutex<NodeCore>>,
    shutdown: Arc<tokio::sync::Notify>,
) -> NcpResult<()> {
    let mut transport = UdpTransport::bind(bind, core.clone()).await?;
    let local = transport.local_addr();
    tracing::info!(target: "ncp", "udp bound on {local}");

    // Startup: initiate a HELLO handshake to each bootstrap peer.
    {
        let targets = core.lock().unwrap().bootstrap_targets();
        for t in targets {
            let hello = {
                let mut c = core.lock().unwrap();
                c.hello_to(t)
            };
            if let Err(e) = transport.send(t, &hello.wire).await {
                tracing::warn!(target: "ncp", bootstrap = %t, "hello send failed: {e}");
            } else {
                tracing::info!(target: "ncp", bootstrap = %t, "sent initial HELLO");
            }
        }
    }

    // Background heartbeat: advance the clock, keepalive idle peers, retry
    // handshakes to bootstrap peers, and reap dead sessions.
    let mut heartbeat = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = shutdown.notified() => {
                tracing::info!(target: "ncp", "shutdown requested");
                break;
            }
            _ = heartbeat.tick() => {
                let outs = {
                    let mut c = core.lock().unwrap();
                    let outs = c.heartbeat();
                    drop(c);
                    outs
                };
                for o in outs {
                    if let Err(e) = transport.send(o.addr, &o.wire).await {
                        tracing::trace!(target: "ncp", addr = %o.addr, "heartbeat send failed: {e}");
                    }
                }
            }
            res = transport.tick() => {
                if let Err(e) = res {
                    tracing::warn!(target: "ncp", "tick error: {e}");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ncp_crypto::generate_identity;
    use ncp_types::id::Id32;
    use ncp_types::wire::Wire;
    use std::sync::Arc;

    fn core(p: u16) -> Arc<std::sync::Mutex<NodeCore>> {
        let id = generate_identity().unwrap().identity;
        let store = std::sync::Arc::new(ncp_store::Store::open_in_memory().unwrap());
        Arc::new(std::sync::Mutex::new(NodeCore::new(
            id,
            format!("127.0.0.1:{p}").parse().unwrap(),
            vec![Id32::sha256(b"chan-a")],
            store,
            crate::config::NodeConfig::default(),
        )))
    }

    #[tokio::test]
    async fn bind_and_recv_ping() {
        let c = core(0);
        let t = UdpTransport::bind("127.0.0.1:0".parse().unwrap(), c.clone())
            .await
            .unwrap();
        let local = t.local_addr();
        // Send an AppPing from an external socket.
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let frame = Frame::from_wire(&Wire::AppPing(999)).unwrap();
        peer.send_to(&frame.encode(), local).await.unwrap();

        let mut t = t;
        t.tick().await.unwrap();

        // The peer should receive the pong.
        let mut buf = vec![0u8; 4096];
        let (n, _) = peer.recv_from(&mut buf).await.unwrap();
        let (frame, _) = Frame::decode(&buf[..n]).unwrap().unwrap();
        assert!(matches!(frame.to_wire().unwrap(), Wire::AppPong(999)));
    }

    #[tokio::test]
    async fn two_nodes_hello_handshake_over_socket() {
        let a = core(0);
        let b = core(0);
        let ta = UdpTransport::bind("127.0.0.1:0".parse().unwrap(), a.clone())
            .await
            .unwrap();
        let tb = UdpTransport::bind("127.0.0.1:0".parse().unwrap(), b.clone())
            .await
            .unwrap();
        let addr_a = ta.local_addr();
        let addr_b = tb.local_addr();

        // Alice sends a HELLO to Bob.
        let hello = {
            let mut core = a.lock().unwrap();
            core.hello_to(addr_b)
        };
        ta.send(addr_b, &hello.wire).await.unwrap();

        // Bob receives + replies (reply goes back to addr_a).
        let mut tb = tb;
        tb.tick().await.unwrap();

        // Alice receives Bob's HELLO reply and feeds it into her core.
        {
            let mut ta = ta;
            ta.tick().await.unwrap();
        }

        // Both sides should now consider each other synced.
        let a_core = a.lock().unwrap();
        assert!(a_core.session(&addr_b).unwrap().is_synced());
        let b_core = b.lock().unwrap();
        assert!(b_core.session(&addr_a).unwrap().is_synced());
    }

    /// A full two-node handshake over real UDP sockets. Exercises the
    /// bootstrap → HELLO → mutual handshake path end to end.
    #[tokio::test]
    async fn bootstrap_handshake_end_to_end() {
        use std::sync::Arc;
        let a = core(0);
        let b = core(0);

        // Two real sockets, one per node.
        let mut ta = UdpTransport::bind("127.0.0.1:0".parse().unwrap(), a.clone())
            .await
            .unwrap();
        let addr_a = ta.local_addr();
        let mut tb = UdpTransport::bind("127.0.0.1:0".parse().unwrap(), b.clone())
            .await
            .unwrap();
        let addr_b = tb.local_addr();

        // B initiates a HELLO to A (over the wire).
        let hello = { b.lock().unwrap().hello_to(addr_a) };
        tb.send(addr_a, &hello.wire).await.unwrap();

        // A receives B's HELLO, replies with its own HELLO (to addr_b).
        ta.tick().await.unwrap();

        // B receives A's reply and completes the handshake.
        tb.tick().await.unwrap();

        // Both should be synced.
        let a_core = a.lock().unwrap();
        assert!(
            a_core.session(&addr_b).unwrap().is_synced(),
            "A did not complete handshake"
        );
        let b_core = b.lock().unwrap();
        assert!(
            b_core.session(&addr_a).unwrap().is_synced(),
            "B did not complete handshake"
        );
    }
}
