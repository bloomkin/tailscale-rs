use std::io;

use tokio::sync::{Mutex, mpsc};
use ts_packet::PacketMut;

/// A device's Layer 3 endpoint. Packets start with an IPv4 or IPv6 header.
#[derive(Debug)]
pub struct PacketIo {
    tx: mpsc::Sender<PacketMut>,
    rx: Mutex<mpsc::Receiver<PacketMut>>,
}

impl PacketIo {
    pub(super) fn new(tx: mpsc::Sender<PacketMut>, rx: mpsc::Receiver<PacketMut>) -> Self {
        Self {
            tx,
            rx: Mutex::new(rx),
        }
    }

    /// Maximum size of an outgoing IP datagram, including its IP header.
    pub const MTU: usize = 1280;

    /// Queue a datagram for routing, waiting for space if necessary.
    ///
    /// Returns InvalidInput for malformed headers, inconsistent lengths or oversized
    /// packets, and BrokenPipe after shutdown. Checksums are the caller's responsibility.
    /// Successful queueing does not guarantee delivery.
    pub async fn send(&self, packet: &[u8]) -> io::Result<()> {
        if packet.len() > Self::MTU || etherparse::IpSlice::from_slice(packet).is_err() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let packet = PacketMut::from(packet);
        if packet.get_ip_len() != Some(packet.len()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.send_packet(packet).await
    }

    /// Receive the next datagram, or None when the device closes and its queue drains.
    /// If this endpoint falls behind, incoming datagrams are dropped.
    pub async fn recv(&self) -> Option<Vec<u8>> {
        self.recv_packet().await.map(|p| p.to_vec())
    }

    /// Queue a datagram produced by the built-in network stack.
    pub async fn send_packet(&self, packet: PacketMut) -> io::Result<()> {
        self.tx
            .send(packet)
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    /// Receive the next datagram into the built-in network stack.
    pub async fn recv_packet(&self) -> Option<PacketMut> {
        self.rx.lock().await.recv().await
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, io::ErrorKind};

    use ts_tunnel::NodeKeyPair;

    use super::*;
    use crate::async_tokio::{DataPlane, OVERLAY_CAPACITY, write_to_overlay};

    #[tokio::test]
    async fn datagram_framing_and_closure() {
        let (tx, mut outgoing) = mpsc::channel(2);
        let (incoming, rx) = mpsc::channel(1);
        let io = PacketIo::new(tx, rx);
        let mut v4 = [0; 20];
        v4[0] = 0x45;
        v4[3] = 20;
        let mut v6 = [0; 40];
        v6[0] = 0x60;
        v6[6] = 59;

        for packet in [&v4[..], &v6[..]] {
            io.send(packet).await.unwrap();
            assert_eq!(outgoing.recv().await.unwrap().as_ref(), packet);
        }

        v4[0] = 0x46;
        v6[5] = 1;
        let mut oversized = [0; PacketIo::MTU + 1];
        oversized[0] = 0x45;
        oversized[2..4].copy_from_slice(&((PacketIo::MTU + 1) as u16).to_be_bytes());
        for packet in [&[][..], &v4, &v6, &oversized] {
            assert_eq!(
                io.send(packet).await.unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
        }

        drop((incoming, outgoing));
        assert_eq!(io.recv().await, None);
        v4[0] = 0x45;
        assert_eq!(
            io.send(&v4).await.unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
    }

    #[tokio::test]
    async fn slow_or_dropped_overlay_does_not_block_other_readers() {
        let (plane, ..) = DataPlane::new(NodeKeyPair::random());
        let (id, io) = plane.new_overlay_transport().await;
        let (other, reader) = plane.new_overlay_transport().await;
        let core = plane.core_state.lock().await;
        let batch = || {
            HashMap::from([
                (
                    id,
                    (0..=OVERLAY_CAPACITY).map(|_| PacketMut::new(1)).collect(),
                ),
                (other, vec![PacketMut::from(&[1])]),
            ])
        };

        write_to_overlay(&core, batch());
        assert_eq!(io.rx.lock().await.len(), OVERLAY_CAPACITY);
        drop(io);
        write_to_overlay(&core, batch());
        assert_eq!(reader.recv().await, Some(vec![1]));
        assert_eq!(reader.recv().await, Some(vec![1]));
    }
}
