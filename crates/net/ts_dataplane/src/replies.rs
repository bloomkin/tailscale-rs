//! Return traffic for locally initiated connections. ACLs govern new inbound
//! connections independently, including a SYN on a previously used tuple.

use std::{
    net::IpAddr,
    num::NonZeroUsize,
    time::{Duration, Instant},
};

use etherparse::{IcmpEchoHeader, Icmpv4Type, Icmpv6Type, NetSlice, SlicedPacket, TransportSlice};
use lru::LruCache;
use ts_packetfilter::{Filter, FilterExt, IpProto, PacketInfo};
use ts_transport::PeerId;

// Bound per-device memory even when a client contacts many distinct endpoints.
const MAX_FLOWS: usize = 4096;
const UDP_IDLE: Duration = Duration::from_secs(60);
const ECHO_TIMEOUT: Duration = Duration::from_secs(30);
// Keep setup and teardown short. Allow established TCP to survive idle keepalive intervals.
const TCP_TRANSIENT: Duration = Duration::from_secs(120);
const TCP_IDLE: Duration = Duration::from_secs(2 * 60 * 60 + 4 * 60);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Transport {
    Tcp(u16, u16),
    Udp(u16, u16),
    Echo(IcmpEchoHeader),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Flow {
    peer: PeerId,
    local: IpAddr,
    remote: IpAddr,
    transport: Transport,
}

struct Entry {
    until: Instant,
    // Only a SYN-ACK or reset acknowledging our SYN is a reply during setup.
    expected_ack: Option<u32>,
}

pub(super) struct Replies(LruCache<Flow, Entry>);

impl Default for Replies {
    fn default() -> Self {
        Self(LruCache::new(NonZeroUsize::new(MAX_FLOWS).unwrap()))
    }
}

fn addresses(packet: &SlicedPacket<'_>) -> Option<(IpAddr, IpAddr)> {
    match packet.net.as_ref()? {
        NetSlice::Ipv4(ip) => Some((
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
        )),
        NetSlice::Ipv6(ip) => Some((
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
        )),
        _ => None,
    }
}

impl Replies {
    pub(super) fn outbound(&mut self, peer: PeerId, bytes: &[u8], now: Instant) {
        let Ok(packet) = SlicedPacket::from_ip(bytes) else {
            return;
        };
        let Some((local, remote)) = addresses(&packet) else {
            return;
        };
        let flow = |transport| Flow {
            peer,
            local,
            remote,
            transport,
        };
        let (key, lifetime, expected_ack) = match &packet.transport {
            Some(TransportSlice::Tcp(tcp)) => {
                let key = flow(Transport::Tcp(tcp.source_port(), tcp.destination_port()));
                if tcp.rst() {
                    self.0.pop(&key);
                    return;
                }
                if !tcp.syn() {
                    if tcp.ack()
                        && let Some(entry) = self.0.get_mut(&key)
                        && now < entry.until
                    {
                        entry.expected_ack = None;
                        entry.until = now + if tcp.fin() { TCP_TRANSIENT } else { TCP_IDLE };
                    }
                    return;
                }
                if tcp.ack() {
                    // Response to an inbound connection, not a local open.
                    self.0.pop(&key);
                    return;
                }
                (
                    key,
                    TCP_TRANSIENT,
                    Some(tcp.sequence_number().wrapping_add(1)),
                )
            }
            Some(TransportSlice::Udp(udp)) => (
                flow(Transport::Udp(udp.source_port(), udp.destination_port())),
                UDP_IDLE,
                None,
            ),
            Some(TransportSlice::Icmpv4(icmp)) if local.is_ipv4() => {
                let Icmpv4Type::EchoRequest(echo) = icmp.icmp_type() else {
                    return;
                };
                (flow(Transport::Echo(echo)), ECHO_TIMEOUT, None)
            }
            Some(TransportSlice::Icmpv6(icmp)) if local.is_ipv6() => {
                let Icmpv6Type::EchoRequest(echo) = icmp.icmp_type() else {
                    return;
                };
                (flow(Transport::Echo(echo)), ECHO_TIMEOUT, None)
            }
            _ => return,
        };
        self.0.put(
            key,
            Entry {
                until: now + lifetime,
                expected_ack,
            },
        );
    }

    pub(super) fn inbound(
        &mut self,
        peer: PeerId,
        bytes: &[u8],
        now: Instant,
        filter: &dyn Filter,
    ) -> bool {
        let Ok(packet) = SlicedPacket::from_ip(bytes) else {
            return false;
        };
        let Some((src, dst)) = addresses(&packet) else {
            return false;
        };
        let Some(payload) = packet.ip_payload() else {
            return false;
        };
        let flow = |transport| Flow {
            peer,
            local: dst,
            remote: src,
            transport,
        };
        let mut consume_echo = |echo| {
            self.0
                .pop(&flow(Transport::Echo(echo)))
                .is_some_and(|entry| now < entry.until)
        };
        let port = match &packet.transport {
            Some(TransportSlice::Tcp(tcp)) => {
                let key = flow(Transport::Tcp(tcp.destination_port(), tcp.source_port()));
                if let Some(entry) = self.0.peek(&key)
                    && now < entry.until
                {
                    let reply = match entry.expected_ack {
                        Some(ack) => {
                            tcp.ack()
                                && (tcp.syn() || tcp.rst())
                                && tcp.acknowledgment_number() == ack
                        }
                        None => !tcp.syn() && (tcp.ack() || tcp.rst()),
                    };
                    if reply {
                        if tcp.rst() {
                            self.0.pop(&key);
                        }
                        return true;
                    }
                }
                tcp.destination_port()
            }
            Some(TransportSlice::Udp(udp)) => {
                let key = flow(Transport::Udp(udp.destination_port(), udp.source_port()));
                if self.0.peek(&key).is_some_and(|entry| now < entry.until) {
                    return true;
                }
                udp.destination_port()
            }
            Some(TransportSlice::Icmpv4(icmp)) if dst.is_ipv4() => {
                if let Icmpv4Type::EchoReply(echo) = icmp.icmp_type()
                    && consume_echo(echo)
                {
                    return true;
                }
                0
            }
            Some(TransportSlice::Icmpv6(icmp)) if dst.is_ipv6() => {
                if let Icmpv6Type::EchoReply(echo) = icmp.icmp_type()
                    && consume_echo(echo)
                {
                    return true;
                }
                0
            }
            _ => 0,
        };
        let info = PacketInfo {
            src,
            dst,
            port,
            ip_proto: IpProto::new(payload.ip_number.0 as _),
        };
        // TODO(npry): wire in nodecaps
        let verdict = filter.can_access(&info, []);
        tracing::trace!(?info, verdict);
        verdict
    }
}

#[cfg(test)]
mod tests {
    use etherparse::PacketBuilder;
    use ts_packetfilter::DropAllFilter;

    use super::*;

    #[test]
    fn only_a_local_open_allows_tcp_replies() {
        let local = [100, 64, 0, 1];
        let remote = [100, 64, 0, 2];
        let client = || PacketBuilder::ipv4(local, remote, 64).tcp(51000, 22, 41, 4096);
        let server = || PacketBuilder::ipv4(remote, local, 64).tcp(22, 51000, 11, 4096);
        let peer = PeerId(1);
        let now = Instant::now();
        let mut replies = Replies::default();
        let mut syn = vec![];
        client().syn().write(&mut syn, &[]).unwrap();
        let mut syn_ack = vec![];
        server().syn().ack(42).write(&mut syn_ack, &[]).unwrap();
        let mut data = vec![];
        server().ack(42).write(&mut data, b"SSH").unwrap();
        let denied = &DropAllFilter;
        assert!(!replies.inbound(peer, &syn_ack, now, denied));
        replies.outbound(peer, &syn, now);
        let mut wrong_ack = vec![];
        server().syn().ack(43).write(&mut wrong_ack, &[]).unwrap();
        assert!(!replies.inbound(peer, &wrong_ack, now, denied));
        assert!(!replies.inbound(PeerId(2), &syn_ack, now, denied));
        assert!(replies.inbound(peer, &syn_ack, now, denied));
        let mut ack = vec![];
        client().ack(12).write(&mut ack, &[]).unwrap();
        replies.outbound(peer, &ack, now);
        assert!(replies.inbound(peer, &data, now, denied));
        let mut incoming = vec![];
        server().syn().write(&mut incoming, &[]).unwrap();
        assert!(!replies.inbound(peer, &incoming, now, denied));
        assert!(!replies.inbound(peer, &data, now + TCP_IDLE, denied));
        let mut reset = vec![];
        client().rst().write(&mut reset, &[]).unwrap();
        replies.outbound(peer, &reset, now);
        assert!(!replies.inbound(peer, &data, now, denied));
    }

    #[test]
    fn datagrams_need_matching_ports_or_a_pending_echo() {
        let client = || PacketBuilder::ipv6([1; 16], [2; 16], 64);
        let server = || PacketBuilder::ipv6([2; 16], [1; 16], 64);
        let peer = PeerId(7);
        let now = Instant::now();
        let mut replies = Replies::default();
        let mut query = vec![];
        client().udp(51123, 53).write(&mut query, b"query").unwrap();
        replies.outbound(peer, &query, now);
        for (src, dst, allowed) in [(53, 51123, true), (54, 51123, false), (53, 51124, false)] {
            let mut answer = vec![];
            server()
                .udp(src, dst)
                .write(&mut answer, b"response")
                .unwrap();
            assert_eq!(replies.inbound(peer, &answer, now, &DropAllFilter), allowed);
            assert!(!replies.inbound(peer, &answer, now + UDP_IDLE, &DropAllFilter));
        }
        let mut ping = vec![];
        client()
            .icmpv6_echo_request(1, 2)
            .write(&mut ping, &[])
            .unwrap();
        replies.outbound(peer, &ping, now);
        for (id, seq, allowed) in [(1, 3, false), (2, 2, false), (1, 2, true), (1, 2, false)] {
            let mut pong = vec![];
            server()
                .icmpv6_echo_reply(id, seq)
                .write(&mut pong, &[])
                .unwrap();
            assert_eq!(replies.inbound(peer, &pong, now, &DropAllFilter), allowed);
        }
    }
}
