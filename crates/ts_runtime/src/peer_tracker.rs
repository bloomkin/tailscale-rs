//! Peer delta update tracking.

use std::{
    collections::HashSet,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
    reply::ReplySender,
};
use tokio::sync::watch;
use ts_bart::RoutingTable;
use ts_control::Node;
use ts_transport::PeerId;

use crate::{Error, env::Env, kv};

/// Actor that tracks peer delta updates and emits new states.
pub struct PeerTracker {
    seen_state_update: bool,
    snapshots: Option<watch::Sender<Arc<[Node]>>>,
    pending_requests: Vec<Pending>,
    env: Env,
}

pub(crate) const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("peer tracker");

impl PeerTracker {
    fn snapshot(&self) -> Vec<Node> {
        let txn = self.env.kv_store().begin_ro_transaction(KV_OWNER);
        let mut peers: Vec<_> = txn
            .Peers
            .values()
            .filter(|node| node.node_key != self.env.keys.node_keys.public)
            .collect();
        peers.sort_unstable_by_key(|peer| &peer.stable_id);
        peers.into_iter().cloned().collect()
    }

    fn subscribe_peers(&mut self) -> PeerSubscription {
        if let Some(tx) = &self.snapshots {
            return PeerSubscription(tx.subscribe());
        }
        let (tx, rx) = watch::channel(self.snapshot().into());
        self.snapshots = Some(tx);
        PeerSubscription(rx)
    }

    fn publish_snapshot(&mut self) {
        let Some(tx) = &self.snapshots else { return };
        if tx.is_closed() {
            self.snapshots = None;
            return;
        }
        let peers = self.snapshot();
        if tx.borrow().as_ref() != peers {
            tx.send_replace(peers.into());
        }
    }

    fn peer_by_name_opt(&self, name: &str) -> Option<Node> {
        let name = name.trim_end_matches('.');
        let txn = self.env.kv_store().begin_ro_transaction(KV_OWNER);
        let indexes = txn.Peers.indexes();

        indexes
            .fqdn
            .get(name)
            .or_else(|| indexes.hostname.get(name))
            .map(|(_, node)| node)
    }

    fn peer_by_tailnet_ip_opt(&self, ip: IpAddr) -> Option<Node> {
        let txn = self.env.kv_store().begin_ro_transaction(KV_OWNER);

        let id = *txn.Peers.indexes().tailnet_ip.inner().0.lookup(ip)?;
        txn.Peers.get(&id)
    }

    /// Get the nodes with the closest matching route.
    fn get_route(&self, route: ipnet::IpNet) -> Vec<Node> {
        let txn = self.env.kv_store().begin_ro_transaction(KV_OWNER);

        let Some(ids) = txn.Peers.indexes().route.inner().0.lookup_prefix(route) else {
            return Vec::new();
        };

        ids.iter().filter_map(|id| txn.Peers.get(id)).collect()
    }
}

impl kameo::Actor for PeerTracker {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        env.register(None, &slf).await?;

        Ok(Self {
            pending_requests: Default::default(),
            seen_state_update: false,
            snapshots: None,
            env,
        })
    }
}

/// Subscription to the latest visible peers.
#[derive(kameo::Reply)]
pub struct PeerSubscription(pub watch::Receiver<Arc<[Node]>>);

enum Pending {
    Peers(ReplySender<Vec<Node>>),
    WatchPeers(ReplySender<PeerSubscription>),
    PeerByName(PeerByName, ReplySender<Option<Node>>),
    AcceptedRoute(PeerByAcceptedRoute, ReplySender<Vec<Node>>),
    TailnetIp(PeerByTailnetIp, ReplySender<Option<Node>>),
}

// For messages with arguments, a struct is generated with the args as fields. They aren't
// documented, and we can't apply attributes directly to the fields. Hence, wrap in a module where
// docs are turned off everywhere.
#[allow(missing_docs)]
mod msg_impl {
    use std::net::IpAddr;

    use kameo::prelude::DelegatedReply;

    use super::*;

    #[kameo::messages]
    impl PeerTracker {
        /// Return the current peer list after initial sync.
        #[message(ctx)]
        pub fn peers(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Vec<Node>>>,
        ) -> DelegatedReply<Vec<Node>> {
            if self.seen_state_update {
                return ctx.reply(self.snapshot());
            }
            let (deleg, sender) = ctx.reply_sender();
            if let Some(sender) = sender {
                self.pending_requests.push(Pending::Peers(sender));
            }
            deleg
        }

        /// Subscribe to peer snapshots after initial sync.
        #[message(ctx)]
        pub fn watch_peers(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<PeerSubscription>>,
        ) -> DelegatedReply<PeerSubscription> {
            if self.seen_state_update {
                return ctx.reply(self.subscribe_peers());
            }
            let (deleg, sender) = ctx.reply_sender();
            if let Some(sender) = sender {
                self.pending_requests.push(Pending::WatchPeers(sender));
            }
            deleg
        }

        /// Lookup a peer by name.
        ///
        /// Waits for the initial network map from control.
        #[message(ctx)]
        pub async fn peer_by_name(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
            name: String,
        ) -> DelegatedReply<Option<Node>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!(query = name, "no peer state seen yet, queueing request");

                self.pending_requests
                    .push(Pending::PeerByName(PeerByName { name }, sender));

                return deleg;
            }

            sender.send(self.peer_by_name_opt(&name));

            deleg
        }

        /// Lookup all peers that accept packets addressed to the given IP.
        ///
        /// This includes the peer's tailnet address and any subnet routes it provides. Only
        /// the peers with the most specific subnet route match that covers `ip` will be
        /// returned.
        ///
        /// E.g., suppose:
        ///
        /// - We're querying for `10.1.2.3`
        /// - `PeerA` and `PeerB` have accepted routes for `10.1.2.0/24`
        /// - `PeerC` has an accepted route for `10.1.0.0/16`
        ///
        /// Only `PeerA` and `PeerB` will be returned, since they have the most specific
        /// prefix match.
        #[message(ctx)]
        pub fn peer_by_accepted_route(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Vec<Node>>>,
            ip: IpAddr,
        ) -> DelegatedReply<Vec<Node>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!(query = %ip, "no peer state seen yet, queueing request");

                self.pending_requests
                    .push(Pending::AcceptedRoute(PeerByAcceptedRoute { ip }, sender));

                return deleg;
            }

            sender.send(self.get_route(ip.into()));

            deleg
        }

        /// Lookup the peer that has the given tailnet IP address.
        #[message(ctx)]
        pub fn peer_by_tailnet_ip(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
            ip: IpAddr,
        ) -> DelegatedReply<Option<Node>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!(query = %ip, "no peer state seen yet, queueing request");

                self.pending_requests
                    .push(Pending::TailnetIp(PeerByTailnetIp { ip }, sender));

                return deleg;
            }

            sender.send(self.peer_by_tailnet_ip_opt(ip));

            deleg
        }
    }
}

pub use msg_impl::*;

#[derive(Debug, Clone, Default)]
pub(crate) struct PeerState {
    pub deletions: HashSet<PeerId>,
    pub upserts: HashSet<PeerId>,
}

impl Message<Arc<ts_control::StateUpdate>> for PeerTracker {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(peer_update) = &msg.peer_update else {
            // Control can omit the peer list on an empty initial map.
            if msg.node.is_some() {
                self.service_pending_requests();
            }
            return;
        };

        let mut upserts = HashSet::default();
        let mut deletions = HashSet::default();

        {
            let mut txn = self.env.kv_store().begin_transaction(KV_OWNER);

            match peer_update {
                ts_control::PeerUpdate::Full(new_nodes) => {
                    tracing::trace!("full peer update");

                    let new_ids = new_nodes
                        .iter()
                        .map(|x| &x.stable_id)
                        .collect::<HashSet<_>>();

                    txn.Peers.retain(|id, peer| {
                        let retain = new_ids.contains(&peer.stable_id);

                        if !retain {
                            deletions.insert(*id);
                        }

                        retain
                    });

                    for node in new_nodes {
                        let peer_id = upsert_peer(&mut txn, node);
                        upserts.insert(peer_id);
                    }
                }

                ts_control::PeerUpdate::Delta {
                    patch,
                    remove,
                    upsert,
                } => {
                    tracing::trace!("delta peer update");

                    for peer in remove {
                        let Some(id) = txn.Peers.indexes().control_id().delete(peer) else {
                            tracing::error!(control_node_id = peer, "removed peer was unknown");
                            continue;
                        };
                        deletions.insert(id);
                    }

                    for peer in upsert {
                        let id = upsert_peer(&mut txn, peer);

                        upserts.insert(id);
                    }

                    for update in patch {
                        if txn
                            .Peers
                            .indexes()
                            .control_id()
                            .with_mut(&update.id, |id, node| {
                                node.apply_update(update);
                                upserts.insert(*id);
                            })
                            .is_none()
                        {
                            tracing::warn!(?update, "no peer for update");
                        };
                    }
                }
            }

            let peer_count = txn.Peers.len();

            match txn.commit() {
                Ok(_) => {
                    tracing::debug!(
                        n_upsert = upserts.len(),
                        n_delete = deletions.len(),
                        peer_count,
                        "new peer state"
                    );
                }
                Err(e @ ts_kv_store::Error::NonUniqueIndexKey(_)) => {
                    tracing::error!(error = %e, "discarding peer update");
                    return;
                }
                Err(ts_kv_store::Error::TransactionFailed) => {
                    panic!("Committing transaction failed");
                }
            }
        }

        self.publish_snapshot();
        self.service_pending_requests();

        if let Err(e) = self
            .env
            .publish(Arc::new(PeerState { upserts, deletions }))
            .await
        {
            tracing::error!(error = %e, "publishing peer state update");
        }
    }
}

fn upsert_peer(txn: &mut kv::Transaction, peer: &Node) -> PeerId {
    static NEXT_PEER_ID: AtomicU32 = AtomicU32::new(0);

    txn.Peers
        .indexes()
        .stable_id()
        .upsert(&peer.stable_id, peer, || {
            PeerId(NEXT_PEER_ID.fetch_add(1, Ordering::Relaxed))
        })
}

impl PeerTracker {
    fn service_pending_requests(&mut self) {
        if self.seen_state_update {
            return;
        }

        self.seen_state_update = true;

        if !self.pending_requests.is_empty() {
            tracing::debug!(
                n_pending = self.pending_requests.len(),
                "state update received, servicing pending requests"
            );
        }

        for req in core::mem::take(&mut self.pending_requests) {
            match req {
                Pending::Peers(reply) => reply.send(self.snapshot()),
                Pending::WatchPeers(reply) => reply.send(self.subscribe_peers()),
                Pending::PeerByName(PeerByName { name }, reply) => {
                    reply.send(self.peer_by_name_opt(&name));
                }
                Pending::TailnetIp(PeerByTailnetIp { ip }, reply) => {
                    reply.send(self.peer_by_tailnet_ip_opt(ip));
                }
                Pending::AcceptedRoute(PeerByAcceptedRoute { ip }, reply) => {
                    reply.send(self.get_route(ip.into()));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use kameo::actor::Spawn;
    use ts_control::{
        NodeStatus, NodeUpdate, PeerUpdate, StableNodeId, StateUpdate, TailnetAddress,
    };
    use ts_keys::NodeState;

    use super::*;

    fn node(id: i64) -> Node {
        Node {
            id,
            stable_id: StableNodeId(id.to_string()),
            hostname: format!("peer-{id}"),
            os: "linux".into(),
            os_version: String::new(),
            distro: String::new(),
            device_model: String::new(),
            container: None,
            desktop: Some(false),
            capability_version: Default::default(),
            status: NodeStatus::Unknown,
            tailnet: None,
            node_capabilities: Default::default(),
            tags: vec![],
            tailnet_address: TailnetAddress {
                ipv4: format!("100.64.0.{id}/32").parse().unwrap(),
                ipv6: format!("fd7a:115c:a1e0::{id}/128").parse().unwrap(),
            },
            node_key: ts_keys::NodeKeyPair::random().public,
            node_key_expiry: None,
            machine_key: None,
            disco_key: None,
            tailnet_lock_key_signature: None,
            accepted_routes: vec![],
            underlay_addresses: vec![],
            derp_region: None,
        }
    }

    #[tokio::test]
    async fn watch_initial_map_and_deltas() {
        let keys = NodeState::generate();
        let mut local = node(1);
        local.node_key = keys.node_keys.public;
        let tracker = PeerTracker::spawn(Env::new(keys));
        let map = |peer_update| {
            Arc::new(StateUpdate {
                node: Some(local.clone()),
                peer_update,
                derp: None,
                ping: None,
                packetfilter: None,
                pop_browser_url: None,
                dial_plan: None,
            })
        };

        let (subscription, initial) = tokio::join!(
            biased;
            async { tracker.ask(WatchPeers).await },
            async { tracker.ask(map(None)).await }
        );
        initial.unwrap();
        let mut rx = subscription.unwrap().0;
        assert!(rx.borrow_and_update().is_empty());

        let a = node(2);
        let b = node(3);
        let full = map(Some(PeerUpdate::Full(vec![
            b.clone(),
            local.clone(),
            a.clone(),
        ])));
        tracker.ask(full.clone()).await.unwrap();
        assert!(rx.has_changed().unwrap());
        assert_eq!(&**rx.borrow_and_update(), &[a.clone(), b.clone()]);
        tracker.ask(full).await.unwrap();
        assert!(!rx.has_changed().unwrap());

        tracker
            .ask(map(Some(PeerUpdate::Delta {
                patch: vec![NodeUpdate {
                    id: a.id,
                    status: NodeStatus::Online,
                    ..Default::default()
                }],
                upsert: vec![],
                remove: vec![b.id],
            })))
            .await
            .unwrap();
        assert!(rx.has_changed().unwrap());
        let current = tracker.ask(Peers).await.unwrap();
        assert_eq!(
            current,
            vec![Node {
                status: NodeStatus::Online,
                ..a
            }]
        );
        assert_eq!(&**rx.borrow_and_update(), current);

        tracker
            .ask(map(Some(PeerUpdate::Full(vec![]))))
            .await
            .unwrap();
        assert!(rx.has_changed().unwrap());
        assert!(rx.borrow_and_update().is_empty());
    }
}
