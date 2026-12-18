use std::sync::Arc;

use tokio::sync::watch;
use ts_runtime::peer_tracker::{Peers, WatchPeers};

use crate::{Device, Error, NodeInfo};

impl Device {
    /// Return the peers visible to this device, ordered by stable node ID.
    ///
    /// Waits for the initial network map. The local device is excluded.
    pub async fn peers(&self) -> Result<Vec<NodeInfo>, Error> {
        self.runtime()?
            .ask(Peers)
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// Watch the same peer list returned by [`Device::peers`].
    ///
    /// The receiver starts with the current snapshot. Clone the snapshot with
    /// `receiver.borrow_and_update().clone()` before awaiting `receiver.changed()`.
    /// Intermediate changes can be coalesced. The channel closes when the tracker stops.
    pub async fn watch_peers(&self) -> Result<watch::Receiver<Arc<[NodeInfo]>>, Error> {
        let subscription = self
            .runtime()?
            .ask(WatchPeers)
            .await
            .map_err(ts_runtime::Error::from)?;
        Ok(subscription.0)
    }
}
