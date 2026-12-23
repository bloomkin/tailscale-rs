use std::{sync::Arc, time::Duration};

use tokio::sync::Notify;
use ts_derp::RegionId;

use crate::kv;

pub(crate) const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("derp_latency");

/// The region with the lowest measured latency, if any.
pub(crate) fn preferred_region(store: &kv::KvStore, owner: ts_kv_store::Owner) -> Option<RegionId> {
    store.DerpLatency.with_iter(owner, |it| {
        it.min_by(|(a_id, a), (b_id, b)| a.total_cmp(b).then(a_id.cmp(b_id)))
            .map(|(id, _)| *id)
    })
}

// A full scan opens HTTPS connections to every eligible region. Notify keeps
// just one pending change during a scan or cooldown, even across reconnects.
const MIN_SCAN_INTERVAL: Duration = Duration::from_secs(60);

pub(crate) async fn run(store: Arc<kv::KvStore>, changed: Arc<Notify>) {
    let mut previous = ts_control::DerpMap::new();
    loop {
        changed.notified().await;
        let derp_map: ts_control::DerpMap = store.DerpMap.with_iter(KV_OWNER, |it| {
            it.map(|(id, region)| (*id, region.clone())).collect()
        });
        if derp_map == previous {
            continue;
        }

        let latencies = ts_netcheck::measure_derp_map(&derp_map, &Default::default()).await;
        tracing::trace!(?latencies, "measurement complete");
        previous = derp_map;

        {
            let mut txn = store.begin_transaction(KV_OWNER);
            txn.DerpLatency.clear();
            for result in latencies {
                txn.DerpLatency
                    .insert(result.id, result.latency.as_secs_f64());
            }
            txn.commit().unwrap();
        }
        tokio::time::sleep(MIN_SCAN_INTERVAL).await;
    }
}
