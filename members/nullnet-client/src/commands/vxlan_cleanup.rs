use futures::TryStreamExt;
use rtnetlink::packet_route::link::LinkAttribute;
use rtnetlink::{Handle, LinkUnspec};
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::sync::{OwnedMutexGuard, mpsc, oneshot};

// A single worker owns this temporary group; only retiring links enter it.
pub(super) const RETIRING_GROUP: u32 = 0x4e40_0000;
const DELETE_BATCH: usize = 128;
static ACTIVE_SETUPS: AtomicUsize = AtomicUsize::new(0);
enum Retirement {
    Endpoint {
        _guard: Arc<OwnedMutexGuard<()>>,
        cleanup: Option<super::endpoint_io::Cleanup>,
    },
    Policy(Vec<u32>),
}

#[derive(Eq, Hash, PartialEq)]
enum RootLink {
    Name(String),
    Index(u32),
}

impl Retirement {
    fn root_links(&self) -> Option<Vec<RootLink>> {
        match self {
            Self::Endpoint { cleanup, .. } => Some(
                cleanup
                    .as_ref()?
                    .root_names
                    .iter()
                    .cloned()
                    .map(RootLink::Name)
                    .collect(),
            ),
            Self::Policy(indices) => Some(indices.iter().copied().map(RootLink::Index).collect()),
        }
    }
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum RetiringOwner {
    Group(u32),
    Carrier(u32),
}

impl RetiringOwner {
    async fn delete(self, handle: &Handle) -> Result<(), String> {
        match self {
            Self::Group(group) => delete_group(handle, group).await,
            Self::Carrier(index) => super::native_vxlan::remove_link(index)
                .await
                .map_err(|e| e.to_string()),
        }
    }
}

type Request = (
    RetiringOwner,
    Retirement,
    oneshot::Sender<Result<(), String>>,
);
static CLEANUP: OnceLock<mpsc::Sender<Request>> = OnceLock::new();

pub(super) struct SetupGuard;

pub(super) fn track_setup() -> SetupGuard {
    ACTIVE_SETUPS.fetch_add(1, Ordering::Relaxed);
    SetupGuard
}

impl Drop for SetupGuard {
    fn drop(&mut self) {
        ACTIVE_SETUPS.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(super) async fn remove(
    handle: &Handle,
    group: u32,
    guard: Arc<OwnedMutexGuard<()>>,
) -> Result<(), String> {
    remove_with_cleanup(handle, group, guard, None).await
}

pub(super) async fn remove_with_cleanup(
    handle: &Handle,
    group: u32,
    guard: Arc<OwnedMutexGuard<()>>,
    cleanup: Option<super::endpoint_io::Cleanup>,
) -> Result<(), String> {
    enqueue(
        handle,
        RetiringOwner::Group(group),
        Retirement::Endpoint {
            _guard: guard,
            cleanup,
        },
    )
    .await
}

pub(super) async fn remove_policy(
    handle: &Handle,
    group: u32,
    indices: Vec<u32>,
) -> Result<(), String> {
    enqueue(
        handle,
        RetiringOwner::Group(group),
        Retirement::Policy(indices),
    )
    .await
}

pub(super) async fn remove_carrier(handle: &Handle, index: u32) -> Result<(), String> {
    enqueue(
        handle,
        RetiringOwner::Carrier(index),
        Retirement::Policy(vec![index]),
    )
    .await
}

async fn enqueue(
    handle: &Handle,
    group: RetiringOwner,
    retirement: Retirement,
) -> Result<(), String> {
    let sender = CLEANUP.get_or_init(|| {
        let (sender, mut receiver) = mpsc::channel::<Request>(1024);
        let handle = handle.clone();
        tokio::spawn(async move {
            let mut batch = Vec::with_capacity(DELETE_BATCH);
            let mut retry_retiring_group = false;
            while let Some(first) = receiver.recv().await {
                batch.push(first);
                while batch.len() < DELETE_BATCH {
                    match receiver.try_recv() {
                        Ok(request) => batch.push(request),
                        Err(_) => break,
                    }
                }
                let mut result = Ok(());
                let mut flow_cleanups = Vec::with_capacity(batch.len());
                let mut offset = 0;
                while offset < batch.len() {
                    // Policy-only retirements can share a larger unregister pass during setup.
                    let limit = if ACTIVE_SETUPS.load(Ordering::Relaxed) == 0 {
                        DELETE_BATCH
                    } else if batch
                        .iter()
                        .all(|(_, retirement, _)| matches!(retirement, Retirement::Policy(_)))
                    {
                        64
                    } else {
                        16
                    };
                    let end = (offset + limit).min(batch.len());
                    let groups = batch[offset..end]
                        .iter()
                        .map(|(group, _, _)| *group)
                        .collect();
                    let names: Option<Vec<_>> = batch[offset..end]
                        .iter()
                        .map(|(_, retirement, _)| retirement.root_links())
                        .collect();
                    let complete = names.is_some();
                    let names = names.map(|names| names.into_iter().flatten().collect());
                    let cleanups: Vec<_> = batch[offset..end]
                        .iter()
                        .filter_map(|(_, retirement, _)| match retirement {
                            Retirement::Endpoint { cleanup, .. } => cleanup.clone(),
                            Retirement::Policy(_) => None,
                        })
                        .collect();
                    if !cleanups.is_empty()
                        && let Err(error) = super::endpoint_io::retire_batch(
                            cleanups
                                .iter()
                                .flat_map(|c| c.retirements.clone())
                                .collect(),
                        )
                        .await
                    {
                        result = Err(error.to_string());
                    }
                    let deletion = async {
                        if retry_retiring_group {
                            delete_group(&handle, RETIRING_GROUP).await?;
                        }
                        remove_groups(&handle, groups, names, complete).await
                    }
                    .await;
                    retry_retiring_group = deletion.is_err();
                    match deletion {
                        Ok(()) => {
                            for cleanup in &cleanups {
                                if let Some(id) = cleanup.crypto_id
                                    && let Err(error) = super::native_xfrm::remove(id).await
                                {
                                    result = Err(error.to_string());
                                }
                            }
                            flow_cleanups.extend(cleanups);
                        }
                        Err(error) => result = Err(error),
                    }
                    offset = end;
                    tokio::task::yield_now().await;
                }
                // Scan each conntrack table once before releasing any batch identities.
                if !flow_cleanups.is_empty()
                    && let Err(error) = super::endpoint_io::clear_flows_batch(flow_cleanups).await
                {
                    result = Err(error.to_string());
                }
                for (_, _retirement, response) in batch.drain(..) {
                    let _ = response.send(result.clone());
                }
            }
        });
        sender
    });
    let (response, received) = oneshot::channel();
    sender
        .send((group, retirement, response))
        .await
        .map_err(|e| e.to_string())?;
    received.await.map_err(|e| e.to_string())?
}

async fn remove_groups(
    handle: &Handle,
    groups: HashSet<RetiringOwner>,
    names: Option<HashSet<RootLink>>,
    complete: bool,
) -> Result<(), String> {
    if groups.len() == 1 {
        return groups.iter().next().unwrap().delete(handle).await;
    }
    let requests: Vec<_> = match names {
        Some(names) => names
            .into_iter()
            .map(|name| {
                match name {
                    RootLink::Name(name) => LinkUnspec::new_with_name(&name),
                    RootLink::Index(index) => LinkUnspec::new_with_index(index),
                }
                .link_group(RETIRING_GROUP)
                .build()
            })
            .collect(),
        None => handle
            .link()
            .get()
            .execute()
            .try_collect::<Vec<_>>()
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|link| {
                groups.contains(&RetiringOwner::Carrier(link.header.index)) || link.attributes.iter().any(
                    |attr| matches!(attr, LinkAttribute::Group(group) if groups.contains(&RetiringOwner::Group(*group))),
                )
            })
            .map(|link| {
                LinkUnspec::new_with_index(link.header.index)
                    .link_group(RETIRING_GROUP)
                    .build()
            })
            .collect(),
    };
    for request in requests {
        let result = handle.link().set(request).execute().await;
        if let Err(error) = result {
            if matches!(&error, rtnetlink::Error::NetlinkError(e)
                if e.code.map(std::num::NonZeroI32::get) == Some(-libc::ENODEV))
            {
                if complete {
                    continue;
                }
                // Deleting a veth also removes its peer; rediscover the remaining groups.
                return Box::pin(remove_groups(handle, groups, None, false)).await;
            }
            // Finish both assigned and unassigned groups on partial failure.
            let mut cleanup = delete_group(handle, RETIRING_GROUP).await;
            for group in &groups {
                if let Err(error) = group.delete(handle).await {
                    cleanup = Err(error);
                }
            }
            return cleanup.map_err(|cleanup| format!("{error}; cleanup: {cleanup}"));
        }
    }
    delete_group(handle, RETIRING_GROUP).await
}

pub(super) async fn delete_group(handle: &Handle, group: u32) -> Result<(), String> {
    let mut request = handle.link().del(0);
    request
        .message_mut()
        .attributes
        .push(LinkAttribute::Group(group));
    match request.execute().await {
        Ok(()) => Ok(()),
        Err(rtnetlink::Error::NetlinkError(e))
            if e.code.map(std::num::NonZeroI32::get) == Some(-libc::ENODEV) =>
        {
            Ok(())
        }
        Err(error) => Err(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl From<&str> for RootLink {
        fn from(name: &str) -> Self {
            Self::Name(name.into())
        }
    }

    #[tokio::test]
    #[ignore = "requires root and an isolated root network namespace"]
    async fn named_batches_and_partial_discovery_preserve_foreign_devices() {
        let (connection, handle, _) = rtnetlink::new_connection().unwrap();
        tokio::spawn(connection);
        for (name, group) in [("nnct_a", 110), ("nnct_b", 111), ("nnct_foreign", 42)] {
            handle
                .link()
                .add(rtnetlink::LinkDummy::new(name).link_group(group).build())
                .execute()
                .await
                .unwrap();
        }
        remove_groups(
            &handle,
            HashSet::from([RetiringOwner::Group(110), RetiringOwner::Group(111)]),
            Some(HashSet::from(["nnct_a".into(), "nnct_b".into()])),
            true,
        )
        .await
        .unwrap();
        let links: Vec<_> = handle.link().get().execute().try_collect().await.unwrap();
        assert!(!links.iter().any(|link| link.attributes.iter().any(
            |a| matches!(a, LinkAttribute::IfName(name) if name == "nnct_a" || name == "nnct_b")
        )));
        for (name, group) in [("nnct_a", 110), ("nnct_b", 111)] {
            handle
                .link()
                .add(rtnetlink::LinkDummy::new(name).link_group(group).build())
                .execute()
                .await
                .unwrap();
        }
        remove_groups(
            &handle,
            HashSet::from([RetiringOwner::Group(110), RetiringOwner::Group(111)]),
            Some(HashSet::from(["nnct_a".into(), "nnct_missing".into()])),
            false,
        )
        .await
        .unwrap();
        let links: Vec<_> = handle.link().get().execute().try_collect().await.unwrap();
        assert!(!links.iter().any(|link| link.attributes.iter().any(
            |a| matches!(a, LinkAttribute::IfName(name) if name == "nnct_a" || name == "nnct_b")
        )));
        let foreign = links
            .iter()
            .find(|link| {
                link.attributes
                    .iter()
                    .any(|a| matches!(a, LinkAttribute::IfName(name) if name == "nnct_foreign"))
            })
            .unwrap();
        assert!(foreign.attributes.contains(&LinkAttribute::Group(42)));
        handle
            .link()
            .del(foreign.header.index)
            .execute()
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn cancelled_setup_releases_its_scheduling_hint() {
        let first = track_setup();
        let (started, received) = oneshot::channel();
        let setup = tokio::spawn(async move {
            let _guard = track_setup();
            started.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        received.await.unwrap();
        assert_eq!(ACTIVE_SETUPS.load(Ordering::Relaxed), 2);
        drop(first);
        assert_eq!(ACTIVE_SETUPS.load(Ordering::Relaxed), 1);
        setup.abort();
        assert!(setup.await.unwrap_err().is_cancelled());
        assert_eq!(ACTIVE_SETUPS.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    #[ignore = "requires root and an isolated root network namespace"]
    async fn complete_inventory_handles_a_deleted_veth_peer_without_discovery() {
        let (connection, handle, _) = rtnetlink::new_connection().unwrap();
        tokio::spawn(connection);
        handle
            .link()
            .add(
                rtnetlink::LinkVeth::new("nnct_left", "nnct_right")
                    .link_group(110)
                    .set_info_data(rtnetlink::packet_route::link::InfoData::Veth(
                        rtnetlink::packet_route::link::InfoVeth::Peer(
                            LinkUnspec::new_with_name("nnct_right")
                                .link_group(111)
                                .build(),
                        ),
                    ))
                    .build(),
            )
            .execute()
            .await
            .unwrap();
        for (name, group) in [("nnct_survivor", 111), ("nnct_foreign", 42)] {
            handle
                .link()
                .add(rtnetlink::LinkDummy::new(name).link_group(group).build())
                .execute()
                .await
                .unwrap();
        }
        delete_group(&handle, 110).await.unwrap();
        remove_groups(
            &handle,
            HashSet::from([RetiringOwner::Group(110), RetiringOwner::Group(111)]),
            Some(HashSet::from([
                "nnct_left".into(),
                "nnct_right".into(),
                "nnct_survivor".into(),
            ])),
            true,
        )
        .await
        .unwrap();
        let links: Vec<_> = handle.link().get().execute().try_collect().await.unwrap();
        assert!(!links.iter().any(|link| {
            link.attributes
                .iter()
                .any(|a| matches!(a, LinkAttribute::Group(110 | 111 | RETIRING_GROUP)))
        }));
        assert!(
            links
                .iter()
                .any(|link| link.attributes.contains(&LinkAttribute::Group(42)))
        );
    }
}
