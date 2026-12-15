use super::{OutKey, error, types};
use aya::{
    Ebpf, Pod,
    maps::{HashMap as Table, HashOfMaps, Map, MapData, MapError},
};
use aya_obj::{Object, generated::bpf_cmd::BPF_BTF_GET_FD_BY_ID};
use std::{
    io,
    os::fd::{AsFd, FromRawFd, OwnedFd},
    sync::{Arc, OnceLock},
};

pub(super) trait ShardKey: Pod {
    fn address(&self) -> u32;
}

impl ShardKey for u32 {
    fn address(&self) -> u32 {
        *self
    }
}
impl ShardKey for u64 {
    fn address(&self) -> u32 {
        *self as u32
    }
}
impl ShardKey for OutKey {
    fn address(&self) -> u32 {
        self.peer
    }
}

pub(super) struct Factory {
    object: Object,
    btf: Arc<OwnedFd>,
}

impl Factory {
    pub(super) fn new(bpf: &Ebpf) -> Result<Self, String> {
        let id = bpf
            .program("policy_encrypt")
            .ok_or("missing policy classifier")?
            .info()
            .map_err(error)?
            .btf_id()
            .ok_or("missing policy BTF")?;
        // Aya exposes the program's BTF ID. New inner maps need the matching BTF FD.
        let attr = [id, 0, 0];
        let fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_BTF_GET_FD_BY_ID as u32,
                attr.as_ptr(),
                size_of_val(&attr),
            )
        };
        if fd < 0 {
            return Err(error(io::Error::last_os_error()));
        }
        let btf = Arc::new(unsafe { OwnedFd::from_raw_fd(fd as i32) });
        Ok(Self {
            object: Object::parse(crate::EDGE_CRYPTO_OBJECT).map_err(error)?,
            btf,
        })
    }

    pub(super) fn table<K: ShardKey, V: Pod>(
        &self,
        bpf: &mut Ebpf,
        name: &'static str,
    ) -> Result<Sharded<K, V>, String> {
        let template = self
            .object
            .maps
            .get(name)
            .and_then(aya_obj::Map::inner)
            .ok_or_else(|| format!("missing {name} shard template"))?;
        let Map::HashOfMaps(data) = bpf.take_map(name).ok_or(name)? else {
            return Err(format!("{name} is not a shard directory"));
        };
        let directory = Directory {
            id: data.info().map_err(error)?.id(),
            template,
            btf: self.btf.clone(),
            name,
        };
        let outer = HashOfMaps::try_from(Map::HashOfMaps(data)).map_err(error)?;
        Ok(Sharded {
            outer,
            directory,
            cached: None,
        })
    }
}

#[derive(Clone)]
pub(super) struct Directory {
    id: u32,
    template: aya_obj::Map,
    btf: Arc<OwnedFd>,
    name: &'static str,
}

impl Directory {
    fn change(&self, page: u32, publish: bool) -> Result<(), MapError> {
        let data = MapData::from_id(self.id)?;
        let mut outer: HashOfMaps<_, u32, MapData> = HashOfMaps::try_from(Map::HashOfMaps(data))?;
        if publish {
            let inner = MapData::create(self.template.clone(), self.name, Some(self.btf.as_fd()))?;
            outer.insert(&page, &inner, 1)
        } else {
            match outer.remove(&page) {
                Err(MapError::SyscallError(e))
                    if e.io_error.raw_os_error() == Some(libc::ENOENT) =>
                {
                    Ok(())
                }
                result => result,
            }
        }
    }
}

static DIRECTORY_WORKERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);

async fn update_directories(
    tables: &Arc<[Directory; 4]>,
    page: u32,
    publish: bool,
) -> Result<(), String> {
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..tables.len() {
        let permit = DIRECTORY_WORKERS.acquire().await.map_err(error)?;
        let tables = tables.clone();
        tasks.spawn_blocking(move || {
            let _permit = permit;
            tables[index].change(page, publish)
        });
    }
    let mut errors = Vec::new();
    while let Some(result) = tasks.join_next().await {
        if let Err(e) = result
            .map_err(error)
            .and_then(|result| result.map_err(error))
        {
            errors.push(e);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join(", "))
    }
}

type PageGuard = tokio::sync::OwnedMutexGuard<usize>;

pub(super) struct Pages {
    directories: Arc<[Directory; 4]>,
    users: Box<[OnceLock<Arc<tokio::sync::Mutex<usize>>>]>,
}

impl Pages {
    pub(super) fn new(tables: [Directory; 4]) -> Self {
        Self {
            directories: Arc::new(tables),
            users: (0..types::SHARDS).map(|_| OnceLock::new()).collect(),
        }
    }

    pub(super) async fn lock(&self, page: u32) -> PageGuard {
        self.users[page as usize]
            .get_or_init(Default::default)
            .clone()
            .lock_owned()
            .await
    }

    // Keep ownership of the page until all four kernel grace periods have completed.
    pub(super) async fn change(
        &self,
        page: u32,
        guard: PageGuard,
        publish: bool,
    ) -> Result<PageGuard, String> {
        let tables = self.directories.clone();
        tokio::spawn(async move {
            if let Err(e) = update_directories(&tables, page, publish).await {
                if publish {
                    update_directories(&tables, page, false)
                        .await
                        .map_err(|cleanup| format!("{e}; shard cleanup: {cleanup}"))?;
                }
                return Err(e);
            }
            Ok(guard)
        })
        .await
        .map_err(error)?
    }
}

type Inner<K, V> = Table<MapData, K, V>;

pub(super) struct Sharded<K, V> {
    outer: HashOfMaps<MapData, u32, Inner<K, V>>,
    pub(super) directory: Directory,
    cached: Option<(u32, Inner<K, V>)>,
}

impl<K: ShardKey, V: Pod> Sharded<K, V> {
    fn open(&mut self, key: &K) -> Result<&mut Inner<K, V>, MapError> {
        let page = types::shard(key.address());
        if self.cached.as_ref().map(|(id, _)| *id) != Some(page) {
            self.cached = Some((page, self.outer.get(&page, 0)?));
        }
        Ok(&mut self.cached.as_mut().unwrap().1)
    }
    pub(super) fn forget(&mut self, page: u32) {
        if self.cached.as_ref().is_some_and(|(id, _)| *id == page) {
            self.cached = None;
        }
    }
    pub(super) fn insert(&mut self, key: &K, value: &V, flags: u64) -> Result<(), MapError> {
        self.open(key)?.insert(key, value, flags)
    }
    pub(super) fn remove(&mut self, key: &K) -> Result<(), MapError> {
        self.open(key)?.remove(key)
    }
    #[cfg(test)]
    pub(super) fn get(&self, key: &K, flags: u64) -> Result<V, MapError> {
        self.outer
            .get(&types::shard(key.address()), 0)?
            .get(key, flags)
    }
}
