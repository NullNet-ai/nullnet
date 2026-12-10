//! Directional packet keys and authenticated delivery bindings for live edges.
use aya::{
    Ebpf,
    maps::{HashMap, MapData},
    programs::SchedClassifier,
};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::{
    io,
    os::fd::{AsFd, AsRawFd},
    sync::{LazyLock, Mutex},
};

type Table<K, V> = HashMap<MapData, K, V>;

struct State {
    tx: Table<u64, [u64; 6]>,
    rx: Table<u64, [u64; 262]>,
    send: Table<u32, u64>,
    receive: Table<[u64; 2], u32>,
    object: Ebpf,
}

static STATE: LazyLock<Result<Mutex<State>, String>> = LazyLock::new(|| {
    let mut object = crate::load_edge_crypto()?;
    macro_rules! table {
        ($name:literal) => {
            Table::try_from(object.take_map($name).ok_or($name)?)
                .map_err(|e| format!("{}: {e}", $name))?
        };
    }
    Ok(Mutex::new(State {
        tx: table!("TX"),
        rx: table!("RX"),
        send: table!("TX_BINDINGS"),
        receive: table!("RX_BINDINGS"),
        object,
    }))
});

fn state() -> io::Result<&'static Mutex<State>> {
    STATE
        .as_ref()
        .map_err(|error| io::Error::other(error.clone()))
}

pub(crate) fn initialize() -> io::Result<()> {
    state().map(|_| ())
}

pub(super) fn key<const N: usize>(master: &[u8; 32], direction: u64) -> [u64; N] {
    let mut mac = Hmac::<Sha256>::new_from_slice(master).expect("32-byte HMAC key");
    mac.update(b"Nullnet edge ChaCha20-Poly1305 v1");
    mac.update(&direction.to_be_bytes());
    let mut words = [0; N];
    for (out, bytes) in words
        .iter_mut()
        .zip(mac.finalize().into_bytes().as_chunks::<8>().0)
    {
        *out = u64::from_ne_bytes(*bytes);
    }
    words
}

pub(super) struct Binding {
    tx: u64,
    rx: u64,
    carrier: u32,
    inbound: [u64; 2],
}

impl Binding {
    pub(super) fn sequences(&self) -> Result<(u64, u64), String> {
        let state = state().map_err(|error| error.to_string())?.lock().unwrap();
        let tx = state
            .tx
            .get(&self.tx, 4)
            .map_err(|error| error.to_string())?;
        let rx = state
            .rx
            .get(&self.rx, 4)
            .map_err(|error| error.to_string())?;
        Ok((tx[5], rx[5]))
    }
}

impl Drop for Binding {
    fn drop(&mut self) {
        let mut state = state().unwrap().lock().unwrap();
        for result in [
            state.send.remove(&self.carrier),
            state.receive.remove(&self.inbound),
            state.tx.remove(&self.tx),
            state.rx.remove(&self.rx),
        ] {
            if let Err(error) = result {
                eprintln!("Edge crypto cleanup failed: {error}");
            }
        }
    }
}

pub(super) fn install(
    id: u32,
    client: bool,
    master: &[u8; 32],
    carrier: u32,
    delivery: u32,
) -> io::Result<Binding> {
    let tx = u64::from(id) * 2 + u64::from(client);
    let rx = tx ^ 1;
    let mut suffix = [0; 8];
    suffix[..4].copy_from_slice(&carrier.to_ne_bytes());
    let inbound = [rx, u64::from_ne_bytes(suffix)];
    let mut state = state()?.lock().unwrap();
    let fd = |name| -> io::Result<i32> {
        let prog: &SchedClassifier = state
            .object
            .program(name)
            .ok_or_else(|| io::Error::other("missing edge classifier"))?
            .try_into()
            .map_err(io::Error::other)?;
        Ok(prog.fd().map_err(io::Error::other)?.as_fd().as_raw_fd())
    };
    super::endpoint_tc::attach_crypto(carrier, fd("edge_open")?, fd("edge_seal")?)?;
    state
        .tx
        .insert(&tx, &key(master, tx), 1)
        .map_err(io::Error::other)?;
    if let Err(e) = state.rx.insert(&rx, &key(master, rx), 1) {
        state.tx.remove(&tx).map_err(io::Error::other)?;
        return Err(io::Error::other(e));
    }
    if let Err(e) = state.receive.insert(&inbound, &delivery, 1) {
        state.rx.remove(&rx).map_err(io::Error::other)?;
        state.tx.remove(&tx).map_err(io::Error::other)?;
        return Err(io::Error::other(e));
    }
    if let Err(e) = state.send.insert(&carrier, &tx, 1) {
        state.receive.remove(&inbound).map_err(io::Error::other)?;
        state.rx.remove(&rx).map_err(io::Error::other)?;
        state.tx.remove(&tx).map_err(io::Error::other)?;
        return Err(io::Error::other(e));
    }
    Ok(Binding {
        tx,
        rx,
        carrier,
        inbound,
    })
}
