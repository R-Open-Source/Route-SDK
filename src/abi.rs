// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Unsafe code is confined to the C representation and the eight v1 functions.
//! No callback executes on a transport worker. A single poller hands work back to
//! the Tokio runtime of the application which registered each host.
use crate::{Code, Result, callbacks};
use serde::de::DeserializeOwned;
use serde_json::Value as J;
use std::{
    collections::HashMap,
    ffi::c_void,
    mem::MaybeUninit,
    ptr, slice,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::oneshot;
use zeroize::{Zeroize, Zeroizing};

#[repr(C)]
#[derive(Copy, Clone)]
struct Span {
    data: *const u8,
    len: usize,
}
impl Span {
    fn new(bytes: &[u8]) -> Self {
        Self {
            data: bytes.as_ptr(),
            len: bytes.len(),
        }
    }
    unsafe fn read(&self) -> &[u8] {
        if self.len == 0 {
            return &[];
        }
        // SAFETY: output spans returned by Route remain valid until event disposal.
        unsafe { slice::from_raw_parts(self.data, self.len) }
    }
}
#[repr(C)]
struct Event {
    kind: u32,
    status: i32,
    id: u64,
    host: u64,
    object: u64,
    meta: Span,
    data: Span,
    owner: *mut c_void,
}
impl Drop for Event {
    fn drop(&mut self) {
        // SAFETY: this type is constructed only after a successful poll/control.
        unsafe { route_v1_dispose(self) }
    }
}
unsafe extern "C" {
    fn route_v1_abi() -> u32;
    fn route_v1_create() -> u64;
    fn route_v1_start(engine: u64, op: u32, id: u64, obj: u64, meta: Span, data: Span) -> i32;
    fn route_v1_poll(engine: u64, timeout: u32, out: *mut Event) -> i32;
    fn route_v1_reply(engine: u64, id: u64, rc: i32, v: Span) -> i32;
    fn route_v1_control(engine: u64, op: u32, obj: u64, meta: Span, out: *mut Event) -> i32;
    fn route_v1_dispose(event: *mut Event);
}

pub fn version() -> u32 {
    // SAFETY: version has no parameters.
    unsafe { route_v1_abi() }
}
pub(crate) fn decode<T: DeserializeOwned>(v: &J) -> Result<T> {
    serde_json::from_value(v.clone()).map_err(|_| Code::Internal)
}
pub(crate) fn fresh() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}
pub(crate) struct Message {
    pub kind: u32,
    pub status: i32,
    pub id: u64,
    pub host: u64,
    pub object: u64,
    pub meta: J,
    pub data: Zeroizing<Vec<u8>>,
}
impl Message {
    fn from_event(e: Event) -> Self {
        // SAFETY: take private copies before e is dropped. Empty spans are permitted.
        let (meta, bytes) = unsafe { (e.meta.read(), e.data.read()) };
        let meta = if meta.is_empty() {
            Ok(J::Null)
        } else {
            serde_json::from_slice(meta)
        };
        Self {
            kind: e.kind,
            status: if meta.is_ok() { e.status } else { -16 },
            id: e.id,
            host: e.host,
            object: e.object,
            meta: meta.unwrap_or_default(),
            data: Zeroizing::new(bytes.to_vec()),
        }
    }
    pub fn take_object(&mut self) -> Result<Handle> {
        let n = std::mem::take(&mut self.object);
        if n == 0 {
            return Err(Code::Internal);
        }
        Ok(Handle::owned(n))
    }
    pub fn take_data(&mut self) -> Vec<u8> {
        std::mem::take(&mut *self.data)
    }
}
impl Drop for Message {
    fn drop(&mut self) {
        // If a future was cancelled after the runtime allocated an object, release it here.
        if self.kind == 1 && self.object != 0 {
            release(self.object);
        }
    }
}

type Waiters = Mutex<HashMap<u64, oneshot::Sender<Message>>>;
fn waiters() -> &'static Waiters {
    static MAP: OnceLock<Waiters> = OnceLock::new();
    MAP.get_or_init(Mutex::default)
}
fn engine() -> std::result::Result<u64, i32> {
    static ENGINE: OnceLock<u64> = OnceLock::new();
    let id = *ENGINE.get_or_init(|| {
        if version() >> 16 != 1 {
            return 0;
        }
        // SAFETY: the engine is process-scoped and the poller runs for its lifetime.
        let id = unsafe { route_v1_create() };
        if id != 0
            && std::thread::Builder::new()
                .name("route-events".into())
                .spawn(move || poll(id))
                .is_err()
        {
            return 0;
        }
        id
    });
    if id == 0 { Err(-16) } else { Ok(id) }
}
fn poll(id: u64) {
    loop {
        let mut event = MaybeUninit::<Event>::uninit();
        // SAFETY: the runtime initializes out only on success.
        let rc = unsafe { route_v1_poll(id, 60_000, event.as_mut_ptr()) };
        if rc == 2 {
            continue;
        }
        if rc != 0 {
            waiters().lock().unwrap().clear();
            break;
        }
        // SAFETY: rc == 0 establishes a unique owner.
        let msg = Message::from_event(unsafe { event.assume_init() });
        if msg.kind == 1 {
            let tx = waiters().lock().unwrap().remove(&msg.id);
            if let Some(tx) = tx {
                let _ = tx.send(msg);
            }
        } else {
            callbacks::deliver(msg);
        }
    }
}
fn bytes(v: &J) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(if v.is_null() {
        vec![]
    } else {
        v.to_string().into_bytes()
    })
}
pub(crate) fn control(op: u32, obj: u64, v: &J) -> std::result::Result<J, i32> {
    let mut out = MaybeUninit::<Event>::uninit();
    let meta = bytes(v);
    // SAFETY: meta and out are live for the duration of this synchronous call.
    let rc = unsafe { route_v1_control(engine()?, op, obj, Span::new(&meta), out.as_mut_ptr()) };
    if rc != 0 {
        return Err(rc);
    }
    // SAFETY: the out event was initialized on success.
    let mut m = Message::from_event(unsafe { out.assume_init() });
    Ok(m.meta.take())
}
pub(crate) fn unit(op: u32, obj: u64, v: &J) -> Result<()> {
    let e = engine().map_err(Code::from_status)?;
    let meta = bytes(v);
    // SAFETY: no output is requested, and input is copied before returning.
    let rc = unsafe { route_v1_control(e, op, obj, Span::new(&meta), ptr::null_mut()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(Code::from_status(rc))
    }
}
pub(crate) fn reply(id: u64, response: Result<J>) {
    let (rc, v) = match response {
        Ok(v) => (0, v),
        Err(c) => (c.status(), J::Null),
    };
    let b = bytes(&v);
    if let Ok(e) = engine() {
        // SAFETY: the reply is copied synchronously. Late replies are ignored.
        unsafe {
            route_v1_reply(e, id, rc, Span::new(&b));
        }
    }
}

pub struct Pending {
    id: u64,
    rx: oneshot::Receiver<Message>,
}
impl Pending {
    pub(crate) fn start(cmd: u32, obj: u64, mut v: J, data: &[u8]) -> Result<Self> {
        let e = engine().map_err(Code::from_status)?;
        let id = fresh();
        let meta = bytes(&v);
        if let Some(J::String(key)) = v.pointer_mut("/identity/key") {
            key.zeroize();
        }
        let (tx, rx) = oneshot::channel();
        waiters().lock().unwrap().insert(id, tx);
        // SAFETY: both spans remain valid until the request has been copied.
        let rc = unsafe { route_v1_start(e, cmd, id, obj, Span::new(&meta), Span::new(data)) };
        if rc != 0 {
            waiters().lock().unwrap().remove(&id);
            return Err(Code::from_status(rc));
        }
        Ok(Self { id, rx })
    }
    pub async fn raw(&mut self) -> std::result::Result<Message, i32> {
        let msg = (&mut self.rx).await.map_err(|_| -12)?;
        if msg.status < 0 {
            Err(msg.status)
        } else {
            Ok(msg)
        }
    }
    pub async fn wait(&mut self) -> Result<Message> {
        self.raw().await.map_err(Code::from_status)
    }
}
impl Drop for Pending {
    fn drop(&mut self) {
        let waiting = waiters().lock().unwrap().remove(&self.id).is_some();
        if waiting {
            let _ = unit(110, self.id, &J::Null);
        }
    }
}

pub(crate) struct Handle {
    pub id: u64,
    owned: bool,
}
impl Handle {
    fn owned(id: u64) -> Self {
        Self { id, owned: true }
    }
    pub fn borrowed(id: u64) -> Self {
        Self { id, owned: false }
    }
}
fn release(id: u64) {
    let _ = unit(101, id, &J::Null);
}
impl Drop for Handle {
    fn drop(&mut self) {
        if self.owned {
            release(self.id)
        }
    }
}
