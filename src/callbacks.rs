// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Keep host state on the application side. The runtime knows only numeric
//! references for a principal and an admitted call, and retires them on drop.
use crate::{
    abi::{self, Message},
    *,
};
use serde_json::{Value as J, json};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock, Weak},
    time::{Duration, Instant},
};
use tokio::runtime::Handle;

struct Authorized {
    session: SessionInfo,
    open: Open,
    admission: Admission,
}
#[derive(Default)]
struct State {
    stop: HashMap<u64, CancellationToken>,
    users: HashMap<u64, Principal>,
    accepted: HashMap<u64, Authorized>,
}
struct Endpoint {
    host: Arc<dyn Host>,
    runtime: Handle,
    state: Mutex<State>,
}
fn endpoints() -> &'static Mutex<HashMap<u64, Weak<Endpoint>>> {
    static HOSTS: OnceLock<Mutex<HashMap<u64, Weak<Endpoint>>>> = OnceLock::new();
    HOSTS.get_or_init(Mutex::default)
}

pub(crate) struct Binding {
    pub id: u64,
    endpoint: Arc<Endpoint>,
}
impl Binding {
    pub fn register(host: Arc<dyn Host>) -> Result<Self> {
        let id = abi::fresh();
        let endpoint = Arc::new(Endpoint {
            runtime: Handle::try_current().map_err(|_| Code::Internal)?,
            host,
            state: Mutex::default(),
        });
        endpoints()
            .lock()
            .unwrap()
            .insert(id, Arc::downgrade(&endpoint));
        Ok(Self { id, endpoint })
    }
}
impl Drop for Binding {
    fn drop(&mut self) {
        endpoints().lock().unwrap().remove(&self.id);
        let state = std::mem::take(&mut *self.endpoint.state.lock().unwrap());
        for token in state.stop.into_values() {
            token.cancel();
        }
    }
}

struct Reply(Option<u64>);
impl Reply {
    fn send(mut self, v: Result<J>) {
        if let Some(id) = self.0.take() {
            abi::reply(id, v)
        }
    }
}
impl Drop for Reply {
    fn drop(&mut self) {
        if let Some(id) = self.0.take() {
            abi::reply(id, Err(Code::Internal));
        }
    }
}

pub(crate) fn deliver(m: Message) {
    let endpoint = endpoints()
        .lock()
        .unwrap()
        .get(&m.host)
        .and_then(Weak::upgrade);
    let Some(e) = endpoint else {
        if (2..=5).contains(&m.kind) {
            abi::reply(m.id, Err(Code::Cancelled))
        }
        return;
    };
    if m.kind == 7 {
        let (token, user, call) = {
            let mut state = e.state.lock().unwrap();
            (
                state.stop.remove(&m.id),
                state.users.remove(&m.id),
                state.accepted.remove(&m.id),
            )
        };
        if let Some(stop) = token {
            stop.cancel()
        }
        drop((user, call));
        return;
    }
    if m.kind == 6 {
        if let Ok(closed) = abi::decode(&m.meta) {
            let host = e.host.clone();
            e.runtime.spawn(async move {
                host.close(closed);
            });
        }
        return;
    }
    let token = CancellationToken::new();
    e.state.lock().unwrap().stop.insert(m.id, token.clone());
    let rt = e.runtime.clone();
    let reply = Reply(Some(m.id));
    rt.spawn(async move {
        let result = tokio::select! {
            biased;
            _=token.cancelled()=>Err(Code::Cancelled),
            returned=e.execute(m,token.clone())=>returned
        };
        reply.send(result);
    });
}

impl Endpoint {
    fn user(&self, value: &J) -> Result<Option<Principal>> {
        if value.is_null() {
            return Ok(None);
        }
        self.state
            .lock()
            .unwrap()
            .users
            .get(&abi::decode(value)?)
            .cloned()
            .map(Some)
            .ok_or(Code::Revoked)
    }
    fn watch(&self, id: u64, stop: CancellationToken, revoked: CancellationToken) {
        self.runtime.spawn(async move {
            tokio::select! {
                _=stop.cancelled()=>{},
                _=revoked.cancelled()=>{let _=abi::unit(111,id,&J::Null);}
            }
        });
    }
    async fn execute(&self, mut m: Message, stop: CancellationToken) -> Result<J> {
        let id = m.id;
        match m.kind {
            2 => {
                let peer = Peer::decode(&m.meta["peer"])?;
                self.host
                    .verify_endpoint(&peer, abi::decode(&m.meta["role"])?)
                    .await?;
            }
            3 => {
                let creds =
                    Credentials::new(abi::decode::<String>(&m.meta["scheme"])?, m.take_data());
                let old = self.user(&m.meta["previous"])?;
                let peer = Peer::decode(&m.meta["peer"])?;
                let principal = self
                    .host
                    .authenticate(&peer, abi::decode(&m.meta["role"])?, &creds, old.as_ref())
                    .await?;
                let response = json!({"binding":principal.binding,"session_id":principal.session_id,
                    "ttl_ms":principal.expires_in_ms});
                let mut s = self.state.lock().unwrap();
                if !s.stop.contains_key(&id) || principal.revoked.is_cancelled() {
                    return Err(Code::Revoked);
                }
                self.watch(id, stop, principal.revoked.clone());
                s.users.insert(id, principal);
                return Ok(response);
            }
            4 => {
                let session = SessionInfo {
                    role: abi::decode(&m.meta["role"])?,
                    peer: Peer::decode(&m.meta["peer"])?,
                    session_id: abi::decode(&m.meta["session_id"])?,
                    principal: self.user(&m.meta["principal"])?,
                    leases: Leases::borrowed(m.object),
                };
                let open = abi::decode(&m.meta["open"])?;
                let admission = self.host.authorize(&session, &open).await?;
                if (open.protection == Protection::EndToEnd) != admission.ciphertext.is_some() {
                    return Err(Code::Forbidden);
                }
                let response = json!({"request_id":admission.request_id,"budget_ms":admission.budget_ms,
                    "limits":admission.limits.json()?,"ciphertext":admission.ciphertext.is_some()});
                let mut s = self.state.lock().unwrap();
                if !s.stop.contains_key(&id) || admission.revoked.is_cancelled() {
                    return Err(Code::Revoked);
                }
                self.watch(id, stop, admission.revoked.clone());
                s.accepted.insert(
                    id,
                    Authorized {
                        session,
                        open,
                        admission,
                    },
                );
                return Ok(response);
            }
            5 => {
                let key: u64 = abi::decode(&m.meta["admission"])?;
                let Some(Authorized {
                    session,
                    open,
                    mut admission,
                }) = self.state.lock().unwrap().accepted.remove(&key)
                else {
                    return Err(Code::Forbidden);
                };
                let channel = abi::decode(&m.meta["channel"])?;
                let mut stream = Stream::borrowed(m.object, channel, admission.request_id.clone());
                let protected = admission.ciphertext.take();
                let budget: u32 = abi::decode(&m.meta["budget_ms"])?;
                admission.budget_ms = budget.min(admission.budget_ms);
                if stop.is_cancelled() || admission.revoked.is_cancelled() {
                    return Err(Code::Revoked);
                }
                let call = Call {
                    session,
                    open,
                    channel,
                    admission,
                    cancelled: stop,
                    deadline: Instant::now() + Duration::from_millis(budget.into()),
                };
                match (
                    protected,
                    m.meta["ciphertext"].as_bool(),
                    call.open.protection,
                ) {
                    (Some(handler), Some(true), Protection::EndToEnd) => {
                        handler.dispatch_ciphertext(call, &mut stream).await?
                    }
                    (None, Some(false), Protection::Transport) => {
                        self.host.dispatch(call, &mut stream).await?
                    }
                    _ => return Err(Code::Forbidden),
                }
            }
            _ => return Err(Code::Protocol),
        }
        Ok(J::Null)
    }
}
