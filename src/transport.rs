// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

use crate::{
    abi::{self, Handle, Message, Pending},
    callbacks::Binding,
    *,
};
use serde_json::{Value as J, json};
use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

pub struct Server {
    handle: Handle,
    addr: SocketAddr,
}
pub struct Incoming {
    handle: Handle,
}
#[derive(Clone)]
pub struct Connection(Arc<Inner>);
struct Inner {
    handle: Arc<Handle>,
    peer: Peer,
    session: String,
    limits: Limits,
    _binding: Option<Binding>,
}

impl Server {
    /// Bind the project's default UDP/TCP port using the selected paths.
    pub async fn bind_default(ip: std::net::IpAddr, cfg: ServerConfig) -> ConnectResult<Self> {
        Self::bind(SocketAddr::new(ip, address::DEFAULT_PORT), cfg).await
    }
    pub async fn bind(addr: SocketAddr, cfg: ServerConfig) -> ConnectResult<Self> {
        let opts = json!({"address":addr,"role":cfg.role,"settings":cfg.settings.json()?,
            "client_trust":cfg.client_trust.map(|x|x.json()),"identity":cfg.identity.json()});
        let mut m = Pending::start(1, 0, opts, &[])?
            .raw()
            .await
            .map_err(ConnectError::from_status)?;
        Ok(Self {
            addr: abi::decode(&m.meta["address"])?,
            handle: m.take_object()?,
        })
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }
    pub async fn accept(&self) -> ConnectResult<Incoming> {
        let mut m = Pending::start(2, self.handle.id, J::Null, &[])?
            .raw()
            .await
            .map_err(ConnectError::from_status)?;
        Ok(Incoming {
            handle: m.take_object()?,
        })
    }
}
impl Incoming {
    pub async fn authenticate(self, host: Arc<dyn Host>) -> ConnectResult<Connection> {
        let b = Binding::register(host)?;
        let m = Pending::start(3, self.handle.id, json!({"host":b.id}), &[])?
            .raw()
            .await
            .map_err(ConnectError::from_status)?;
        Connection::from_message(m, Some(b))
    }
}
impl ClientConfig {
    pub async fn connect(&self, creds: Credentials) -> ConnectResult<Connection> {
        self.connect_with(creds, None).await
    }
    pub async fn connect_with(
        &self,
        creds: Credentials,
        host: Option<Arc<dyn Host>>,
    ) -> ConnectResult<Connection> {
        let b = host.map(Binding::register).transpose()?;
        let mut opts = json!({"host":b.as_ref().map_or(0,|b|b.id),"role":self.role,"settings":self.settings.json()?,
            "address":self.address,"server_name":self.server_name,"trust":self.trust.json(),"scheme":creds.scheme});
        if let Some(i) = &self.identity {
            opts["identity"] = i.json();
        }
        let m = Pending::start(4, 0, opts, &creds.proof)?
            .raw()
            .await
            .map_err(ConnectError::from_status)?;
        Connection::from_message(m, b)
    }
}

#[derive(Clone)]
pub struct Leases(Arc<Handle>);
impl Leases {
    pub(crate) fn borrowed(id: u64) -> Self {
        Self(Arc::new(Handle::borrowed(id)))
    }
    pub fn ready(&self) -> bool {
        abi::control(107, self.0.id, &J::Null).ok() == Some(J::Bool(true))
    }
    pub fn bind_instance(&self, reference: impl Into<String>) -> Result<()> {
        abi::unit(106, self.0.id, &json!({"reference":reference.into()}))
    }
}
#[derive(Debug, Default, Clone, Copy)]
pub struct Stats {
    pub active_channels: usize,
    pub quic_rtt: Option<Duration>,
    pub send_fragment_max: u32,
    pub opened_channels: u64,
    pub data_sent: u64,
    pub data_received: u64,
    pub probes_sent: u64,
    pub pongs_received: u64,
}

impl Connection {
    pub(crate) fn from_message(mut m: Message, binding: Option<Binding>) -> ConnectResult<Self> {
        let peer = Peer::decode(&m.meta["peer"])?;
        let limits = abi::decode(&m.meta)?;
        let session = abi::decode(&m.meta["session_id"])?;
        Ok(Self(Arc::new(Inner {
            handle: Arc::new(m.take_object()?),
            peer,
            limits,
            session,
            _binding: binding,
        })))
    }
    fn id(&self) -> u64 {
        self.0.handle.id
    }
    pub fn peer(&self) -> &Peer {
        &self.0.peer
    }
    pub fn session_id(&self) -> &str {
        &self.0.session
    }
    pub fn limits(&self) -> Limits {
        self.0.limits
    }
    pub fn leases(&self) -> Leases {
        Leases(self.0.handle.clone())
    }
    pub fn is_closed(&self) -> bool {
        abi::control(103, self.id(), &J::Null).ok() != Some(J::Bool(false))
    }
    pub fn close(&self) {
        let _ = abi::unit(102, self.id(), &J::Null);
    }
    pub async fn closed(&self) -> Code {
        match Pending::start(12, self.id(), J::Null, &[]) {
            Ok(mut p) => p.wait().await.err().unwrap_or(Code::OutcomeUnknown),
            Err(e) => e,
        }
    }
    pub fn stats(&self) -> Stats {
        let Ok(s) = abi::control(112, self.id(), &J::Null) else {
            return Stats::default();
        };
        let n = |key: &str| s[key].as_u64().unwrap_or(0);
        Stats {
            active_channels: n("active_channels") as usize,
            quic_rtt: s["quic_rtt_us"].as_u64().map(Duration::from_micros),
            send_fragment_max: n("send_fragment_max") as u32,
            opened_channels: n("opened_channels"),
            data_sent: n("data_sent"),
            data_received: n("data_received"),
            probes_sent: n("probes_sent"),
            pongs_received: n("pongs_received"),
        }
    }
    pub fn send_lease(&self, l: Lease) -> Result<()> {
        abi::unit(108, self.id(), &json!(l))
    }
    pub fn go_away(&self, reason: impl Into<String>, drain_ms: u32) -> Result<()> {
        abi::unit(
            109,
            self.id(),
            &json!({"reason":reason.into(),"drain_ms":drain_ms}),
        )
    }
    pub async fn reauthenticate(&self, c: Credentials) -> Result<()> {
        Pending::start(11, self.id(), json!({"scheme":c.scheme}), &c.proof)?
            .wait()
            .await?;
        Ok(())
    }
    pub async fn open(&self, o: Open) -> Result<Stream> {
        self.open_with(o, CallLimits::default()).await
    }
    pub async fn open_with(&self, o: Open, l: CallLimits) -> Result<Stream> {
        if o.protection != Protection::Transport {
            return Err(Code::Forbidden);
        }
        self.open_inner(5, o, l).await
    }
    /// The caller must supply authenticated ciphertext from an end-to-end protocol.
    pub async fn open_ciphertext(&self, o: Open, l: CallLimits) -> Result<Stream> {
        if o.protection != Protection::EndToEnd {
            return Err(Code::Forbidden);
        }
        self.open_inner(6, o, l).await
    }
    async fn open_inner(&self, cmd: u32, o: Open, l: CallLimits) -> Result<Stream> {
        let mut m = Pending::start(cmd, self.id(), json!({"open":o,"limits":l.json()?}), &[])?
            .wait()
            .await?;
        let channel = abi::decode(&m.meta["channel"])?;
        let request = abi::decode(&m.meta["request_id"])?;
        Ok(Stream::new(m.take_object()?, channel, request))
    }
    pub async fn unary(&self, o: Open, body: impl Into<Bytes>) -> Result<Bytes> {
        let data = body.into();
        let mut m = Pending::start(14, self.id(), json!(o), &data)?
            .wait()
            .await?;
        Ok(Bytes::from(m.take_data()))
    }
}

pub struct Stream {
    tx: Sender,
    rx: Receiver,
    handle: Handle,
    channel: u64,
    request: Option<String>,
    wait: OnceLock<(CancellationToken, CancellationToken)>,
}
pub struct Fragment {
    pub bytes: Bytes,
    pub eom: bool,
}
pub struct Sender(u64);
pub struct Receiver {
    id: u64,
    read: Option<(u32, Pending)>,
}
impl Stream {
    fn new(handle: Handle, channel: u64, request: Option<String>) -> Self {
        let id = handle.id;
        Self {
            tx: Sender(id),
            rx: Receiver { id, read: None },
            handle,
            channel,
            request,
            wait: OnceLock::new(),
        }
    }
    pub(crate) fn borrowed(id: u64, channel: u64, request: String) -> Self {
        Self::new(Handle::borrowed(id), channel, Some(request))
    }
    pub fn id(&self) -> u64 {
        self.channel
    }
    pub fn request_id(&self) -> Option<String> {
        self.request.clone()
    }
    pub fn parts(&mut self) -> (&mut Sender, &mut Receiver) {
        (&mut self.tx, &mut self.rx)
    }
    pub async fn send(&mut self, b: impl Into<Bytes>) -> Result<()> {
        self.tx.send(b).await
    }
    pub async fn recv(&mut self) -> Result<Option<Bytes>> {
        self.rx.recv().await
    }
    pub async fn send_fragment(&mut self, b: impl Into<Bytes>, eom: bool) -> Result<()> {
        self.tx.send_fragment(b, eom).await
    }
    pub async fn recv_fragment(&mut self) -> Result<Option<Fragment>> {
        self.rx.recv_fragment().await
    }
    pub fn finish(&mut self) -> Result<()> {
        self.tx.finish()
    }
    pub fn cancel(&self) {
        self.tx.cancel()
    }
    pub fn cancelled(&self) -> CancellationToken {
        let id = self.handle.id;
        self.wait
            .get_or_init(|| {
                let done = CancellationToken::new();
                let stop = CancellationToken::new();
                let token = done.clone();
                let drop_signal = stop.clone();
                tokio::spawn(async move {
                    if let Ok(mut p) = Pending::start(13, id, J::Null, &[]) {
                        tokio::select! {_=drop_signal.cancelled()=>{},_=p.wait()=>{}}
                    }
                    token.cancel();
                });
                (done, stop)
            })
            .0
            .child_token()
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        if let Some((_, stop)) = self.wait.get() {
            stop.cancel();
        }
    }
}
impl Sender {
    pub async fn send(&mut self, b: impl Into<Bytes>) -> Result<()> {
        Pending::start(7, self.0, J::Null, &b.into())?
            .wait()
            .await?;
        Ok(())
    }
    pub async fn send_fragment(&mut self, b: impl Into<Bytes>, eom: bool) -> Result<()> {
        Pending::start(8, self.0, json!({"eom":eom}), &b.into())?
            .wait()
            .await?;
        Ok(())
    }
    pub fn finish(&mut self) -> Result<()> {
        abi::unit(104, self.0, &J::Null)
    }
    pub fn cancel(&self) {
        let _ = abi::unit(105, self.0, &J::Null);
    }
}
impl Receiver {
    // Preserve a pending read when select! temporarily drops the caller's future.
    async fn receive(&mut self, cmd: u32) -> Result<Message> {
        if self.read.is_none() {
            self.read = Some((cmd, Pending::start(cmd, self.id, J::Null, &[])?));
        }
        let (active, p) = self.read.as_mut().ok_or(Code::Internal)?;
        if *active != cmd {
            return Err(Code::InvalidArgument);
        }
        let result = p.wait().await;
        self.read = None;
        result
    }
    pub async fn recv(&mut self) -> Result<Option<Bytes>> {
        let mut m = self.receive(9).await?;
        if m.status == 1 {
            return Ok(None);
        }
        Ok(Some(Bytes::from(m.take_data())))
    }
    pub async fn recv_fragment(&mut self) -> Result<Option<Fragment>> {
        let mut m = self.receive(10).await?;
        if m.status == 1 {
            return Ok(None);
        }
        Ok(Some(Fragment {
            eom: abi::decode(&m.meta["eom"])?,
            bytes: Bytes::from(m.take_data()),
        }))
    }
}
