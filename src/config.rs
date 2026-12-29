// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

use crate::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};
use std::{net::SocketAddr, sync::Arc, time::Duration};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Quic,
    TcpTls,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Paths {
    Quic,
    TcpTls,
    #[default]
    PreferQuic,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Suite {
    #[default]
    #[serde(rename = "aes256")]
    Aes256Gcm,
    #[serde(rename = "chacha20")]
    ChaCha20Poly1305,
}
impl Suite {
    pub fn name(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "TLS_AES_256_GCM_SHA384",
            Self::ChaCha20Poly1305 => "TLS_CHACHA20_POLY1305_SHA256",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct Limits {
    pub frame_max: u32,
    pub channels_max: u16,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            frame_max: 65536,
            channels_max: 32,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Settings {
    pub paths: Paths,
    pub suite: Suite,
    pub limits: Limits,
    pub adaptive_quic: bool,
    pub quic_wait: Duration,
    pub connect_timeout: Duration,
    pub probe_after: Duration,
    pub disconnect_after: Duration,
    pub assembly_bytes: u32,
    pub controls_per_second: u32,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            paths: Paths::PreferQuic,
            suite: Suite::default(),
            limits: Limits::default(),
            adaptive_quic: true,
            quic_wait: Duration::from_millis(1500),
            connect_timeout: Duration::from_secs(5),
            probe_after: Duration::from_secs(20),
            disconnect_after: Duration::from_secs(60),
            assembly_bytes: 16 * 1024 * 1024,
            controls_per_second: 65536,
        }
    }
}
impl Settings {
    pub(crate) fn json(&self) -> ConnectResult<Json> {
        let ms =
            |d: Duration| u32::try_from(d.as_millis()).map_err(|_| ConnectError::Configuration);
        Ok(
            json!({"paths":self.paths,"suite":self.suite,"frame_max":self.limits.frame_max,
            "channels_max":self.limits.channels_max,"adaptive_quic":self.adaptive_quic,
            "quic_wait_ms":ms(self.quic_wait)?,"connect_timeout_ms":ms(self.connect_timeout)?,
            "probe_after_ms":ms(self.probe_after)?,"disconnect_after_ms":ms(self.disconnect_after)?,
            "assembly_bytes":self.assembly_bytes,"controls_per_second":self.controls_per_second}),
        )
    }
}

#[derive(Clone, Default)]
pub struct RootCertStore(Vec<String>);
impl RootCertStore {
    pub fn empty() -> Self {
        Self::default()
    }
    pub fn add(&mut self, cert: CertificateDer<'_>) -> ConnectResult<()> {
        let encoded = B64.encode(cert.as_ref());
        abi::control(113, 0, &json!([&encoded])).map_err(ConnectError::from_status)?;
        self.0.push(encoded);
        Ok(())
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub(crate) fn json(&self) -> Json {
        json!(self.0)
    }
}
pub struct Identity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}
impl Identity {
    pub(crate) fn json(&self) -> Json {
        json!({"chain":self.chain.iter().map(|c|B64.encode(c.as_ref())).collect::<Vec<_>>(),
            "key":B64.encode(self.key.secret_der())})
    }
}
pub struct ClientConfig {
    pub address: SocketAddr,
    pub server_name: String,
    pub trust: RootCertStore,
    pub role: Role,
    pub identity: Option<Identity>,
    pub settings: Settings,
}
impl ClientConfig {
    pub fn new(address: SocketAddr, name: impl Into<String>, trust: RootCertStore) -> Self {
        Self {
            address,
            server_name: name.into(),
            trust,
            role: Role::Client,
            identity: None,
            settings: Settings::default(),
        }
    }
}
pub struct ServerConfig {
    pub identity: Identity,
    pub role: Role,
    pub client_trust: Option<RootCertStore>,
    pub settings: Settings,
}
impl ServerConfig {
    pub fn new(identity: Identity) -> Self {
        Self {
            identity,
            role: Role::Client,
            client_trust: None,
            settings: Settings::default(),
        }
    }
}

#[derive(Clone)]
pub struct Peer {
    pub address: SocketAddr,
    pub transport: Transport,
    pub suite: Suite,
    pub certificates: Arc<[CertificateDer<'static>]>,
}
impl Peer {
    pub fn alpn(&self) -> &'static [u8] {
        b"route/1"
    }
    pub fn tls_version(&self) -> &'static str {
        "TLS1.3"
    }
    pub(crate) fn decode(v: &Json) -> Result<Self> {
        let certificates = v["certificates"]
            .as_array()
            .ok_or(Code::Internal)?
            .iter()
            .map(|s| {
                B64.decode(s.as_str().ok_or(Code::Internal)?)
                    .map(CertificateDer::from)
                    .map_err(|_| Code::Internal)
            })
            .collect::<Result<Vec<_>>>()?
            .into();
        Ok(Self {
            address: abi::decode(&v["address"])?,
            transport: abi::decode(&v["transport"])?,
            suite: abi::decode(&v["suite"])?,
            certificates,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectError {
    Configuration,
    Network,
    Timeout,
    Security,
    Route(Code),
}
impl ConnectError {
    pub(crate) fn from_status(n: i32) -> Self {
        match n {
            -30 => Self::Configuration,
            -31 => Self::Network,
            -32 => Self::Timeout,
            -33 => Self::Security,
            _ => Self::Route(Code::from_status(n)),
        }
    }
}
impl From<Code> for ConnectError {
    fn from(c: Code) -> Self {
        Self::Route(c)
    }
}
impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Configuration => f.write_str("invalid Route configuration"),
            Self::Network => f.write_str("Route endpoint unavailable"),
            Self::Security => f.write_str("Route peer verification failed"),
            Self::Timeout => f.write_str("Route connection timed out"),
            Self::Route(c) => write!(f, "{c}"),
        }
    }
}
impl std::error::Error for ConnectError {}
pub type ConnectResult<T> = std::result::Result<T, ConnectError>;
