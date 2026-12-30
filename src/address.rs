// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Address APIs for Route SDK 1.0.0-pre.3. Parsing, issuance, verification,
//! anti-rollback state and dialing are provided by the native runtime.
use crate::{
    abi::{self, Handle, Message, Pending},
    callbacks::Binding,
    *,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};
use std::sync::Arc;
use zeroize::Zeroizing;

pub const DEFAULT_PORT: u16 = 8788;
pub type KeyId = [u8; 16];

/// This only classifies an address. It does not authenticate its source.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AddressKind {
    Direct { host: String, port: u16 },
    Encrypted,
    Id { id: String },
}

pub fn parse_address(uri: &str) -> ConnectResult<AddressKind> {
    let info = abi::control(114, 0, &json!({"address":uri})).map_err(ConnectError::from_status)?;
    Ok(abi::decode(&info)?)
}

async fn command(id: u64, meta: Json, data: &[u8]) -> ConnectResult<Message> {
    Pending::start(15, id, meta, data)?
        .raw()
        .await
        .map_err(ConnectError::from_status)
}

fn fixed<const N: usize>(v: &Json) -> ConnectResult<[u8; N]> {
    let bytes = B64
        .decode(v.as_str().ok_or(Code::Internal)?)
        .map_err(|_| Code::Internal)?;
    bytes.try_into().map_err(|_| Code::Internal.into())
}

/// Store the secret using the device or issuer keystore. Never log or transmit it.
pub struct GeneratedKey {
    pub public: [u8; 32],
    pub secret: Zeroizing<Vec<u8>>,
}

async fn generate(action: &str) -> ConnectResult<GeneratedKey> {
    let mut m = command(0, json!({"action":action}), &[]).await?;
    Ok(GeneratedKey {
        public: fixed(&m.meta["public"])?,
        secret: std::mem::take(&mut m.data),
    })
}
/// The secret is the raw 32-byte device key.
pub async fn generate_device_key() -> ConnectResult<GeneratedKey> {
    generate("generate_device").await
}
/// The secret is an Ed25519 PKCS#8 document, kept only on the issuer.
pub async fn generate_issuer_key() -> ConnectResult<GeneratedKey> {
    generate("generate_issuer").await
}
pub async fn new_endpoint_id() -> ConnectResult<String> {
    let m = command(0, json!({"action":"new_id"}), &[]).await?;
    Ok(abi::decode(&m.meta["id"])?)
}

/// Issuer input. Use a direct Route URI and the active TLS leaf DER.
/// Increase version whenever the destination, certificate, policy or expiry changes.
pub struct EndpointConfig<'a> {
    pub id: &'a str,
    pub target: &'a str,
    pub version: u64,
    pub expires_at: u64,
    pub server_name: Option<&'a str>,
    pub paths: Paths,
    pub leaf: &'a [u8],
}

pub struct IssuedAddress {
    pub address: String,
    pub issuer_public: [u8; 32],
}
impl EndpointConfig<'_> {
    /// Authenticate the device public key through the host's pairing flow first.
    pub async fn issue(
        &self,
        issuer_pkcs8: &[u8],
        device_public: &[u8; 32],
    ) -> ConnectResult<IssuedAddress> {
        let mut v = json!({"action":"issue","id":self.id, "target":self.target,
            "version":self.version,"expires_at":self.expires_at, "paths":self.paths,
            "leaf":B64.encode(self.leaf),"device_public":B64.encode(device_public)});
        if let Some(name) = self.server_name {
            v["server_name"] = json!(name);
        }
        let m = command(0, v, issuer_pkcs8).await?;
        Ok(IssuedAddress {
            address: abi::decode(&m.meta["address"])?,
            issuer_public: fixed(&m.meta["issuer_public"])?,
        })
    }
}

/// Keep in protected host storage, including revoked versions (null digest).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionMark {
    pub id: String,
    pub version: u64,
    pub digest: Option<String>,
}

/// One trust domain. Clones share the native handle. Restore marks before
/// installing addresses after a restart, and persist each accepted update.
#[derive(Clone)]
pub struct AddressBook(Arc<Handle>);

impl AddressBook {
    pub async fn new() -> ConnectResult<Self> {
        let mut m = command(0, json!({"action":"create"}), &[]).await?;
        Ok(Self(Arc::new(m.take_object()?)))
    }
    pub async fn add_device(&self, secret: &[u8]) -> ConnectResult<KeyId> {
        let m = command(self.0.id, json!({"action":"add_device"}), secret).await?;
        fixed(&m.meta["kid"])
    }
    pub async fn trust_issuer(&self, public: &[u8; 32]) -> ConnectResult<KeyId> {
        let m = command(
            self.0.id,
            json!({"action":"trust_issuer","public":B64.encode(public)}),
            &[],
        )
        .await?;
        fixed(&m.meta["kid"])
    }
    pub async fn remove_device(&self, id: KeyId) -> ConnectResult<()> {
        command(
            self.0.id,
            json!({"action":"remove_device","kid":B64.encode(id)}),
            &[],
        )
        .await?;
        Ok(())
    }
    pub async fn remove_issuer(&self, id: KeyId) -> ConnectResult<()> {
        command(
            self.0.id,
            json!({"action":"remove_issuer","kid":B64.encode(id)}),
            &[],
        )
        .await?;
        Ok(())
    }
    pub async fn install(&self, id: &str, encrypted: &str) -> ConnectResult<VersionMark> {
        let m = command(
            self.0.id,
            json!({"action":"install","id":id,"address":encrypted}),
            &[],
        )
        .await?;
        Ok(abi::decode(&m.meta)?)
    }
    pub async fn mark(&self, id: &str) -> ConnectResult<VersionMark> {
        let m = command(self.0.id, json!({"action":"mark","id":id}), &[]).await?;
        Ok(abi::decode(&m.meta)?)
    }
    pub async fn restore(&self, mark: &VersionMark) -> ConnectResult<()> {
        command(
            self.0.id,
            json!({"action":"restore","id":mark.id,"version":mark.version,"digest":mark.digest}),
            &[],
        )
        .await?;
        Ok(())
    }
    pub async fn revoke_through(&self, id: &str, version: u64) -> ConnectResult<()> {
        self.restore(&VersionMark {
            id: id.to_owned(),
            version,
            digest: None,
        })
        .await
    }
}

/// A host-provided authenticated directory. Return one device-specific encrypted URI.
#[async_trait]
pub trait EndpointDirectory: Send + Sync {
    async fn lookup(&self, id: &str) -> ConnectResult<String>;
}

/// URI dialer. Use an approved direct address or a trusted book for encrypted
/// and stable-ID connections. Keep credentials bound to their approved ID.
pub struct AddressClient {
    pub trust: RootCertStore,
    pub direct_server_name: Option<String>,
    pub book: Option<AddressBook>,
    pub expected_id: Option<String>,
    pub directory: Option<Arc<dyn EndpointDirectory>>,
    pub role: Role,
    pub identity: Option<Identity>,
    pub settings: Settings,
}
impl AddressClient {
    pub fn new(trust: RootCertStore) -> Self {
        Self {
            trust,
            direct_server_name: None,
            book: None,
            expected_id: None,
            directory: None,
            role: Role::Client,
            identity: None,
            settings: Settings::default(),
        }
    }
    pub async fn connect(&self, uri: &str, creds: Credentials) -> ConnectResult<Connection> {
        self.connect_with(uri, creds, None).await
    }
    pub async fn connect_with(
        &self,
        uri: &str,
        creds: Credentials,
        host: Option<Arc<dyn Host>>,
    ) -> ConnectResult<Connection> {
        let mut settings = self.settings.clone();
        let mut target = uri.to_owned();
        let mut expected = self.expected_id.clone();
        match parse_address(uri)? {
            AddressKind::Direct { .. } => {
                if self.book.is_some() || self.directory.is_some() || expected.is_some() {
                    return Err(ConnectError::Configuration);
                }
            }
            kind => {
                if self.book.is_none() || self.direct_server_name.is_some() {
                    return Err(ConnectError::Configuration);
                }
                if let AddressKind::Id { id } = kind {
                    if expected.as_ref().is_some_and(|v| v != &id) {
                        return Err(ConnectError::Security);
                    }
                    if let Some(dir) = &self.directory {
                        let start = tokio::time::Instant::now();
                        target = tokio::time::timeout(settings.connect_timeout, dir.lookup(&id))
                            .await
                            .map_err(|_| ConnectError::Timeout)??;
                        if !matches!(parse_address(&target)?, AddressKind::Encrypted) {
                            return Err(ConnectError::Security);
                        }
                        settings.connect_timeout =
                            settings.connect_timeout.saturating_sub(start.elapsed());
                        if settings.connect_timeout.as_millis() == 0 {
                            return Err(ConnectError::Timeout);
                        }
                        expected = Some(id);
                    }
                }
            }
        }
        let binding = host.map(Binding::register).transpose()?;
        let mut opts = json!({"host":binding.as_ref().map_or(0,|b|b.id),"role":self.role,"settings":settings.json()?,
            "address":target,"trust":self.trust.json(),"scheme":creds.scheme});
        if let Some(name) = &self.direct_server_name {
            opts["server_name"] = json!(name);
        }
        if let Some(book) = &self.book {
            opts["address_book"] = json!(book.0.id);
        }
        if let Some(id) = expected {
            opts["expected_id"] = json!(id);
        }
        if let Some(i) = &self.identity {
            opts["identity"] = i.json();
        }
        let m = Pending::start(4, 0, opts, &creds.proof)?
            .raw()
            .await
            .map_err(ConnectError::from_status)?;
        Connection::from_message(m, binding)
    }
}
