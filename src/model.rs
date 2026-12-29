// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

use crate::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};
use std::{
    any::Any,
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

macro_rules! labels{
    ($t:ident { $($id:ident => $value:literal),+ $(,)? })=>{
        #[derive(Debug,Clone,Copy,PartialEq,Eq,Hash,Serialize,Deserialize)]
        pub enum $t {$(#[serde(rename=$value)] $id),+}
        impl $t {
            pub const ALL: &'static [Self]=&[$(Self::$id),+];
            pub const fn as_str(self)->&'static str {match self {$(Self::$id=>$value),+}}
        }
        impl std::fmt::Display for $t{
            fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str(self.as_str())}
        }
        impl std::str::FromStr for $t{
            type Err=Code;
            fn from_str(s:&str)->Result<Self>{match s{$($value=>Ok(Self::$id),)+_=>Err(Code::InvalidArgument)}}
        }
    }
}
labels!(Code{
    Version=>"VERSION",Protocol=>"PROTOCOL",FlowControl=>"FLOW_CONTROL",
    Unauthenticated=>"UNAUTHENTICATED",Revoked=>"REVOKED",Forbidden=>"FORBIDDEN",
    NotFound=>"NOT_FOUND",InvalidArgument=>"INVALID_ARGUMENT",TooLarge=>"TOO_LARGE",
    Conflict=>"CONFLICT",Busy=>"BUSY",Unavailable=>"UNAVAILABLE",Deadline=>"DEADLINE",
    Cancelled=>"CANCELLED",OutcomeUnknown=>"OUTCOME_UNKNOWN",Internal=>"INTERNAL"
});
impl Code {
    pub(crate) fn status(self) -> i32 {
        -(self as i32) - 1
    }
    pub(crate) fn from_status(n: i32) -> Self {
        Self::ALL
            .iter()
            .copied()
            .find(|c| c.status() == n)
            .unwrap_or(Self::Internal)
    }
}
impl std::error::Error for Code {}
pub type Result<T> = std::result::Result<T, Code>;
labels!(Role{Client=>"client",Service=>"service",Peer=>"peer"});
labels!(Mode{Unary=>"unary",ServerStream=>"server_stream",ClientStream=>"client_stream",Bidi=>"bidi"});
labels!(Protection{Transport=>"transport",EndToEnd=>"end_to_end"});
labels!(Codec{Json=>"json",Cbor=>"cbor",Bytes=>"bytes"});
labels!(LeaseKind{Instance=>"instance",Grant=>"grant"});

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lease {
    pub kind: LeaseKind,
    pub reference: String,
    pub epoch: u64,
    pub ttl_ms: u32,
    pub until_ms: Option<u64>,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub scheme: String,
    pub proof: Zeroizing<Vec<u8>>,
}
impl Credentials {
    pub fn new(scheme: impl Into<String>, proof: impl Into<Vec<u8>>) -> Self {
        Self {
            scheme: scheme.into(),
            proof: Zeroizing::new(proof.into()),
        }
    }
}

pub type Map = BTreeMap<String, Value>;
#[derive(Clone, PartialEq, Eq)]
pub enum Value {
    Int(i128),
    Bool(bool),
    Null,
    Text(String),
    Bytes(Zeroizing<Vec<u8>>),
    Array(Vec<Value>),
    Map(Map),
}
impl From<String> for Value {
    fn from(s: String) -> Self {
        Self::Text(s)
    }
}
impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Self::Text(s.to_owned())
    }
}
impl From<u64> for Value {
    fn from(n: u64) -> Self {
        Self::Int(n as i128)
    }
}
impl Value {
    pub fn text(&self) -> Result<&str> {
        if let Self::Text(v) = self {
            Ok(v)
        } else {
            Err(Code::Protocol)
        }
    }
    pub fn uint(&self) -> Result<u64> {
        if let Self::Int(v) = self {
            u64::try_from(*v).map_err(|_| Code::Protocol)
        } else {
            Err(Code::Protocol)
        }
    }
}
impl Serialize for Value {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        if matches!(self, Self::Null) {
            return s.serialize_none();
        }
        let mut m = s.serialize_map(Some(1))?;
        match self {
            Self::Null => unreachable!(),
            Self::Bool(v) => m.serialize_entry("bool", v)?,
            Self::Text(v) => m.serialize_entry("text", v)?,
            Self::Int(v) => m.serialize_entry("int", &v.to_string())?,
            Self::Bytes(v) => m.serialize_entry("bytes", &B64.encode(&**v))?,
            Self::Array(v) => m.serialize_entry("array", v)?,
            Self::Map(v) => m.serialize_entry("map", v)?,
        }
        m.end()
    }
}
impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "lowercase")]
        enum Tag {
            Bool(bool),
            Text(String),
            Int(String),
            Bytes(String),
            Array(Vec<Value>),
            Map(Map),
        }
        use serde::de::Error;
        Ok(match Option::<Tag>::deserialize(d)? {
            None => Value::Null,
            Some(Tag::Bool(v)) => Self::Bool(v),
            Some(Tag::Text(v)) => Self::Text(v),
            Some(Tag::Int(n)) => Self::Int(n.parse().map_err(D::Error::custom)?),
            Some(Tag::Bytes(v)) => {
                Self::Bytes(Zeroizing::new(B64.decode(v).map_err(D::Error::custom)?))
            }
            Some(Tag::Array(v)) => Self::Array(v),
            Some(Tag::Map(v)) => Self::Map(v),
        })
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Open {
    pub service_id: String,
    pub api_major: u16,
    pub operation: String,
    pub mode: Mode,
    pub codec: Codec,
    pub protection: Protection,
    pub budget_ms: u32,
    pub idempotency_key: Option<String>,
    pub space_hint: Option<String>,
    pub context: Option<Map>,
}
impl Open {
    pub fn new(
        service: impl Into<String>,
        api_major: u16,
        operation: impl Into<String>,
        mode: Mode,
        codec: Codec,
        protection: Protection,
        budget_ms: u32,
    ) -> Self {
        Self {
            service_id: service.into(),
            api_major,
            operation: operation.into(),
            mode,
            codec,
            protection,
            budget_ms,
            idempotency_key: None,
            space_hint: None,
            context: None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CallLimits {
    pub message_max: u32,
    pub idle: Duration,
    pub lifetime: Duration,
    pub bytes_per_second: Option<u32>,
}
impl Default for CallLimits {
    fn default() -> Self {
        Self {
            message_max: 4 * 1024 * 1024,
            idle: Duration::from_secs(60),
            lifetime: Duration::from_secs(3600),
            bytes_per_second: None,
        }
    }
}
impl CallLimits {
    pub(crate) fn json(self) -> Result<Json> {
        let ms = |d: Duration| {
            u32::try_from(d.as_millis())
                .ok()
                .filter(|&n| n > 0)
                .ok_or(Code::InvalidArgument)
        };
        Ok(
            json!({"message_max":self.message_max,"idle_ms":ms(self.idle)?,
            "lifetime_ms":ms(self.lifetime)?,"bytes_per_second":self.bytes_per_second}),
        )
    }
}

#[derive(Clone)]
pub struct Principal {
    pub binding: String,
    pub session_id: String,
    pub expires_in_ms: u32,
    pub revoked: CancellationToken,
    pub claims: Option<Arc<dyn Any + Send + Sync>>,
}
impl Principal {
    pub fn new(binding: impl Into<String>, session: impl Into<String>, ttl: u32) -> Self {
        Self {
            binding: binding.into(),
            session_id: session.into(),
            expires_in_ms: ttl,
            revoked: CancellationToken::new(),
            claims: None,
        }
    }
}

#[derive(Clone)]
pub struct SessionInfo {
    pub role: Role,
    pub peer: Peer,
    pub session_id: String,
    pub principal: Option<Principal>,
    pub leases: Leases,
}
pub struct Admission {
    pub request_id: String,
    pub budget_ms: u32,
    pub limits: CallLimits,
    pub revoked: CancellationToken,
    pub context: Option<Arc<dyn Any + Send + Sync>>,
    pub ciphertext: Option<Arc<dyn CiphertextHandler>>,
}
impl Admission {
    pub fn new(request_id: impl Into<String>, budget_ms: u32) -> Self {
        Self {
            request_id: request_id.into(),
            budget_ms,
            limits: CallLimits::default(),
            revoked: CancellationToken::new(),
            context: None,
            ciphertext: None,
        }
    }
}
pub struct Call {
    pub session: SessionInfo,
    pub channel: u64,
    pub open: Open,
    pub admission: Admission,
    pub cancelled: CancellationToken,
    pub(crate) deadline: Instant,
}
impl Call {
    pub fn remaining_budget_ms(&self) -> Result<u32> {
        if self.cancelled.is_cancelled() {
            return Err(Code::Cancelled);
        }
        if self.admission.revoked.is_cancelled() {
            return Err(Code::Revoked);
        }
        let left = self
            .deadline
            .saturating_duration_since(Instant::now())
            .as_millis();
        if left == 0 {
            Err(Code::Deadline)
        } else {
            Ok(left.min(u32::MAX as u128) as u32)
        }
    }
}
#[derive(Deserialize)]
pub struct Closed {
    pub session_id: String,
    pub channel: Option<u64>,
    pub reason: Option<Code>,
}

#[async_trait]
pub trait CiphertextHandler: Send + Sync + 'static {
    async fn dispatch_ciphertext(&self, call: Call, stream: &mut Stream) -> Result<()>;
}

#[async_trait]
pub trait Host: Send + Sync + 'static {
    async fn verify_endpoint(&self, _peer: &Peer, role: Role) -> Result<()> {
        if role == Role::Peer {
            Err(Code::Forbidden)
        } else {
            Ok(())
        }
    }
    async fn authenticate(
        &self,
        _peer: &Peer,
        _role: Role,
        _credentials: &Credentials,
        _previous: Option<&Principal>,
    ) -> Result<Principal> {
        Err(Code::Unauthenticated)
    }
    async fn authorize(&self, _session: &SessionInfo, _open: &Open) -> Result<Admission> {
        Err(Code::Forbidden)
    }
    async fn dispatch(&self, _call: Call, _stream: &mut Stream) -> Result<()> {
        Err(Code::Forbidden)
    }
    fn close(&self, _closed: Closed) {}
}
