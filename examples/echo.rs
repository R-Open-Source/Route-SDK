// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Loopback-only test service. Use its first line as stdin for examples/echo.c.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use route::*;
use std::{io::Write, sync::Arc, time::Duration};

struct Echo;
#[async_trait]
impl Host for Echo {
    async fn authenticate(
        &self,
        _: &Peer,
        role: Role,
        c: &Credentials,
        _: Option<&Principal>,
    ) -> Result<Principal> {
        if role != Role::Client || c.scheme != "demo" || *c.proof != b"demo" {
            return Err(Code::Unauthenticated);
        }
        Ok(Principal::new("demo", "example", 60_000))
    }
    async fn authorize(&self, _: &SessionInfo, o: &Open) -> Result<Admission> {
        if o.service_id != "demo"
            || o.api_major != 1
            || o.operation != "echo"
            || o.mode != Mode::Unary
            || o.codec != Codec::Bytes
            || o.protection != Protection::Transport
            || o.context.is_some()
        {
            return Err(Code::Forbidden);
        }
        Ok(Admission::new("demo-call", o.budget_ms))
    }
    async fn dispatch(&self, _: Call, s: &mut Stream) -> Result<()> {
        let payload = s.recv().await?.ok_or(Code::InvalidArgument)?;
        if s.recv().await?.is_some() {
            return Err(Code::InvalidArgument);
        }
        s.send(payload).await
    }
}
#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let keys = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert = keys.cert.der().clone();
    let config = ServerConfig::new(Identity {
        chain: vec![cert.clone()],
        key: PrivateKeyDer::Pkcs8(keys.signing_key.serialize_der().into()),
    });
    let server = Server::bind("127.0.0.1:0".parse()?, config).await?;
    println!(
        "{}",
        serde_json::json!({
            "address":server.local_addr(),"scheme":"demo","role":"client","server_name":"localhost",
            "trust":[B64.encode(cert.as_ref())],"settings":{"paths":"tcp_tls"}
        })
    );
    std::io::stdout().flush()?;
    tokio::time::timeout(Duration::from_secs(20), async {
        let conn = server.accept().await?.authenticate(Arc::new(Echo)).await?;
        conn.closed().await;
        Ok::<_, ConnectError>(())
    })
    .await??;
    Ok(())
}
