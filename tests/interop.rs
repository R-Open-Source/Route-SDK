// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! These tests use the released C library and the public wrapper only.
use route::*;
use std::{sync::Arc, time::Duration};
use tokio::time::timeout;

struct Echo(CancellationToken);

#[async_trait]
impl Host for Echo {
    async fn authenticate(
        &self,
        _: &Peer,
        role: Role,
        credentials: &Credentials,
        previous: Option<&Principal>,
    ) -> Result<Principal> {
        if role != Role::Client
            || credentials.scheme != "test"
            || credentials.proof.as_slice() != [0, 255, 0]
        {
            return Err(Code::Unauthenticated);
        }
        if let Some(p) = previous {
            assert_eq!(p.session_id, "session");
        }
        let mut p = Principal::new("test", "session", 60_000);
        p.revoked = self.0.clone();
        Ok(p)
    }

    async fn authorize(&self, session: &SessionInfo, open: &Open) -> Result<Admission> {
        if session.session_id != "session"
            || session.principal.is_none()
            || open.service_id != "test"
            || open.operation != "echo"
            || open.api_major != 1
            || open.codec != Codec::Bytes
            || open.protection != Protection::Transport
        {
            return Err(Code::Forbidden);
        }
        Ok(Admission::new("echo-call", open.budget_ms))
    }

    async fn dispatch(&self, call: Call, stream: &mut Stream) -> Result<()> {
        assert!(call.remaining_budget_ms()? > 0);
        while let Some(data) = stream.recv().await? {
            stream.send(data).await?;
        }
        Ok(())
    }
}

fn credentials() -> Credentials {
    Credentials::new("test", vec![0, 255, 0])
}
fn operation(mode: Mode) -> Open {
    Open::new(
        "test",
        1,
        "echo",
        mode,
        Codec::Bytes,
        Protection::Transport,
        8_000,
    )
}
async fn pair(paths: Paths) -> (Server, ClientConfig) {
    let keys = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert = keys.cert.der().clone();
    let mut trust = RootCertStore::empty();
    trust.add(cert.clone()).unwrap();
    let mut config = ServerConfig::new(Identity {
        chain: vec![cert],
        key: PrivateKeyDer::Pkcs8(keys.signing_key.serialize_der().into()),
    });
    config.settings.paths = paths;
    let server = Server::bind("127.0.0.1:0".parse().unwrap(), config)
        .await
        .unwrap();
    let mut client = ClientConfig::new(server.local_addr(), "localhost", trust);
    client.settings.paths = paths;
    (server, client)
}

async fn exchange(paths: Paths, transport: Transport) {
    let (srv, cfg) = pair(paths).await;
    let stop = CancellationToken::new();
    let host = Arc::new(Echo(stop.clone()));
    let (server, client) = tokio::join!(
        async { srv.accept().await?.authenticate(host).await },
        cfg.connect(credentials())
    );
    let server = server.unwrap();
    let client = client.unwrap();
    assert_eq!(client.peer().transport, transport);
    assert_eq!(server.peer().transport, transport);
    assert_eq!(client.peer().alpn(), b"route/1");
    assert_eq!(client.session_id(), "session");

    let mut denied = operation(Mode::Unary);
    denied.operation = "other".into();
    assert_eq!(client.unary(denied, "denied").await, Err(Code::Forbidden));
    let mut opaque = operation(Mode::Bidi);
    opaque.protection = Protection::EndToEnd;
    assert!(matches!(client.open(opaque).await, Err(Code::Forbidden)));

    client.reauthenticate(credentials()).await.unwrap();
    let mut bidi = client.open(operation(Mode::Bidi)).await.unwrap();
    // Losing a select branch must not consume or duplicate the next message.
    assert!(
        timeout(Duration::from_millis(10), bidi.recv())
            .await
            .is_err()
    );
    let payload = vec![173u8; 130_123];
    let (response, written) = tokio::join!(
        client.unary(operation(Mode::Unary), payload.clone()),
        bidi.send(vec![0, 1, 0, 255])
    );
    assert_eq!(response.unwrap().as_ref(), payload);
    written.unwrap();
    assert_eq!(
        bidi.recv().await.unwrap().unwrap().as_ref(),
        &[0, 1, 0, 255]
    );
    bidi.send_fragment("hi ", false).await.unwrap();
    bidi.send_fragment("there", true).await.unwrap();
    bidi.finish().unwrap();
    assert_eq!(bidi.recv().await.unwrap().unwrap(), "hi there");
    assert!(bidi.recv().await.unwrap().is_none());
    assert!(client.stats().opened_channels >= 2);
    stop.cancel();
    server.closed().await;
    assert!(server.is_closed());
    client.close();
}

#[tokio::test]
async fn quic_and_tcp() {
    assert_eq!(abi_version(), 0x10000);
    for (path, transport) in [
        (Paths::Quic, Transport::Quic),
        (Paths::TcpTls, Transport::TcpTls),
    ] {
        timeout(Duration::from_secs(15), exchange(path, transport))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn reject_wrong_name_and_malformed_trust() {
    let mut roots = RootCertStore::empty();
    assert!(roots.add(CertificateDer::from(vec![1, 2, 3])).is_err());
    assert!(roots.is_empty());
    let (server, mut cfg) = pair(Paths::TcpTls).await;
    cfg.server_name = "wrong.invalid".to_owned();
    let accept = tokio::spawn(async move {
        server
            .accept()
            .await?
            .authenticate(Arc::new(Echo(CancellationToken::new())))
            .await
    });
    let client = timeout(Duration::from_secs(10), cfg.connect(credentials()))
        .await
        .unwrap();
    assert!(matches!(client, Err(ConnectError::Security)));
    accept.abort();
}

struct Directory(String);
#[async_trait]
impl address::EndpointDirectory for Directory {
    async fn lookup(&self, _id: &str) -> ConnectResult<String> {
        Ok(self.0.clone())
    }
}

#[tokio::test]
async fn direct_encrypted_and_permanent_addresses() {
    use address::*;
    assert!(matches!(
        parse_address("route://example.org"),
        Ok(AddressKind::Direct { port: 8788, .. })
    ));
    assert!(matches!(
        parse_address("route://[::1]:16888"),
        Ok(AddressKind::Direct { port: 16888, .. })
    ));
    assert!(parse_address("route://user@host:8788").is_err());
    assert!(parse_address("route://enc/v2/abc").is_err());
    let device = generate_device_key().await.unwrap();
    let signer = generate_issuer_key().await.unwrap();
    let id = new_endpoint_id().await.unwrap();
    let keys = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let leaf = keys.cert.der().clone();
    let mut roots = RootCertStore::empty();
    roots.add(leaf.clone()).unwrap();
    let server = Server::bind(
        "127.0.0.1:0".parse().unwrap(),
        ServerConfig::new(Identity {
            chain: vec![leaf.clone()],
            key: PrivateKeyDer::Pkcs8(keys.signing_key.serialize_der().into()),
        }),
    )
    .await
    .unwrap();
    let direct = format!("route://{}", server.local_addr());
    let permanent = format!("route://id/{id}");
    let cfg = EndpointConfig {
        id: &id,
        target: &direct,
        version: 1,
        expires_at: 4_102_444_800,
        server_name: Some("localhost"),
        paths: Paths::PreferQuic,
        leaf: leaf.as_ref(),
    };
    let issued = cfg.issue(&signer.secret, &device.public).await.unwrap();
    assert_eq!(issued.issuer_public, signer.public);
    assert!(!issued.address.contains("localhost"));
    let book = AddressBook::new().await.unwrap();
    let device_id = book.add_device(&device.secret).await.unwrap();
    assert!(book.install(&id, &issued.address).await.is_err());
    book.trust_issuer(&signer.public).await.unwrap();
    assert!(
        book.install(&new_endpoint_id().await.unwrap(), &issued.address)
            .await
            .is_err()
    );
    let mark = book.install(&id, &issued.address).await.unwrap();
    assert!(mark == book.mark(&id).await.unwrap());
    let mut client = AddressClient::new(roots);
    for path in [Paths::Quic, Paths::TcpTls] {
        client.settings.paths = path;
        for addr in [&direct, &issued.address, &permanent] {
            if addr == &direct {
                client.book = None;
                client.expected_id = None;
                client.direct_server_name = Some("localhost".into());
            } else {
                client.direct_server_name = None;
                client.book = Some(book.clone());
                client.expected_id = Some(id.clone());
            }
            let (incoming, connected) = timeout(Duration::from_secs(8), async {
                tokio::join!(
                    async {
                        server
                            .accept()
                            .await?
                            .authenticate(Arc::new(Echo(CancellationToken::new())))
                            .await
                    },
                    client.connect(addr, credentials())
                )
            })
            .await
            .unwrap();
            let srv = incoming.unwrap();
            let c = connected.unwrap();
            assert_eq!(
                c.unary(operation(Mode::Unary), "address").await.unwrap(),
                "address"
            );
            assert_eq!(
                c.peer().transport,
                if path == Paths::Quic {
                    Transport::Quic
                } else {
                    Transport::TcpTls
                }
            );
            c.close();
            srv.close();
        }
    }
    client.directory = Some(Arc::new(Directory(direct.clone())));
    assert!(matches!(
        client.connect(&permanent, credentials()).await,
        Err(ConnectError::Security)
    ));
    client.directory = None;
    let next = EndpointConfig { version: 2, ..cfg }
        .issue(&signer.secret, &device.public)
        .await
        .unwrap();
    book.install(&id, &next.address).await.unwrap();
    assert!(book.install(&id, &issued.address).await.is_err());
    let saved = book.mark(&id).await.unwrap();
    let fresh = AddressBook::new().await.unwrap();
    fresh.trust_issuer(&signer.public).await.unwrap();
    fresh.add_device(&device.secret).await.unwrap();
    fresh.restore(&saved).await.unwrap();
    assert!(fresh.install(&id, &issued.address).await.is_err());
    fresh.install(&id, &next.address).await.unwrap();
    book.revoke_through(&id, 2).await.unwrap();
    assert!(matches!(
        client.connect(&permanent, credentials()).await,
        Err(ConnectError::Security)
    ));
    fresh.remove_device(device_id).await.unwrap();
    assert!(fresh.install(&id, &next.address).await.is_err());
}
