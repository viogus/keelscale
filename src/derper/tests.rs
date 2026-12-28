use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use crypto_box::{
    SalsaBox,
    aead::{Aead, AeadCore, OsRng},
};
use futures::{SinkExt as _, StreamExt as _};
use ring::digest::{SHA256, digest};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::{TcpStream, UnixListener},
    sync::watch,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, DigitallySignedStruct, SignatureScheme,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        pki_types::{CertificateDer, ServerName, UnixTime},
    },
};
use tokio_util::codec::{FramedRead, FramedWrite};
use ts_derp::{
    DefaultClient, IpUsage, ServerConnInfo, TlsValidationConfig, connect,
    frame::{
        ClientInfo, ClientInfoPayload, Codec, FrameType, NotePreferred, PROTOCOL_VERSION, PeerGone,
        PeerGoneReason, Ping, Pong, RawFrame, RecvPacket, SendPacket, ServerInfo,
        ServerInfoPayload, ServerKey,
    },
};
use ts_disco_protocol::{Header as DiscoHeader, MessageType as DiscoMessageType};
use ts_keys::{DiscoKeyPair, NodeKeyPair, NodePublicKey};
use ts_magicsock::stun::{
    BINDING_REQUEST, MAGIC_COOKIE, StunTxId, encode_binding_request, parse_binding_response,
};

use super::{
    server::{DerpServerState, bind_tcp_listener, load_or_init_server_key, run_accept_loop},
    stun::{bind_udp_socket, run_stun_loop},
    tls::{ReloadableCertResolver, build_tls_acceptor},
    verify::{PeerVerifier, ReloadableAuthorizedKeys},
};
use crate::ipc::{IpcRequest, IpcResponse, ResponsePayload};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}_{}_{n}", std::process::id()));
        drop(fs::remove_dir_all(&path));
        fs::create_dir_all(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.path));
    }
}

fn generate_cert_pair(dir: &Path, name_prefix: &str) -> (PathBuf, PathBuf, [u8; 32], Vec<u8>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let der = cert.cert.der().to_vec();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let crt_path = dir.join(format!("{name_prefix}.crt"));
    let key_path = dir.join(format!("{name_prefix}.key"));
    fs::write(&crt_path, cert_pem).unwrap();
    fs::write(&key_path, key_pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&crt_path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let hash: [u8; 32] = digest(&SHA256, &der).as_ref().try_into().unwrap();
    (crt_path, key_path, hash, der)
}

#[derive(Debug)]
struct AcceptAnyCertVerifier;

impl ServerCertVerifier for AcceptAnyCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, tokio_rustls::rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        super::tls::ring_crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn insecure_test_tls_connector() -> TlsConnector {
    let cfg = ClientConfig::builder_with_provider(super::tls::ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCertVerifier))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

fn server_info_for(addr: SocketAddr, cert_sha256: [u8; 32]) -> ServerConnInfo {
    ServerConnInfo {
        hostname: "localhost".to_string(),
        ipv4: IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
        ipv6: IpUsage::Disable,
        tls_validation_config: TlsValidationConfig::SelfSigned {
            sha256: cert_sha256,
        },
        https_port: addr.port(),
        stun_port: None,
        stun_only: false,
        supports_port_80: false,
        allow_loopback_host: true,
    }
}

async fn await_rx_seq_advance(client: &DefaultClient, prev_seq: u64) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if client.rx_seq() > prev_seq {
                return;
            }
            let notified = client.rx_notified();
            if client.rx_seq() > prev_seq {
                return;
            }
            notified.await;
        }
    })
    .await
    .expect("rx_seq should advance on inbound DERP frame");
}

async fn connect_raw_derp_client(
    addr: SocketAddr,
    kp: &NodeKeyPair,
) -> (
    FramedRead<tokio::io::ReadHalf<BufReader<tokio_rustls::client::TlsStream<TcpStream>>>, Codec>,
    FramedWrite<tokio::io::WriteHalf<BufReader<tokio_rustls::client::TlsStream<TcpStream>>>, Codec>,
) {
    let connector = insecure_test_tls_connector();
    let mut tls = connector
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    tls.write_all(
        b"GET /derp HTTP/1.1\r\nHost: localhost\r\nUpgrade: derp\r\nConnection: keep-alive, Upgrade\r\n\r\n",
    )
    .await
    .unwrap();
    tls.flush().await.unwrap();

    let mut reader = BufReader::new(tls);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    assert!(status_line.starts_with("HTTP/1.1 101 Switching Protocols"));
    loop {
        let mut hdr = String::new();
        reader.read_line(&mut hdr).await.unwrap();
        if hdr == "\r\n" {
            break;
        }
    }

    let (r, w) = tokio::io::split(reader);
    let mut fr = FramedRead::new(r, Codec);
    let mut fw = FramedWrite::new(w, Codec);

    let sk_frame = fr.next().await.unwrap().unwrap();
    let (sk, _) = sk_frame.get().as_type::<ServerKey>().unwrap();
    sk.validate().unwrap();

    let cbox = SalsaBox::new(&(&sk.key).into(), &(&kp.private).into());
    let nonce = SalsaBox::generate_nonce(&mut OsRng);
    let ci_json = serde_json::to_vec(&ClientInfoPayload {
        can_ack_pings: true,
        is_prober: false,
        mesh_key: None,
        version: PROTOCOL_VERSION as i32,
    })
    .unwrap();
    let ci_enc = cbox.encrypt(&nonce, &ci_json[..]).unwrap();
    let ci_hdr = ClientInfo {
        key: kp.public,
        nonce: nonce.into(),
    };
    fw.send((
        RawFrame::from_body(&ci_hdr, ci_enc.len()).unwrap(),
        &ci_enc[..],
    ))
    .await
    .unwrap();

    let si_frame = fr.next().await.unwrap().unwrap();
    let (si, si_ct) = si_frame.get().as_type::<ServerInfo>().unwrap();
    let si_pt = cbox.decrypt(&si.nonce.into(), si_ct).unwrap();
    let sip: ServerInfoPayload = serde_json::from_slice(&si_pt).unwrap();
    assert_eq!(sip.version(), PROTOCOL_VERSION);

    (fr, fw)
}

#[test]
fn server_key_persistence_and_symlink_rejection() {
    let tmp = TempDirGuard::new("keel_derper_key_test");
    let key_path = tmp.path.join("derper.key");

    let kp1 = load_or_init_server_key(&key_path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::symlink_metadata(&key_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let kp2 = load_or_init_server_key(&key_path).unwrap();
    assert_eq!(kp1.public, kp2.public);

    #[cfg(unix)]
    {
        let link_path = tmp.path.join("symlink.key");
        std::os::unix::fs::symlink(&key_path, &link_path).unwrap();
        let err = load_or_init_server_key(&link_path).unwrap_err();
        assert!(err.contains("symlink"), "got: {err}");
    }
}

#[tokio::test]
async fn tls_cert_reload_updates_new_connections_and_preserves_old_on_invalid() {
    let tmp = TempDirGuard::new("keel_derper_tls_test");
    let (crt1, key1, sha1, der1) = generate_cert_pair(&tmp.path, "one");
    let (crt2, key2, _sha2, der2) = generate_cert_pair(&tmp.path, "two");

    let live_crt = tmp.path.join("live.crt");
    let live_key = tmp.path.join("live.key");
    fs::copy(&crt1, &live_crt).unwrap();
    fs::copy(&key1, &live_key).unwrap();

    let resolver =
        Arc::new(ReloadableCertResolver::load(live_crt.clone(), live_key.clone()).unwrap());
    let acceptor = build_tls_acceptor(Arc::clone(&resolver)).unwrap();
    let (listener, addr) = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), false).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_kp = load_or_init_server_key(&tmp.path.join("derper.key")).unwrap();
    let state = Arc::new(DerpServerState::new(
        server_kp,
        Arc::new(PeerVerifier::new(None, None)),
    ));
    let accept_task = tokio::spawn(run_accept_loop(listener, acceptor, state, shutdown_rx));

    // Existing client stays connected through certificate rotation.
    let s1 = connect(&[server_info_for(addr, sha1)])
        .await
        .unwrap()
        .unwrap();
    let c1 = Arc::new(
        DefaultClient::handshake(s1, &NodeKeyPair::new())
            .await
            .unwrap(),
    );

    let connector = insecure_test_tls_connector();
    let tls_before = connector
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        tls_before.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
        der1.as_slice()
    );

    // Rotate cert + key on disk and reload.
    fs::copy(&crt2, &live_crt).unwrap();
    fs::copy(&key2, &live_key).unwrap();
    resolver.force_reload().unwrap();

    let tls_after = connector
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        tls_after.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
        der2.as_slice()
    );

    // Existing DERP client still answers active Ping (rx_seq advances on Pong) after rotation.
    let seq_before = c1.rx_seq();
    c1.send_ping([9; 8]).await.unwrap();
    let c1_recv = Arc::clone(&c1);
    let r = tokio::spawn(async move { c1_recv.recv_one().await });
    await_rx_seq_advance(&c1, seq_before).await;
    r.abort();

    // Writing invalid PEM must fail reload and continue serving cert 2.
    fs::write(&live_crt, b"not a pem").unwrap();
    assert!(resolver.force_reload().is_err());
    let tls_still_2 = connector
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        tls_still_2.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
        der2.as_slice()
    );

    let _ = shutdown_tx.send(true);
    drop(accept_task.await);
}

async fn send_raw_https(addr: SocketAddr, req: &[u8]) -> Vec<u8> {
    let connector = insecure_test_tls_connector();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(req).await.unwrap();
    tls.flush().await.unwrap();
    let mut out = Vec::new();
    tls.read_to_end(&mut out).await.unwrap();
    out
}

#[tokio::test]
async fn http_endpoints_and_surge_get_derp_upgrade() {
    let tmp = TempDirGuard::new("keel_derper_http_test");
    let (crt, key, _sha, _der) = generate_cert_pair(&tmp.path, "http");
    let resolver = Arc::new(ReloadableCertResolver::load(crt, key).unwrap());
    let acceptor = build_tls_acceptor(resolver).unwrap();
    let (listener, addr) = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), false).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_kp = load_or_init_server_key(&tmp.path.join("derper.key")).unwrap();
    let want_pub = server_kp.public;
    let state = Arc::new(DerpServerState::new(
        server_kp,
        Arc::new(PeerVerifier::new(None, None)),
    ));
    let accept_task = tokio::spawn(run_accept_loop(listener, acceptor, state, shutdown_rx));

    let robots = String::from_utf8(
        send_raw_https(
            addr,
            b"GET /robots.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await,
    )
    .unwrap();
    assert!(robots.starts_with("HTTP/1.1 200 OK"));
    assert!(robots.contains("Disallow: /"));

    let g204 = String::from_utf8(
        send_raw_https(
            addr,
            b"GET /generate_204 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await,
    )
    .unwrap();
    assert!(g204.starts_with("HTTP/1.1 204 No Content"));

    // Keep-alive regression test matching `ts_netcheck::https::measure_server_latency`
    // (warmup + sample requests reused on a single HTTP/1.1 TLS stream).
    {
        let connector = insecure_test_tls_connector();
        let mut ka_tls = connector
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        ka_tls
            .write_all(b"GET /derp/latency-check HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        ka_tls.flush().await.unwrap();
        let mut br = BufReader::new(ka_tls);
        let mut line = String::new();
        br.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("HTTP/1.1 200 OK"), "req 1: {line}");
        loop {
            line.clear();
            br.read_line(&mut line).await.unwrap();
            if line == "\r\n" {
                break;
            }
        }

        br.get_mut()
            .write_all(
                b"GET /derp/latency-check HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        br.get_mut().flush().await.unwrap();
        line.clear();
        br.read_line(&mut line).await.unwrap();
        assert!(
            line.starts_with("HTTP/1.1 200 OK"),
            "req 2 keep-alive: {line}"
        );
    }

    let root = String::from_utf8(
        send_raw_https(
            addr,
            b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await,
    )
    .unwrap();
    assert!(root.starts_with("HTTP/1.1 200 OK"));
    assert!(root.contains("<h1>DERP</h1>"));

    let missing = String::from_utf8(
        send_raw_https(
            addr,
            b"GET /nope HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await,
    )
    .unwrap();
    assert!(missing.starts_with("HTTP/1.1 404 Not Found"));

    let no_upg = String::from_utf8(
        send_raw_https(
            addr,
            b"GET /derp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await,
    )
    .unwrap();
    assert!(no_upg.starts_with("HTTP/1.1 426 Upgrade Required"));

    let smuggled_body_upgrade = String::from_utf8(
        send_raw_https(
            addr,
            b"POST /derp HTTP/1.1\r\nHost: localhost\r\nUpgrade: derp\r\nConnection: Upgrade\r\nContent-Length: 5\r\n\r\nhello",
        )
        .await,
    )
    .unwrap();
    assert!(smuggled_body_upgrade.starts_with("HTTP/1.1 400 Bad Request"));

    // Surge/Go style GET /derp upgrade -> 101 Switching Protocols + ServerKey frame.
    let connector = insecure_test_tls_connector();
    let mut tls = connector
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    tls.write_all(
        b"GET /derp HTTP/1.1\r\nHost: localhost\r\nUpgrade: derp\r\nConnection: keep-alive, Upgrade\r\n\r\n",
    )
    .await
    .unwrap();
    tls.flush().await.unwrap();

    let mut reader = BufReader::new(tls);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    assert!(status_line.starts_with("HTTP/1.1 101 Switching Protocols"));
    loop {
        let mut hdr = String::new();
        reader.read_line(&mut hdr).await.unwrap();
        if hdr == "\r\n" {
            break;
        }
    }
    let mut framed = FramedRead::new(reader, Codec);
    let frame = framed.next().await.unwrap().unwrap();
    let (sk, _) = frame.get().as_type::<ServerKey>().unwrap();
    sk.validate().unwrap();
    assert_eq!(sk.key, want_pub);

    let _ = shutdown_tx.send(true);
    drop(accept_task.await);
}

#[tokio::test]
async fn derp_v2_handshake_relay_ping_roaming_and_peer_gone() {
    let tmp = TempDirGuard::new("keel_derper_relay_test");
    let (crt, key, sha, _der) = generate_cert_pair(&tmp.path, "relay");
    let resolver = Arc::new(ReloadableCertResolver::load(crt, key).unwrap());
    let acceptor = build_tls_acceptor(resolver).unwrap();
    let (listener, addr) = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), false).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_kp = load_or_init_server_key(&tmp.path.join("derper.key")).unwrap();
    let state = Arc::new(DerpServerState::new(
        server_kp,
        Arc::new(PeerVerifier::new(None, None)),
    ));
    let accept_task = tokio::spawn(run_accept_loop(listener, acceptor, state, shutdown_rx));

    let kp_a = NodeKeyPair::new();
    let kp_b = NodeKeyPair::new();
    let info = server_info_for(addr, sha);

    // Client A via raw DERP framed reader/writer (lets us inspect exact Pong & PeerGone frames).
    let (mut fr_a, mut fw_a) = connect_raw_derp_client(addr, &kp_a).await;

    // Client B via production ts_derp::DefaultClient (POST https://.../derp).
    let s_b = connect(&[info]).await.unwrap().unwrap();
    let c_b = Arc::new(DefaultClient::handshake(s_b, &kp_b).await.unwrap());
    let seq_b0 = c_b.rx_seq();
    c_b.send_ping([0xA5; 8]).await.unwrap();
    let recv_b = Arc::clone(&c_b);
    let (tx_b, mut rx_b) = tokio::sync::mpsc::channel(16);
    let task_b = tokio::spawn(async move {
        while let Ok((src, pkt)) = recv_b.recv_one().await {
            if tx_b.send((src, pkt.as_ref().to_vec())).await.is_err() {
                break;
            }
        }
    });
    await_rx_seq_advance(&c_b, seq_b0).await;

    // Raw Client A Ping -> exact 8-byte Pong payload.
    let ping_hdr = Ping { payload: [0x3C; 8] };
    fw_a.send((RawFrame::from_body(&ping_hdr, 0).unwrap(), &[][..]))
        .await
        .unwrap();
    let pong_frame = tokio::time::timeout(Duration::from_secs(3), fr_a.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let (pong, _) = pong_frame.get().as_type::<Pong>().unwrap();
    assert_eq!(pong.payload, [0x3C; 8]);

    // WireGuard payload A -> B.
    let wg_payload = vec![4u8, 0, 0, 0, 1, 2, 3, 4, 5, 6];
    let sp_a = SendPacket { dest: kp_b.public };
    fw_a.send((
        RawFrame::from_body(&sp_a, wg_payload.len()).unwrap(),
        &wg_payload[..],
    ))
    .await
    .unwrap();
    let (src_seen, got_wg) = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(src_seen, kp_a.public);
    assert_eq!(got_wg, wg_payload);

    // Disco payload A -> B, then B -> A (`RecvPacket` seen on raw fr_a).
    let disco_kp = DiscoKeyPair::new();
    let mut disco_payload = DiscoHeader::MAGIC.to_vec();
    disco_payload.extend_from_slice(&disco_kp.public.to_bytes());
    disco_payload.extend_from_slice(&[0u8; 24]);
    disco_payload.push(DiscoMessageType::Ping as u8);
    fw_a.send((
        RawFrame::from_body(&sp_a, disco_payload.len()).unwrap(),
        &disco_payload[..],
    ))
    .await
    .unwrap();
    let (src_disco, got_disco) = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(src_disco, kp_a.public);
    assert_eq!(got_disco, disco_payload);

    c_b.send_one(kp_a.public, b"reply-from-b").await.unwrap();
    let rp_frame = tokio::time::timeout(Duration::from_secs(3), fr_a.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let (rp, rp_payload) = rp_frame.get().as_type::<RecvPacket>().unwrap();
    assert_eq!(rp.src, kp_b.public);
    assert_eq!(rp_payload, b"reply-from-b");

    // Sending to unknown peer -> PeerGone(NotHere).
    let unknown = NodePublicKey::from([0xEE; 32]);
    let sp_unk = SendPacket { dest: unknown };
    fw_a.send((RawFrame::from_body(&sp_unk, 6).unwrap(), &b"orphan"[..]))
        .await
        .unwrap();
    let gone_not_here = tokio::time::timeout(Duration::from_secs(3), fr_a.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let (pg1, _) = gone_not_here.get().as_type::<PeerGone>().unwrap();
    assert_eq!(pg1.key, unknown);
    assert_eq!(pg1.reason(), PeerGoneReason::NotHere);

    // Roaming: second preferred conn for kp_a takes over inbound traffic for kp_a.
    let (mut fr_a2, mut fw_a2) = connect_raw_derp_client(addr, &kp_a).await;
    let np = NotePreferred { is_home: 1 };
    fw_a2
        .send((RawFrame::from_body(&np, 0).unwrap(), &[][..]))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    c_b.send_one(kp_a.public, b"roamed-to-a2").await.unwrap();
    let roamed = tokio::time::timeout(Duration::from_secs(3), fr_a2.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let (rp2, rp2_payload) = roamed.get().as_type::<RecvPacket>().unwrap();
    assert_eq!(rp2.src, kp_b.public);
    assert_eq!(rp2_payload, b"roamed-to-a2");

    // Disconnecting B notifies A (sender to B) with PeerGone(Disconnected).
    task_b.abort();
    drop(c_b);
    let gone_disc = tokio::time::timeout(Duration::from_secs(3), fr_a.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(gone_disc.get().header.typ, FrameType::PeerGone);
    let (pg2, _) = gone_disc.get().as_type::<PeerGone>().unwrap();
    assert_eq!(pg2.key, kp_b.public);
    assert_eq!(pg2.reason(), PeerGoneReason::Disconnected);

    let _ = shutdown_tx.send(true);
    drop(accept_task.await);
}

#[tokio::test]
async fn slow_consumer_drops_data_without_blocking_sender() {
    let tmp = TempDirGuard::new("keel_derper_slow_test");
    let (crt, key, sha, _der) = generate_cert_pair(&tmp.path, "slow");
    let resolver = Arc::new(ReloadableCertResolver::load(crt, key).unwrap());
    let acceptor = build_tls_acceptor(resolver).unwrap();
    let (listener, addr) = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), false).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_kp = load_or_init_server_key(&tmp.path.join("derper.key")).unwrap();
    let state = Arc::new(DerpServerState::new(
        server_kp,
        Arc::new(PeerVerifier::new(None, None)),
    ));
    let accept_task = tokio::spawn(run_accept_loop(listener, acceptor, state, shutdown_rx));

    let kp_sender = NodeKeyPair::new();
    let kp_stalled = NodeKeyPair::new();
    let info = server_info_for(addr, sha);

    let sender = DefaultClient::handshake(
        connect(std::slice::from_ref(&info)).await.unwrap().unwrap(),
        &kp_sender,
    )
    .await
    .unwrap();
    let _stalled_never_reads =
        DefaultClient::handshake(connect(&[info]).await.unwrap().unwrap(), &kp_stalled)
            .await
            .unwrap();

    let pkt = vec![0x55; 1024];
    tokio::time::timeout(Duration::from_secs(3), async {
        for _ in 0..128 {
            sender.send_one(kp_stalled.public, &pkt).await.unwrap();
        }
    })
    .await
    .expect("128 sends to stalled peer must complete non-blockingly");

    let _ = shutdown_tx.send(true);
    drop(accept_task.await);
}

#[tokio::test]
async fn stun_udp_server_answers_standard_and_minimal_requests() {
    let (srv_sock, srv_addr) = bind_udp_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let stun_task = tokio::spawn(run_stun_loop(srv_sock, shutdown_rx));

    let cli = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let cli_addr = cli.local_addr().unwrap();

    // Tailscale full request (with SOFTWARE + FINGERPRINT).
    let tx1: StunTxId = [0x11; 12];
    let req1 = encode_binding_request(tx1);
    cli.send_to(&req1, srv_addr).await.unwrap();
    let mut buf = [0u8; 256];
    let (n1, _) = tokio::time::timeout(Duration::from_secs(2), cli.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(parse_binding_response(&buf[..n1], tx1), Some(cli_addr));

    // Minimal Surge/RFC5389 20-byte request (no SOFTWARE, no FINGERPRINT).
    let tx2: StunTxId = [0x99; 12];
    let mut req2 = Vec::with_capacity(20);
    req2.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    req2.extend_from_slice(&0u16.to_be_bytes());
    req2.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    req2.extend_from_slice(&tx2);
    cli.send_to(&req2, srv_addr).await.unwrap();
    let (n2, _) = tokio::time::timeout(Duration::from_secs(2), cli.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(parse_binding_response(&buf[..n2], tx2), Some(cli_addr));

    let _ = shutdown_tx.send(true);
    drop(stun_task.await);
}

#[tokio::test]
async fn verify_socket_admission_cache_and_fail_closed() {
    let tmp = TempDirGuard::new("keel_derper_verify_test");
    let sock_path = tmp.path.join("verify.sock");
    let allowed = NodePublicKey::from([0x1Au8; 32]);
    let rogue = NodePublicKey::from([0x2Bu8; 32]);

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_srv = Arc::clone(&calls);
    let listener = UnixListener::bind(&sock_path).unwrap();
    let srv_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            calls_srv.fetch_add(1, Ordering::Relaxed);
            let (r, mut w) = stream.into_split();
            let mut br = BufReader::new(r);
            let mut line = String::new();
            if br.read_line(&mut line).await.unwrap_or(0) == 0 {
                continue;
            }
            let req: IpcRequest = serde_json::from_str(line.trim()).unwrap();
            let admitted = matches!(req, IpcRequest::VerifyPeerKey { node_key } if node_key == allowed.to_bytes());
            let resp = IpcResponse::Ok(Box::new(ResponsePayload::VerifyPeerKey { admitted }));
            let mut encoded = serde_json::to_string(&resp).unwrap();
            encoded.push('\n');
            drop(w.write_all(encoded.as_bytes()).await);
        }
    });

    let verifier =
        PeerVerifier::with_ttl(Some(sock_path.clone()), None, Duration::from_millis(120));
    assert!(verifier.is_admitted(allowed).await);
    assert_eq!(calls.load(Ordering::Relaxed), 1);

    // Cached within TTL -> still admitted without hitting IPC.
    assert!(verifier.is_admitted(allowed).await);
    assert_eq!(calls.load(Ordering::Relaxed), 1);

    // Explicit denials are negative-cached within DEFAULT_NEGATIVE_CACHE_TTL and fail closed.
    assert!(!verifier.is_admitted(rogue).await);
    assert!(!verifier.is_admitted(rogue).await);
    assert_eq!(calls.load(Ordering::Relaxed), 2);

    // Wait past positive cache TTL (120ms) -> `allowed` re-queries IPC while `rogue` stays
    // negative-cached (2s TTL).
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(verifier.is_admitted(allowed).await);
    assert!(!verifier.is_admitted(rogue).await);
    assert_eq!(calls.load(Ordering::Relaxed), 3);

    // Clearing cache bumps generation and invalidates negative cache entries immediately.
    verifier.clear_cache();
    assert!(!verifier.is_admitted(rogue).await);
    assert_eq!(calls.load(Ordering::Relaxed), 4);

    // Missing socket fails closed.
    let missing_verifier = PeerVerifier::new(Some(tmp.path.join("missing.sock")), None);
    assert!(!missing_verifier.is_admitted(allowed).await);

    let _: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    srv_task.abort();
}

#[tokio::test]
async fn derper_verify_socket_admits_allowed_and_rejects_rogue_client_end_to_end() {
    let tmp = TempDirGuard::new("keel_derper_e2e_verify_test");
    let sock_path = tmp.path.join("verify.sock");
    let kp_allowed = NodeKeyPair::new();
    let kp_rogue = NodeKeyPair::new();
    let allowed_pub = kp_allowed.public;

    let listener = UnixListener::bind(&sock_path).unwrap();
    let ipc_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let (r, mut w) = stream.into_split();
            let mut br = BufReader::new(r);
            let mut line = String::new();
            if br.read_line(&mut line).await.unwrap_or(0) == 0 {
                continue;
            }
            let req: IpcRequest = serde_json::from_str(line.trim()).unwrap();
            let admitted = matches!(
                req,
                IpcRequest::VerifyPeerKey { node_key } if node_key == allowed_pub.to_bytes()
            );
            let resp = IpcResponse::Ok(Box::new(ResponsePayload::VerifyPeerKey { admitted }));
            let mut encoded = serde_json::to_string(&resp).unwrap();
            encoded.push('\n');
            drop(w.write_all(encoded.as_bytes()).await);
        }
    });

    let (crt, key, sha, _der) = generate_cert_pair(&tmp.path, "verify");
    let resolver = Arc::new(ReloadableCertResolver::load(crt, key).unwrap());
    let acceptor = build_tls_acceptor(resolver).unwrap();
    let (tcp_listener, addr) = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), false).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_kp = load_or_init_server_key(&tmp.path.join("derper.key")).unwrap();
    let state = Arc::new(DerpServerState::new(
        server_kp,
        Arc::new(PeerVerifier::new(Some(sock_path), None)),
    ));
    let accept_task = tokio::spawn(run_accept_loop(tcp_listener, acceptor, state, shutdown_rx));

    let info = server_info_for(addr, sha);
    let rogue_stream = connect(std::slice::from_ref(&info)).await.unwrap().unwrap();
    assert!(
        DefaultClient::handshake(rogue_stream, &kp_rogue)
            .await
            .is_err(),
        "rogue client must fail DERP handshake when --verify-socket rejects its key"
    );

    let ok_stream = connect(std::slice::from_ref(&info)).await.unwrap().unwrap();
    let _ok_client = DefaultClient::handshake(ok_stream, &kp_allowed)
        .await
        .expect("allowed client must complete DERP handshake");

    let _ = shutdown_tx.send(true);
    drop(accept_task.await);
    ipc_task.abort();
}

#[tokio::test]
async fn fifth_connection_evicts_oldest_session_and_zero_key_rejected() {
    let tmp = TempDirGuard::new("keel_derper_evict_test");
    let (crt, key, sha, _der) = generate_cert_pair(&tmp.path, "evict");
    let resolver = Arc::new(ReloadableCertResolver::load(crt, key).unwrap());
    let acceptor = build_tls_acceptor(resolver).unwrap();
    let (listener, addr) = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), false).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_kp = load_or_init_server_key(&tmp.path.join("derper.key")).unwrap();
    let state = Arc::new(DerpServerState::new(
        server_kp,
        Arc::new(PeerVerifier::new(None, None)),
    ));
    let accept_task = tokio::spawn(run_accept_loop(listener, acceptor, state, shutdown_rx));

    // Zero NodePublicKey must be rejected before SalsaBox even without --verify-socket.
    {
        let connector = insecure_test_tls_connector();
        let mut tls = connector
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        tls.write_all(
            b"GET /derp HTTP/1.1\r\nHost: localhost\r\nUpgrade: derp\r\nConnection: Upgrade\r\n\r\n",
        )
        .await
        .unwrap();
        tls.flush().await.unwrap();
        let mut reader = BufReader::new(tls);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            if line == "\r\n" {
                break;
            }
        }
        let (r, w) = tokio::io::split(reader);
        let mut fr = FramedRead::new(r, Codec);
        let mut fw = FramedWrite::new(w, Codec);
        let _sk = fr.next().await.unwrap().unwrap();
        let zero_ci = ClientInfo {
            key: NodePublicKey::from([0u8; 32]),
            nonce: ts_derp::Nonce([0u8; 24]),
        };
        fw.send((RawFrame::from_body(&zero_ci, 2).unwrap(), &b"{}"[..]))
            .await
            .unwrap();
        assert!(
            !matches!(
                tokio::time::timeout(Duration::from_secs(2), fr.next())
                    .await
                    .unwrap(),
                Some(Ok(_))
            ),
            "server must close/reject connection when ClientInfo carries all-zero NodePublicKey"
        );
    }

    // Opening 5 connections under the same key must evict connection 1 and close its read loop.
    let kp = NodeKeyPair::new();
    let info = server_info_for(addr, sha);
    let c1 = DefaultClient::handshake(
        connect(std::slice::from_ref(&info)).await.unwrap().unwrap(),
        &kp,
    )
    .await
    .unwrap();
    let mut extras = Vec::new();
    for _ in 0..4 {
        let c = DefaultClient::handshake(
            connect(std::slice::from_ref(&info)).await.unwrap().unwrap(),
            &kp,
        )
        .await
        .unwrap();
        extras.push(c);
    }
    let evicted_res = tokio::time::timeout(Duration::from_secs(3), c1.recv_one())
        .await
        .expect("evicted connection must terminate promptly");
    assert!(evicted_res.is_err());

    let _ = shutdown_tx.send(true);
    drop(accept_task.await);
}

#[cfg(unix)]
#[test]
fn server_key_and_tls_reject_symlinked_parent_dir() {
    let tmp = TempDirGuard::new("keel_derper_symdir_test");
    let real_dir = tmp.path.join("real");
    fs::create_dir_all(&real_dir).unwrap();
    let link_dir = tmp.path.join("linkdir");
    std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

    let sym_key = link_dir.join("derper.key");
    let err = load_or_init_server_key(&sym_key).unwrap_err();
    assert!(err.contains("symlink"), "got: {err}");

    let (_crt, _key, _, _) = generate_cert_pair(&real_dir, "cert");
    let sym_crt = link_dir.join("cert.crt");
    let sym_tls_key = link_dir.join("cert.key");
    assert!(ReloadableCertResolver::load(sym_crt, sym_tls_key).is_err());

    let auth_real = real_dir.join("auth.keys");
    let kp = NodeKeyPair::new();
    fs::write(&auth_real, format!("{}\n", kp.public)).unwrap();
    let sym_auth_dir = link_dir.join("auth.keys");
    assert!(ReloadableAuthorizedKeys::load(sym_auth_dir).is_err());

    let direct_sym = tmp.path.join("sym_auth.keys");
    std::os::unix::fs::symlink(&auth_real, &direct_sym).unwrap();
    assert!(ReloadableAuthorizedKeys::load(direct_sym).is_err());
}

#[test]
fn authorized_keys_parsing_and_reload_preserving_previous_on_error() {
    let tmp = TempDirGuard::new("keel_derper_authkeys_parse_test");
    let path = tmp.path.join("authorized_keys");
    let kp1 = NodeKeyPair::new();
    let kp2 = NodeKeyPair::new();
    let kp_other = NodeKeyPair::new();

    let upper_kp2 = kp2
        .public
        .to_string()
        .to_ascii_uppercase()
        .replacen("NODEKEY:", "nodekey:", 1);
    let initial = format!(
        "\u{feff}# Fleet allowlist\n\n{}\n  {}  # trailing comment\n{}\n",
        kp1.public, upper_kp2, kp1.public
    );
    fs::write(&path, initial).unwrap();

    let ak = ReloadableAuthorizedKeys::load(path.clone()).unwrap();
    assert_eq!(ak.len(), 2);
    assert!(ak.contains(&kp1.public));
    assert!(ak.contains(&kp2.public));
    assert!(!ak.contains(&kp_other.public));
    assert!(!ak.reload_if_changed().unwrap().is_some());

    // Invalid or empty entries preserve previously loaded allowlist.
    for bad_body in [
        "",
        "# comment only\n   \n",
        "derp:0000000000000000000000000000000000000000000000000000000000000001\n",
        "nodekey:0000000000000000000000000000000000000000000000000000000000000000\n",
        "not-a-key\n",
        "nodekey:zzzz\n",
    ] {
        fs::write(&path, bad_body).unwrap();
        assert!(ak.force_reload().is_err(), "expected error for: {bad_body}");
        assert_eq!(ak.len(), 2);
        assert!(ak.contains(&kp1.public));
        assert!(ak.contains(&kp2.public));
    }

    // Wrong binary/non-UTF-8 content also preserves previous allowlist.
    fs::write(&path, [0xff, 0xfe, 0x0a]).unwrap();
    assert!(ak.force_reload().is_err());
    assert!(ak.contains(&kp1.public));
    assert!(ak.contains(&kp2.public));
}

#[tokio::test]
async fn derper_authorized_keys_admits_rotates_and_evicts_live_session() {
    let tmp = TempDirGuard::new("keel_derper_e2e_authkeys_test");
    let auth_path = tmp.path.join("authorized_keys");
    let kp_a = NodeKeyPair::new();
    let kp_b = NodeKeyPair::new();
    let kp_c = NodeKeyPair::new();
    let kp_rogue = NodeKeyPair::new();

    fs::write(&auth_path, format!("{}\n{}\n", kp_a.public, kp_b.public)).unwrap();
    let auth_keys = Arc::new(ReloadableAuthorizedKeys::load(auth_path.clone()).unwrap());

    let (crt, key, sha, _der) = generate_cert_pair(&tmp.path, "authkeys");
    let resolver = Arc::new(ReloadableCertResolver::load(crt, key).unwrap());
    let acceptor = build_tls_acceptor(resolver).unwrap();
    let (listener, addr) = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), false).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_kp = load_or_init_server_key(&tmp.path.join("derper.key")).unwrap();
    let state = Arc::new(DerpServerState::new(
        server_kp,
        Arc::new(PeerVerifier::new(None, Some(Arc::clone(&auth_keys)))),
    ));
    let accept_task = tokio::spawn(run_accept_loop(
        listener,
        acceptor,
        Arc::clone(&state),
        shutdown_rx,
    ));

    let info = server_info_for(addr, sha);

    // Rogue client not in allowlist must be rejected during DERP handshake.
    let rogue_stream = connect(std::slice::from_ref(&info)).await.unwrap().unwrap();
    assert!(
        DefaultClient::handshake(rogue_stream, &kp_rogue)
            .await
            .is_err(),
        "rogue client must fail DERP handshake when absent from --authorized-keys-file"
    );

    // Authorized A & B connect and relay packet A -> B so server tracks A as a sender to B.
    let (mut fr_a, mut fw_a) = connect_raw_derp_client(addr, &kp_a).await;
    let c_b = DefaultClient::handshake(
        connect(std::slice::from_ref(&info)).await.unwrap().unwrap(),
        &kp_b,
    )
    .await
    .unwrap();
    let sp_ab = SendPacket { dest: kp_b.public };
    fw_a.send((RawFrame::from_body(&sp_ab, 5).unwrap(), &b"hello"[..]))
        .await
        .unwrap();
    let (src_ab, pkt_ab) = tokio::time::timeout(Duration::from_secs(3), c_b.recv_one())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(src_ab, kp_a.public);
    assert_eq!(pkt_ab.as_ref(), b"hello");

    c_b.send_one(kp_a.public, b"reply").await.unwrap();
    let rp_ba = tokio::time::timeout(Duration::from_secs(3), fr_a.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let (rp_hdr, rp_data) = rp_ba.get().as_type::<RecvPacket>().unwrap();
    assert_eq!(rp_hdr.src, kp_b.public);
    assert_eq!(rp_data, b"reply");

    // Rotate allowlist: keep A, revoke B, add C. Reload + evict_unauthorized must kill B immediately
    // and deliver PeerGone(Disconnected) to A, while allowing C to connect.
    fs::write(&auth_path, format!("{}\n{}\n", kp_a.public, kp_c.public)).unwrap();
    assert_eq!(auth_keys.force_reload().unwrap(), 2);
    assert_eq!(state.evict_unauthorized(), 1);

    let b_after_evict = tokio::time::timeout(Duration::from_secs(3), c_b.recv_one())
        .await
        .expect("evicted client B must close promptly");
    assert!(b_after_evict.is_err());

    let gone = tokio::time::timeout(Duration::from_secs(3), fr_a.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(gone.get().header.typ, FrameType::PeerGone);
    let (pg, _) = gone.get().as_type::<PeerGone>().unwrap();
    assert_eq!(pg.key, kp_b.public);
    assert_eq!(pg.reason(), PeerGoneReason::Disconnected);

    // Revoked B cannot reconnect; newly added C is admitted.
    let b_reconn = connect(std::slice::from_ref(&info)).await.unwrap().unwrap();
    assert!(DefaultClient::handshake(b_reconn, &kp_b).await.is_err());
    let _c_c = DefaultClient::handshake(
        connect(std::slice::from_ref(&info)).await.unwrap().unwrap(),
        &kp_c,
    )
    .await
    .expect("newly authorized client C must be admitted");

    let _ = shutdown_tx.send(true);
    drop(accept_task.await);
}

#[tokio::test]
async fn verify_socket_recheck_evicts_revoked_live_session() {
    let tmp = TempDirGuard::new("keel_derper_recheck_verify_test");
    let sock_path = tmp.path.join("verify.sock");
    let kp_allowed = NodeKeyPair::new();
    let allowed_flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let allowed_srv = Arc::clone(&allowed_flag);

    let listener = UnixListener::bind(&sock_path).unwrap();
    let ipc_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let flag = Arc::clone(&allowed_srv);
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut br = BufReader::new(r);
                let mut line = String::new();
                if br.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let req: IpcRequest = serde_json::from_str(line.trim()).unwrap();
                let admitted =
                    matches!(req, IpcRequest::VerifyPeerKey { .. }) && flag.load(Ordering::Relaxed);
                let resp = IpcResponse::Ok(Box::new(ResponsePayload::VerifyPeerKey { admitted }));
                let mut encoded = serde_json::to_string(&resp).unwrap();
                encoded.push('\n');
                drop(w.write_all(encoded.as_bytes()).await);
            });
        }
    });

    let (crt, key, sha, _der) = generate_cert_pair(&tmp.path, "recheck");
    let resolver = Arc::new(ReloadableCertResolver::load(crt, key).unwrap());
    let acceptor = build_tls_acceptor(resolver).unwrap();
    let (tcp_listener, addr) = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), false).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_kp = load_or_init_server_key(&tmp.path.join("derper.key")).unwrap();
    let state = Arc::new(DerpServerState::new(
        server_kp,
        Arc::new(PeerVerifier::with_ttl(
            Some(sock_path),
            None,
            Duration::from_secs(60),
        )),
    ));
    let accept_task = tokio::spawn(run_accept_loop(
        tcp_listener,
        acceptor,
        Arc::clone(&state),
        shutdown_rx,
    ));

    let info = server_info_for(addr, sha);
    let stream = connect(std::slice::from_ref(&info)).await.unwrap().unwrap();
    let client = DefaultClient::handshake(stream, &kp_allowed).await.unwrap();

    // Flip verify-socket decision to false, clear positive cache (as SIGHUP does), and recheck.
    allowed_flag.store(false, Ordering::Relaxed);
    state.verifier.clear_cache();
    assert_eq!(super::tls::recheck_verify_socket(&state).await, 1);

    let after_evict = tokio::time::timeout(Duration::from_secs(3), client.recv_one())
        .await
        .expect("revoked verify-socket client must close promptly");
    assert!(after_evict.is_err());

    let _ = shutdown_tx.send(true);
    drop(accept_task.await);
    ipc_task.abort();
}

#[tokio::test]
async fn http10_upgrade_derp_does_not_upgrade() {
    let tmp = TempDirGuard::new("keel_derper_http10_test");
    let (crt, key, _sha, _der) = generate_cert_pair(&tmp.path, "http10");
    let resolver = Arc::new(ReloadableCertResolver::load(crt, key).unwrap());
    let acceptor = build_tls_acceptor(resolver).unwrap();
    let (listener, addr) = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), false).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_kp = load_or_init_server_key(&tmp.path.join("derper.key")).unwrap();
    let state = Arc::new(DerpServerState::new(
        server_kp,
        Arc::new(PeerVerifier::new(None, None)),
    ));
    let accept_task = tokio::spawn(run_accept_loop(listener, acceptor, state, shutdown_rx));

    let connector = insecure_test_tls_connector();
    let mut tls = connector
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    tls.write_all(
        b"GET /derp HTTP/1.0\r\nHost: localhost\r\nUpgrade: derp\r\nConnection: Upgrade\r\n\r\n",
    )
    .await
    .unwrap();
    tls.flush().await.unwrap();
    let mut reader = BufReader::new(tls);
    let mut status = String::new();
    reader.read_line(&mut status).await.unwrap();
    assert!(
        status.starts_with("HTTP/1.1 426 Upgrade Required"),
        "expected 426 for HTTP/1.0 Upgrade: DERP, got: {status}"
    );

    let _ = shutdown_tx.send(true);
    drop(accept_task.await);
}

#[tokio::test]
async fn stalled_pre_auth_upgrades_do_not_consume_client_slots() {
    let tmp = TempDirGuard::new("keel_derper_preauth_dos_test");
    let (crt, key, sha, _der) = generate_cert_pair(&tmp.path, "preauth");
    let resolver = Arc::new(ReloadableCertResolver::load(crt, key).unwrap());
    let acceptor = build_tls_acceptor(resolver).unwrap();
    let (listener, addr) = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), false).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_kp = load_or_init_server_key(&tmp.path.join("derper.key")).unwrap();
    let state = Arc::new(DerpServerState::new(
        server_kp,
        Arc::new(PeerVerifier::new(None, None)),
    ));
    let accept_task = tokio::spawn(run_accept_loop(
        listener,
        acceptor,
        Arc::clone(&state),
        shutdown_rx,
    ));

    // Hold 511 of 512 active-client permits, leaving only 1 slot.
    let held = Arc::clone(&state.client_sem)
        .acquire_many_owned(511)
        .await
        .unwrap();
    assert_eq!(state.client_sem.available_permits(), 1);

    // Open 4 TLS+Upgrade connections that read ServerKey (guaranteeing the server has passed
    // 101 Switching Protocols and entered perform_derp_handshake) and then stall before ClientInfo.
    let connector = insecure_test_tls_connector();
    let mut stalled_preauth = Vec::new();
    for _ in 0..4 {
        let mut tls = connector
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        tls.write_all(
            b"GET /derp HTTP/1.1\r\nHost: localhost\r\nUpgrade: derp\r\nConnection: Upgrade\r\n\r\n",
        )
        .await
        .unwrap();
        tls.flush().await.unwrap();
        let mut reader = BufReader::new(tls);
        let mut line = String::new();
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            if line == "\r\n" {
                break;
            }
        }
        let mut server_key_frame = [0u8; 45];
        reader.read_exact(&mut server_key_frame).await.unwrap();
        stalled_preauth.push(reader);
    }

    // All 4 stalled pre-auth connections must leave the 1 remaining client slot free.
    assert_eq!(state.client_sem.available_permits(), 1);
    let kp = NodeKeyPair::new();
    let info = server_info_for(addr, sha);
    let authed_stream = connect(std::slice::from_ref(&info)).await.unwrap().unwrap();
    let authed_client = DefaultClient::handshake(authed_stream, &kp)
        .await
        .expect("authenticated client must still claim the 1 free client_sem slot");
    assert_eq!(state.client_sem.available_permits(), 0);

    drop(authed_client);
    drop(held);
    drop(stalled_preauth);
    let _ = shutdown_tx.send(true);
    drop(accept_task.await);
}

#[tokio::test]
async fn per_ip_concurrent_handshake_cap_rejects_excess_without_exhausting_global_pool() {
    let tmp = TempDirGuard::new("keel_derper_per_ip_hs_test");
    let (crt, key, _sha, _der) = generate_cert_pair(&tmp.path, "perip");
    let resolver = Arc::new(ReloadableCertResolver::load(crt, key).unwrap());
    let acceptor = build_tls_acceptor(resolver).unwrap();
    let (listener, addr) = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), false).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_kp = load_or_init_server_key(&tmp.path.join("derper.key")).unwrap();
    let state = Arc::new(DerpServerState::new(
        server_kp,
        Arc::new(PeerVerifier::new(None, None)),
    ));
    let accept_task = tokio::spawn(run_accept_loop(
        listener,
        acceptor,
        Arc::clone(&state),
        shutdown_rx,
    ));

    let mut stalled_tcp = Vec::new();
    for _ in 0..super::server::MAX_HANDSHAKES_PER_IP {
        stalled_tcp.push(TcpStream::connect(addr).await.unwrap());
    }
    let mut extra = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 8];
    let closed_immediately = tokio::time::timeout(Duration::from_secs(2), extra.read(&mut buf))
        .await
        .expect("excess connection from same IP must close immediately");
    assert!(matches!(closed_immediately, Ok(0) | Err(_)));
    assert_eq!(state.ip_handshake_drops.load(Ordering::Relaxed), 1);

    drop(stalled_tcp);
    let _ = shutdown_tx.send(true);
    drop(accept_task.await);
}

#[tokio::test]
async fn verify_socket_recheck_bypasses_cache_for_deny_and_preserves_session_on_transient_err() {
    let tmp = TempDirGuard::new("kd_rc");
    let sock_path = tmp.path.join("v.sock");
    let kp_a = NodeKeyPair::new();
    let kp_b = NodeKeyPair::new();
    let a_pub = kp_a.public;
    let deny_a = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let deny_a_srv = Arc::clone(&deny_a);

    let listener = UnixListener::bind(&sock_path).unwrap();
    let ipc_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let deny_a_flag = Arc::clone(&deny_a_srv);
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut br = BufReader::new(r);
                let mut line = String::new();
                if br.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let req: IpcRequest = serde_json::from_str(line.trim()).unwrap();
                    let admitted = match req {
                        IpcRequest::VerifyPeerKey { node_key } => {
                            !(node_key == a_pub.to_bytes() && deny_a_flag.load(Ordering::Relaxed))
                        }
                        _ => false,
                    };
                    let resp =
                        IpcResponse::Ok(Box::new(ResponsePayload::VerifyPeerKey { admitted }));
                    let mut encoded = serde_json::to_string(&resp).unwrap();
                    encoded.push('\n');
                    drop(w.write_all(encoded.as_bytes()).await);
                }
            });
        }
    });

    let (crt, key, sha, _der) = generate_cert_pair(&tmp.path, "recheck_transient");
    let resolver = Arc::new(ReloadableCertResolver::load(crt, key).unwrap());
    let acceptor = build_tls_acceptor(resolver).unwrap();
    let (tcp_listener, addr) = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), false).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_kp = load_or_init_server_key(&tmp.path.join("derper.key")).unwrap();
    let state = Arc::new(DerpServerState::new(
        server_kp,
        Arc::new(PeerVerifier::with_ttl(
            Some(sock_path.clone()),
            None,
            Duration::from_secs(60),
        )),
    ));
    let accept_task = tokio::spawn(run_accept_loop(
        tcp_listener,
        acceptor,
        Arc::clone(&state),
        shutdown_rx,
    ));

    let info = server_info_for(addr, sha);
    let client_a = DefaultClient::handshake(
        connect(std::slice::from_ref(&info)).await.unwrap().unwrap(),
        &kp_a,
    )
    .await
    .unwrap();
    let client_b = DefaultClient::handshake(
        connect(std::slice::from_ref(&info)).await.unwrap().unwrap(),
        &kp_b,
    )
    .await
    .unwrap();

    // Flip kp_a to denied WITHOUT clearing the 60s positive cache: recheck must bypass cache and
    // evict kp_a while keeping kp_b alive.
    deny_a.store(true, Ordering::Relaxed);
    assert_eq!(super::tls::recheck_verify_socket(&state).await, 1);
    let a_evicted = tokio::time::timeout(Duration::from_secs(3), client_a.recv_one())
        .await
        .expect("explicitly denied client_a must close promptly");
    assert!(a_evicted.is_err());

    // Now stop the verify-socket listener: recheck hits TransientError and must keep client_b alive.
    ipc_task.abort();
    drop(ipc_task.await);
    drop(fs::remove_file(&sock_path));
    assert_eq!(super::tls::recheck_verify_socket(&state).await, 0);
    assert_eq!(state.connected_keys(), vec![kp_b.public]);

    drop(client_b);
    let _ = shutdown_tx.send(true);
    drop(accept_task.await);
}

#[test]
fn evicting_handshake_pool_caps_ipv6_slash48_and_evicts_multi_conn_stalls() {
    let tmp = TempDirGuard::new("kd_hspool");
    let server_kp = load_or_init_server_key(&tmp.path.join("derper.key")).unwrap();
    let state = Arc::new(DerpServerState::new(
        server_kp,
        Arc::new(PeerVerifier::new(None, None)),
    ));
    let t0 = std::time::Instant::now();

    // Fill all 256 handshake slots using 16 distinct IPv4 hosts × 16 connections (`multi_non_loop`).
    let mut guards = Vec::new();
    for host in 1..=16u8 {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, host));
        for _ in 0..16 {
            guards.push(
                state
                    .try_acquire_handshake_slot_at(ip, t0)
                    .expect("initial 256 slots"),
            );
        }
    }
    // A legitimate client on a 17th IP must immediately evict a multi-connection attacker slot!
    let legit_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77));
    assert!(
        state.try_acquire_handshake_slot_at(legit_ip, t0).is_some(),
        "evicting handshake pool must preempt multi-connection stalled buckets instead of starving legitimate clients"
    );
    assert!(
        guards.iter().any(|(_, rx)| rx.is_cancelled()),
        "preempted slot must receive cancellation signal"
    );
    drop(guards);

    // An IPv6 /48 rotating across distinct /64 subnets must be capped at 32 slots and self-evict on the 33rd.
    let mut v6_guards = Vec::new();
    for subnet in 0..32u16 {
        let ip = IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001, 0x0db8, 0x0042, subnet, 0, 0, 0, 1,
        ));
        v6_guards.push(
            state
                .try_acquire_handshake_slot_at(ip, t0)
                .expect("first 32 /64s in a /48"),
        );
    }
    let ip33 = IpAddr::V6(std::net::Ipv6Addr::new(
        0x2001, 0x0db8, 0x0042, 32, 0, 0, 0, 1,
    ));
    let _g33 = state
        .try_acquire_handshake_slot_at(ip33, t0)
        .expect("33rd /64 in same /48 self-evicts oldest sibling");
    assert!(
        v6_guards[0].1.is_cancelled(),
        "33rd /64 in the same /48 must evict the oldest slot in that /48"
    );
}

#[tokio::test]
async fn m06_recheck_verify_socket_aborts_immediately_on_shutdown_with_hung_verify_socket() {
    let tmp = TempDirGuard::new("kd_m06_hung_vsock");
    let sock_path = tmp.path.join("hung-keelscaled.sock");
    // Bind Unix listener that accepts connections and NEVER writes a reply!
    let hung_listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let hung_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = hung_listener.accept().await {
            held.push(s);
        }
    });

    let (crt, key, sha, _der) = generate_cert_pair(&tmp.path, "m06");
    let resolver = Arc::new(ReloadableCertResolver::load(crt, key).unwrap());
    let acceptor = build_tls_acceptor(resolver).unwrap();
    let server_kp = load_or_init_server_key(&tmp.path.join("derper.key")).unwrap();

    // First admit a client without verify-socket, or pre-populate via a working verifier?
    // Even simpler: swap in a hung socket path on a fresh verifier sharing the state's clients,
    // OR let's bind a controllable verify-socket that admits first, then stalls forever!
    hung_task.abort();
    drop(std::fs::remove_file(&sock_path));

    let stall = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stall_srv = Arc::clone(&stall);
    let unix_listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let ipc_task = tokio::spawn(async move {
        while let Ok((stream, _)) = unix_listener.accept().await {
            let do_stall = stall_srv.load(Ordering::Relaxed);
            tokio::spawn(async move {
                if do_stall {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                } else {
                    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
                    let (r, mut w) = stream.into_split();
                    let mut br = tokio::io::BufReader::new(r);
                    let mut line = String::new();
                    if br.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let resp = IpcResponse::Ok(Box::new(ResponsePayload::VerifyPeerKey {
                            admitted: true,
                        }));
                        let mut encoded = serde_json::to_string(&resp).unwrap();
                        encoded.push('\n');
                        drop(w.write_all(encoded.as_bytes()).await);
                    }
                }
            });
        }
    });

    let verifier = Arc::new(PeerVerifier::new(Some(sock_path), None));
    let state = Arc::new(DerpServerState::new(server_kp, verifier));
    let (tcp_listener, addr) = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), false).unwrap();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let accept_sd = shutdown_rx.clone();
    let accept_task = tokio::spawn(run_accept_loop(
        tcp_listener,
        acceptor,
        Arc::clone(&state),
        accept_sd,
    ));

    let info = server_info_for(addr, sha);
    let kp = NodeKeyPair::new();
    let stream = connect(std::slice::from_ref(&info)).await.unwrap().unwrap();
    let _client = DefaultClient::handshake(stream, &kp).await.unwrap();

    // Now make `--verify-socket` stall for 60s and signal shutdown after 50ms!
    stall.store(true, Ordering::Relaxed);
    state.verifier.clear_cache();
    let sig_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = sig_tx.send(true);
    });

    let started = std::time::Instant::now();
    let _ = super::tls::recheck_verify_socket_with_shutdown(&state, Some(&mut shutdown_rx)).await;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "[M-06] recheck_verify_socket_with_shutdown must abort promptly on shutdown_rx instead of blocking"
    );

    drop(accept_task.await);
    ipc_task.abort();
}

#[test]
fn h03_preauth_accept_evicts_oldest_instead_of_global_lockout() {
    use super::server::PREAUTH_MAX_RATE_BUCKETS;
    use ts_keys::DerpServerKeyPair;

    let verifier = Arc::new(PeerVerifier::new(None, None));
    let state = DerpServerState::new(DerpServerKeyPair::new(), verifier);
    let base = std::time::Instant::now();
    for i in 0..PREAUTH_MAX_RATE_BUCKETS {
        let a = ((i >> 8) & 0xff) as u8;
        let b = (i & 0xff) as u8;
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(198, 18, a, b));
        assert!(
            state.allow_preauth_accept(ip, base + Duration::from_millis(i as u64)),
            "bucket {i} must be admitted"
        );
    }
    let fresh = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 42));
    assert!(
        state.allow_preauth_accept(
            fresh,
            base + Duration::from_millis((PREAUTH_MAX_RATE_BUCKETS + 1) as u64)
        ),
        "fresh IP must evict oldest preauth bucket rather than failing closed globally"
    );
    assert_eq!(state.preauth_rates_len(), PREAUTH_MAX_RATE_BUCKETS);
}

#[test]
fn m01_parse_authorized_keys_accepts_empty_sentinel_and_rejects_blank() {
    use super::verify::parse_authorized_keys;

    let p = Path::new("/tmp/authorized_keys");
    let keys = parse_authorized_keys(b"# keel-control-empty-allowlist\n", p).unwrap();
    assert!(keys.is_empty());
    assert!(
        parse_authorized_keys(b"", p).is_err(),
        "raw truncated empty allowlist file must fail closed"
    );
}

#[test]
fn m02_pending_handoff_prevents_unregister_until_released() {
    use super::server::ClientSet;

    let mut set = ClientSet::default();
    let k = NodeKeyPair::new().public;
    assert_eq!(set.begin_pending_handoff(k), (0, 0));
    assert_eq!(set.begin_pending_handoff(k), (0, 1));
    assert!(set.has_key(&k));
    set.unregister(k, 1);
    assert!(
        set.has_key(&k),
        "unregister must retain entry while pending_handoffs > 0"
    );
    set.release_pending_handoff(&k);
    assert!(set.has_key(&k));
    set.release_pending_handoff(&k);
    assert!(
        !set.has_key(&k),
        "dropping last pending handoff must remove empty entry"
    );
}

#[test]
fn m01_pending_handoff_guard_disarm_prevents_double_release_and_drop_releases_armed() {
    use super::server::PendingHandoffGuard;
    use ts_keys::DerpServerKeyPair;

    let verifier = Arc::new(PeerVerifier::new(None, None));
    let state = Arc::new(DerpServerState::new(DerpServerKeyPair::new(), verifier));
    let k = NodeKeyPair::new().public;

    // Armed guard dropped without disarm removes the pending handoff entry.
    {
        let mut set = state.clients.lock().unwrap();
        set.begin_pending_handoff(k);
    }
    let guard = PendingHandoffGuard {
        state: Arc::clone(&state),
        key: k,
        armed: true,
    };
    drop(guard);
    assert!(!state.clients.lock().unwrap().has_key(&k));

    // Disarmed guard decrements exactly once under lock and drop is a no-op for a sibling handoff.
    {
        let mut set = state.clients.lock().unwrap();
        set.begin_pending_handoff(k);
        set.begin_pending_handoff(k);
    }
    let mut g1 = PendingHandoffGuard {
        state: Arc::clone(&state),
        key: k,
        armed: true,
    };
    {
        let mut set = state.clients.lock().unwrap();
        g1.disarm_locked(&mut set);
    }
    drop(g1);
    assert!(
        state.clients.lock().unwrap().has_key(&k),
        "disarmed guard drop must not release sibling pending handoff"
    );
    state.clients.lock().unwrap().release_pending_handoff(&k);
    assert!(!state.clients.lock().unwrap().has_key(&k));
}

#[tokio::test]
async fn v098_derper_metrics_listener_enforces_tls_bearer_and_counts_live_events() {
    let dir = TempDirGuard::new("derper_v098_metrics");
    let (crt_path, key_path, cert_sha256, _) = generate_cert_pair(&dir.path, "derp");
    let resolver = Arc::new(ReloadableCertResolver::load(crt_path.clone(), key_path.clone()).unwrap());
    let tls_acceptor = build_tls_acceptor(Arc::clone(&resolver)).unwrap();

    let k1 = NodeKeyPair::new();
    let k2 = NodeKeyPair::new();
    let k_unauth = NodeKeyPair::new();
    let ak_path = dir.path.join("authorized_keys");
    fs::write(&ak_path, format!("{}\n{}\n", k1.public, k2.public)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&ak_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let auth_keys = Arc::new(ReloadableAuthorizedKeys::load(ak_path.clone()).unwrap());
    let verifier = Arc::new(PeerVerifier::new(None, Some(Arc::clone(&auth_keys))));
    let server_keys = load_or_init_server_key(&dir.path.join("derper.key")).unwrap();
    let state = Arc::new(DerpServerState::new(server_keys, verifier));

    let (derp_listener, derp_addr) =
        bind_tcp_listener("127.0.0.1:0".parse().unwrap(), false).unwrap();
    let (stun_sock, stun_addr) = bind_udp_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();

    // Conflicting metrics_listen with derp_addr must fail closed.
    let tok_path = dir.path.join("metrics.token");
    fs::write(&tok_path, "derper-metrics-secret-token-987654\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(
        crate::metrics_http::validate_and_prepare_metrics_listener(
            &crate::metrics_http::MetricsServerConfig {
                listen: Some(derp_addr),
                token_file: Some(tok_path.clone()),
                allow_insecure_http: false,
                conflict_listen: Some(derp_addr),
                tls_acceptor: Some(tls_acceptor.clone()),
                realm: "keel-derper-metrics",
            },
        )
        .is_err()
    );

    // Non-loopback bind (0.0.0.0:0) with token + TLS acceptor wraps /metrics in TLS automatically!
    let prepared = crate::metrics_http::validate_and_prepare_metrics_listener(
        &crate::metrics_http::MetricsServerConfig {
            listen: Some("0.0.0.0:0".parse().unwrap()),
            token_file: Some(tok_path),
            allow_insecure_http: false,
            conflict_listen: Some(derp_addr),
            tls_acceptor: Some(tls_acceptor.clone()),
            realm: "keel-derper-metrics",
        },
    )
    .unwrap()
    .expect("prepared derper metrics listener");
    assert!(prepared.tls_acceptor.is_some());
    let metrics_port = prepared.bound_addr.port();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let accept_task = tokio::spawn(run_accept_loop(
        derp_listener,
        tls_acceptor,
        Arc::clone(&state),
        shutdown_rx.clone(),
    ));
    let stun_task = tokio::spawn(super::stun::run_stun_loop_with_metrics(
        stun_sock,
        Some(Arc::clone(&state.metrics)),
        shutdown_rx.clone(),
    ));
    let st_m = Arc::clone(&state);
    let cr_m = Arc::clone(&resolver);
    let ak_m = Arc::clone(&auth_keys);
    let metrics_task = tokio::spawn(crate::metrics_http::serve_metrics_listener(
        prepared,
        Arc::new(move || {
            super::metrics::render_derper_prometheus_metrics(
                &st_m,
                Some(ak_m.as_ref()),
                &cr_m,
                crate::metrics_http::now_unix_secs(),
            )
        }),
        shutdown_rx.clone(),
    ));

    let server_info = [ServerConnInfo {
        hostname: "localhost".to_string(),
        ipv4: IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
        ipv6: IpUsage::Disable,
        tls_validation_config: TlsValidationConfig::SelfSigned {
            sha256: cert_sha256,
        },
        https_port: derp_addr.port(),
        stun_port: Some(stun_addr.port()),
        stun_only: false,
        supports_port_80: false,
        allow_loopback_host: true,
    }];

    // 1. Unauthorized client handshake fails -> increments handshakes_total{result="unauthorized"}.
    assert!(DefaultClient::connect(&server_info, &k_unauth).await.is_err());

    // 2. Two authorized clients connect & relay one packet k1 -> k2.
    let c1 = DefaultClient::connect(&server_info, &k1).await.unwrap();
    let c2 = DefaultClient::connect(&server_info, &k2).await.unwrap();
    c1.send_one(k2.public, b"hello-v098-metrics").await.unwrap();
    let (from, pkt) = tokio::time::timeout(Duration::from_secs(3), c2.recv_one())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, k1.public);
    assert_eq!(pkt.as_ref(), b"hello-v098-metrics");

    // 3. Send a STUN binding request -> increments stun_requests_total.
    let udp_cli = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tx_id: StunTxId = [7u8; 12];
    let req = encode_binding_request(tx_id);
    udp_cli.send_to(&req, stun_addr).await.unwrap();
    let mut sbuf = [0u8; 128];
    let (slen, _) = tokio::time::timeout(Duration::from_secs(2), udp_cli.recv_from(&mut sbuf))
        .await
        .unwrap()
        .unwrap();
    assert!(parse_binding_response(&sbuf[..slen], tx_id).is_some());

    // 4. Perform all three netcheck/smoke TLS probe close patterns against DERP :8443:
    //    (a) zero-byte TLS probe with explicit `close_notify` (`shutdown().await`),
    //    (b) zero-byte TLS probe dropped without `close_notify` (`UnexpectedEof` in rustls 0.23),
    //    (c) keep-alive `GET /derp/latency-check` (no `Connection: close`) read to `200 OK` and
    //        then dropped without `close_notify` (mirroring `ts_netcheck::https` `Http1` drop),
    //    verifying none of them increments `handshakes_total{result="error"}`, then scrape TLS
    //    `/metrics` with Bearer token.
    let mut client_cfg = ClientConfig::builder_with_provider(super::tls::ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCertVerifier))
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_cfg));
    {
        let probe_tcp = TcpStream::connect(derp_addr).await.unwrap();
        let mut probe_tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), probe_tcp)
            .await
            .unwrap();
        probe_tls.shutdown().await.unwrap();
    }
    {
        let probe_tcp = TcpStream::connect(derp_addr).await.unwrap();
        let probe_tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), probe_tcp)
            .await
            .unwrap();
        drop(probe_tls);
    }
    {
        let probe_tcp = TcpStream::connect(derp_addr).await.unwrap();
        let mut probe_tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), probe_tcp)
            .await
            .unwrap();
        probe_tls
            .write_all(b"GET /derp/latency-check HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut lbuf = [0u8; 256];
        let ln = probe_tls.read(&mut lbuf).await.unwrap();
        assert!(
            std::str::from_utf8(&lbuf[..ln])
                .unwrap()
                .starts_with("HTTP/1.1 200 OK\r\n")
        );
        drop(probe_tls);
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    let tcp = TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), metrics_port))
        .await
        .unwrap();
    let mut tls_stream = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    tls_stream
        .write_all(
            b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer derper-metrics-secret-token-987654\r\n\r\n",
        )
        .await
        .unwrap();
    let mut raw_resp = String::new();
    tls_stream.read_to_string(&mut raw_resp).await.unwrap();
    assert!(raw_resp.starts_with("HTTP/1.1 200 OK\r\n"), "got: {raw_resp}");
    for expected in [
        "keel_derper_build_info{version=\"",
        "keel_derper_clients_active 2",
        "keel_derper_authorized_keys 2",
        "keel_derper_tls_cert_not_after_timestamp_seconds ",
        "keel_derper_tls_cert_remaining_seconds ",
        "keel_derper_handshakes_total{result=\"ok\"} 2",
        "keel_derper_handshakes_total{result=\"unauthorized\"} 1",
        "keel_derper_handshakes_total{result=\"error\"} 0",
        "keel_derper_packets_relayed_total 1",
        "keel_derper_packets_relayed_bytes_total 18",
        "keel_derper_stun_requests_total 1",
        "keel_derper_reloads_total{target=\"tls\",result=\"ok\"} 0",
        "keel_derper_reloads_total{target=\"authorized_keys\",result=\"ok\"} 0",
    ] {
        assert!(
            raw_resp.contains(expected),
            "missing {expected} in:\n{raw_resp}"
        );
    }

    drop((c1, c2));
    shutdown_tx.send(true).unwrap();
    accept_task.await.unwrap();
    stun_task.await.unwrap();
    metrics_task.await.unwrap();
}
