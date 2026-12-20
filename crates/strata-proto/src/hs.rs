//! Option C handshake: outer TLS 1.3 Server-RPK followed by in-channel Ed25519 client
//! authentication bound to `server_pk || tls_ekm || nonce_zfsd`.
//!
//! Server pre-auth enforces a strict 5-second total deadline across TLS 1.3 negotiation and
//! client authentication before spawning any session compression/decompression workers.

use std::io::{self, ErrorKind};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConnection, Connection, ServerConnection};

use crate::crypto::{Ed25519PublicKey, Role, TlsEkm, client_tls_config, export_tls_ekm, server_tls_config};
use crate::msg::{Msg, PROTOCOL_VERSION, RejectReason, SUPPORTED_VERSIONS};
use crate::names::valid_name;
use crate::session::{Compression, Session, TlsPreAuth};
use crate::{Error, Result};

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
pub const PRE_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const CLIENT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

pub fn connect_tcp(server: &str) -> io::Result<TcpStream> {
    use std::net::ToSocketAddrs;
    let addrs: Vec<_> = server.to_socket_addrs()?.collect();
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::new(ErrorKind::AddrNotAvailable, format!("{server} resolved to no address"))))
}

fn apply_deadline(stream: &TcpStream, deadline: Instant) -> io::Result<()> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(io::Error::new(ErrorKind::TimedOut, "pre-auth handshake timed out"));
    }
    stream.set_read_timeout(Some(rem))?;
    stream.set_write_timeout(Some(rem))
}

pub struct AuthedSession {
    pub session: Session,
    pub client: String,
    pub role: Role,
}

pub fn client_handshake(
    mut stream: TcpStream,
    server_pk: Ed25519PublicKey,
    client_name: &str,
    compression: Compression,
    threads: usize,
    read_timeout: Option<Duration>,
    sign_challenge: impl FnOnce(&TlsEkm, &[u8; 32]) -> Result<([u8; 32], [u8; 64])>,
) -> Result<(Session, Role)> {
    stream.set_nodelay(true).ok();
    stream.set_read_timeout(Some(CLIENT_HANDSHAKE_TIMEOUT))?;
    stream.set_write_timeout(Some(CLIENT_HANDSHAKE_TIMEOUT))?;

    let tls_cfg = client_tls_config(server_pk);
    let server_name = ServerName::try_from("strata.local").expect("static server name");
    let mut conn = Connection::Client(ClientConnection::new(tls_cfg, server_name)?);
    while conn.is_handshaking() {
        conn.complete_io(&mut stream)?;
    }
    let tls_ekm = export_tls_ekm(&conn)?;
    let mut pre = TlsPreAuth::new(stream, conn)?;
    pre.set_timeouts(Some(CLIENT_HANDSHAKE_TIMEOUT))?;

    let Msg::AuthChallenge { version: srv_ver, nonce } = pre.recv_msg()? else {
        return Err(Error::Protocol("expected AuthChallenge".into()));
    };
    if !SUPPORTED_VERSIONS.contains(&srv_ver) {
        return Err(Error::Rejected(RejectReason::UnsupportedVersion));
    }

    let (pubkey, sig) = sign_challenge(&tls_ekm, &nonce)?;
    pre.send_msg(&Msg::AuthResponse { version: PROTOCOL_VERSION, client: client_name.to_string(), pubkey, sig })?;

    match pre.recv_msg()? {
        Msg::AuthOk { version, role } => {
            if !SUPPORTED_VERSIONS.contains(&version) {
                return Err(Error::Rejected(RejectReason::UnsupportedVersion));
            }
            let session = pre.into_session(compression, threads, read_timeout)?;
            Ok((session, role))
        }
        Msg::AuthReject { reason } => Err(Error::Rejected(reason)),
        other => Err(Error::Protocol(format!("expected AuthOk or AuthReject, got {other:?}"))),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn server_handshake<F, C, V>(
    mut stream: TcpStream,
    server_pk: Ed25519PublicKey,
    sign_tls_verify: F,
    get_challenge: C,
    verify_client: V,
    compression: Compression,
    threads: usize,
    idle_timeout: Option<Duration>,
) -> Result<Option<AuthedSession>>
where
    F: Fn(&[u8]) -> std::result::Result<[u8; 64], String> + Send + Sync + 'static,
    C: FnOnce() -> Result<[u8; 32]>,
    V: FnOnce(u16, String, TlsEkm, [u8; 32], [u8; 64]) -> Result<std::result::Result<(u16, Role), RejectReason>>,
{
    let deadline = Instant::now() + PRE_AUTH_TIMEOUT;
    stream.set_nodelay(true).ok();

    let tls_cfg = server_tls_config(server_pk, sign_tls_verify);
    let mut conn = Connection::Server(ServerConnection::new(tls_cfg)?);
    while conn.is_handshaking() {
        apply_deadline(&stream, deadline)?;
        conn.complete_io(&mut stream)?;
    }
    let tls_ekm = export_tls_ekm(&conn)?;
    let mut pre = TlsPreAuth::new(stream, conn)?;

    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(Error::Io(io::Error::new(ErrorKind::TimedOut, "pre-auth handshake timed out")));
    }
    pre.set_timeouts(Some(rem))?;

    let nonce = get_challenge()?;
    pre.send_msg(&Msg::AuthChallenge { version: PROTOCOL_VERSION, nonce })?;

    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(Error::Io(io::Error::new(ErrorKind::TimedOut, "pre-auth handshake timed out")));
    }
    pre.set_timeouts(Some(rem))?;

    let Msg::AuthResponse { version, client, pubkey, sig } = pre.recv_msg()? else {
        return Err(Error::Protocol("expected AuthResponse".into()));
    };
    if !valid_name(&client) {
        let _ = pre.send_msg(&Msg::AuthReject { reason: RejectReason::AuthFailed });
        return Ok(None);
    }

    match verify_client(version, client.clone(), tls_ekm, pubkey, sig)? {
        Ok((chosen_version, role)) => {
            pre.send_msg(&Msg::AuthOk { version: chosen_version, role })?;
            let session = pre.into_session(compression, threads, idle_timeout)?;
            Ok(Some(AuthedSession { session, client, role }))
        }
        Err(reason) => {
            let _ = pre.send_msg(&Msg::AuthReject { reason });
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Ed25519Seed, client_auth_message, is_valid_tls13_server_verify, random32};
    use std::net::TcpListener;

    #[test]
    fn option_c_handshake_and_pinning_checks() {
        let srv_seed = Ed25519Seed::generate();
        let srv_pk = srv_seed.public_key();
        let cli_seed = Ed25519Seed::generate();
        let cli_pk = cli_seed.public_key();

        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();

        let s_seed = srv_seed.clone();
        let l1 = l.try_clone().unwrap();
        let srv_t = std::thread::spawn(move || {
            let (tcp, _) = l1.accept().unwrap();
            let nonce = random32();
            server_handshake(
                tcp,
                srv_pk,
                move |msg| {
                    if !is_valid_tls13_server_verify(msg) {
                        return Err("prefix rejected".into());
                    }
                    Ok(s_seed.sign(msg))
                },
                || Ok(nonce),
                |ver, client, ekm, pk, sig| {
                    let expected = client_auth_message(&srv_pk, &ekm, &nonce);
                    if ver == PROTOCOL_VERSION
                        && client == "nas"
                        && pk == cli_pk.0
                        && cli_pk.verify(expected.as_slice(), &sig).is_ok()
                    {
                        Ok(Ok((PROTOCOL_VERSION, Role::ReadWrite)))
                    } else {
                        Ok(Err(RejectReason::AuthFailed))
                    }
                },
                Compression::Fast,
                1,
                None,
            )
            .unwrap()
        });

        let ctcp = TcpStream::connect(addr).unwrap();
        let (mut cs, role) = client_handshake(ctcp, srv_pk, "nas", Compression::Fast, 1, None, |ekm, nonce| {
            let msg = client_auth_message(&srv_pk, ekm, nonce);
            Ok((cli_pk.0, cli_seed.sign(msg.as_slice())))
        })
        .unwrap();
        assert_eq!(role, Role::ReadWrite);
        let mut ss = srv_t.join().unwrap().expect("server authed");
        assert_eq!(ss.client, "nas");
        assert_eq!(ss.role, Role::ReadWrite);

        cs.writer.send_now(&Msg::ListSources).unwrap();
        assert_eq!(ss.session.reader.recv().unwrap(), Msg::ListSources);
        cs.close().unwrap();

        // Wrong server pubkey must fail TLS 1.3 handshake before any auth message.
        let wrong_pk = Ed25519Seed::generate().public_key();
        let s_seed2 = srv_seed.clone();
        let l2 = l.try_clone().unwrap();
        let srv_t2 = std::thread::spawn(move || {
            let (tcp, _) = l2.accept().unwrap();
            let _ = server_handshake(
                tcp,
                srv_pk,
                move |msg| Ok(s_seed2.sign(msg)),
                || Ok(random32()),
                |_, _, _, _, _| Ok(Err(RejectReason::AuthFailed)),
                Compression::Fast,
                1,
                None,
            );
        });
        let ctcp2 = TcpStream::connect(addr).unwrap();
        let res = client_handshake(ctcp2, wrong_pk, "nas", Compression::Fast, 1, None, |ekm, nonce| {
            let msg = client_auth_message(&wrong_pk, ekm, nonce);
            Ok((cli_pk.0, cli_seed.sign(msg.as_slice())))
        });
        assert!(res.is_err(), "wrong pinned server pubkey must be rejected");
        srv_t2.join().unwrap();

        // Bad tls_ekm binding must be rejected by server verification.
        let s_seed3 = srv_seed;
        let l3 = l;
        let srv_t3 = std::thread::spawn(move || {
            let (tcp, _) = l3.accept().unwrap();
            let nonce = random32();
            server_handshake(
                tcp,
                srv_pk,
                move |msg| Ok(s_seed3.sign(msg)),
                || Ok(nonce),
                |_, _, ekm, pk, sig| {
                    let expected = client_auth_message(&srv_pk, &ekm, &nonce);
                    if pk == cli_pk.0 && cli_pk.verify(expected.as_slice(), &sig).is_ok() {
                        Ok(Ok((PROTOCOL_VERSION, Role::ReadWrite)))
                    } else {
                        Ok(Err(RejectReason::AuthFailed))
                    }
                },
                Compression::Fast,
                1,
                None,
            )
            .unwrap()
        });
        let ctcp3 = TcpStream::connect(addr).unwrap();
        let res3 = client_handshake(ctcp3, srv_pk, "nas", Compression::Fast, 1, None, |ekm, nonce| {
            let mut tampered = ekm.clone();
            tampered.0[0] ^= 1;
            let msg = client_auth_message(&srv_pk, &tampered, nonce);
            Ok((cli_pk.0, cli_seed.sign(msg.as_slice())))
        });
        assert!(matches!(res3, Err(Error::Rejected(RejectReason::AuthFailed))));
        assert!(srv_t3.join().unwrap().is_none());
    }
}
