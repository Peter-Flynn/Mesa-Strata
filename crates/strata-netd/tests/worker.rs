//! Exercises the real `strata-netd --worker` binary (non-fault-injection build with full
//! seccomp-BPF syscall denial including open/openat/openat2/socket/connect) over a live
//! TLS 1.3 Server-RPK + Ed25519 handshake.

use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::path::Path;

use strata_proto::crypto::{
    Ed25519PublicKey, Ed25519Seed, Role, client_auth_message, is_valid_tls13_server_verify, random32,
};
use strata_proto::hs::client_handshake;
use strata_proto::local::LocalSock;
use strata_proto::msg::{Msg, PROTOCOL_VERSION, RejectReason};
use strata_proto::session::Compression;
use strata_proto::zipc::{ZReq, ZResp};

#[test]
fn sandboxed_netd_worker_completes_option_c_session() {
    let srv_seed = Ed25519Seed::generate();
    let srv_pk = srv_seed.public_key();
    let cli_seed = Ed25519Seed::generate();
    let cli_pk = cli_seed.public_key();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (zfsd_end, worker_zfsd_end) = LocalSock::pair().unwrap();

    let zfsd_t = std::thread::spawn(move || {
        let mut nonce = [0u8; 32];
        while let Some(rcv) = zfsd_end.recv().unwrap() {
            let resp = match ZReq::decode(&rcv.msg).unwrap() {
                ZReq::GetServerKey => ZResp::ServerKey { pubkey: srv_pk.0 },
                ZReq::SignTlsServerVerify { payload } => {
                    assert!(is_valid_tls13_server_verify(&payload));
                    ZResp::Signed { sig: srv_seed.sign(&payload) }
                }
                ZReq::Challenge => {
                    nonce = random32();
                    ZResp::Challenge { nonce }
                }
                ZReq::VerifyClient { version, client, tls_ekm, pubkey, sig } => {
                    let msg = client_auth_message(&srv_pk, &tls_ekm, &nonce);
                    if version == PROTOCOL_VERSION
                        && client == "nas"
                        && pubkey == cli_pk.0
                        && cli_pk.verify(msg.as_slice(), &sig).is_ok()
                    {
                        ZResp::Authenticated { version: PROTOCOL_VERSION, role: Role::ReadWrite }
                    } else {
                        ZResp::Reject { reason: RejectReason::AuthFailed }
                    }
                }
                ZReq::ListSources => ZResp::ListEnd,
                other => panic!("unexpected ZReq: {other:?}"),
            };
            let buf = resp.encode().unwrap();
            zfsd_end.send(&buf, &[]).unwrap();
        }
    });

    let c_tcp = TcpStream::connect(addr).unwrap();
    let (s_tcp, _) = listener.accept().unwrap();

    let worker_exe = Path::new(env!("CARGO_BIN_EXE_strata-netd"));
    let mut child = strata_netd::spawn_worker(worker_exe, &["--worker"], &s_tcp, &worker_zfsd_end, &[]).unwrap();
    drop(s_tcp);
    drop(worker_zfsd_end);

    let (mut sess, role) = client_handshake(c_tcp, srv_pk, "nas", Compression::Fast, 2, None, |ekm, nonce| {
        let msg = client_auth_message(&srv_pk, ekm, nonce);
        Ok((cli_pk.0, cli_seed.sign(msg.as_slice())))
    })
    .unwrap();
    assert_eq!(role, Role::ReadWrite);

    let mut auth_byte = [0u8; 1];
    child.stdout.as_mut().unwrap().read_exact(&mut auth_byte).unwrap();
    assert_eq!(&auth_byte, b"A");

    let reply = sess.call(&Msg::ListSources).unwrap();
    assert_eq!(reply, Msg::Sources(Vec::new()));
    sess.close().unwrap();

    let status = child.wait().unwrap();
    assert!(status.success(), "worker exited with {status}");
    zfsd_t.join().unwrap();
    let _ = Ed25519PublicKey(srv_pk.0);

    // Nonexistent worker binary must fail spawn() cleanly (Rust's exec-error pipe intact).
    let (a, b) = LocalSock::pair().unwrap();
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let _c2 = TcpStream::connect(l2.local_addr().unwrap()).unwrap();
    let (s2, _) = l2.accept().unwrap();
    assert!(strata_netd::spawn_worker(Path::new("/nonexistent/strata-netd"), &["--worker"], &s2, &b, &[]).is_err());
    drop((a, b, s2));
}
