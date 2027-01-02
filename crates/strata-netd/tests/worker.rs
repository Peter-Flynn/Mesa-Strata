//! Exercises the real `strata-netd --worker` binary (non-fault-injection build with full
//! seccomp-BPF syscall denial including open/openat/openat2/socket/connect) over a live
//! TLS 1.3 Server-RPK + Ed25519 handshake.

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use strata_netd::limit::{PreAuthPermit, RateLimiter};
use strata_proto::crypto::{Ed25519Seed, Role, client_auth_message, is_valid_tls13_server_verify, random32};
use strata_proto::hs::client_handshake;
use strata_proto::local::{ConnSemaphore, LocalListener, LocalSock};
use strata_proto::msg::{ErrorCode, Msg, PROTOCOL_VERSION, RejectReason};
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
    let mut child =
        strata_netd::spawn_worker_for_test(worker_exe, &["--worker"], &s_tcp, &worker_zfsd_end, &[]).unwrap();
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

    // Nonexistent worker binary must fail spawn() cleanly (Rust's exec-error pipe intact).
    let (a, b) = LocalSock::pair().unwrap();
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let _c2 = TcpStream::connect(l2.local_addr().unwrap()).unwrap();
    let (s2, _) = l2.accept().unwrap();
    assert!(
        strata_netd::spawn_worker_for_test(Path::new("/nonexistent/strata-netd"), &["--worker"], &s2, &b, &[]).is_err()
    );
    drop((a, b, s2));
}

struct SockFileGuard(PathBuf);

impl Drop for SockFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    pred()
}

#[test]
fn accept_loop_enforces_worker_cap_past_auth_and_reaps_orphaned_worker() {
    let srv_seed = Arc::new(Ed25519Seed::generate());
    let srv_pk = srv_seed.public_key();
    let cli_seed = Ed25519Seed::generate();
    let cli_pk = cli_seed.public_key();

    let sock_path = std::env::temp_dir().join(format!("strata-netd-cap-{}.sock", std::process::id()));
    let _sock_guard = SockFileGuard(sock_path.clone());
    let zfsd_listener = LocalListener::bind(&sock_path).unwrap();
    let zfsd_stop = Arc::new(AtomicBool::new(false));
    let zfsd_accepts = Arc::new(AtomicUsize::new(0));
    let (authed_tx, authed_rx) = mpsc::channel();

    let zfsd_stop_bg = zfsd_stop.clone();
    let zfsd_accepts_bg = zfsd_accepts.clone();
    let srv_seed_bg = srv_seed.clone();
    let zfsd_t = std::thread::spawn(move || {
        let mut handlers = Vec::new();
        while let Ok(zfsd_end) = zfsd_listener.accept() {
            if zfsd_stop_bg.load(Ordering::Acquire) {
                break;
            }
            zfsd_accepts_bg.fetch_add(1, Ordering::AcqRel);
            let srv_seed = srv_seed_bg.clone();
            let authed_tx = authed_tx.clone();
            handlers.push(std::thread::spawn(move || {
                let mut nonce = [0u8; 32];
                while let Ok(Some(rcv)) = zfsd_end.recv() {
                    let req = ZReq::decode(&rcv.msg).unwrap();
                    let is_verify = matches!(req, ZReq::VerifyClient { .. });
                    let resp = match req {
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
                    if zfsd_end.send(&resp.encode().unwrap(), &[]).is_err() {
                        break;
                    }
                    if is_verify {
                        let _ = authed_tx.send(zfsd_end.as_fd().try_clone_to_owned().unwrap());
                    }
                }
            }));
        }
        for h in handlers {
            h.join().unwrap();
        }
    });

    let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = tcp_listener.local_addr().unwrap();
    let limiter = Arc::new(Mutex::new(RateLimiter::new(64, 10_000.0, 10_000.0, 10, 2)));
    let worker_sem = ConnSemaphore::new(2);
    let stop = Arc::new(AtomicBool::new(false));

    let sock_path_bg = sock_path.clone();
    let limiter_bg = limiter.clone();
    let worker_sem_bg = worker_sem.clone();
    let stop_bg = stop.clone();
    let accept_t = std::thread::spawn(move || {
        let worker_exe = Path::new(env!("CARGO_BIN_EXE_strata-netd"));
        strata_netd::accept_loop_with_worker_sem(
            tcp_listener,
            &sock_path_bg,
            worker_exe,
            &["--worker"],
            limiter_bg,
            worker_sem_bg,
            Some(stop_bg),
        )
    });

    let connect_authed = || {
        let c_tcp = TcpStream::connect(addr).unwrap();
        let (sess, role) = client_handshake(c_tcp, srv_pk, "nas", Compression::Fast, 2, None, |ekm, nonce| {
            let msg = client_auth_message(&srv_pk, ekm, nonce);
            Ok((cli_pk.0, cli_seed.sign(msg.as_slice())))
        })
        .unwrap();
        assert_eq!(role, Role::ReadWrite);
        let zfsd_fd = authed_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        (sess, zfsd_fd)
    };

    let (sess1, _zfsd_fd1) = connect_authed();
    let (mut sess2, zfsd_fd2) = connect_authed();

    // Wait until both reaper threads have read `b"A"` from stdout and released PreAuthPermits.
    let probe_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    assert!(
        wait_until(Duration::from_secs(5), || {
            let p1 = PreAuthPermit::acquire(&limiter, probe_ip, Instant::now());
            let p2 = PreAuthPermit::acquire(&limiter, probe_ip, Instant::now());
            p1.is_some() && p2.is_some()
        }),
        "pre-auth permits were not released after workers authenticated"
    );

    // Worker cap must still hold after both children wrote `b"A"` and remain alive.
    assert!(worker_sem.try_acquire().is_none(), "worker cap released before workers exited");
    let mut excess = TcpStream::connect(addr).unwrap();
    excess.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0u8; 1];
    assert_eq!(excess.read(&mut buf).unwrap(), 0, "excess connection must be closed at worker cap");
    assert_eq!(zfsd_accepts.load(Ordering::Acquire), 2, "capped connection must not connect to zfsd");

    // Closing worker 1's session exits and reaps it, releasing exactly one worker slot.
    sess1.close().unwrap();
    assert!(
        wait_until(Duration::from_secs(5), || worker_sem.try_acquire().is_some()),
        "worker permit was not released after worker 1 exited"
    );

    let (mut sess3, zfsd_fd3) = connect_authed();
    assert_eq!(sess3.call(&Msg::ListSources).unwrap(), Msg::Sources(Vec::new()));
    assert!(worker_sem.try_acquire().is_none());

    // Refresh worker 2's recv_timeout slice right before shutting down its zfsd socket so the
    // immediate local BadRequest path is exercised without racing the 1s idle poll.
    assert_eq!(sess2.call(&Msg::ListSources).unwrap(), Msg::Sources(Vec::new()));
    rustix::net::shutdown(&zfsd_fd2, rustix::net::Shutdown::Both).unwrap();
    let reply = sess2.call_raw(&Msg::ListSnapshots { source: String::new() }).unwrap();
    assert!(matches!(reply, Msg::Error { code: ErrorCode::BadRequest, .. }), "{reply:?}");
    let eof = sess2.reader.recv();
    assert!(
        matches!(eof, Err(strata_proto::Error::Io(ref e)) if e.kind() == std::io::ErrorKind::UnexpectedEof),
        "expected EOF from sandboxed orphaned worker, got {eof:?}"
    );
    drop(sess2);
    assert!(
        wait_until(Duration::from_secs(5), || worker_sem.try_acquire().is_some()),
        "worker permit was not released after orphaned sandboxed worker exited"
    );

    // Shutting down worker 3's zfsd socket while the client stays completely silent must reap the
    // idle seccomp-sandboxed worker and release its worker slot within <= 2s without any client Msg.
    let t_idle_hup = Instant::now();
    rustix::net::shutdown(&zfsd_fd3, rustix::net::Shutdown::Both).unwrap();
    let eof3 = sess3.reader.recv_timeout(Duration::from_secs(2));
    assert!(
        matches!(eof3, Err(strata_proto::Error::Io(ref e)) if e.kind() == std::io::ErrorKind::UnexpectedEof),
        "expected EOF from idle sandboxed worker after zfsd hangup, got {eof3:?}"
    );
    assert!(
        wait_until(Duration::from_secs(2), || {
            let p1 = worker_sem.try_acquire();
            let p2 = worker_sem.try_acquire();
            p1.is_some() && p2.is_some()
        }),
        "idle worker permit was not released within 2s after zfsd hangup ({:?})",
        t_idle_hup.elapsed()
    );
    assert!(
        t_idle_hup.elapsed() <= Duration::from_secs(2),
        "idle worker took too long to exit after zfsd hangup: {:?}",
        t_idle_hup.elapsed()
    );
    drop(sess3);

    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    accept_t.join().unwrap().unwrap();

    zfsd_stop.store(true, Ordering::Release);
    let _ = LocalSock::connect(&sock_path);
    zfsd_t.join().unwrap();
}
