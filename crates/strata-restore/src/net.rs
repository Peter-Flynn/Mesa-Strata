// SPDX-License-Identifier: CC0-1.0

//! Direct Option C TLS 1.3 Server-RPK + Ed25519 session client (`DirectClient`) and
//! `strata_disk::plan::DiskRestoreTransport` / `strata_blockio::restore::RestoreTransport`
//! adapters with cross-platform Ctrl-C / signal cancellation.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use strata_blockio::hash::validate_block_geometry;
use strata_blockio::pipe::ReadOp;
use strata_blockio::restore::{RestoreEvent, RestoreTransport};
use strata_disk::DiskLayout;
use strata_disk::plan::DiskRestoreTransport;
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed, Role, client_auth_message};
use strata_proto::hs;
use strata_proto::local::{MAX_LIST_SNAPSHOTS, MAX_LIST_SOURCES};
use strata_proto::msg::{Msg, RestoreMode, SnapshotInfo, SourceInfo};
use strata_proto::session::{
    BusyBackoff, Compression, DEFAULT_IDLE_TIMEOUT, MsgReader, RestoreChunk, RestoreStreamOutcome, Session,
};

const SLEEP_SLICE: Duration = Duration::from_millis(100);

const _: () = assert!(
    strata_blockio::hash::MAX_HASH_RANGE <= strata_proto::local::MAX_CLIENT_HASH_RANGE,
    "strata_blockio::hash::MAX_HASH_RANGE must not exceed strata_proto::local::MAX_CLIENT_HASH_RANGE"
);

#[cfg(windows)]
pub struct CancelGuard {
    _inner: strata_disk::win::ConsoleCtrlGuard,
}

#[cfg(windows)]
impl CancelGuard {
    pub fn install() -> (Arc<AtomicBool>, Self) {
        let cancel = Arc::new(AtomicBool::new(false));
        let inner = strata_disk::win::ConsoleCtrlGuard::install(Arc::clone(&cancel));
        (cancel, Self { _inner: inner })
    }
}

#[cfg(unix)]
mod unix_cancel {
    use std::mem::{size_of, zeroed};
    use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
    use std::sync::{Arc, OnceLock};

    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;

    #[cfg(target_os = "linux")]
    #[repr(C)]
    struct SigSet([usize; 128 / size_of::<usize>()]);

    #[cfg(target_os = "linux")]
    #[repr(C)]
    struct SigAction {
        sa_handler: Option<extern "C" fn(i32)>,
        sa_mask: SigSet,
        sa_flags: i32,
        sa_restorer: Option<extern "C" fn()>,
    }

    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    const _: () = {
        assert!(size_of::<SigSet>() == 128);
        assert!(size_of::<SigAction>() == 152);
        assert!(std::mem::offset_of!(SigAction, sa_handler) == 0);
        assert!(std::mem::offset_of!(SigAction, sa_mask) == 8);
        assert!(std::mem::offset_of!(SigAction, sa_flags) == 136);
        assert!(std::mem::offset_of!(SigAction, sa_restorer) == 144);
    };

    #[cfg(target_os = "macos")]
    #[repr(C)]
    struct SigSet(u32);

    #[cfg(target_os = "macos")]
    #[repr(C)]
    struct SigAction {
        sa_handler: Option<extern "C" fn(i32)>,
        sa_mask: SigSet,
        sa_flags: i32,
    }

    #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
    #[repr(C)]
    struct SigSet([u32; 4]);

    #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
    #[repr(C)]
    struct SigAction {
        sa_handler: Option<extern "C" fn(i32)>,
        sa_mask: SigSet,
        sa_flags: i32,
    }

    static GLOBAL_CANCEL: OnceLock<Arc<AtomicBool>> = OnceLock::new();
    static CANCEL_PTR: AtomicPtr<AtomicBool> = AtomicPtr::new(std::ptr::null_mut());

    // SAFETY: `sigaction` and `sigemptyset` are standard POSIX libc exports matching these exact
    // C ABI signatures and platform `struct sigaction` / `sigset_t` layouts.
    unsafe extern "C" {
        fn sigemptyset(set: *mut SigSet) -> i32;
        fn sigaction(sig: i32, act: *const SigAction, oldact: *mut SigAction) -> i32;
    }

    extern "C" fn handle_signal(_sig: i32) {
        let ptr = CANCEL_PTR.load(Ordering::Acquire);
        if !ptr.is_null() {
            // SAFETY: `ptr` points to the `AtomicBool` inside `'static` `GLOBAL_CANCEL`,
            // initialized before registration and never freed for the process lifetime; an atomic
            // store is async-signal-safe.
            unsafe { (*ptr).store(true, Ordering::Release) };
        }
    }

    fn set_signal_action(sig: i32, handler: Option<extern "C" fn(i32)>) {
        // SAFETY: All-zero `SigAction` yields `sa_handler = SIG_DFL (NULL)`, empty `sa_mask`,
        // `sa_flags = 0` (clearing `SA_RESTART` atomically so blocking reads wake with `EINTR`),
        // and null `sa_restorer` on Linux.
        let mut act: SigAction = unsafe { zeroed() };
        act.sa_handler = handler;
        // SAFETY: `act.sa_mask` is a valid `sigset_t` and `act` is a valid `struct sigaction`
        // carrying either `SIG_DFL` (`None`) or our async-signal-safe `handle_signal`.
        unsafe {
            sigemptyset(&mut act.sa_mask);
            sigaction(sig, &act, std::ptr::null_mut());
        }
    }

    pub struct CancelGuard;

    impl CancelGuard {
        pub fn install() -> (Arc<AtomicBool>, Self) {
            let flag = GLOBAL_CANCEL.get_or_init(|| Arc::new(AtomicBool::new(false)));
            flag.store(false, Ordering::Release);
            CANCEL_PTR.store(Arc::as_ptr(flag).cast_mut(), Ordering::Release);
            set_signal_action(SIGINT, Some(handle_signal));
            set_signal_action(SIGTERM, Some(handle_signal));
            (Arc::clone(flag), Self)
        }
    }

    impl Drop for CancelGuard {
        fn drop(&mut self) {
            set_signal_action(SIGINT, None);
            set_signal_action(SIGTERM, None);
        }
    }
}

#[cfg(unix)]
pub use unix_cancel::CancelGuard;

fn check_cancel(cancel: &AtomicBool) -> strata_blockio::Result<()> {
    if cancel.load(Ordering::Acquire) {
        return Err(strata_blockio::Error::Cancelled);
    }
    Ok(())
}

struct TransportErr(strata_blockio::Error);

impl From<strata_proto::Error> for TransportErr {
    fn from(e: strata_proto::Error) -> Self {
        Self(strata_blockio::Error::Transport(e.to_string()))
    }
}

fn recv_msg_cancellable(reader: &mut MsgReader, cancel: &AtomicBool) -> strata_blockio::Result<Msg> {
    let deadline = Instant::now() + DEFAULT_IDLE_TIMEOUT;
    loop {
        check_cancel(cancel)?;
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(strata_blockio::Error::Transport(format!(
                "timed out waiting for server reply after {}s",
                DEFAULT_IDLE_TIMEOUT.as_secs()
            )));
        }
        match reader.recv_timeout(rem.min(SLEEP_SLICE)) {
            Ok(msg) => return Ok(msg),
            Err(strata_proto::Error::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut => continue,
            Err(e) => return Err(strata_blockio::Error::Transport(e.to_string())),
        }
    }
}

pub struct DirectClient {
    session: Session,
    role: Role,
    cancel: Arc<AtomicBool>,
}

impl DirectClient {
    pub fn connect(
        server: &str,
        server_pk: Ed25519PublicKey,
        client_name: &str,
        seed: &Ed25519Seed,
        compression: Compression,
        cancel: Arc<AtomicBool>,
    ) -> anyhow::Result<Self> {
        if cancel.load(Ordering::Acquire) {
            bail!("operation cancelled");
        }
        let tcp = hs::connect_tcp_cancellable(server, Some(cancel.as_ref()))
            .with_context(|| format!("connecting to {server}"))?;
        let threads = std::thread::available_parallelism().map(|n| n.get().clamp(1, 4)).unwrap_or(2);
        let pubkey = seed.public_key().0;
        let (session, role) = hs::client_handshake(
            tcp,
            server_pk,
            client_name,
            compression,
            threads,
            Some(DEFAULT_IDLE_TIMEOUT),
            |ekm, nonce| {
                let auth_msg = client_auth_message(&server_pk, ekm, nonce);
                Ok((pubkey, seed.sign(auth_msg.as_slice())))
            },
        )
        .with_context(|| format!("TLS 1.3 / Ed25519 authentication with {server}"))?;

        Ok(Self { session, role, cancel })
    }

    pub fn role(&self) -> Role {
        self.role
    }

    fn call_cancellable(&mut self, req: &Msg) -> strata_blockio::Result<Msg> {
        check_cancel(&self.cancel)?;
        if let Err(err) = self.session.writer.send_now(req) {
            if let Some((code, message)) = self.session.try_recover_remote_err(&err) {
                return Err(strata_blockio::Error::Transport(format!("server error ({code:?}): {message}")));
            }
            return Err(strata_blockio::Error::Transport(err.to_string()));
        }
        let msg = match recv_msg_cancellable(&mut self.session.reader, &self.cancel)? {
            Msg::Error { code, message } => {
                return Err(strata_blockio::Error::Transport(format!("server error ({code:?}): {message}")));
            }
            other => other,
        };
        check_cancel(&self.cancel)?;
        Ok(msg)
    }

    pub fn list_sources(&mut self) -> anyhow::Result<Vec<SourceInfo>> {
        match self.call_cancellable(&Msg::ListSources).context("ListSources")? {
            Msg::Sources(v) => {
                ensure!(v.len() <= MAX_LIST_SOURCES, "server returned {} sources (max {MAX_LIST_SOURCES})", v.len());
                Ok(v)
            }
            other => bail!("unexpected reply to ListSources: {other:?}"),
        }
    }

    pub fn list_snapshots(&mut self, source: &str) -> anyhow::Result<Vec<SnapshotInfo>> {
        match self.call_cancellable(&Msg::ListSnapshots { source: source.to_string() }).context("ListSnapshots")? {
            Msg::Snapshots(v) => {
                ensure!(
                    v.len() <= MAX_LIST_SNAPSHOTS,
                    "server returned {} snapshots (max {MAX_LIST_SNAPSHOTS})",
                    v.len()
                );
                Ok(v)
            }
            other => bail!("unexpected reply to ListSnapshots: {other:?}"),
        }
    }

    pub fn get_disk_layout(&mut self, source: &str, snapshot: &str) -> anyhow::Result<DiskLayout> {
        match self
            .call_cancellable(&Msg::GetDiskLayout { source: source.to_string(), snapshot: snapshot.to_string() })
            .with_context(|| format!("GetDiskLayout({source}@{snapshot})"))?
        {
            Msg::DiskLayout { layout } => DiskLayout::from_json_bytes(&layout)
                .with_context(|| format!("parsing server disk layout for {source}@{snapshot}")),
            other => bail!("unexpected reply to GetDiskLayout: {other:?}"),
        }
    }

    pub fn disk_transport<'a>(&'a mut self, source: &'a str, snapshot: &'a str) -> DirectDiskTransport<'a> {
        DirectDiskTransport { client: self, source, snapshot }
    }

    pub fn block_transport<'a>(
        &'a mut self,
        source: &'a str,
        snapshot: &'a str,
        partition: Option<&'a str>,
    ) -> DirectBlockTransport<'a> {
        DirectBlockTransport { client: self, source, snapshot, partition: partition.map(str::to_string) }
    }

    pub fn close(self) {
        let _ = self.session.close();
    }
}

pub struct DirectDiskTransport<'a> {
    client: &'a mut DirectClient,
    source: &'a str,
    snapshot: &'a str,
}

impl DiskRestoreTransport for DirectDiskTransport<'_> {
    type PartTransport<'p>
        = DirectBlockTransport<'p>
    where
        Self: 'p;

    fn partition_transport(&mut self, part_name: &str) -> anyhow::Result<Self::PartTransport<'_>> {
        Ok(DirectBlockTransport {
            client: self.client,
            source: self.source,
            snapshot: self.snapshot,
            partition: Some(part_name.to_string()),
        })
    }
}

pub struct DirectBlockTransport<'a> {
    client: &'a mut DirectClient,
    source: &'a str,
    snapshot: &'a str,
    partition: Option<String>,
}

impl DirectBlockTransport<'_> {
    fn run_stream(
        &mut self,
        mode: RestoreMode,
        on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
    ) -> strata_blockio::Result<()> {
        let req = match &self.partition {
            Some(part) => Msg::BeginPartitionRestore {
                source: self.source.to_string(),
                snapshot: self.snapshot.to_string(),
                part: part.clone(),
                mode,
            },
            None => Msg::BeginRestore { source: self.source.to_string(), snapshot: self.snapshot.to_string(), mode },
        };
        let cancel = Arc::clone(&self.client.cancel);
        let (size_bytes, block_size) = BusyBackoff::restore(1.0).retry(
            || match self.client.call_cancellable(&req)? {
                Msg::BlockRestoreReady { size_bytes, block_size } => {
                    validate_block_geometry(size_bytes, block_size)?;
                    Ok(Ok((size_bytes, block_size)))
                }
                Msg::Busy { retry_after_ms } => Ok(Err(retry_after_ms)),
                other => Err(strata_blockio::Error::Transport(format!("unexpected reply to restore start: {other:?}"))),
            },
            |wait, attempt| {
                log::info!("server busy; retrying restore in {wait:.1?} (attempt {attempt})");
                strata_blockio::sleep_cancellable(wait, &cancel)
            },
            |_| strata_blockio::Error::Transport("server stayed busy during restore".into()),
        )?;

        on_event(RestoreEvent::Ready { size_bytes, block_size })?;

        let outcome = self
            .client
            .session
            .forward_restore_stream_with(
                |reader| recv_msg_cancellable(reader, &cancel).map_err(TransportErr),
                |chunk| {
                    let op = match chunk {
                        RestoreChunk::Extent { offset, data, hashes } => ReadOp::Extent { offset, hashes, data },
                        RestoreChunk::Discard { offset, len } => ReadOp::Discard { offset, len },
                    };
                    on_event(RestoreEvent::Op(op))
                },
            )
            .map_err(|e| e.0)?;

        match outcome {
            RestoreStreamOutcome::Done => Ok(()),
            RestoreStreamOutcome::SinkError(e) => Err(e),
            RestoreStreamOutcome::Unexpected(Msg::Error { code, message }) => {
                Err(strata_blockio::Error::Transport(format!("server error ({code:?}): {message}")))
            }
            RestoreStreamOutcome::Unexpected(other) => {
                Err(strata_blockio::Error::Transport(format!("unexpected message in restore stream: {other:?}")))
            }
        }
    }
}

impl RestoreTransport for DirectBlockTransport<'_> {
    fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> strata_blockio::Result<Vec<[u8; 16]>> {
        let req = match &self.partition {
            Some(part) => Msg::HashPartitionRange {
                source: self.source.to_string(),
                snapshot: self.snapshot.to_string(),
                part: part.clone(),
                level,
                start_index,
                count,
            },
            None => Msg::HashRange {
                source: Some(self.source.to_string()),
                snapshot: Some(self.snapshot.to_string()),
                level,
                start_index,
                count,
            },
        };
        match self.client.call_cancellable(&req)? {
            Msg::HashRangeReply { hashes } => {
                if hashes.len() > count as usize {
                    return Err(strata_blockio::Error::Transport(format!(
                        "server returned {} hashes for request of {count}",
                        hashes.len()
                    )));
                }
                Ok(hashes)
            }
            other => Err(strata_blockio::Error::Transport(format!("unexpected reply to HashRange: {other:?}"))),
        }
    }

    fn stream_full(
        &mut self,
        on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
    ) -> strata_blockio::Result<()> {
        self.run_stream(RestoreMode::Full, on_event)
    }

    fn stream_ranges(
        &mut self,
        ranges: &[(u64, u32)],
        on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
    ) -> strata_blockio::Result<()> {
        self.run_stream(RestoreMode::Ranges { ranges: ranges.to_vec() }, on_event)
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use strata_blockio::hash::MAX_BLOCK_SIZE_BYTES;
    use strata_proto::msg::{ErrorCode, SourceKind};

    use super::*;

    fn loopback_pair(cancel: Arc<AtomicBool>) -> (DirectClient, Session) {
        let srv_seed = Arc::new(Ed25519Seed::generate());
        let srv_pk = srv_seed.public_key();
        let cli_seed = Ed25519Seed::generate();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let srv_seed_bg = Arc::clone(&srv_seed);
        let srv_handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            hs::server_handshake(
                stream,
                srv_pk,
                move |msg| Ok(srv_seed_bg.sign(msg)),
                || Ok([0x42u8; 32]),
                |ver, _client, _ekm, _nonce, _sig| Ok(Ok((ver, Role::RestoreOnly))),
                Compression::Off,
                1,
                Some(Duration::from_secs(5)),
            )
            .unwrap()
            .unwrap()
            .session
        });

        let client = DirectClient::connect(&addr, srv_pk, "test", &cli_seed, Compression::Off, cancel).unwrap();
        let server = srv_handle.join().unwrap();
        (client, server)
    }

    #[test]
    fn call_cancellable_honors_cancel_surfaces_error_and_enforces_reply_bounds() {
        let cancel = Arc::new(AtomicBool::new(false));
        let (mut client, mut server) = loopback_pair(Arc::clone(&cancel));

        let srv = std::thread::spawn(move || {
            assert_eq!(server.reader.recv().unwrap(), Msg::ListSources);
            server.writer.send_now(&Msg::Error { code: ErrorCode::Forbidden, message: "denied".into() }).unwrap();

            assert_eq!(server.reader.recv().unwrap(), Msg::ListSources);
            let too_many_sources =
                vec![
                    SourceInfo { name: "a".into(), kind: SourceKind::Block, snapshots: 0, newest: None };
                    MAX_LIST_SOURCES + 1
                ];
            server.writer.send_now(&Msg::Sources(too_many_sources)).unwrap();

            assert!(matches!(server.reader.recv().unwrap(), Msg::HashRange { count: 2, .. }));
            server.writer.send_now(&Msg::HashRangeReply { hashes: vec![[1u8; 16]; 3] }).unwrap();

            // Hold silent on the final request until the client cancels and drops the session.
            assert_eq!(server.reader.recv().unwrap(), Msg::ListSources);
            let _ = server.reader.recv_timeout(Duration::from_secs(3));
        });

        let err = client.call_cancellable(&Msg::ListSources).unwrap_err();
        assert!(matches!(err, strata_blockio::Error::Transport(ref m) if m.contains("denied")), "{err:?}");

        let err = client.list_sources().unwrap_err();
        assert!(format!("{err:#}").contains("max"), "{err:#}");

        let err = client.block_transport("s1", "snap1", None).hash_range(0, 0, 2).unwrap_err();
        assert!(matches!(err, strata_blockio::Error::Transport(ref m) if m.contains("hashes")), "{err:?}");

        let cancel_bg = Arc::clone(&cancel);
        let flipper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            cancel_bg.store(true, Ordering::Release);
        });
        let started = Instant::now();
        let err = client.call_cancellable(&Msg::ListSources).unwrap_err();
        assert!(matches!(err, strata_blockio::Error::Cancelled), "{err:?}");
        assert!(started.elapsed() < Duration::from_secs(2), "cancel took {:?}", started.elapsed());

        flipper.join().unwrap();
        drop(client);
        srv.join().unwrap();

        // Malformed/escape-bearing snapshot names are rejected at wire decode in strata-proto.
        let (mut client2, mut server2) = loopback_pair(Arc::new(AtomicBool::new(false)));
        let srv2 = std::thread::spawn(move || {
            assert!(matches!(server2.reader.recv().unwrap(), Msg::ListSnapshots { .. }));
            let bad =
                vec![SnapshotInfo { name: "snap\x1b[31m".into(), guid: 0, generation: 0, unix_time: 0, used_bytes: 0 }];
            server2.writer.send_now(&Msg::Snapshots(bad)).unwrap();
        });
        let err = client2.list_snapshots("s1").unwrap_err();
        assert!(format!("{err:#}").contains("invalid snapshot name"), "{err:#}");
        drop(client2);
        srv2.join().unwrap();
    }

    #[test]
    fn direct_block_transport_rejects_bad_geometry_and_zero_length_chunks() {
        let cancel = Arc::new(AtomicBool::new(false));
        let (mut client, mut server) = loopback_pair(Arc::clone(&cancel));

        let srv = std::thread::spawn(move || {
            assert!(matches!(server.reader.recv().unwrap(), Msg::BeginRestore { .. }));
            server.writer.send_now(&Msg::BlockRestoreReady { size_bytes: 65_536, block_size: 0 }).unwrap();

            assert!(matches!(server.reader.recv().unwrap(), Msg::BeginRestore { .. }));
            server
                .writer
                .send_now(&Msg::BlockRestoreReady { size_bytes: MAX_BLOCK_SIZE_BYTES + 1, block_size: 65_536 })
                .unwrap();

            assert!(matches!(server.reader.recv().unwrap(), Msg::BeginRestore { .. }));
            server.writer.send_now(&Msg::BlockRestoreReady { size_bytes: 65_536, block_size: 65_536 }).unwrap();
            server.writer.send_now(&Msg::Extent { offset: 0, data: vec![], hashes: vec![[1; 16]] }).unwrap();

            assert!(matches!(server.reader.recv().unwrap(), Msg::BeginRestore { .. }));
            server.writer.send_now(&Msg::BlockRestoreReady { size_bytes: 65_536, block_size: 65_536 }).unwrap();
            server.writer.send_now(&Msg::Extent { offset: 0, data: vec![0xAA; 4], hashes: vec![] }).unwrap();

            assert!(matches!(server.reader.recv().unwrap(), Msg::BeginRestore { .. }));
            server.writer.send_now(&Msg::BlockRestoreReady { size_bytes: 65_536, block_size: 65_536 }).unwrap();
            server.writer.send_now(&Msg::Discard { offset: 0, len: 0 }).unwrap();

            assert!(matches!(server.reader.recv().unwrap(), Msg::BeginRestore { .. }));
            server.writer.send_now(&Msg::BlockRestoreReady { size_bytes: 65_536, block_size: 65_536 }).unwrap();
            server.writer.send_now(&Msg::Error { code: ErrorCode::Internal, message: "stream boom".into() }).unwrap();

            assert!(matches!(server.reader.recv().unwrap(), Msg::BeginRestore { .. }));
            server.writer.send_now(&Msg::Busy { retry_after_ms: 50 }).unwrap();
            assert!(matches!(server.reader.recv().unwrap(), Msg::BeginRestore { .. }));
            server.writer.send_now(&Msg::BlockRestoreReady { size_bytes: 65_536, block_size: 65_536 }).unwrap();
            server.writer.send_now(&Msg::Extent { offset: 0, data: vec![0xBB; 4], hashes: vec![[2; 16]] }).unwrap();
            server.writer.send_now(&Msg::RestoreDone).unwrap();

            assert!(matches!(server.reader.recv().unwrap(), Msg::BeginRestore { .. }));
            server.writer.send_now(&Msg::BlockRestoreReady { size_bytes: 65_536, block_size: 65_536 }).unwrap();
            let _ = server.reader.recv_timeout(Duration::from_secs(3));
            server
        });

        let mut tx = client.block_transport("s1", "snap1", None);
        for want in ["block_size", "size_bytes"] {
            let mut events = 0usize;
            let err = tx
                .stream_full(&mut |_| {
                    events += 1;
                    Ok(())
                })
                .unwrap_err();
            assert!(matches!(err, strata_blockio::Error::InvalidGeometry(ref m) if m.contains(want)), "{err:?}");
            assert_eq!(events, 0, "invalid BlockRestoreReady must fail before on_event");
        }

        for want in
            ["zero-length restore extent", "zero-length restore extent", "zero-length restore discard", "stream boom"]
        {
            let mut ops = 0usize;
            let err = tx
                .stream_full(&mut |ev| {
                    if matches!(ev, RestoreEvent::Op(_)) {
                        ops += 1;
                    }
                    Ok(())
                })
                .unwrap_err();
            assert!(matches!(err, strata_blockio::Error::Transport(ref m) if m.contains(want)), "{err:?}");
            assert_eq!(ops, 0, "failed stream chunk must fail before reaching on_event");
        }

        let mut ops = 0usize;
        tx.stream_full(&mut |ev| {
            if matches!(ev, RestoreEvent::Op(_)) {
                ops += 1;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(ops, 1);

        let cancel_bg = Arc::clone(&cancel);
        let flipper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            cancel_bg.store(true, Ordering::Release);
        });
        let err = tx.stream_full(&mut |_| Ok(())).unwrap_err();
        assert!(matches!(err, strata_blockio::Error::Cancelled), "{err:?}");

        flipper.join().unwrap();
        drop(client);
        drop(srv.join().unwrap());
    }
}
