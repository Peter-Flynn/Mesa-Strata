// SPDX-License-Identifier: CC0-1.0

//! Direct Option C TLS 1.3 Server-RPK + Ed25519 session client (`DirectClient`) and
//! `strata_disk::plan::DiskRestoreTransport` / `strata_blockio::restore::RestoreTransport`
//! adapters with cross-platform Ctrl-C / signal cancellation.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use strata_blockio::pipe::ReadOp;
use strata_blockio::restore::{RestoreEvent, RestoreTransport};
use strata_disk::DiskLayout;
use strata_disk::plan::DiskRestoreTransport;
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed, Role, client_auth_message};
use strata_proto::hs;
use strata_proto::msg::{Msg, RestoreMode, SnapshotInfo, SourceInfo};
use strata_proto::session::{BusyBackoff, Compression, Session};

const SESSION_READ_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const SLEEP_SLICE: Duration = Duration::from_millis(100);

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
    use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
    use std::sync::{Arc, OnceLock};

    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;
    const SIG_DFL: usize = 0;

    static GLOBAL_CANCEL: OnceLock<Arc<AtomicBool>> = OnceLock::new();
    static CANCEL_PTR: AtomicPtr<AtomicBool> = AtomicPtr::new(std::ptr::null_mut());

    unsafe extern "C" {
        fn signal(sig: i32, handler: usize) -> usize;
        fn siginterrupt(sig: i32, flag: i32) -> i32;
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

    pub struct CancelGuard;

    impl CancelGuard {
        pub fn install() -> (Arc<AtomicBool>, Self) {
            let flag = GLOBAL_CANCEL.get_or_init(|| Arc::new(AtomicBool::new(false)));
            flag.store(false, Ordering::Release);
            CANCEL_PTR.store(Arc::as_ptr(flag).cast_mut(), Ordering::Release);
            // SAFETY: `handle_signal` has C ABI and executes only async-signal-safe atomic ops on
            // `CANCEL_PTR` / `GLOBAL_CANCEL`, which is initialized above before registration;
            // `siginterrupt(..., 1)` clears `SA_RESTART` so blocking stdin reads wake with `EINTR`.
            unsafe {
                signal(SIGINT, handle_signal as *const () as usize);
                siginterrupt(SIGINT, 1);
                signal(SIGTERM, handle_signal as *const () as usize);
                siginterrupt(SIGTERM, 1);
            }
            (Arc::clone(flag), Self)
        }
    }

    impl Drop for CancelGuard {
        fn drop(&mut self) {
            // SAFETY: Restores default OS disposition (`SIG_DFL`) for `SIGINT` and `SIGTERM`.
            unsafe {
                signal(SIGINT, SIG_DFL);
                signal(SIGTERM, SIG_DFL);
            }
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

fn sleep_cancellable(wait: Duration, cancel: &AtomicBool) -> strata_blockio::Result<()> {
    let deadline = Instant::now() + wait;
    loop {
        check_cancel(cancel)?;
        let now = Instant::now();
        if now >= deadline {
            return Ok(());
        }
        std::thread::sleep((deadline - now).min(SLEEP_SLICE));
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
        let tcp = hs::connect_tcp(server).with_context(|| format!("connecting to {server}"))?;
        let threads = std::thread::available_parallelism().map(|n| n.get().clamp(1, 4)).unwrap_or(2);
        let pubkey = seed.public_key().0;
        let (session, role) = hs::client_handshake(
            tcp,
            server_pk,
            client_name,
            compression,
            threads,
            Some(SESSION_READ_TIMEOUT),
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

    fn recv_cancellable(&mut self) -> strata_blockio::Result<Msg> {
        let deadline = Instant::now() + SESSION_READ_TIMEOUT;
        loop {
            check_cancel(&self.cancel)?;
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(strata_blockio::Error::Transport(format!(
                    "timed out waiting for server reply after {}s",
                    SESSION_READ_TIMEOUT.as_secs()
                )));
            }
            match self.session.reader.recv_timeout(rem.min(SLEEP_SLICE)) {
                Ok(msg) => return Ok(msg),
                Err(strata_proto::Error::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut => continue,
                Err(e) => return Err(strata_blockio::Error::Transport(e.to_string())),
            }
        }
    }

    fn call_cancellable(&mut self, req: &Msg) -> strata_blockio::Result<Msg> {
        check_cancel(&self.cancel)?;
        self.session.writer.send_now(req).map_err(|e| strata_blockio::Error::Transport(e.to_string()))?;
        match self.recv_cancellable()? {
            Msg::Error { code, message } => {
                Err(strata_blockio::Error::Transport(format!("server error ({code:?}): {message}")))
            }
            msg => Ok(msg),
        }
    }

    pub fn list_sources(&mut self) -> anyhow::Result<Vec<SourceInfo>> {
        match self.call_cancellable(&Msg::ListSources).context("ListSources")? {
            Msg::Sources(v) => Ok(v),
            other => bail!("unexpected reply to ListSources: {other:?}"),
        }
    }

    pub fn list_snapshots(&mut self, source: &str) -> anyhow::Result<Vec<SnapshotInfo>> {
        match self.call_cancellable(&Msg::ListSnapshots { source: source.to_string() }).context("ListSnapshots")? {
            Msg::Snapshots(v) => Ok(v),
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

impl DirectDiskTransport<'_> {
    pub fn get_layout(&mut self) -> anyhow::Result<DiskLayout> {
        self.client.get_disk_layout(self.source, self.snapshot)
    }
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
        let mut backoff = BusyBackoff::restore(1.0);
        let (size_bytes, block_size) = loop {
            check_cancel(&self.client.cancel)?;
            let req = match &self.partition {
                Some(part) => Msg::BeginPartitionRestore {
                    source: self.source.to_string(),
                    snapshot: self.snapshot.to_string(),
                    part: part.clone(),
                    mode: mode.clone(),
                },
                None => Msg::BeginRestore {
                    source: self.source.to_string(),
                    snapshot: self.snapshot.to_string(),
                    mode: mode.clone(),
                },
            };
            let reply = self.client.call_cancellable(&req)?;
            match reply {
                Msg::BlockRestoreReady { size_bytes, block_size } => break (size_bytes, block_size),
                Msg::Busy { retry_after_ms } => {
                    let Some(wait) = backoff.next_delay(retry_after_ms) else {
                        return Err(strata_blockio::Error::Transport("server stayed busy during restore".into()));
                    };
                    log::info!("server busy; retrying restore in {:.1?} (attempt {})", wait, backoff.attempt());
                    sleep_cancellable(wait, &self.client.cancel)?;
                }
                other => {
                    return Err(strata_blockio::Error::Transport(format!(
                        "unexpected reply to restore start: {other:?}"
                    )));
                }
            }
        };

        on_event(RestoreEvent::Ready { size_bytes, block_size })?;

        loop {
            let msg = self.client.recv_cancellable()?;
            match msg {
                Msg::Extent { offset, data, hashes } => {
                    on_event(RestoreEvent::Op(ReadOp::Extent { offset, hashes, data }))?;
                }
                Msg::Discard { offset, len } => {
                    on_event(RestoreEvent::Op(ReadOp::Discard { offset, len }))?;
                }
                Msg::RestoreDone => return Ok(()),
                Msg::Error { code, message } => {
                    return Err(strata_blockio::Error::Transport(format!("server error ({code:?}): {message}")));
                }
                other => {
                    return Err(strata_blockio::Error::Transport(format!(
                        "unexpected message in restore stream: {other:?}"
                    )));
                }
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
            Msg::HashRangeReply { hashes } => Ok(hashes),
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
