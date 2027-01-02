#[cfg(any(test, feature = "test-support"))]
pub mod fake;
mod lzc;
pub mod real;
pub mod zvalidate;

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
#[cfg(any(test, feature = "test-support"))]
use std::path::PathBuf;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[cfg(any(test, feature = "test-support"))]
pub use fake::{Fake, WrappedZfs, ZfsWrap};
pub use real::Real;
pub use zvalidate::{ZValidate, ZValidateOpts, ZValidateStatus};

#[derive(Debug, thiserror::Error)]
pub enum ZfsError {
    #[error("{0}: does not exist")]
    NotFound(String),
    #[error("{0}: already exists")]
    Exists(String),
    #[error("{0}: busy")]
    Busy(String),
    #[error("{0}")]
    Failed(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("this build has no libzfs_core support")]
    Unsupported,
}

pub type Result<T> = std::result::Result<T, ZfsError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum DsType {
    Filesystem,
    Volume,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snap {
    /// The part after `@`.
    pub name: String,
    pub guid: u64,
    pub createtxg: u64,
    pub creation: i64,
    pub used: u64,
    pub userrefs: u64,
    pub has_clones: bool,
    pub props: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bookmark {
    /// The part after `#`.
    pub name: String,
    pub guid: u64,
    pub createtxg: u64,
}

/// `zfs send` flags: `-L`, `-e`, `-c`, `-w`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SendFlags {
    pub large_block: bool,
    pub embed: bool,
    pub compress: bool,
    pub raw: bool,
}

impl SendFlags {
    // Keep `embed` off (`-e` / `LZC_SEND_FLAG_EMBED_DATA`): in OpenZFS 2.4.4 `dmu_send.c`
    // `do_dump()`, `send_do_embed()` runs before the `DMU_OT_SA` spill check, emitting embedded
    // SA spill blocks (`DMU_SPILL_BLKID = -2ULL`) as `DRR_WRITE_EMBEDDED` with
    // `drr_offset = (-2ULL) * blksz`, which `strata-zvalidate` rejects and `dmu_recv` mishandles.
    // Wire zstd already compresses small blocks.
    pub fn standard(raw: bool) -> SendFlags {
        SendFlags { large_block: true, embed: false, compress: true, raw }
    }
}

#[derive(Clone, Debug, Default)]
pub struct RecvOpts {
    /// `-s`
    pub resumable: bool,
    /// `-u`
    pub no_mount: bool,
    /// `-o prop=value`
    pub props: Vec<(String, String)>,
    /// `-o origin=snapshot`
    pub origin: Option<String>,
}

pub enum Job {
    Thread(Option<JoinHandle<Result<()>>>),
    Child { child: Option<std::process::Child>, what: String, stderr: Option<JoinHandle<String>> },
}

impl Job {
    pub fn wait(mut self) -> Result<()> {
        match &mut self {
            Job::Thread(h) => match h.take() {
                Some(h) => h.join().unwrap_or_else(|_| Err(ZfsError::Failed("zfs worker thread panicked".into()))),
                None => Ok(()),
            },
            Job::Child { child, what, stderr } => {
                let Some(mut c) = child.take() else {
                    return Ok(());
                };
                let status = c.wait()?;
                let err = stderr.take().and_then(|h| h.join().ok()).unwrap_or_default();
                if status.success() {
                    Ok(())
                } else {
                    Err(ZfsError::Failed(format!("{what}: {status}: {}", err.trim())))
                }
            }
        }
    }

    pub fn wait_graceful(mut self, timeout: Duration) -> Result<()> {
        if let Job::Child { child, what, stderr } = &mut self {
            let Some(mut c) = child.take() else {
                return Ok(());
            };
            let deadline = Instant::now() + timeout;
            let status = loop {
                match c.try_wait() {
                    Ok(Some(st)) => break st,
                    Ok(None) => {}
                    Err(e) => {
                        let _ = c.kill();
                        let _ = c.wait();
                        return Err(e.into());
                    }
                }
                if Instant::now() >= deadline {
                    let _ = c.kill();
                    break c.wait()?;
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            let err = stderr.take().and_then(|h| h.join().ok()).unwrap_or_default();
            return if status.success() {
                Ok(())
            } else {
                Err(ZfsError::Failed(format!("{what}: {status}: {}", err.trim())))
            };
        }
        self.wait()
    }

    pub fn kill(&mut self) {
        if let Job::Child { child, stderr, .. } = self {
            if let Some(mut c) = child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
            if let Some(h) = stderr.take() {
                let _ = h.join();
            }
        }
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        self.kill();
    }
}

pub struct Receiving {
    // Declared before `job` so dropping `Receiving` closes the stream pipe before `Job::drop`
    // kills and reaps the `zfs receive` child.
    pub stdin: OwnedFd,
    pub job: Job,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum AllowScope {
    Local,
    Descendent,
    LocalDescendent,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum AllowTarget {
    User(String),
    Group(String),
    Everyone,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum Delegation {
    Set { name: String, perms: String },
    CreateTime { perms: String },
    Grant { scope: AllowScope, target: AllowTarget, perms: String },
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ScanFunction {
    None,
    Scrub,
    Resilver,
    Other(String),
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ScanState {
    None,
    Scanning,
    Finished,
    Canceled,
    Other(String),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VdevErrorSummary {
    pub read: u64,
    pub write: u64,
    pub checksum: u64,
    pub unhealthy_vdevs: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolScrubStatus {
    pub pool: String,
    pub state: String,
    pub error_count: u64,
    pub scan_function: ScanFunction,
    pub scan_state: ScanState,
    pub scan_start_unix: Option<i64>,
    pub scan_end_unix: Option<i64>,
    pub scan_to_examine: u64,
    pub scan_examined: u64,
    pub scan_errors: u64,
    pub scan_repaired: u64,
    pub vdev_errors: VdevErrorSummary,
}

#[cfg(any(test, feature = "test-support"))]
impl PoolScrubStatus {
    pub fn online_never_scrubbed(pool: impl Into<String>) -> Self {
        Self {
            pool: pool.into(),
            state: "ONLINE".to_string(),
            error_count: 0,
            scan_function: ScanFunction::None,
            scan_state: ScanState::None,
            scan_start_unix: None,
            scan_end_unix: None,
            scan_to_examine: 0,
            scan_examined: 0,
            scan_errors: 0,
            scan_repaired: 0,
            vdev_errors: VdevErrorSummary::default(),
        }
    }
}

// OpenZFS `pool_namecheck` rules (1..=255 bytes, leading ASCII letter, `[A-Za-z0-9_.:-]`,
// excluding reserved vdev keywords). Requiring a leading letter also prevents `zpool status -- <N>`
// from interpreting a numeric argument as a repeat interval.
pub fn valid_pool_name(pool: &str) -> bool {
    let bytes = pool.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    bytes.len() <= 255
        && first.is_ascii_alphabetic()
        && rest.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
        && !matches!(pool, "mirror" | "raidz" | "draid")
}

pub trait Zfs: Send + Sync {
    fn exists(&self, ds: &str) -> Result<bool>;
    fn dataset_type(&self, ds: &str) -> Result<DsType>;
    fn children(&self, ds: &str) -> Result<Vec<String>>;
    /// Direct filesystem/volume children of `ds` with requested property values in order
    /// (`None` when unset/`-`).
    fn children_props(&self, ds: &str, props: &[&str]) -> Result<Vec<(String, Vec<Option<String>>)>> {
        self.children(ds)?.into_iter().map(|c| Ok((c.clone(), self.get_props(&c, props)?))).collect()
    }
    /// Snapshots of `ds` (not of its children), oldest first, with the listed user
    /// properties filled in where set.
    fn snapshots(&self, ds: &str, user_props: &[&str]) -> Result<Vec<Snap>>;
    fn bookmarks(&self, ds: &str) -> Result<Vec<Bookmark>>;
    /// A property's value; `None` when unset (`-`).
    fn get_prop(&self, ds: &str, prop: &str) -> Result<Option<String>>;
    /// Multiple property values in the order requested; `None` when unset (`-`).
    fn get_props(&self, ds: &str, props: &[&str]) -> Result<Vec<Option<String>>> {
        props.iter().map(|p| self.get_prop(ds, p)).collect()
    }
    fn set_props(&self, target: &str, props: &[(&str, &str)]) -> Result<()>;
    fn create(&self, ds: &str, props: &[(&str, &str)]) -> Result<()>;
    /// Creates the snapshots atomically, with user properties set at creation.
    fn snapshot(&self, snaps: &[String], props: &[(&str, &str)]) -> Result<()>;
    fn hold(&self, snap: &str, tag: &str) -> Result<()>;
    fn hold_many(&self, snaps: &[String], tag: &str) -> Result<()>;
    fn release(&self, snap: &str, tag: &str) -> Result<()>;
    fn release_many(&self, snaps: &[String], tag: &str) -> Result<()>;
    fn holds(&self, snap: &str) -> Result<Vec<String>>;
    /// Destroys what it can and returns the snapshots it could not destroy.
    fn destroy_snapshots(&self, snaps: &[String]) -> Result<Vec<(String, ZfsError)>>;
    /// Attempts to destroy every listed snapshot in one atomic TXG. Returns `Ok(Vec::new())` when
    /// all targets are destroyed, `Ok(errs)` (destroying none) when per-snapshot checks fail, or
    /// `Err` on a top-level failure without per-snapshot errors.
    fn try_destroy_snapshots_atomic(&self, snaps: &[String]) -> Result<Vec<(String, ZfsError)>>;
    fn bookmark(&self, snap: &str, bookmark: &str) -> Result<()>;
    fn destroy_bookmarks(&self, bookmarks: &[String]) -> Result<()>;
    /// Writes a send stream of `snap` (incremental from `from`, a snapshot or bookmark) to
    /// `out`, resuming at `(object, offset)` when given.
    fn send(
        &self,
        snap: &str,
        from: Option<&str>,
        flags: SendFlags,
        resume: Option<(u64, u64)>,
        out: OwnedFd,
    ) -> Result<Job>;
    fn receive(&self, target: &str, opts: &RecvOpts) -> Result<Receiving>;
    /// `zfs receive -A`: discards a partially received stream.
    fn receive_abort(&self, ds: &str) -> Result<()>;
    fn rename(&self, from: &str, to: &str) -> Result<()>;
    /// `zfs mount`; needs root on Linux.
    fn mount(&self, ds: &str) -> Result<()>;
    /// `zfs promote`: the clone takes over its origin's snapshots up to the origin.
    fn promote(&self, ds: &str) -> Result<()>;
    /// `zfs inherit`, which also removes a user property.
    fn inherit(&self, ds: &str, prop: &str) -> Result<()>;
    /// Destroys a dataset that has no snapshots and no children.
    fn destroy(&self, ds: &str) -> Result<()>;
    /// `zfs unmount`; fails with `Busy` while files are open.
    fn unmount(&self, ds: &str) -> Result<()>;
    /// Properties set locally on `ds` (`zfs get -s local`), user properties included.
    fn local_props(&self, ds: &str) -> Result<Vec<(String, String)>>;
    fn destroy_recursive(&self, ds: &str) -> Result<()>;
    fn allow(&self, user: &str, perms: &str, ds: &str) -> Result<()>;
    /// Delegations attached directly to `ds` (excluding ancestor-inherited ones).
    fn local_allows(&self, ds: &str) -> Result<Vec<Delegation>>;
    fn apply_delegation(&self, ds: &str, deleg: &Delegation) -> Result<()>;
    fn clone_snapshot(&self, origin_snap: &str, target_ds: &str, props: &[(&str, &str)]) -> Result<()>;
    /// Rolls `ds` back to its most recent snapshot without destroying any snapshots.
    fn rollback(&self, ds: &str) -> Result<()>;
    fn pool_scrub_status(&self, pool: &str) -> Result<PoolScrubStatus>;
    #[cfg(any(test, feature = "test-support"))]
    fn dataset_dir(&self, _ds: &str) -> Option<PathBuf> {
        None
    }
}

#[cfg(any(test, feature = "test-support"))]
pub fn unmount_idempotent(zfs: &dyn Zfs, ds: &str) -> Result<()> {
    match zfs.unmount(ds) {
        Ok(()) | Err(ZfsError::NotFound(_)) => Ok(()),
        Err(ZfsError::Failed(m)) if m.contains("not currently mounted") => Ok(()),
        Err(e) => Err(e),
    }
}

/// A close-on-exec pipe for a send stream. 1 MiB is the default
/// `/proc/sys/fs/pipe-max-size`; against the 64 KiB default capacity it cuts the reads and
/// wakeups per stream sixteenfold. A kernel that refuses keeps the default.
pub fn pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let (r, w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
    let _ = rustix::pipe::fcntl_setpipe_size(&w, 1 << 20);
    Ok((r, w))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn job_drop_kills_reaps_and_joins_stderr() {
        let mut child = Command::new("sleep").arg("60").stdin(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
        let pid = child.id();
        let mut err = child.stderr.take().unwrap();
        let joined = Arc::new(AtomicBool::new(false));
        let joined2 = Arc::clone(&joined);
        let stderr = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = err.read_to_string(&mut s);
            joined2.store(true, Ordering::Release);
            s
        });
        let job = Job::Child { child: Some(child), what: "sleep".into(), stderr: Some(stderr) };
        let t0 = Instant::now();
        drop(job);
        assert!(t0.elapsed() < Duration::from_secs(2), "Job::drop hung: {:?}", t0.elapsed());
        assert!(joined.load(Ordering::Acquire), "stderr thread was not joined");
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"));
        assert!(stat.is_err(), "child pid {pid} was not reaped");
    }

    #[test]
    fn pool_name_validation_and_scrub_status_camel_case_json() {
        let max_len = "a".repeat(255);
        for ok in ["tank", "rpool", "A", "Z0_.:-", max_len.as_str(), "mirror0", "raidzpool", "draid1"] {
            assert!(valid_pool_name(ok), "should accept {ok:?}");
        }
        let too_long = "a".repeat(256);
        for bad in [
            "",
            "1",
            "0pool",
            "-tank",
            ".",
            "..",
            "_tank",
            ":tank",
            "mirror",
            "raidz",
            "draid",
            "tank\"foo",
            "tank\nfoo",
            "tank\rfoo",
            "tank pool",
            "tank/sub",
            "tank;id",
            too_long.as_str(),
        ] {
            assert!(!valid_pool_name(bad), "should reject {bad:?}");
        }

        let st = PoolScrubStatus::online_never_scrubbed("tank");
        let val = serde_json::to_value(&st).unwrap();
        let obj = val.as_object().unwrap();
        for key in [
            "pool",
            "state",
            "errorCount",
            "scanFunction",
            "scanState",
            "scanStartUnix",
            "scanEndUnix",
            "scanToExamine",
            "scanExamined",
            "scanErrors",
            "scanRepaired",
            "vdevErrors",
        ] {
            assert!(obj.contains_key(key), "missing camelCase key {key:?} in {val}");
        }
        assert!(obj["vdevErrors"].as_object().unwrap().contains_key("unhealthyVdevs"), "{val}");
    }
}
