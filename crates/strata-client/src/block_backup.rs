//! Client-side block backup pipeline for Linux `file` and `device` sources.
//!
//! Opens the source via `OpenClient` (`strata-open` socket or direct mode), skips unchanged
//! regular files whose cached `stat.json` matches `(server_gen, head_snapshot, dev, ino, size,
//! mtime, ctime)` with a 1-second mtime tick guard, and otherwise runs single-pass two-step
//! checksum resync streaming `WriteOp`s over a 1 MiB pipe to the unprivileged network half.

use std::fs::File;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use rustix::fs::{Advice, FileType};
use serde::{Deserialize, Serialize};
use strata_blockio::hash::DEFAULT_BLOCK_SIZE;
use strata_blockio::pipe::WriteOp;
use strata_blockio::resync::{
    BlockWriteSink, DEFAULT_CHECKPOINT_BYTES, DEFAULT_WINDOW_BYTES, ResyncConfig, ResyncSink, ResyncSource,
    ResyncStats, resync,
};
use strata_proto::BusyBackoff;
use strata_proto::crypto::Role;
use strata_proto::fault;
use strata_proto::fs::atomic_write_file;
use strata_proto::msg::BlockGeometry;
use strata_proto::names::parse_server_snapshot_name;

use crate::config::{DEFAULT_STATE_DIR, SourceConfig, SourceTarget};
use crate::ipc::{CReq, CResp};
use crate::net::{NetClient, retry_busy};
use crate::open_helper::{FileStatMeta, OpenClient};

const MAX_LIVE_FILE_RETRIES: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatCache {
    pub server_gen: u64,
    pub head_snapshot: String,
    pub meta: FileStatMeta,
}

#[derive(Debug, Clone)]
pub struct BlockBackupOpts {
    pub block_size: u32,
    pub window_bytes: usize,
    pub checkpoint_bytes: u64,
    pub state_dir: PathBuf,
    pub busy_retry_scale: f64,
}

impl Default for BlockBackupOpts {
    fn default() -> Self {
        Self {
            block_size: DEFAULT_BLOCK_SIZE,
            window_bytes: DEFAULT_WINDOW_BYTES,
            checkpoint_bytes: DEFAULT_CHECKPOINT_BYTES,
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            busy_retry_scale: 1.0,
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct BlockBackupOutcome {
    pub committed: Option<String>,
    pub skipped: bool,
    pub stats: ResyncStats,
}

pub fn stat_cache_path(state_dir: &Path, source: &str) -> PathBuf {
    state_dir.join(format!("{source}.stat.json"))
}

pub fn load_stat_cache(state_dir: &Path, source: &str) -> Option<StatCache> {
    let text = std::fs::read_to_string(stat_cache_path(state_dir, source)).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn remove_stat_cache(state_dir: &Path, source: &str) {
    let _ = std::fs::remove_file(stat_cache_path(state_dir, source));
}

fn save_stat_cache(state_dir: &Path, source: &str, cache: &StatCache) -> anyhow::Result<()> {
    std::fs::create_dir_all(state_dir).with_context(|| format!("creating {}", state_dir.display()))?;
    let final_path = stat_cache_path(state_dir, source);
    let bytes = serde_json::to_vec(cache)?;
    atomic_write_file(&final_path, &bytes, 0o600).with_context(|| format!("writing {}", final_path.display()))?;
    Ok(())
}

// Require both `mtime` and `ctime` to be at least 1 second behind wall-clock `now` so edits
// landing in the same coarse filesystem timestamp tick are always re-checked on the next run.
fn older_than_one_tick(meta: &FileStatMeta, now: SystemTime) -> bool {
    let Ok(dur) = now.duration_since(UNIX_EPOCH) else {
        return false;
    };
    let cutoff = (dur.as_secs() as i64 - 1, dur.subsec_nanos() as i64);
    (meta.mtime_sec, meta.mtime_nsec) <= cutoff && (meta.ctime_sec, meta.ctime_nsec) <= cutoff
}

fn check_block_head(net: &NetClient, source: &str) -> anyhow::Result<(u64, Option<String>, bool)> {
    match net.call(&CReq::CheckBlockHead { source: source.into() })? {
        CResp::BlockReady { server_gen, head_snapshot, in_progress } => Ok((server_gen, head_snapshot, in_progress)),
        CResp::Error { code, message } => bail!("server: {code:?}: {message}"),
        other => bail!("unexpected reply {other:?}"),
    }
}

fn begin_block(
    net: &NetClient,
    source: &str,
    geometry: BlockGeometry,
    base_gen: Option<u64>,
    retry_scale: f64,
) -> anyhow::Result<(u64, Option<String>, bool)> {
    retry_busy(BusyBackoff::backup(retry_scale), "block backup", || {
        match net.call(&CReq::BeginBlockBackup { source: source.into(), geometry, base_gen })? {
            CResp::BlockReady { server_gen, head_snapshot, in_progress } => {
                Ok(Ok((server_gen, head_snapshot, in_progress)))
            }
            CResp::Busy { retry_after_ms } => Ok(Err(retry_after_ms)),
            CResp::Error { code, message } => bail!("server: {code:?}: {message}"),
            other => bail!("unexpected reply {other:?}"),
        }
    })
}

struct FileResyncSource<'a> {
    file: &'a File,
    allow_short_eof: bool,
    is_block_dev: bool,
    is_regular_file: bool,
    seek_data_unsupported: bool,
    known_zero_from: u64,
    known_zero_until: u64,
}

// On OpenZFS (`zfs_dmu_offset_next_sync=1`), `SEEK_DATA` on a live mutable file blocks on
// `txg_wait_synced()` whenever another writer dirties the dnode; skip `SEEK_DATA` for live
// ZFS regular files while keeping it for immutable RO snapshots (`!allow_short_eof`).
fn should_skip_seek_data(allow_short_eof: bool, is_regular_file: bool, fs_type: Option<u64>) -> bool {
    allow_short_eof && is_regular_file && fs_type == Some(strata_proto::fs::ZFS_SUPER_MAGIC)
}

impl FileResyncSource<'_> {
    fn new(file: &File, allow_short_eof: bool) -> FileResyncSource<'_> {
        let file_type = rustix::fs::fstat(file).ok().map(|st| FileType::from_raw_mode(st.st_mode));
        let is_regular_file = file_type == Some(FileType::RegularFile);
        if is_regular_file {
            let _ = rustix::fs::fadvise(file, 0, None, Advice::Sequential);
        }
        let fs_type = (allow_short_eof && is_regular_file)
            .then(|| rustix::fs::fstatfs(file).ok().map(|s| s.f_type as u64))
            .flatten();
        let seek_data_unsupported = should_skip_seek_data(allow_short_eof, is_regular_file, fs_type);
        FileResyncSource {
            file,
            allow_short_eof,
            is_block_dev: file_type == Some(FileType::BlockDevice),
            is_regular_file,
            seek_data_unsupported,
            known_zero_from: 0,
            known_zero_until: 0,
        }
    }
}

impl ResyncSource for FileResyncSource<'_> {
    fn is_zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<bool> {
        if len == 0 {
            return Ok(true);
        }
        if !self.is_regular_file || self.seek_data_unsupported {
            return Ok(false);
        }
        let end = offset
            .checked_add(len)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("is_zero_range offset overflow".into()))?;
        if !self.allow_short_eof && offset >= self.known_zero_from && end <= self.known_zero_until {
            return Ok(true);
        }
        if i64::try_from(offset).is_err() {
            return Ok(false);
        }
        // `read_at` uses `pread` (offset-independent), and `strata-open` drops its fd right after
        // passing it, so advancing the open file description offset via `SEEK_DATA` is unshared.
        // Only cache the discovered hole span on immutable snapshots (`!allow_short_eof`) so
        // concurrent writes into a live file's hole are never skipped.
        loop {
            match rustix::fs::seek(self.file, rustix::fs::SeekFrom::Data(offset)) {
                Ok(next_data) => {
                    if !self.allow_short_eof && next_data > offset {
                        self.known_zero_from = offset;
                        self.known_zero_until = next_data;
                    }
                    return Ok(next_data >= end);
                }
                Err(rustix::io::Errno::NXIO) => {
                    if !self.allow_short_eof {
                        self.known_zero_from = offset;
                        self.known_zero_until = u64::MAX;
                    }
                    return Ok(true);
                }
                Err(rustix::io::Errno::INVAL | rustix::io::Errno::SPIPE | rustix::io::Errno::OPNOTSUPP) => {
                    self.seek_data_unsupported = true;
                    return Ok(false);
                }
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(strata_blockio::Error::Io(e.into())),
            }
        }
    }

    fn read_at(&mut self, mut offset: u64, mut buf: &mut [u8]) -> strata_blockio::Result<()> {
        let start = offset;
        let advise_len = self.is_block_dev.then(|| std::num::NonZeroU64::new(buf.len() as u64)).flatten();
        if let Some(len) = advise_len {
            // Drop any clean bdev page-cache pages before reading so live mounted devices
            // never serve stale pages left over from an earlier backup.
            let _ = rustix::fs::fadvise(self.file, start, Some(len), Advice::DontNeed);
        }
        while !buf.is_empty() {
            match rustix::io::pread(self.file, &mut *buf, offset) {
                Ok(0) => {
                    if self.allow_short_eof {
                        buf.fill(0);
                        break;
                    }
                    return Err(strata_blockio::Error::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        format!("unexpected EOF at offset {offset}"),
                    )));
                }
                Ok(n) => {
                    offset += n as u64;
                    buf = &mut buf[n..];
                }
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(strata_blockio::Error::Io(e.into())),
            }
        }
        if let Some(len) = advise_len {
            let _ = rustix::fs::fadvise(self.file, start, Some(len), Advice::DontNeed);
        }
        Ok(())
    }
}

struct NetResyncSink<'a> {
    net: &'a NetClient,
    pipe: File,
}

impl NetResyncSink<'_> {
    fn recover_pipe_err(&self, err: strata_blockio::Error) -> strata_blockio::Error {
        let broken = matches!(&err, strata_blockio::Error::Io(e) if e.kind() == std::io::ErrorKind::BrokenPipe);
        if broken
            && let Ok(CResp::Error { code, message }) =
                self.net.call(&CReq::HashRange { source: None, snapshot: None, level: 0, start_index: 0, count: 0 })
        {
            return strata_blockio::Error::Transport(format!("server: {code:?}: {message}"));
        }
        err
    }

    fn finish(&mut self) -> strata_blockio::Result<()> {
        WriteOp::Finish.write_to(&mut self.pipe).map_err(|e| self.recover_pipe_err(e))
    }
}

impl BlockWriteSink for NetResyncSink<'_> {
    fn write_extent(&mut self, offset: u64, data: &[u8], hashes: &[[u8; 16]]) -> strata_blockio::Result<()> {
        WriteOp::write_extent_to(offset, hashes, data, &mut self.pipe).map_err(|e| self.recover_pipe_err(e))
    }

    fn discard(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        (WriteOp::Discard { offset, len }).write_to(&mut self.pipe).map_err(|e| self.recover_pipe_err(e))
    }

    fn checkpoint(&mut self, seq: u64) -> strata_blockio::Result<()> {
        (WriteOp::Checkpoint { seq }).write_to(&mut self.pipe).map_err(|e| self.recover_pipe_err(e))?;
        match self.net.call(&CReq::BlockCheckpoint { seq }) {
            Ok(CResp::CheckpointAck { seq: ack }) if ack == seq => {
                fault::point("client.block.checkpoint");
                Ok(())
            }
            Ok(CResp::CheckpointAck { seq: ack }) => {
                Err(strata_blockio::Error::Transport(format!("checkpoint ack mismatch: expected {seq}, got {ack}")))
            }
            Ok(CResp::Error { code, message }) => {
                Err(strata_blockio::Error::Transport(format!("server: {code:?}: {message}")))
            }
            Ok(other) => Err(strata_blockio::Error::Transport(format!("unexpected checkpoint reply: {other:?}"))),
            Err(e) => Err(strata_blockio::Error::Transport(format!("{e:#}"))),
        }
    }
}

impl ResyncSink for NetResyncSink<'_> {
    fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> strata_blockio::Result<Vec<[u8; 16]>> {
        self.net
            .hash_range(None, None, level, start_index, count)
            .map_err(|e| strata_blockio::Error::Transport(format!("{e:#}")))
    }
}

pub fn backup_block(
    open_client: &OpenClient,
    net: &NetClient,
    source: &str,
    src: &SourceConfig,
    interval_secs: Option<u64>,
    opts: &BlockBackupOpts,
) -> anyhow::Result<BlockBackupOutcome> {
    let is_file = match src.target()? {
        SourceTarget::File(_) => true,
        SourceTarget::Device(_) => false,
        SourceTarget::Dataset(_) => bail!("source {source} is a dataset source, not a block source"),
    };

    let cached = if is_file { load_stat_cache(&opts.state_dir, source) } else { None };

    // Read-only pre-check: skip unchanged regular files before taking any temporary snapshot in
    // `strata-open` or opening a mutating `BeginBackup` session on the server (zero ZFS TXGs).
    if is_file
        && net.role() != Some(Role::RestoreOnly)
        && let Some(cache) = &cached
        && cache.server_gen > 0
        && !cache.head_snapshot.is_empty()
        && let Ok((force_resync, meta)) = open_client.stat_file(source, src)
        && !force_resync
        && meta == cache.meta
        && older_than_one_tick(&meta, SystemTime::now())
    {
        let (server_gen, head_snapshot, in_progress) = check_block_head(net, source)?;
        if !in_progress
            && server_gen == cache.server_gen
            && head_snapshot.as_deref() == Some(cache.head_snapshot.as_str())
        {
            log::info!("{source}: unchanged since gen {}; skipping backup", cache.server_gen);
            return Ok(BlockBackupOutcome { committed: None, skipped: true, stats: ResyncStats::default() });
        }
    }

    // Record wall-clock time strictly before capture (snapshot creation or live read) so we
    // never cache `(mtime, ctime)` for a file modified within the same coarse filesystem tick
    // as capture; otherwise a same-tick post-capture write keeps identical timestamps and would
    // be skipped forever once >1s passes.
    let mut capture_time = SystemTime::now();
    let opened = open_client.open(source, src)?;
    // Drop cached stat before opening a mutating server session so a crash while
    // `strata:in_progress` is set can never trigger a false pre-check skip on restart.
    if is_file && cached.is_some() {
        remove_stat_cache(&opts.state_dir, source);
    }

    let geom = BlockGeometry { size_bytes: opened.size_bytes, block_size: opts.block_size };
    let (server_gen, head_snapshot, in_progress) =
        begin_block(net, source, geom, cached.as_ref().map(|c| c.server_gen), opts.busy_retry_scale)?;
    let next_gen = server_gen.checked_add(1).context("server generation overflow")?;

    // Fallback unchanged-file guard when pre-check did not run (e.g. stat_file unavailable).
    if is_file
        && !opened.force_resync
        && !in_progress
        && server_gen > 0
        && let Some(meta) = opened.stat_meta
        && let Some(cache) = &cached
        && cache.server_gen == server_gen
        && !cache.head_snapshot.is_empty()
        && head_snapshot.as_deref() == Some(cache.head_snapshot.as_str())
        && cache.meta == meta
        && older_than_one_tick(&meta, SystemTime::now())
    {
        log::info!("{source}: unchanged since gen {server_gen}; skipping backup");
        if matches!(net.call(&CReq::Abort), Ok(CResp::Ok)) {
            let _ = save_stat_cache(&opts.state_dir, source, cache);
        }
        return Ok(BlockBackupOutcome { committed: None, skipped: true, stats: ResyncStats::default() });
    }

    let (pipe_r, pipe_w) = strata_zfs::pipe()?;
    net.send(&CReq::StartBlockWrite, Some(&pipe_r))?;
    drop(pipe_r);
    match net.recv()? {
        CResp::Ok => {}
        CResp::Error { code, message } => bail!("server: {code:?}: {message}"),
        other => bail!("unexpected reply to StartBlockWrite: {other:?}"),
    }

    let mut sink = NetResyncSink { net, pipe: File::from(pipe_w) };
    let mut cfg = ResyncConfig {
        logical_size: opened.size_bytes,
        block_size: opts.block_size,
        window_bytes: opts.window_bytes,
        checkpoint_bytes: opts.checkpoint_bytes,
        server_has_data: server_gen > 0 || in_progress,
    };

    let mut total_stats = ResyncStats::default();
    let mut consistent_meta = opened.stat_meta;

    if is_file && !opened.snapshot_consistent {
        let mut pre_stat = FileStatMeta::from_fd(opened.file.as_fd())?;
        let mut clean = false;
        for attempt in 0..=MAX_LIVE_FILE_RETRIES {
            capture_time = SystemTime::now();
            let mut rsrc = FileResyncSource::new(&opened.file, true);
            let st = resync(&mut rsrc, &mut sink, &cfg)?;
            total_stats.total_blocks = st.total_blocks;
            total_stats.groups_compared += st.groups_compared;
            total_stats.groups_matched += st.groups_matched;
            total_stats.l0_queries += st.l0_queries;
            total_stats.blocks_sent += st.blocks_sent;
            total_stats.blocks_discarded += st.blocks_discarded;
            total_stats.blocks_unchanged += st.blocks_unchanged;
            total_stats.bytes_sent += st.bytes_sent;
            total_stats.checkpoints += st.checkpoints;

            let post_stat = FileStatMeta::from_fd(opened.file.as_fd())?;
            // Check size against opened.size_bytes before pre/post equality in case the file
            // resized while begin_block was sleeping in BusyBackoff.
            if post_stat.size != opened.size_bytes {
                log::warn!(
                    "{source}: live file resized mid-read ({} -> {}); committing crash-consistently",
                    opened.size_bytes,
                    post_stat.size
                );
                break;
            }
            if post_stat == pre_stat {
                consistent_meta = Some(post_stat);
                clean = true;
                break;
            }
            if attempt < MAX_LIVE_FILE_RETRIES {
                log::info!(
                    "{source}: live file changed during read (attempt {}/{}); re-syncing modified blocks",
                    attempt + 1,
                    MAX_LIVE_FILE_RETRIES
                );
                pre_stat = post_stat;
                cfg.server_has_data = true;
            } else {
                log::warn!(
                    "{source}: live file kept changing after {MAX_LIVE_FILE_RETRIES} retries; \
                     committing crash-consistently"
                );
            }
        }
        if !clean {
            consistent_meta = None;
        }
    } else {
        let mut rsrc = FileResyncSource::new(&opened.file, false);
        total_stats = resync(&mut rsrc, &mut sink, &cfg)?;
    }

    sink.finish()?;
    drop(sink);

    let snapshot = match net.call(&CReq::BlockCommit { generation: next_gen, interval_secs })? {
        CResp::Committed { snapshot } => snapshot,
        CResp::Error { code, message } => bail!("commit failed: {code:?}: {message}"),
        other => bail!("unexpected reply to BlockCommit: {other:?}"),
    };
    let committed_gen = parse_server_snapshot_name(&snapshot).unwrap_or(next_gen);

    if is_file
        && !opened.force_resync
        && let Some(meta) = consistent_meta
        && older_than_one_tick(&meta, capture_time)
    {
        if let Err(e) = save_stat_cache(
            &opts.state_dir,
            source,
            &StatCache { server_gen: committed_gen, head_snapshot: snapshot.clone(), meta },
        ) {
            log::warn!("{source}: saving stat cache: {e:#}");
        }
    } else if is_file {
        remove_stat_cache(&opts.state_dir, source);
    }

    log::info!(
        "{source}: committed {snapshot} ({} blocks sent, {} discarded, {} unchanged)",
        total_stats.blocks_sent,
        total_stats.blocks_discarded,
        total_stats.blocks_unchanged
    );
    Ok(BlockBackupOutcome { committed: Some(snapshot), skipped: false, stats: total_stats })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom, Write};

    #[test]
    fn seek_data_detects_sparse_holes_caches_snapshots_and_skips_cache_on_live_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sparse.img");
        let mut f = std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&path).unwrap();
        let mb = 1024 * 1024u64;
        // Write at 0..4 KiB and 4 MiB..4 MiB+4 KiB; leave 1 MiB..4 MiB and 5 MiB..6 MiB sparse.
        f.set_len(6 * mb).unwrap();
        f.write_all(&[0x5Au8; 4096]).unwrap();
        f.seek(SeekFrom::Start(4 * mb)).unwrap();
        f.write_all(&[0xA5u8; 4096]).unwrap();
        f.sync_all().unwrap();

        let ro = File::open(&path).unwrap();
        let mut src = FileResyncSource::new(&ro, false);
        assert!(!src.is_zero_range(0, mb).unwrap());
        assert!(src.is_zero_range(mb, mb).unwrap());
        assert_eq!(src.known_zero_until, 4 * mb);
        assert!(src.is_zero_range(2 * mb, mb).unwrap());
        assert!(src.is_zero_range(3 * mb, mb).unwrap());
        assert!(!src.is_zero_range(4 * mb, mb).unwrap());
        assert!(src.is_zero_range(5 * mb, mb).unwrap(), "trailing sparse hole must return Ok(true) via ENXIO");
        assert_eq!(src.known_zero_until, u64::MAX);
        // Out-of-order check before `known_zero_from` must not falsely report data as zero.
        assert!(!src.is_zero_range(0, mb).unwrap());

        // Live-file mode (`allow_short_eof = true`) must never cache `known_zero_until` so a
        // concurrent write into a previously sparse range is detected immediately.
        let mut live = FileResyncSource::new(&ro, true);
        assert!(live.is_zero_range(mb, mb).unwrap());
        assert_eq!(live.known_zero_until, 0);
        f.seek(SeekFrom::Start(2 * mb)).unwrap();
        f.write_all(&[0xCCu8; 4096]).unwrap();
        f.sync_all().unwrap();
        assert!(!live.is_zero_range(2 * mb, mb).unwrap());

        // Live mutable ZFS regular files skip `SEEK_DATA`; RO ZFS snapshots and non-ZFS keep it.
        assert!(should_skip_seek_data(true, true, Some(strata_proto::fs::ZFS_SUPER_MAGIC)));
        assert!(!should_skip_seek_data(false, true, Some(strata_proto::fs::ZFS_SUPER_MAGIC)));
        assert!(!should_skip_seek_data(true, false, Some(strata_proto::fs::ZFS_SUPER_MAGIC)));
        assert!(!should_skip_seek_data(true, true, Some(0xEF53)));
        assert!(!should_skip_seek_data(true, true, None));
    }

    #[test]
    fn older_than_one_tick_checks_both_mtime_and_ctime() {
        let now = UNIX_EPOCH + std::time::Duration::new(1_700_000_010, 500_000_000);
        let base = FileStatMeta {
            dev: 1,
            ino: 2,
            size: 4096,
            mtime_sec: 1_700_000_000,
            mtime_nsec: 100,
            ctime_sec: 1_700_000_000,
            ctime_nsec: 100,
        };
        assert!(older_than_one_tick(&base, now));

        let fresh_ctime = FileStatMeta { ctime_sec: 1_700_000_010, ctime_nsec: 100, ..base };
        assert!(!older_than_one_tick(&fresh_ctime, now));

        let fresh_mtime = FileStatMeta { mtime_sec: 1_700_000_010, mtime_nsec: 100, ..base };
        assert!(!older_than_one_tick(&fresh_mtime, now));
    }

    #[test]
    fn check_block_head_error_propagates_without_deleting_stat_cache() {
        use strata_proto::local::LocalSock;
        use strata_proto::msg::ErrorCode;

        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("disk.img");
        std::fs::write(&img, vec![0x11u8; 4096]).unwrap();
        let state_dir = dir.path().join("state");
        let src: SourceConfig = serde_json::from_value(serde_json::json!({ "file": img })).unwrap();
        let open_client = OpenClient::Direct;
        let (_, mut meta) = open_client.stat_file("vm1", &src).unwrap();
        // Backdate file timestamps so `older_than_one_tick` passes and triggers `check_block_head`.
        let old = rustix::fs::Timespec { tv_sec: meta.mtime_sec - 10, tv_nsec: 123 };
        rustix::fs::utimensat(
            rustix::fs::CWD,
            &img,
            &rustix::fs::Timestamps { last_access: old, last_modification: old },
            rustix::fs::AtFlags::empty(),
        )
        .unwrap();
        let (_, fresh) = open_client.stat_file("vm1", &src).unwrap();
        meta = fresh;
        // Guard against coarse filesystems where ctime stayed within the last second.
        if !older_than_one_tick(&meta, SystemTime::now()) {
            std::thread::sleep(std::time::Duration::from_millis(1100));
        }
        let cache = StatCache { server_gen: 1, head_snapshot: "strata-20260101T000000Z-g1".into(), meta };
        save_stat_cache(&state_dir, "vm1", &cache).unwrap();

        let (client_sock, peer_sock) = LocalSock::pair().unwrap();
        let peer = std::thread::spawn(move || {
            let rcv = peer_sock.recv().unwrap().unwrap();
            assert_eq!(CReq::decode(&rcv.msg).unwrap(), CReq::CheckBlockHead { source: "vm1".into() });
            peer_sock.send(&CResp::error(ErrorCode::Internal, "transient disconnect").encode().unwrap(), &[]).unwrap();
        });
        let net = NetClient::new(client_sock);
        let opts = BlockBackupOpts { state_dir: state_dir.clone(), ..Default::default() };
        let err = backup_block(&open_client, &net, "vm1", &src, None, &opts).unwrap_err();
        assert!(err.to_string().contains("transient disconnect"), "{err:#}");
        assert_eq!(load_stat_cache(&state_dir, "vm1"), Some(cache), "stat.json must be preserved on pre-check error");
        peer.join().unwrap();
    }

    #[test]
    fn server_gen_overflow_fails_before_streaming() {
        use strata_proto::local::LocalSock;

        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("disk.img");
        std::fs::write(&img, vec![0x22u8; 4096]).unwrap();
        let src: SourceConfig = serde_json::from_value(serde_json::json!({ "file": img })).unwrap();
        let (client_sock, peer_sock) = LocalSock::pair().unwrap();
        let peer = std::thread::spawn(move || {
            let rcv = peer_sock.recv().unwrap().unwrap();
            assert!(matches!(CReq::decode(&rcv.msg).unwrap(), CReq::BeginBlockBackup { .. }));
            peer_sock
                .send(
                    &CResp::BlockReady { server_gen: u64::MAX, head_snapshot: None, in_progress: false }
                        .encode()
                        .unwrap(),
                    &[],
                )
                .unwrap();
        });
        let net = NetClient::new(client_sock);
        let opts = BlockBackupOpts { state_dir: dir.path().join("state"), ..Default::default() };
        let err = backup_block(&OpenClient::Direct, &net, "vm1", &src, None, &opts).unwrap_err();
        assert!(err.to_string().contains("server generation overflow"), "{err:#}");
        peer.join().unwrap();
    }
}
