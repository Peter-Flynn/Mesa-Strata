//! Client-side block backup pipeline for Linux `file` and `device` sources.
//!
//! Opens the source via `OpenClient` (`strata-open` socket or direct mode), skips unchanged
//! regular files whose cached `stat.json` matches `(server_gen, dev, ino, size, mtime, ctime)`
//! with a 1-second mtime tick guard, and otherwise runs single-pass two-step checksum resync
//! streaming `WriteOp`s over a 1 MiB pipe to the unprivileged network half.

use std::fs::File;
use std::io::Write;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use rustix::fs::{Advice, FileType};
use serde::{Deserialize, Serialize};
use strata_blockio::hash::{DEFAULT_BLOCK_SIZE, GROUP_BLOCKS};
use strata_blockio::pipe::WriteOp;
use strata_blockio::resync::{
    DEFAULT_CHECKPOINT_BYTES, DEFAULT_WINDOW_BYTES, ResyncConfig, ResyncSink, ResyncSource, ResyncStats, resync,
};
use strata_proto::crypto::Role;
use strata_proto::fault;
use strata_proto::msg::BlockGeometry;
use strata_proto::names::parse_server_snapshot_name;

use crate::config::{DEFAULT_STATE_DIR, SourceConfig, SourceTarget};
use crate::ipc::{CReq, CResp};
use crate::net::NetClient;
use crate::open_helper::{FileStatMeta, OpenClient};
use crate::restore::list_snapshots;

const MAX_BUSY_RETRIES: u32 = 40;
const MAX_LIVE_FILE_RETRIES: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatCache {
    pub server_gen: u64,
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
    let tmp_path = state_dir.join(format!("{source}.stat.json.tmp.{}", std::process::id()));
    let bytes = serde_json::to_vec(cache)?;
    let mut f = File::create(&tmp_path).with_context(|| format!("creating {}", tmp_path.display()))?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp_path, &final_path)
        .with_context(|| format!("renaming {} to {}", tmp_path.display(), final_path.display()))?;
    Ok(())
}

/// Requires `mtime` to be at least 1 second behind wall-clock `now` so edits landing in the
/// same coarse filesystem timestamp tick are always re-checked on the next run.
fn mtime_older_than_one_tick(meta: &FileStatMeta, now: SystemTime) -> bool {
    let Ok(dur) = now.duration_since(UNIX_EPOCH) else {
        return false;
    };
    let cutoff_sec = dur.as_secs() as i64 - 1;
    let cutoff_nsec = dur.subsec_nanos() as i64;
    meta.mtime_sec < cutoff_sec || (meta.mtime_sec == cutoff_sec && meta.mtime_nsec <= cutoff_nsec)
}

fn begin_block(
    net: &NetClient,
    source: &str,
    geometry: BlockGeometry,
    base_gen: Option<u64>,
    retry_scale: f64,
) -> anyhow::Result<(u64, bool)> {
    for attempt in 0..=MAX_BUSY_RETRIES {
        let r = net.call(&CReq::BeginBlockBackup { source: source.into(), geometry, base_gen })?;
        match r {
            CResp::BlockReady { server_gen, in_progress } => return Ok((server_gen, in_progress)),
            CResp::Busy { retry_after_ms } => {
                let jitter = strata_proto::crypto::random32()[0] as f64 / 255.0 * 0.5;
                let wait = Duration::from_secs_f64(retry_after_ms as f64 / 1000.0 * (1.0 + jitter) * retry_scale);
                log::info!("server busy; retrying in {:.0?} (attempt {})", wait, attempt + 1);
                std::thread::sleep(wait);
            }
            CResp::Error { code, message } => bail!("server: {code:?}: {message}"),
            other => bail!("unexpected reply {other:?}"),
        }
    }
    bail!("server stayed busy")
}

struct FileResyncSource<'a> {
    file: &'a File,
    allow_short_eof: bool,
    is_block_dev: bool,
}

impl ResyncSource for FileResyncSource<'_> {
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
    cp_seq: u64,
}

impl ResyncSink for NetResyncSink<'_> {
    fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> strata_blockio::Result<Vec<[u8; 16]>> {
        self.net
            .hash_range(None, None, level, start_index, count)
            .map_err(|e| strata_blockio::Error::Transport(format!("{e:#}")))
    }

    fn write_extent(&mut self, offset: u64, data: &[u8], hashes: &[[u8; 16]]) -> strata_blockio::Result<()> {
        (WriteOp::Extent { offset, hashes: hashes.to_vec(), data: data.to_vec() }).write_to(&mut self.pipe)
    }

    fn discard(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        (WriteOp::Discard { offset, len }).write_to(&mut self.pipe)
    }

    fn checkpoint(&mut self, _seq: u64) -> strata_blockio::Result<()> {
        self.cp_seq += 1;
        let seq = self.cp_seq;
        (WriteOp::Checkpoint { seq }).write_to(&mut self.pipe)?;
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
        && let Ok((force_resync, meta)) = open_client.stat_file(source, src)
        && !force_resync
        && meta == cache.meta
        && mtime_older_than_one_tick(&meta, SystemTime::now())
        && let Ok(snaps) = list_snapshots(net, source)
        && snaps.last().is_some_and(|s| s.generation == cache.server_gen)
    {
        log::info!("{source}: unchanged since gen {}; skipping backup", cache.server_gen);
        return Ok(BlockBackupOutcome { committed: None, skipped: true, stats: ResyncStats::default() });
    }

    let opened = open_client.open(source, src)?;
    // Drop cached stat before opening a mutating server session so a crash while
    // `strata:in_progress` is set can never trigger a false pre-check skip on restart.
    if is_file && cached.is_some() {
        remove_stat_cache(&opts.state_dir, source);
    }

    let geom = BlockGeometry { size_bytes: opened.size_bytes, block_size: opts.block_size };
    let (server_gen, in_progress) =
        begin_block(net, source, geom, cached.as_ref().map(|c| c.server_gen), opts.busy_retry_scale)?;

    // Fallback unchanged-file guard when pre-check did not run (e.g. stat_file unavailable).
    if is_file
        && !opened.force_resync
        && !in_progress
        && server_gen > 0
        && let Some(meta) = opened.stat_meta
        && let Some(cache) = &cached
        && cache.server_gen == server_gen
        && cache.meta == meta
        && mtime_older_than_one_tick(&meta, SystemTime::now())
    {
        log::info!("{source}: unchanged since gen {server_gen}; skipping backup");
        let _ = save_stat_cache(&opts.state_dir, source, cache);
        let _ = net.call(&CReq::Abort);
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

    let mut sink = NetResyncSink { net, pipe: File::from(pipe_w), cp_seq: 0 };
    let mut cfg = ResyncConfig {
        logical_size: opened.size_bytes,
        block_size: opts.block_size,
        group_blocks: GROUP_BLOCKS,
        window_bytes: opts.window_bytes,
        checkpoint_bytes: opts.checkpoint_bytes,
        server_has_data: server_gen > 0 || in_progress,
    };

    let is_block_dev =
        rustix::fs::fstat(&opened.file).is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::BlockDevice);
    let mut total_stats = ResyncStats::default();
    let mut consistent_meta = opened.stat_meta;

    if is_file && !opened.snapshot_consistent {
        let mut pre_stat = FileStatMeta::from_fd(opened.file.as_fd())?;
        let mut clean = false;
        for attempt in 0..=MAX_LIVE_FILE_RETRIES {
            let mut rsrc = FileResyncSource { file: &opened.file, allow_short_eof: true, is_block_dev };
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
            if post_stat == pre_stat {
                consistent_meta = Some(post_stat);
                clean = true;
                break;
            }
            if post_stat.size != opened.size_bytes {
                log::warn!(
                    "{source}: live file resized mid-read ({} -> {}); committing crash-consistently",
                    opened.size_bytes,
                    post_stat.size
                );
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
            // Do not cache stat metadata for a file that was still mutating during the final pass.
            consistent_meta = None;
        }
    } else {
        let mut rsrc = FileResyncSource { file: &opened.file, allow_short_eof: false, is_block_dev };
        total_stats = resync(&mut rsrc, &mut sink, &cfg)?;
    }

    WriteOp::Finish.write_to(&mut sink.pipe)?;
    drop(sink);

    let next_gen = server_gen + 1;
    let snapshot = match net.call(&CReq::BlockCommit { generation: next_gen, interval_secs })? {
        CResp::Committed { snapshot } => snapshot,
        CResp::Error { code, message } => bail!("commit failed: {code:?}: {message}"),
        other => bail!("unexpected reply to BlockCommit: {other:?}"),
    };
    let committed_gen = parse_server_snapshot_name(&snapshot).unwrap_or(next_gen);

    if is_file && let Some(meta) = consistent_meta {
        if let Err(e) = save_stat_cache(&opts.state_dir, source, &StatCache { server_gen: committed_gen, meta }) {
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
