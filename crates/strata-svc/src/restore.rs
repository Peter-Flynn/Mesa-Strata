//! Windows service block/partition/disk restore transport adapters (`NetSession` over
//! `strata_blockio::restore` and `strata_disk::plan`) and VHDX browse materialization.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::bail;
use strata_blockio::pipe::ReadOp;
pub use strata_blockio::restore::{BlockRestoreStats, RestoreTarget};
use strata_blockio::restore::{RestoreEvent, RestoreTransport, restore_delta, restore_full, verify_target};
use strata_disk::plan::{DiskRestoreEngine, DiskRestoreTransport, RawDiskBackend};
pub use strata_disk::plan::{DiskRestoreMode, DiskRestoreOptions, DiskRestoreStats, FileRestoreTarget};
use strata_disk::vhdx::{DiskVhdxBackend, VhdxFile, VolumeVhdxTarget};
use strata_disk::{DiskLayout, PartitionRole};
use strata_proto::crypto::Role;
use strata_proto::msg::{SourceKind, select_snapshot};

use crate::backup::NetSession;
use crate::ipc::RestoreMode;

fn transport_err(e: anyhow::Error) -> strata_blockio::Error {
    strata_blockio::Error::Transport(format!("{e:#}"))
}

fn pump_restore_stream<C: Read + Write, D: Read + Write>(
    session: &mut NetSession<C, D>,
    size_bytes: u64,
    block_size: u32,
    on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
) -> strata_blockio::Result<()> {
    on_event(RestoreEvent::Ready { size_bytes, block_size })?;
    let mut saw_done = false;
    while let Some(op) = ReadOp::read_from(session.data_mut())? {
        match op {
            ReadOp::Done => {
                saw_done = true;
                break;
            }
            op => on_event(RestoreEvent::Op(op))?,
        }
    }
    session.finish_block_restore(saw_done).map_err(transport_err)
}

pub struct SessionBlockRestoreTransport<'a, C: Read + Write, D: Read + Write> {
    session: &'a mut NetSession<C, D>,
    source: &'a str,
    snapshot: &'a str,
    part: Option<String>,
}

impl<C: Read + Write, D: Read + Write> SessionBlockRestoreTransport<'_, C, D> {
    fn run_stream(
        &mut self,
        mode: RestoreMode,
        on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
    ) -> strata_blockio::Result<()> {
        let (size_bytes, block_size) = match &self.part {
            Some(part) => self.session.begin_partition_restore(self.source, self.snapshot, part, mode),
            None => self.session.begin_block_restore(self.source, self.snapshot, mode),
        }
        .map_err(transport_err)?;
        pump_restore_stream(self.session, size_bytes, block_size, on_event)
    }
}

impl<C: Read + Write, D: Read + Write> RestoreTransport for SessionBlockRestoreTransport<'_, C, D> {
    fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> strata_blockio::Result<Vec<[u8; 16]>> {
        match &self.part {
            Some(part) => {
                self.session.hash_partition_range(self.source, self.snapshot, part, level, start_index, count)
            }
            None => self.session.hash_range(Some(self.source), Some(self.snapshot), level, start_index, count),
        }
        .map_err(transport_err)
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

pub struct SessionDiskRestoreTransport<'a, C: Read + Write, D: Read + Write> {
    session: &'a mut NetSession<C, D>,
    source: &'a str,
    snapshot: &'a str,
}

impl<'s, C: Read + Write, D: Read + Write> SessionDiskRestoreTransport<'s, C, D> {
    pub fn new(session: &'s mut NetSession<C, D>, source: &'s str, snapshot: &'s str) -> Self {
        Self { session, source, snapshot }
    }
}

impl<C: Read + Write, D: Read + Write> DiskRestoreTransport for SessionDiskRestoreTransport<'_, C, D> {
    type PartTransport<'a>
        = SessionBlockRestoreTransport<'a, C, D>
    where
        Self: 'a;

    fn partition_transport(&mut self, part_name: &str) -> anyhow::Result<Self::PartTransport<'_>> {
        Ok(SessionBlockRestoreTransport {
            session: self.session,
            source: self.source,
            snapshot: self.snapshot,
            part: Some(part_name.to_string()),
        })
    }
}

pub fn ensure_replace_allowed(role: Role, replace: bool) -> anyhow::Result<()> {
    if replace && role == Role::RestoreOnly {
        bail!(
            "--replace requires a ReadWrite key to rebase server history; \
             restore without --replace or authenticate with a ReadWrite key"
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn run_block_restore<C, D, T>(
    session: &mut NetSession<C, D>,
    source: &str,
    snapshot: &str,
    target: &mut T,
    delta: bool,
    verify: bool,
    replace: bool,
    cancel: &AtomicBool,
) -> anyhow::Result<BlockRestoreStats>
where
    C: Read + Write,
    D: Read + Write,
    T: RestoreTarget + ?Sized,
{
    ensure_replace_allowed(session.role(), replace)?;

    let stats = {
        let mut transport = SessionBlockRestoreTransport { session, source, snapshot, part: None };
        let stats = if delta {
            restore_delta(&mut transport, target, Some(cancel))?
        } else {
            restore_full(&mut transport, target, Some(cancel))?
        };
        if verify {
            verify_target(&mut transport, target, stats.size_bytes, stats.block_size, cancel)?;
        }
        stats
    };

    // Finalize the target (flush, CBT baseline reset, unlock/remount, volume extension) strictly
    // before rebasing server history so a finalization error cannot discard newer snapshots.
    target.finish_verified()?;

    if replace {
        session.rebase(source, snapshot)?;
    }

    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
pub fn run_partition_restore<C, D, T>(
    session: &mut NetSession<C, D>,
    source: &str,
    snapshot: &str,
    part: &str,
    target: &mut T,
    delta: bool,
    verify: bool,
    cancel: &AtomicBool,
) -> anyhow::Result<BlockRestoreStats>
where
    C: Read + Write,
    D: Read + Write,
    T: RestoreTarget + ?Sized,
{
    let mut transport = SessionBlockRestoreTransport { session, source, snapshot, part: Some(part.to_string()) };
    let stats = if delta {
        restore_delta(&mut transport, target, Some(cancel))?
    } else {
        restore_full(&mut transport, target, Some(cancel))?
    };
    if verify {
        verify_target(&mut transport, target, stats.size_bytes, stats.block_size, cancel)?;
    }
    target.finish_verified()?;
    Ok(stats)
}

#[derive(Debug, Clone)]
pub struct BrowseMaterializeResult {
    pub source_kind: SourceKind,
    pub snapshot: String,
    pub partition: Option<String>,
    pub vhdx_path: PathBuf,
    pub virtual_disk_size: u64,
    pub expected_volumes: usize,
    pub restore_stats: BlockRestoreStats,
    pub verified: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn materialize_browse_vhdx<C, D>(
    session: &mut NetSession<C, D>,
    source: &str,
    snapshot_arg: Option<&str>,
    partition: Option<&str>,
    sector_size: Option<u32>,
    vhdx_path: &Path,
    delta: bool,
    verify: bool,
    cancel: &Arc<AtomicBool>,
) -> anyhow::Result<BrowseMaterializeResult>
where
    C: Read + Write,
    D: Read + Write,
{
    if let Some(ss) = sector_size
        && ss != 512
        && ss != 4096
    {
        bail!("--sector-size must be 512 or 4096 (got {ss})");
    }
    let sources = session.list_sources()?;
    let src_info = sources
        .iter()
        .find(|s| s.name == source)
        .ok_or_else(|| anyhow::anyhow!("source {source:?} not found on server"))?;
    let snaps = session.list_snapshots(source)?;
    let want_snap = snapshot_arg.unwrap_or("latest");
    let snap_name = select_snapshot(&snaps, source, want_snap).map_err(anyhow::Error::msg)?.name.clone();
    let use_delta = delta && vhdx_path.exists();

    match src_info.kind {
        SourceKind::Block => {
            if partition.is_some() {
                bail!("--partition only applies to Disk sources, not Block volume source {source:?}");
            }
            let logical_sector_size = match sector_size {
                Some(ss) => ss,
                None if use_delta => VhdxFile::open_existing(vhdx_path)?.logical_sector_size(),
                None => 512,
            };
            let mut target = VolumeVhdxTarget::new(vhdx_path, logical_sector_size, Arc::clone(cancel));
            let stats = run_block_restore(session, source, &snap_name, &mut target, use_delta, verify, false, cancel)?;
            Ok(BrowseMaterializeResult {
                source_kind: SourceKind::Block,
                snapshot: snap_name,
                partition: None,
                vhdx_path: vhdx_path.to_path_buf(),
                virtual_disk_size: target.virtual_disk_size(),
                expected_volumes: 1,
                restore_stats: stats,
                verified: verify,
            })
        }
        SourceKind::Disk => {
            let layout_bytes = session.get_disk_layout(source, &snap_name)?;
            let layout = DiskLayout::from_json_bytes(&layout_bytes)?;
            if let Some(ss) = sector_size
                && ss != layout.logical_sector_size
            {
                bail!(
                    "--sector-size {ss} does not match recorded disk layout logical sector size {} for {source}@{snap_name}",
                    layout.logical_sector_size
                );
            }
            if let Some(part_name) = partition {
                let Some(part_rec) = layout.partitions.iter().find(|p| p.part_name == part_name) else {
                    let avail: Vec<&str> = layout
                        .partitions
                        .iter()
                        .filter(|p| p.role.has_backup_data())
                        .map(|p| p.part_name.as_str())
                        .collect();
                    bail!(
                        "partition {part_name:?} not found in {source}@{snap_name} (available: [{}])",
                        avail.join(", ")
                    );
                };
                if !part_rec.role.has_backup_data() {
                    bail!(
                        "partition {part_name:?} has role {:?} (volatile CBT store) and has no backed-up data to browse",
                        part_rec.role
                    );
                }
                let mut target = VolumeVhdxTarget::new(vhdx_path, layout.logical_sector_size, Arc::clone(cancel));
                let stats = run_partition_restore(
                    session,
                    source,
                    &snap_name,
                    part_name,
                    &mut target,
                    use_delta,
                    verify,
                    cancel,
                )?;
                Ok(BrowseMaterializeResult {
                    source_kind: SourceKind::Disk,
                    snapshot: snap_name,
                    partition: Some(part_name.to_string()),
                    vhdx_path: vhdx_path.to_path_buf(),
                    virtual_disk_size: target.virtual_disk_size(),
                    expected_volumes: 1,
                    restore_stats: stats,
                    verified: verify,
                })
            } else {
                let (mut backend, mode) = if use_delta {
                    (DiskVhdxBackend::open_existing(vhdx_path, Arc::clone(cancel))?, DiskRestoreMode::Delta)
                } else {
                    (
                        DiskVhdxBackend::create(
                            vhdx_path,
                            layout.disk_size_bytes,
                            layout.logical_sector_size,
                            Arc::clone(cancel),
                        )?,
                        DiskRestoreMode::Full,
                    )
                };
                let opts = DiskRestoreOptions { mode, verify, keep_guids: false, run_post_restore: false };
                let mut transport = SessionDiskRestoreTransport::new(session, source, &snap_name);
                let st = DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &opts, cancel)?;
                let expected_volumes = layout
                    .partitions
                    .iter()
                    .filter(|p| {
                        matches!(
                            p.role,
                            PartitionRole::WindowsOs | PartitionRole::Data | PartitionRole::Esp | PartitionRole::WinRe
                        )
                    })
                    .count()
                    .max(1);
                Ok(BrowseMaterializeResult {
                    source_kind: SourceKind::Disk,
                    snapshot: snap_name,
                    partition: None,
                    vhdx_path: vhdx_path.to_path_buf(),
                    virtual_disk_size: backend.disk_size_bytes(),
                    expected_volumes,
                    restore_stats: st.total_restore,
                    verified: st.total_verify.is_some(),
                })
            }
        }
        other => {
            bail!(
                "source {source:?} has unsupported kind {other:?} for VHDX browse (only Block and Disk are supported)"
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    #[test]
    fn file_restore_target_honors_cancellation() {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let path = std::env::temp_dir().join(format!("strata-restore-cancel-{}.img", hex::encode(rnd)));

        let cancel = Arc::new(AtomicBool::new(false));
        let mut target = FileRestoreTarget::new(&path, Arc::clone(&cancel));
        target.prepare(8192, false).unwrap();
        target.write_at(0, &[0xAB; 4096]).unwrap();

        cancel.store(true, Ordering::Release);
        let mut buf = [0u8; 4096];
        assert!(target.read_padded(0, &mut buf).is_err());
        assert!(target.write_at(4096, &[0xCD; 4096]).is_err());
        assert!(target.zero_range(0, 4096).is_err());

        drop(target);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn pump_restore_stream_rejects_zero_length_ops() {
        use std::io::Write;
        use strata_proto::crypto::{Ed25519Seed, TlsEkm};
        use strata_proto::session::Compression;

        use crate::backup::ClientAuth;
        use crate::daemon::MemoryPipeEnd;
        use crate::ipc::{WReq, WResp, recv_msg, send_msg};

        // Raw pipe frames bypassing `ReadOp::write_to` (which also rejects zero-length frames):
        // 1) ReadOp::Extent (tag=1, offset=0, hash_count=0, data_len=0)
        // 2) ReadOp::Extent (tag=1, offset=0, hash_count=1, data_len=0)
        // 3) ReadOp::Discard (tag=2, offset=0, len=0)
        let mut ext_empty = Vec::new();
        ext_empty.extend_from_slice(&15u32.to_le_bytes());
        ext_empty.push(1);
        ext_empty.extend_from_slice(&0u64.to_le_bytes());
        ext_empty.extend_from_slice(&0u16.to_le_bytes());
        ext_empty.extend_from_slice(&0u32.to_le_bytes());

        let mut ext_hash_only = Vec::new();
        ext_hash_only.extend_from_slice(&31u32.to_le_bytes());
        ext_hash_only.push(1);
        ext_hash_only.extend_from_slice(&0u64.to_le_bytes());
        ext_hash_only.extend_from_slice(&1u16.to_le_bytes());
        ext_hash_only.extend_from_slice(&0u32.to_le_bytes());
        ext_hash_only.extend_from_slice(&[0u8; 16]);

        let mut discard_zero = Vec::new();
        discard_zero.extend_from_slice(&17u32.to_le_bytes());
        discard_zero.push(2);
        discard_zero.extend_from_slice(&0u64.to_le_bytes());
        discard_zero.extend_from_slice(&0u64.to_le_bytes());

        for (label, frame) in
            [("extent_empty", ext_empty), ("extent_zero_data", ext_hash_only), ("discard_zero", discard_zero)]
        {
            let (p_ctl, mut c_ctl) = MemoryPipeEnd::pair(4096);
            let (p_data, mut c_data) = MemoryPipeEnd::pair(4096);
            let peer = std::thread::spawn(move || {
                assert!(matches!(recv_msg::<_, WReq>(&mut c_ctl).unwrap(), Some(WReq::Init { .. })));
                send_msg(&mut c_ctl, &WResp::SignAuth { tls_ekm: TlsEkm([0x11; 32]), nonce: [0x22; 32] }).unwrap();
                assert!(matches!(recv_msg::<_, WReq>(&mut c_ctl).unwrap(), Some(WReq::AuthSignature { .. })));
                send_msg(&mut c_ctl, &WResp::AuthOk { role: Role::ReadWrite }).unwrap();
                c_data.write_all(&frame).unwrap();
                c_data.flush().unwrap();
            });

            let seed = Ed25519Seed::generate();
            let spk = Ed25519Seed::generate().public_key();
            let mut sess = NetSession::connect(
                p_ctl,
                p_data,
                "127.0.0.1:7420",
                spk,
                "win11",
                Compression::Off,
                &ClientAuth::Seed(seed),
            )
            .unwrap();

            let mut saw_op = false;
            let err = pump_restore_stream(&mut sess, 65_536, 65_536, &mut |ev| {
                if matches!(ev, RestoreEvent::Op(_)) {
                    saw_op = true;
                }
                Ok(())
            })
            .unwrap_err();
            assert!(!saw_op, "{label}: zero-length op must not reach restore handler");
            assert!(
                matches!(&err, strata_blockio::Error::Pipe(m) if m.contains("zero-length")),
                "{label}: unexpected error {err:?}"
            );
            drop(sess);
            peer.join().unwrap();
        }
    }

    #[test]
    fn run_block_restore_finishes_verified_before_rebase() {
        use std::sync::Mutex;

        use strata_blockio::hash::{HASH_ZERO, group_hash};
        use strata_proto::msg::Msg;
        use strata_proto::session::Compression;

        use crate::backup::ClientAuth;
        use crate::daemon::MemoryPipeEnd;
        use crate::net_child::{run_net_child_owned, tests::spawn_test_server};

        struct OrderingTarget {
            events: Arc<Mutex<Vec<&'static str>>>,
            fail_finish_verified: bool,
        }

        impl RestoreTarget for OrderingTarget {
            fn prepare(&mut self, _size_bytes: u64, _delta: bool) -> strata_blockio::Result<()> {
                Ok(())
            }
            fn read_padded(&mut self, _offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
                buf.fill(0);
                Ok(())
            }
            fn write_at(&mut self, _offset: u64, _data: &[u8]) -> strata_blockio::Result<()> {
                Ok(())
            }
            fn zero_range(&mut self, _offset: u64, _len: u64) -> strata_blockio::Result<()> {
                Ok(())
            }
            fn finish(&mut self, _size_bytes: u64) -> strata_blockio::Result<()> {
                self.events.lock().unwrap().push("finish");
                Ok(())
            }
            fn finish_verified(&mut self) -> strata_blockio::Result<()> {
                self.events.lock().unwrap().push("finish_verified");
                if self.fail_finish_verified {
                    return Err(strata_blockio::Error::Io(std::io::Error::other("extend failed")));
                }
                Ok(())
            }
        }

        let cancel = AtomicBool::new(false);
        for fail_finish_verified in [false, true] {
            let events = Arc::new(Mutex::new(Vec::new()));
            let srv_events = Arc::clone(&events);
            let (addr, srv_pk, cli_seed, server) = spawn_test_server(move |srv| {
                assert!(matches!(srv.reader.recv().unwrap(), Msg::BeginRestore { .. }));
                srv.writer.send_now(&Msg::BlockRestoreReady { size_bytes: 65_536, block_size: 65_536 }).unwrap();
                srv.writer.send_now(&Msg::Discard { offset: 0, len: 65_536 }).unwrap();
                srv.writer.send_now(&Msg::RestoreDone).unwrap();

                assert!(matches!(
                    srv.reader.recv().unwrap(),
                    Msg::HashRange { level: 1, start_index: 0, count: 1, .. }
                ));
                srv_events.lock().unwrap().push("verify_hash_range");
                srv.writer.send_now(&Msg::HashRangeReply { hashes: vec![group_hash(&[HASH_ZERO])] }).unwrap();

                match srv.reader.recv() {
                    Ok(Msg::Rebase { source, snapshot }) => {
                        assert_eq!(source, "data");
                        assert_eq!(snapshot, "snap1");
                        srv_events.lock().unwrap().push("rebase");
                        srv.writer.send_now(&Msg::Rebased).unwrap();
                    }
                    Err(_) => {}
                    Ok(other) => panic!("unexpected message after verify: {other:?}"),
                }
            });

            let (p_ctl, c_ctl) = MemoryPipeEnd::pair(64 * 1024);
            let (p_data, c_data) = MemoryPipeEnd::pair(64 * 1024);
            let child = std::thread::spawn(move || run_net_child_owned(c_ctl, c_data, None));

            let mut sess = NetSession::connect(
                p_ctl,
                p_data,
                &addr,
                srv_pk,
                "win11",
                Compression::Off,
                &ClientAuth::Seed(cli_seed),
            )
            .unwrap();
            let mut target = OrderingTarget { events: Arc::clone(&events), fail_finish_verified };
            let res = run_block_restore(&mut sess, "data", "snap1", &mut target, false, true, true, &cancel);

            drop(sess);
            child.join().unwrap().unwrap();
            server.join().unwrap();

            if !fail_finish_verified {
                res.unwrap();
                assert_eq!(*events.lock().unwrap(), vec!["finish", "verify_hash_range", "finish_verified", "rebase"]);
            } else {
                let err = res.unwrap_err();
                assert!(err.to_string().contains("extend failed"), "unexpected error: {err:#}");
                assert_eq!(*events.lock().unwrap(), vec!["finish", "verify_hash_range", "finish_verified"]);
            }
        }
    }
}
