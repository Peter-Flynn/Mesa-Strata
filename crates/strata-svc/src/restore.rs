//! Windows service block-restore targets (`FileRestoreTarget` and `VolumeRestoreTarget`)
//! and `NetSession` transport adapter over `strata_blockio::restore`.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::bail;
use strata_blockio::pipe::ReadOp;
pub use strata_blockio::restore::{BlockRestoreStats, RestoreTarget};
use strata_blockio::restore::{RestoreEvent, RestoreTransport, restore_delta, restore_full};
use strata_proto::crypto::Role;

use crate::backup::NetSession;
use crate::ipc::BlockRestoreMode;

const FILE_ZERO_BUF_BYTES: usize = 64 * 1024;
static FILE_ZERO_BUF: [u8; FILE_ZERO_BUF_BYTES] = [0; FILE_ZERO_BUF_BYTES];

#[cfg(windows)]
fn set_file_sparse(file: &File) -> io::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED};
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;

    let mut returned = 0u32;
    // SAFETY: `file` is a valid synchronous writable handle; `FSCTL_SET_SPARSE` accepts null
    // input/output buffers to enable the sparse attribute, and `returned` is a writable stack local.
    let ok = unsafe {
        DeviceIoControl(file.as_raw_handle(), FSCTL_SET_SPARSE, null(), 0, null_mut(), 0, &mut returned, null_mut())
    };
    if ok != 0 {
        return Ok(true);
    }
    let err = crate::win::last_win32_error();
    if matches!(err, ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER) {
        log::debug!("FSCTL_SET_SPARSE unsupported on restore target (win32 error {err}); using dense zero writes");
        return Ok(false);
    }
    Err(crate::win::win32_io_error(err))
}

#[cfg(windows)]
fn set_zero_data(file: &File, offset: u64, len: u64) -> io::Result<bool> {
    use std::mem::size_of;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED};
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{FILE_ZERO_DATA_INFORMATION, FSCTL_SET_ZERO_DATA};

    let end =
        offset.checked_add(len).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "zero_range overflow"))?;
    let file_offset =
        i64::try_from(offset).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "zero_range offset overflow"))?;
    let beyond_final_zero =
        i64::try_from(end).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "zero_range end overflow"))?;
    let info = FILE_ZERO_DATA_INFORMATION { FileOffset: file_offset, BeyondFinalZero: beyond_final_zero };
    let mut returned = 0u32;
    // SAFETY: `file` is a valid synchronous writable handle, `info` is an initialized
    // `FILE_ZERO_DATA_INFORMATION` passed read-only to `FSCTL_SET_ZERO_DATA`, and `returned` is writable.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_ZERO_DATA,
            (&raw const info).cast(),
            size_of::<FILE_ZERO_DATA_INFORMATION>() as u32,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };
    if ok != 0 {
        return Ok(true);
    }
    let err = crate::win::last_win32_error();
    if matches!(err, ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER) {
        return Ok(false);
    }
    Err(crate::win::win32_io_error(err))
}

pub struct FileRestoreTarget {
    path: PathBuf,
    file: Option<File>,
    #[cfg(windows)]
    sparse: bool,
    cancel: Option<Arc<AtomicBool>>,
}

impl FileRestoreTarget {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            file: None,
            #[cfg(windows)]
            sparse: false,
            cancel: None,
        }
    }

    pub fn with_cancel(mut self, cancel: Arc<AtomicBool>) -> Self {
        self.cancel = Some(cancel);
        self
    }

    fn check_cancel(&self) -> strata_blockio::Result<()> {
        check_cancel_flag(self.cancel.as_deref())
    }
}

fn check_cancel_flag(cancel: Option<&AtomicBool>) -> strata_blockio::Result<()> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(strata_blockio::Error::Io(io::Error::other("restore cancelled")));
    }
    Ok(())
}

fn require_file(file: &mut Option<File>) -> strata_blockio::Result<&mut File> {
    file.as_mut().ok_or_else(|| strata_blockio::Error::Io(io::Error::other("FileRestoreTarget::prepare not called")))
}

impl RestoreTarget for FileRestoreTarget {
    fn prepare(&mut self, size_bytes: u64, delta: bool) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let f = OpenOptions::new().read(true).write(true).create(true).truncate(!delta).open(&self.path)?;
        // Mark sparse before `set_len` so pre-extended zero regions remain unallocated on NTFS.
        #[cfg(windows)]
        let sparse = set_file_sparse(&f)?;
        if !delta {
            f.set_len(size_bytes)?;
        }
        #[cfg(windows)]
        {
            self.sparse = sparse;
        }
        self.file = Some(f);
        Ok(())
    }

    fn read_padded(&mut self, offset: u64, mut buf: &mut [u8]) -> strata_blockio::Result<()> {
        let cancel = self.cancel.as_deref();
        check_cancel_flag(cancel)?;
        let f = require_file(&mut self.file)?;
        f.seek(SeekFrom::Start(offset))?;
        while !buf.is_empty() {
            check_cancel_flag(cancel)?;
            match f.read(buf) {
                Ok(0) => {
                    buf.fill(0);
                    return Ok(());
                }
                Ok(n) => buf = &mut buf[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        let f = require_file(&mut self.file)?;
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(data)?;
        Ok(())
    }

    fn zero_range(&mut self, offset: u64, mut len: u64) -> strata_blockio::Result<()> {
        let cancel = self.cancel.as_deref();
        check_cancel_flag(cancel)?;
        #[cfg(windows)]
        if self.sparse && len > 0 {
            let f = require_file(&mut self.file)?;
            if set_zero_data(f, offset, len)? {
                return Ok(());
            }
            self.sparse = false;
        }
        let f = require_file(&mut self.file)?;
        f.seek(SeekFrom::Start(offset))?;
        while len > 0 {
            check_cancel_flag(cancel)?;
            let n = usize::try_from(len.min(FILE_ZERO_BUF.len() as u64)).unwrap_or(FILE_ZERO_BUF.len());
            f.write_all(&FILE_ZERO_BUF[..n])?;
            len -= n as u64;
        }
        Ok(())
    }

    fn finish(&mut self, size_bytes: u64) -> strata_blockio::Result<()> {
        let f = require_file(&mut self.file)?;
        f.set_len(size_bytes)?;
        f.sync_data()?;
        Ok(())
    }
}

fn transport_err(e: anyhow::Error) -> strata_blockio::Error {
    strata_blockio::Error::Transport(format!("{e:#}"))
}

struct SessionRestoreTransport<'a, C: Read + Write, D: Read + Write> {
    session: &'a mut NetSession<C, D>,
    source: &'a str,
    snapshot: &'a str,
}

impl<C: Read + Write, D: Read + Write> SessionRestoreTransport<'_, C, D> {
    fn run_stream(
        &mut self,
        mode: BlockRestoreMode,
        on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
    ) -> strata_blockio::Result<()> {
        let (size_bytes, block_size) =
            self.session.begin_block_restore(self.source, self.snapshot, mode).map_err(transport_err)?;
        on_event(RestoreEvent::Ready { size_bytes, block_size })?;
        let mut saw_done = false;
        while let Some(op) = ReadOp::read_from(self.session.data_mut())? {
            if matches!(op, ReadOp::Done) {
                saw_done = true;
                break;
            }
            on_event(RestoreEvent::Op(op))?;
        }
        self.session.finish_block_restore(saw_done).map_err(transport_err)
    }
}

impl<C: Read + Write, D: Read + Write> RestoreTransport for SessionRestoreTransport<'_, C, D> {
    fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> strata_blockio::Result<Vec<[u8; 16]>> {
        self.session
            .hash_range(Some(self.source), Some(self.snapshot), level, start_index, count)
            .map_err(transport_err)
    }

    fn stream_full(
        &mut self,
        on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
    ) -> strata_blockio::Result<()> {
        self.run_stream(BlockRestoreMode::Full, on_event)
    }

    fn stream_ranges(
        &mut self,
        ranges: &[(u64, u32)],
        on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
    ) -> strata_blockio::Result<()> {
        self.run_stream(BlockRestoreMode::Ranges { ranges: ranges.to_vec() }, on_event)
    }
}

pub fn run_block_restore<C, D, T>(
    session: &mut NetSession<C, D>,
    source: &str,
    snapshot: &str,
    target: &mut T,
    delta: bool,
    replace: bool,
) -> anyhow::Result<BlockRestoreStats>
where
    C: Read + Write,
    D: Read + Write,
    T: RestoreTarget,
{
    if replace && session.role() == Role::RestoreOnly {
        bail!(
            "--replace requires a ReadWrite key to rebase server history; \
             restore without --replace or authenticate with a ReadWrite key"
        );
    }

    let stats = {
        let mut transport = SessionRestoreTransport { session, source, snapshot };
        if delta { restore_delta(&mut transport, target)? } else { restore_full(&mut transport, target)? }
    };

    if replace {
        session.rebase(source, snapshot)?;
    }

    Ok(stats)
}

#[cfg(windows)]
pub use win_volume::VolumeRestoreTarget;

#[cfg(windows)]
mod win_volume {
    use std::io;
    use std::ptr::null_mut;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use anyhow::{Context, bail, ensure};
    use strata_blockio::hash::MAX_EXTENT_BYTES;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INVALID_FUNCTION, ERROR_LOCK_VIOLATION, ERROR_NOT_SUPPORTED,
        ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, HANDLE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_BEGIN, FILE_FLAG_NO_BUFFERING, FILE_SHARE_READ, FILE_SHARE_WRITE, FlushFileBuffers, ReadFile,
        SetFilePointerEx, WriteFile,
    };
    use windows_sys::Win32::System::Ioctl::{
        FSCTL_ALLOW_EXTENDED_DASD_IO, FSCTL_DISMOUNT_VOLUME, FSCTL_LOCK_VOLUME, FSCTL_UNLOCK_VOLUME,
    };

    use super::RestoreTarget;
    use crate::backup::sleep_cancellable;
    use crate::config::volume_device_path;
    use crate::win::{
        OwnedHandle, PageAlignedBuf, ioctl_no_data, last_os_error, open_device, query_disk_length, query_sector_size,
    };

    const LOCK_RETRIES: usize = 5;
    const LOCK_RETRY_WAIT: Duration = Duration::from_millis(200);

    fn volume_err(e: anyhow::Error) -> strata_blockio::Error {
        strata_blockio::Error::Io(io::Error::other(format!("{e:#}")))
    }

    fn seek_to(handle: HANDLE, offset: u64) -> anyhow::Result<()> {
        let pos = i64::try_from(offset).context("volume seek offset overflows i64")?;
        let mut new_pos = 0i64;
        // SAFETY: `handle` is an open volume handle and `new_pos` is a writable stack local.
        if unsafe { SetFilePointerEx(handle, pos, &mut new_pos, FILE_BEGIN) } == 0 {
            return Err(last_os_error()).with_context(|| format!("SetFilePointerEx({offset})"));
        }
        Ok(())
    }

    fn write_aligned_slice(
        handle: HANDLE,
        device_path: &str,
        offset: u64,
        buf: &PageAlignedBuf,
        aligned_len: usize,
    ) -> anyhow::Result<()> {
        ensure!(
            aligned_len <= buf.len(),
            "aligned write length {aligned_len} exceeds {}-byte buffer on {device_path}",
            buf.len()
        );
        seek_to(handle, offset)?;
        let mut written = 0u32;
        // SAFETY: `handle` is an open writable volume handle, `buf` is 64 KiB-aligned via
        // `VirtualAlloc`, `aligned_len <= buf.len()` was verified above, and `written` is writable.
        if unsafe { WriteFile(handle, buf.as_ptr(), aligned_len as u32, &mut written, null_mut()) } == 0 {
            return Err(last_os_error())
                .with_context(|| format!("WriteFile({device_path}, offset={offset}, len={aligned_len})"));
        }
        ensure!(
            written as usize == aligned_len,
            "short volume write on {device_path} at offset {offset}: wrote {written} of {aligned_len} bytes"
        );
        Ok(())
    }

    pub struct VolumeRestoreTarget {
        device_path: String,
        volume_guid: Option<String>,
        handle: OwnedHandle,
        volume_size: u64,
        bytes_per_sector: usize,
        locked: bool,
        suppression: Option<crate::win::cbt::RestoreSuppressionGuard>,
        io_buf: PageAlignedBuf,
        zero_buf: PageAlignedBuf,
        cancel: Option<Arc<AtomicBool>>,
    }

    impl VolumeRestoreTarget {
        pub fn open(volume: &str) -> anyhow::Result<Self> {
            let device_path = volume_device_path(volume)?;
            let volume_guid = crate::win::refusals::resolve_volume_guid(volume)
                .ok()
                .or_else(|| crate::config::normalize_volume(volume).ok().filter(|v| v.starts_with(r"\\?\Volume{")));
            // `FILE_FLAG_NO_BUFFERING` without `FILE_FLAG_WRITE_THROUGH` avoids per-write FUA flushes;
            // `finish_inner` and `Drop` call `FlushFileBuffers` once all extents are written.
            let handle = open_device(
                &device_path,
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_FLAG_NO_BUFFERING,
            )?;
            let volume_size = query_disk_length(&handle, None, &device_path)?;
            let bytes_per_sector = query_sector_size(&handle, None) as usize;

            let io_buf = PageAlignedBuf::new(MAX_EXTENT_BYTES).context("allocating volume restore I/O buffer")?;
            let zero_buf = PageAlignedBuf::new(MAX_EXTENT_BYTES).context("allocating volume restore zero buffer")?;

            Ok(Self {
                device_path,
                volume_guid,
                handle,
                volume_size,
                bytes_per_sector,
                locked: false,
                suppression: None,
                io_buf,
                zero_buf,
                cancel: None,
            })
        }

        pub fn with_cancel(mut self, cancel: Arc<AtomicBool>) -> Self {
            self.cancel = Some(cancel);
            self
        }

        fn check_cancel(&self) -> anyhow::Result<()> {
            if self.cancel.as_deref().is_some_and(|c| c.load(Ordering::Acquire)) {
                bail!("volume restore cancelled");
            }
            Ok(())
        }

        fn read_aligned_into_io_buf(&mut self, offset: u64, aligned_len: usize) -> anyhow::Result<usize> {
            ensure!(
                aligned_len <= self.io_buf.len(),
                "aligned read length {aligned_len} exceeds {}-byte buffer on {}",
                self.io_buf.len(),
                self.device_path
            );
            seek_to(self.handle.as_raw(), offset)?;
            let mut got = 0u32;
            // SAFETY: `self.handle` is open, `offset` and `aligned_len` are sector-aligned,
            // `self.io_buf` is 64 KiB-aligned, and `aligned_len <= self.io_buf.len()` was verified above.
            if unsafe {
                ReadFile(self.handle.as_raw(), self.io_buf.as_mut_ptr(), aligned_len as u32, &mut got, null_mut())
            } == 0
            {
                return Err(last_os_error())
                    .with_context(|| format!("ReadFile({}, offset={offset}, len={aligned_len})", self.device_path));
            }
            Ok(got as usize)
        }

        fn prepare_inner(&mut self, size_bytes: u64) -> anyhow::Result<()> {
            self.check_cancel()?;
            ensure!(
                self.volume_size >= size_bytes,
                "target volume {} ({} bytes) is smaller than snapshot ({size_bytes} bytes)",
                self.device_path,
                self.volume_size
            );
            if self.locked {
                return Ok(());
            }

            match ioctl_no_data(&self.handle, FSCTL_ALLOW_EXTENDED_DASD_IO, None) {
                Ok(()) => {}
                Err(err @ (ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED)) => {
                    log::debug!(
                        "FSCTL_ALLOW_EXTENDED_DASD_IO({}) unsupported on target volume (win32 error {err}); continuing",
                        self.device_path
                    );
                }
                Err(err) => {
                    bail!("FSCTL_ALLOW_EXTENDED_DASD_IO({}) failed (win32 error {err})", self.device_path);
                }
            }

            let mut lock_err = 0u32;
            for attempt in 0..=LOCK_RETRIES {
                self.check_cancel()?;
                match ioctl_no_data(&self.handle, FSCTL_LOCK_VOLUME, None) {
                    Ok(()) => {
                        self.locked = true;
                        break;
                    }
                    Err(e @ (ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION))
                        if attempt < LOCK_RETRIES =>
                    {
                        lock_err = e;
                        sleep_cancellable(LOCK_RETRY_WAIT, self.cancel.as_deref())?;
                    }
                    Err(e) => {
                        bail!("FSCTL_LOCK_VOLUME({}) failed (win32 error {e}): volume may be in use", self.device_path);
                    }
                }
            }
            if !self.locked {
                bail!(
                    "FSCTL_LOCK_VOLUME({}) failed after retries (win32 error {lock_err}): volume is in use",
                    self.device_path
                );
            }

            ioctl_no_data(&self.handle, FSCTL_DISMOUNT_VOLUME, None).map_err(|err| {
                anyhow::anyhow!("FSCTL_DISMOUNT_VOLUME({}) failed (win32 error {err})", self.device_path)
            })?;

            // Acquire CBT suppression only after the volume is locked and dismounted so no
            // concurrent filesystem writes can be missed while tracking is suppressed.
            if self.suppression.is_none()
                && let Some(guid) = &self.volume_guid
            {
                match crate::win::cbt::KernelCbtClient::begin_restore_suppression(guid) {
                    Ok(guard) => {
                        if guard.is_some() {
                            log::info!("suppressed strata-drv CBT tracking during restore to {}", self.device_path);
                        }
                        self.suppression = guard;
                    }
                    Err(e) => {
                        log::warn!(
                            "could not suppress strata-drv CBT tracking for {} ({e:#}); continuing without suppression",
                            self.device_path
                        );
                    }
                }
            }
            Ok(())
        }

        fn read_padded_inner(&mut self, mut offset: u64, mut buf: &mut [u8]) -> anyhow::Result<()> {
            self.check_cancel()?;
            let sector = self.bytes_per_sector;
            ensure!(offset.is_multiple_of(sector as u64), "unaligned volume read offset {offset}");
            let max_chunk = (self.io_buf.len() / sector) * sector;
            while !buf.is_empty() {
                self.check_cancel()?;
                if offset >= self.volume_size {
                    buf.fill(0);
                    return Ok(());
                }
                let want = buf.len().min(max_chunk);
                let avail = usize::try_from(self.volume_size - offset).unwrap_or(want).min(want);
                let aligned_len = avail.next_multiple_of(sector);
                let got = self.read_aligned_into_io_buf(offset, aligned_len)?;
                ensure!(
                    got >= avail,
                    "short volume read on {} at offset {offset}: got {got} of {avail} bytes",
                    self.device_path
                );
                buf[..avail].copy_from_slice(&self.io_buf.as_slice()[..avail]);
                if avail < want {
                    buf[avail..want].fill(0);
                }
                offset += want as u64;
                buf = &mut buf[want..];
            }
            Ok(())
        }

        fn write_at_inner(&mut self, mut offset: u64, mut data: &[u8]) -> anyhow::Result<()> {
            self.check_cancel()?;
            let sector = self.bytes_per_sector;
            ensure!(offset.is_multiple_of(sector as u64), "unaligned volume write offset {offset}");
            let max_chunk = (self.io_buf.len() / sector) * sector;
            while !data.is_empty() {
                self.check_cancel()?;
                let chunk_len = data.len().min(max_chunk);
                let aligned_len = chunk_len.next_multiple_of(sector);
                ensure!(
                    offset.saturating_add(aligned_len as u64) <= self.volume_size,
                    "aligned write {offset}..{} exceeds target volume size {}",
                    offset.saturating_add(aligned_len as u64),
                    self.volume_size
                );
                let io_slice = self.io_buf.as_mut_slice();
                io_slice[..chunk_len].copy_from_slice(&data[..chunk_len]);
                if aligned_len > chunk_len {
                    io_slice[chunk_len..aligned_len].fill(0);
                }
                write_aligned_slice(self.handle.as_raw(), &self.device_path, offset, &self.io_buf, aligned_len)?;
                offset += chunk_len as u64;
                data = &data[chunk_len..];
            }
            Ok(())
        }

        fn zero_range_inner(&mut self, mut offset: u64, mut len: u64) -> anyhow::Result<()> {
            self.check_cancel()?;
            let sector = self.bytes_per_sector;
            ensure!(offset.is_multiple_of(sector as u64), "unaligned volume discard offset {offset}");
            let max_chunk = (self.zero_buf.len() / sector) * sector;
            while len > 0 {
                self.check_cancel()?;
                let chunk_len = usize::try_from(len.min(max_chunk as u64)).unwrap_or(max_chunk);
                let aligned_len = chunk_len.next_multiple_of(sector);
                ensure!(
                    offset.saturating_add(aligned_len as u64) <= self.volume_size,
                    "aligned zero {offset}..{} exceeds target volume size {}",
                    offset.saturating_add(aligned_len as u64),
                    self.volume_size
                );
                write_aligned_slice(self.handle.as_raw(), &self.device_path, offset, &self.zero_buf, aligned_len)?;
                offset += chunk_len as u64;
                len -= chunk_len as u64;
            }
            Ok(())
        }

        fn finish_inner(&mut self) -> anyhow::Result<()> {
            // SAFETY: `self.handle` is a valid writable volume handle.
            if unsafe { FlushFileBuffers(self.handle.as_raw()) } == 0 {
                return Err(last_os_error()).with_context(|| format!("FlushFileBuffers({})", self.device_path));
            }
            // Reset CBT baseline after flushing writes and BEFORE `Drop` unlocks/remounts the volume.
            if let Some(guard) = self.suppression.take()
                && let Err(e) = guard.finish_reset_baseline()
            {
                log::warn!(
                    "strata-drv baseline reset after restore to {} failed ({e:#}); next backup will resync",
                    self.device_path
                );
            }
            Ok(())
        }
    }

    impl RestoreTarget for VolumeRestoreTarget {
        fn prepare(&mut self, size_bytes: u64, _delta: bool) -> strata_blockio::Result<()> {
            self.prepare_inner(size_bytes).map_err(volume_err)
        }

        fn read_padded(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
            self.read_padded_inner(offset, buf).map_err(volume_err)
        }

        fn write_at(&mut self, offset: u64, data: &[u8]) -> strata_blockio::Result<()> {
            self.write_at_inner(offset, data).map_err(volume_err)
        }

        fn zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
            self.zero_range_inner(offset, len).map_err(volume_err)
        }

        fn finish(&mut self, _size_bytes: u64) -> strata_blockio::Result<()> {
            self.finish_inner().map_err(volume_err)
        }
    }

    impl Drop for VolumeRestoreTarget {
        fn drop(&mut self) {
            if self.locked {
                // SAFETY: `self.handle` is a valid open Win32 volume handle.
                unsafe {
                    FlushFileBuffers(self.handle.as_raw());
                }
            }
            // Release any unfinished suppression guard BEFORE `FSCTL_UNLOCK_VOLUME` so `EvtFileCleanup`
            // unsuppresses and marks RESYNC_REQUIRED before Windows remounts and writes to the volume.
            drop(self.suppression.take());
            if self.locked {
                let _ = ioctl_no_data(&self.handle, FSCTL_UNLOCK_VOLUME, None);
                self.locked = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_restore_target_honors_cancellation() {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let path = std::env::temp_dir().join(format!("strata-restore-cancel-{}.img", hex::encode(rnd)));

        let cancel = Arc::new(AtomicBool::new(false));
        let mut target = FileRestoreTarget::new(&path).with_cancel(Arc::clone(&cancel));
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
}
