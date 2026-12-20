//! Windows service block-restore targets (`FileRestoreTarget` and `VolumeRestoreTarget`)
//! and `NetSession` transport adapter over `strata_blockio::restore`.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::bail;
use strata_blockio::pipe::ReadOp;
pub use strata_blockio::restore::{BlockRestoreStats, RestoreTarget};
use strata_blockio::restore::{RestoreEvent, RestoreTransport, restore_delta, restore_full};
use strata_proto::crypto::Role;

use crate::backup::NetSession;
use crate::ipc::BlockRestoreMode;

const FILE_ZERO_BUF_BYTES: usize = 64 * 1024;

pub struct FileRestoreTarget {
    path: PathBuf,
    file: Option<File>,
    zero_buf: Vec<u8>,
}

impl FileRestoreTarget {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into(), file: None, zero_buf: vec![0u8; FILE_ZERO_BUF_BYTES] }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn file_mut(&mut self) -> strata_blockio::Result<&mut File> {
        self.file
            .as_mut()
            .ok_or_else(|| strata_blockio::Error::Io(io::Error::other("FileRestoreTarget::prepare not called")))
    }
}

impl RestoreTarget for FileRestoreTarget {
    fn prepare(&mut self, size_bytes: u64, delta: bool) -> strata_blockio::Result<()> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let f = OpenOptions::new().read(true).write(true).create(true).truncate(!delta).open(&self.path)?;
        if !delta {
            f.set_len(size_bytes)?;
        }
        self.file = Some(f);
        Ok(())
    }

    fn read_padded(&mut self, offset: u64, mut buf: &mut [u8]) -> strata_blockio::Result<()> {
        let f = self.file_mut()?;
        f.seek(SeekFrom::Start(offset))?;
        while !buf.is_empty() {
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
        let f = self.file_mut()?;
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(data)?;
        Ok(())
    }

    fn zero_range(&mut self, offset: u64, mut len: u64) -> strata_blockio::Result<()> {
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| strata_blockio::Error::Io(io::Error::other("FileRestoreTarget::prepare not called")))?;
        f.seek(SeekFrom::Start(offset))?;
        while len > 0 {
            let n = usize::try_from(len.min(self.zero_buf.len() as u64)).unwrap_or(self.zero_buf.len());
            f.write_all(&self.zero_buf[..n])?;
            len -= n as u64;
        }
        Ok(())
    }

    fn finish(&mut self, size_bytes: u64) -> strata_blockio::Result<()> {
        let f = self.file_mut()?;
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
    use std::mem::size_of;
    use std::ptr::{null, null_mut};
    use std::time::Duration;

    use anyhow::{Context, bail, ensure};
    use strata_blockio::hash::MAX_EXTENT_BYTES;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, HANDLE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_BEGIN, FILE_FLAG_NO_BUFFERING, FILE_FLAG_WRITE_THROUGH, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FlushFileBuffers, OPEN_EXISTING, ReadFile, SetFilePointerEx, WriteFile,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        DISK_GEOMETRY, FSCTL_ALLOW_EXTENDED_DASD_IO, FSCTL_DISMOUNT_VOLUME, FSCTL_LOCK_VOLUME, FSCTL_UNLOCK_VOLUME,
        GET_LENGTH_INFORMATION, IOCTL_DISK_GET_DRIVE_GEOMETRY, IOCTL_DISK_GET_LENGTH_INFO,
    };

    use super::RestoreTarget;
    use crate::config::volume_device_path;
    use crate::win::{OwnedHandle, PageAlignedBuf, last_os_error, last_win32_error, to_wide};

    const LOCK_RETRIES: usize = 5;
    const LOCK_RETRY_WAIT: Duration = Duration::from_millis(200);

    fn volume_err(e: anyhow::Error) -> strata_blockio::Error {
        strata_blockio::Error::Io(io::Error::other(format!("{e:#}")))
    }

    fn ioctl_no_data(handle: HANDLE, code: u32) -> Result<(), u32> {
        let mut returned = 0u32;
        // SAFETY: `handle` is a valid volume handle and `code` takes no input/output buffers.
        if unsafe { DeviceIoControl(handle, code, null(), 0, null_mut(), 0, &mut returned, null_mut()) } != 0 {
            Ok(())
        } else {
            Err(last_win32_error())
        }
    }

    fn seek_to(handle: HANDLE, offset: u64) -> anyhow::Result<()> {
        let pos = i64::try_from(offset).context("volume seek offset overflows i64")?;
        let mut new_pos = 0i64;
        // SAFETY: `handle` is valid and `new_pos` is a writable stack local.
        if unsafe { SetFilePointerEx(handle, pos, &mut new_pos, FILE_BEGIN) } == 0 {
            return Err(last_os_error()).with_context(|| format!("SetFilePointerEx({offset})"));
        }
        Ok(())
    }

    /// Raw Windows volume restore target (`\\?\Volume{...}` or `\\.\E:`).
    ///
    /// Checks `IOCTL_DISK_GET_LENGTH_INFO >= size_bytes` before issuing `FSCTL_ALLOW_EXTENDED_DASD_IO`,
    /// `FSCTL_LOCK_VOLUME`, and `FSCTL_DISMOUNT_VOLUME`, writes sector/64K-aligned extents and zeroes
    /// discards via `PageAlignedBuf`, and releases the volume lock cleanly on `Drop`.
    pub struct VolumeRestoreTarget {
        device_path: String,
        handle: OwnedHandle,
        volume_size: u64,
        bytes_per_sector: usize,
        locked: bool,
        io_buf: PageAlignedBuf,
        zero_buf: PageAlignedBuf,
    }

    impl VolumeRestoreTarget {
        pub fn open(volume: &str) -> anyhow::Result<Self> {
            let device_path = volume_device_path(volume)?;
            let wide = to_wide(&device_path);
            // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH`
            // performs unbuffered sector-aligned writes directly to the dismounted volume.
            let raw = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH,
                    null_mut(),
                )
            };
            // SAFETY: `CreateFileW` returns either `INVALID_HANDLE_VALUE` or a newly owned handle.
            let handle = unsafe { OwnedHandle::from_raw(raw) }
                .ok_or_else(|| anyhow::Error::new(last_os_error()).context(format!("CreateFileW({device_path})")))?;

            let mut len_info = GET_LENGTH_INFORMATION::default();
            let mut returned = 0u32;
            // SAFETY: `handle` is valid and `len_info` is writable.
            if unsafe {
                DeviceIoControl(
                    handle.as_raw(),
                    IOCTL_DISK_GET_LENGTH_INFO,
                    null(),
                    0,
                    (&raw mut len_info).cast(),
                    size_of::<GET_LENGTH_INFORMATION>() as u32,
                    &mut returned,
                    null_mut(),
                )
            } == 0
            {
                return Err(last_os_error()).with_context(|| format!("IOCTL_DISK_GET_LENGTH_INFO({device_path})"));
            }
            ensure!(len_info.Length >= 0, "negative volume length {}", len_info.Length);
            let volume_size = len_info.Length as u64;

            let mut geom = DISK_GEOMETRY::default();
            // SAFETY: `handle` is valid and `geom` is writable.
            let bytes_per_sector = if unsafe {
                DeviceIoControl(
                    handle.as_raw(),
                    IOCTL_DISK_GET_DRIVE_GEOMETRY,
                    null(),
                    0,
                    (&raw mut geom).cast(),
                    size_of::<DISK_GEOMETRY>() as u32,
                    &mut returned,
                    null_mut(),
                )
            } != 0
                && geom.BytesPerSector >= 512
                && geom.BytesPerSector.is_power_of_two()
            {
                geom.BytesPerSector as usize
            } else {
                4096
            };

            let io_buf = PageAlignedBuf::new(MAX_EXTENT_BYTES).context("allocating volume restore I/O buffer")?;
            let zero_buf = PageAlignedBuf::new(MAX_EXTENT_BYTES).context("allocating volume restore zero buffer")?;

            Ok(Self { device_path, handle, volume_size, bytes_per_sector, locked: false, io_buf, zero_buf })
        }

        pub fn volume_size(&self) -> u64 {
            self.volume_size
        }

        fn read_aligned_into_io_buf(&mut self, offset: u64, aligned_len: usize) -> anyhow::Result<usize> {
            seek_to(self.handle.as_raw(), offset)?;
            let mut got = 0u32;
            // SAFETY: `offset` and `aligned_len` are sector-aligned, and `self.io_buf` is 64 KiB-aligned.
            if unsafe {
                ReadFile(self.handle.as_raw(), self.io_buf.as_mut_ptr(), aligned_len as u32, &mut got, null_mut())
            } == 0
            {
                return Err(last_os_error())
                    .with_context(|| format!("ReadFile({}, offset={offset}, len={aligned_len})", self.device_path));
            }
            Ok(got as usize)
        }

        fn write_aligned_slice(&mut self, offset: u64, ptr: *const u8, aligned_len: usize) -> anyhow::Result<()> {
            seek_to(self.handle.as_raw(), offset)?;
            let mut written = 0u32;
            // SAFETY: Caller supplies a 64 KiB-aligned buffer readable for sector-aligned `aligned_len` bytes.
            if unsafe { WriteFile(self.handle.as_raw(), ptr, aligned_len as u32, &mut written, null_mut()) } == 0 {
                return Err(last_os_error())
                    .with_context(|| format!("WriteFile({}, offset={offset}, len={aligned_len})", self.device_path));
            }
            ensure!(
                written as usize == aligned_len,
                "short volume write on {} at offset {offset}: wrote {written} of {aligned_len} bytes",
                self.device_path
            );
            Ok(())
        }

        fn prepare_inner(&mut self, size_bytes: u64) -> anyhow::Result<()> {
            ensure!(
                self.volume_size >= size_bytes,
                "target volume {} ({} bytes) is smaller than snapshot ({size_bytes} bytes)",
                self.device_path,
                self.volume_size
            );
            if self.locked {
                return Ok(());
            }

            ioctl_no_data(self.handle.as_raw(), FSCTL_ALLOW_EXTENDED_DASD_IO).map_err(|err| {
                anyhow::anyhow!("FSCTL_ALLOW_EXTENDED_DASD_IO({}) failed (win32 error {err})", self.device_path)
            })?;

            let mut lock_err = 0u32;
            for attempt in 0..=LOCK_RETRIES {
                match ioctl_no_data(self.handle.as_raw(), FSCTL_LOCK_VOLUME) {
                    Ok(()) => {
                        self.locked = true;
                        break;
                    }
                    Err(e @ (ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION))
                        if attempt < LOCK_RETRIES =>
                    {
                        lock_err = e;
                        std::thread::sleep(LOCK_RETRY_WAIT);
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

            ioctl_no_data(self.handle.as_raw(), FSCTL_DISMOUNT_VOLUME).map_err(|err| {
                anyhow::anyhow!("FSCTL_DISMOUNT_VOLUME({}) failed (win32 error {err})", self.device_path)
            })?;
            Ok(())
        }

        fn read_padded_inner(&mut self, mut offset: u64, mut buf: &mut [u8]) -> anyhow::Result<()> {
            let sector = self.bytes_per_sector;
            ensure!(offset.is_multiple_of(sector as u64), "unaligned volume read offset {offset}");
            let max_chunk = (self.io_buf.len() / sector) * sector;
            while !buf.is_empty() {
                if offset >= self.volume_size {
                    buf.fill(0);
                    return Ok(());
                }
                let want = buf.len().min(max_chunk);
                let avail = usize::try_from(self.volume_size - offset).unwrap_or(want).min(want);
                let aligned_len = avail.next_multiple_of(sector);
                let got = self.read_aligned_into_io_buf(offset, aligned_len)?;
                let copy_n = got.min(avail);
                buf[..copy_n].copy_from_slice(&self.io_buf.as_slice()[..copy_n]);
                if copy_n < want {
                    buf[copy_n..want].fill(0);
                }
                offset += want as u64;
                buf = &mut buf[want..];
            }
            Ok(())
        }

        fn write_at_inner(&mut self, mut offset: u64, mut data: &[u8]) -> anyhow::Result<()> {
            let sector = self.bytes_per_sector;
            ensure!(offset.is_multiple_of(sector as u64), "unaligned volume write offset {offset}");
            let max_chunk = (self.io_buf.len() / sector) * sector;
            while !data.is_empty() {
                let chunk_len = data.len().min(max_chunk);
                let aligned_len = chunk_len.next_multiple_of(sector);
                ensure!(
                    offset.saturating_add(aligned_len as u64) <= self.volume_size,
                    "aligned write {offset}..{} exceeds target volume size {}",
                    offset.saturating_add(aligned_len as u64),
                    self.volume_size
                );
                if aligned_len > chunk_len {
                    self.io_buf.as_mut_slice()[..aligned_len].fill(0);
                }
                self.io_buf.as_mut_slice()[..chunk_len].copy_from_slice(&data[..chunk_len]);
                let ptr = self.io_buf.as_ptr();
                self.write_aligned_slice(offset, ptr, aligned_len)?;
                offset += chunk_len as u64;
                data = &data[chunk_len..];
            }
            Ok(())
        }

        fn zero_range_inner(&mut self, mut offset: u64, mut len: u64) -> anyhow::Result<()> {
            let sector = self.bytes_per_sector;
            ensure!(offset.is_multiple_of(sector as u64), "unaligned volume discard offset {offset}");
            let max_chunk = (self.zero_buf.len() / sector) * sector;
            while len > 0 {
                let chunk_len = usize::try_from(len.min(max_chunk as u64)).unwrap_or(max_chunk);
                let aligned_len = chunk_len.next_multiple_of(sector);
                ensure!(
                    offset.saturating_add(aligned_len as u64) <= self.volume_size,
                    "aligned zero {offset}..{} exceeds target volume size {}",
                    offset.saturating_add(aligned_len as u64),
                    self.volume_size
                );
                let ptr = self.zero_buf.as_ptr();
                self.write_aligned_slice(offset, ptr, aligned_len)?;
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
                // SAFETY: Best-effort flush and unlock before closing the volume handle.
                unsafe {
                    FlushFileBuffers(self.handle.as_raw());
                }
                let _ = ioctl_no_data(self.handle.as_raw(), FSCTL_UNLOCK_VOLUME);
                self.locked = false;
            }
        }
    }
}
