//! Aligned block storage backed by three files in one dataset directory: `data` (raw sparse
//! image), `hashes` (L0 per-block XXH3-128 manifest), and `hashes.l1` (L1 per-group manifest).
//!
//! On Unix, all three files are opened strictly via `openat(dir_fd, ..., O_NOFOLLOW | O_CLOEXEC)`
//! with `O_DIRECT` on `data` (paired with ZFS `direct=disabled` for `DMU_UNCACHEDIO`) and
//! buffered I/O on `hashes` and `hashes.l1`. On filesystems that reject `O_DIRECT` (`tmpfs`),
//! `open_at` retries buffered; on non-ZFS filesystems that reject unaligned `O_DIRECT` tail-block
//! I/O with `EINVAL`, the single unaligned op falls back to buffered `pread`/`pwrite`.
//!
//! Durability ordering in `checkpoint()` is strictly:
//! `fdatasync(data)` -> write staged L0 entries + L0 header -> `fdatasync(hashes)`
//! -> recompute affected L1 groups + L1 header -> `fdatasync(hashes.l1)`.

use std::alloc::{Layout, alloc_zeroed, dealloc, handle_alloc_error};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, ErrorKind};
use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use crate::hash::{
    GROUP_BLOCKS, HASH_LEN, HASH_ZERO, HEADER_LEN, MAGIC_L0, MAGIC_L1, MAX_BLOCK_SIZE_BYTES, MAX_DISCARD_BYTES,
    MAX_EXTENT_BYTES, ManifestHeader, block_count, block_len, canonical_hash, group_count, group_hash,
    validate_block_geometry, validate_block_range,
};
use crate::{Error, Result};

// 4 KiB matches Linux O_DIRECT buffer/sector alignment and ZFS ashift=12.
pub const DIRECT_ALIGN: usize = 4096;
const REBUILD_CHUNK_GROUPS: u64 = 4096;
// Bounds dirty_l0 RAM at ~3 MiB by auto-checkpointing live writes and flushing nosync during copy_to.
const MAX_DIRTY_L0: usize = 65_536;
// Caps retained mismatch indices per report so massively corrupt images stay bounded in RAM.
pub const MAX_VERIFY_MISMATCHES: usize = 64;
const VERIFY_L1_CHUNK_GROUPS: u64 = 256;
// Bounds pre-copy L1 non-hole extent cache at 128 KiB before falling back to sequential scan.
const MAX_DST_L1_RANGES: usize = 8192;
#[cfg(target_os = "linux")]
const VERIFY_HOLE_L0_CHUNK: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyMode {
    Metadata,
    FullData,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockVerifyReport {
    pub blocks_checked: u64,
    pub groups_checked: u64,
    pub allocated_blocks: u64,
    pub zero_blocks: u64,
    pub l1_mismatch_count: u64,
    pub data_mismatch_count: u64,
    pub l1_mismatches: Vec<u64>,
    pub data_mismatches: Vec<u64>,
}

impl BlockVerifyReport {
    pub fn is_ok(&self) -> bool {
        self.l1_mismatch_count == 0 && self.data_mismatch_count == 0
    }
}

pub struct AlignedBuf {
    ptr: NonNull<u8>,
    layout: Layout,
    len: usize,
}

// SAFETY: `AlignedBuf` uniquely owns its heap allocation with no interior mutability or
// thread-local state, identical to `Box<[u8]>`.
unsafe impl Send for AlignedBuf {}
// SAFETY: Shared references only allow immutable reads of the owned byte slice.
unsafe impl Sync for AlignedBuf {}

impl AlignedBuf {
    pub fn new_zeroed(len: usize) -> Self {
        let cap = len.next_multiple_of(DIRECT_ALIGN);
        if cap == 0 {
            let layout = Layout::from_size_align(0, DIRECT_ALIGN).unwrap();
            return Self { ptr: NonNull::dangling(), layout, len: 0 };
        }
        let layout = Layout::from_size_align(cap, DIRECT_ALIGN).expect("aligned layout");
        // SAFETY: `layout.size() == cap > 0` and alignment is a power of two (`DIRECT_ALIGN`).
        let raw = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(raw).unwrap_or_else(|| handle_alloc_error(layout));
        Self { ptr, layout, len }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn capacity(&self) -> usize {
        self.layout.size()
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` is valid for `self.len <= self.layout.size()` initialized bytes (or
        // dangling when `self.len == 0`, which `from_raw_parts` allows).
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `ptr` is uniquely owned and valid for `self.len <= self.layout.size()` bytes.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    pub fn ensure_len(&mut self, len: usize) {
        if len > self.layout.size() {
            *self = Self::new_zeroed(len);
        } else {
            self.len = len;
        }
    }
}

impl Deref for AlignedBuf {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl DerefMut for AlignedBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        if self.layout.size() > 0 {
            // SAFETY: `ptr` was allocated by `alloc_zeroed` with `self.layout` and is freed once.
            unsafe { dealloc(self.ptr.as_ptr(), self.layout) };
        }
    }
}

pub struct BlockStore {
    data: File,
    hashes: File,
    hashes_l1: File,
    readonly: bool,
    direct_io: bool,
    // True only for a freshly initialized store with no non-zero blocks written yet.
    all_zero: bool,
    logical_size: u64,
    block_size: u32,
    group_blocks: u32,
    dirty_l0: BTreeMap<u64, [u8; 16]>,
    dirty_l1_groups: BTreeSet<u64>,
    header_dirty: bool,
    io_buf: AlignedBuf,
}

impl BlockStore {
    #[cfg(unix)]
    pub fn open_at(dir_fd: BorrowedFd<'_>, readonly: bool, create_if_missing: Option<(u64, u32)>) -> Result<Self> {
        use rustix::io::Errno;

        if readonly && create_if_missing.is_some() {
            return Err(Error::InvalidGeometry("cannot create a readonly BlockStore".into()));
        }
        match open_file_at(dir_fd, "hashes", readonly, false, false) {
            Ok((hashes, _)) => {
                let (data, direct_io) = match open_file_at(dir_fd, "data", readonly, false, true) {
                    Ok(v) => v,
                    Err(e) if e.raw_os_error() == Some(Errno::NOENT.raw_os_error()) => {
                        return Err(Error::Corrupt("missing data file alongside hashes".into()));
                    }
                    Err(e) => return Err(Error::Io(e)),
                };
                let (hashes_l1, _) = match open_file_at(dir_fd, "hashes.l1", readonly, !readonly, false) {
                    Ok(v) => v,
                    Err(e) if e.raw_os_error() == Some(Errno::NOENT.raw_os_error()) => {
                        return Err(Error::Corrupt("missing hashes.l1 alongside hashes".into()));
                    }
                    Err(e) => return Err(Error::Io(e)),
                };
                Self::open_existing(data, hashes, hashes_l1, readonly, direct_io)
            }
            Err(e) if e.raw_os_error() == Some(Errno::NOENT.raw_os_error()) => {
                let Some((logical_size, block_size)) = create_if_missing else {
                    return Err(Error::Io(e));
                };
                validate_block_geometry(logical_size, block_size)?;
                let (data, direct_io) = open_file_at(dir_fd, "data", false, true, true)?;
                let (hashes, _) = open_file_at(dir_fd, "hashes", false, true, false)?;
                let (hashes_l1, _) = open_file_at(dir_fd, "hashes.l1", false, true, false)?;
                Self::init_new(data, hashes, hashes_l1, direct_io, logical_size, block_size)
            }
            Err(e) => Err(Error::Io(e)),
        }
    }

    pub fn open_path(dir: &Path, readonly: bool, create_if_missing: Option<(u64, u32)>) -> Result<Self> {
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, OFlags};
            let dir_fd = rustix::fs::open(
                dir,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .map_err(io::Error::from)?;
            Self::open_at(dir_fd.as_fd(), readonly, create_if_missing)
        }
        #[cfg(not(unix))]
        {
            if readonly && create_if_missing.is_some() {
                return Err(Error::InvalidGeometry("cannot create a readonly BlockStore".into()));
            }
            let hashes_path = dir.join("hashes");
            let data_path = dir.join("data");
            let l1_path = dir.join("hashes.l1");
            if hashes_path.exists() {
                let data = match std::fs::OpenOptions::new().read(true).write(!readonly).open(&data_path) {
                    Ok(f) => f,
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        return Err(Error::Corrupt("missing data file alongside hashes".into()));
                    }
                    Err(e) => return Err(Error::Io(e)),
                };
                let hashes = std::fs::OpenOptions::new().read(true).write(!readonly).open(&hashes_path)?;
                let hashes_l1 =
                    match std::fs::OpenOptions::new().read(true).write(!readonly).create(!readonly).open(&l1_path) {
                        Ok(f) => f,
                        Err(e) if e.kind() == ErrorKind::NotFound => {
                            return Err(Error::Corrupt("missing hashes.l1 alongside hashes".into()));
                        }
                        Err(e) => return Err(Error::Io(e)),
                    };
                Self::open_existing(data, hashes, hashes_l1, readonly, false)
            } else {
                let Some((logical_size, block_size)) = create_if_missing else {
                    return Err(Error::Io(io::Error::new(ErrorKind::NotFound, "hashes manifest not found")));
                };
                validate_block_geometry(logical_size, block_size)?;
                let data =
                    std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&data_path)?;
                let hashes = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(&hashes_path)?;
                let hashes_l1 =
                    std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&l1_path)?;
                Self::init_new(data, hashes, hashes_l1, false, logical_size, block_size)
            }
        }
    }

    fn init_new(
        data: File,
        hashes: File,
        hashes_l1: File,
        direct_io: bool,
        logical_size: u64,
        block_size: u32,
    ) -> Result<Self> {
        if logical_size > MAX_BLOCK_SIZE_BYTES {
            return Err(Error::InvalidGeometry(format!(
                "logical_size {logical_size} exceeds maximum {MAX_BLOCK_SIZE_BYTES}"
            )));
        }
        let l0_hdr = ManifestHeader::new_l0(block_size, GROUP_BLOCKS, logical_size);
        let l1_hdr = ManifestHeader::new_l1(block_size, GROUP_BLOCKS, logical_size);
        let l0_len = l0_hdr.expected_file_len()?;
        let l1_len = l1_hdr.expected_file_len()?;

        file_truncate(&data, logical_size)?;
        file_datasync(&data)?;
        file_truncate(&hashes, l0_len)?;
        pwrite_all(&hashes, 0, &l0_hdr.encode())?;
        file_datasync(&hashes)?;
        file_truncate(&hashes_l1, l1_len)?;
        pwrite_all(&hashes_l1, 0, &l1_hdr.encode())?;
        file_datasync(&hashes_l1)?;

        Ok(Self {
            data,
            hashes,
            hashes_l1,
            readonly: false,
            direct_io,
            all_zero: true,
            logical_size,
            block_size,
            group_blocks: GROUP_BLOCKS,
            dirty_l0: BTreeMap::new(),
            dirty_l1_groups: BTreeSet::new(),
            header_dirty: false,
            io_buf: AlignedBuf::new_zeroed(0),
        })
    }

    fn open_existing(data: File, hashes: File, hashes_l1: File, readonly: bool, direct_io: bool) -> Result<Self> {
        let l0_hdr = validate_manifest_files(&data, &hashes, &hashes_l1, readonly)?;
        Ok(Self {
            data,
            hashes,
            hashes_l1,
            readonly,
            direct_io,
            all_zero: false,
            logical_size: l0_hdr.logical_size,
            block_size: l0_hdr.block_size,
            group_blocks: l0_hdr.group_blocks,
            dirty_l0: BTreeMap::new(),
            dirty_l1_groups: BTreeSet::new(),
            header_dirty: false,
            io_buf: AlignedBuf::new_zeroed(0),
        })
    }

    pub fn logical_size(&self) -> u64 {
        self.logical_size
    }

    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    pub fn group_blocks(&self) -> u32 {
        self.group_blocks
    }

    pub fn block_count(&self) -> u64 {
        block_count(self.logical_size, self.block_size)
    }

    pub fn group_count(&self) -> u64 {
        group_count(self.block_count(), self.group_blocks)
    }

    pub fn direct_io(&self) -> bool {
        self.direct_io
    }

    pub fn set_writable(&self, writable: bool) -> Result<()> {
        #[cfg(unix)]
        {
            let mode = rustix::fs::Mode::from_raw_mode(if writable { 0o600 } else { 0o400 });
            rustix::fs::fchmod(&self.data, mode).map_err(io::Error::from)?;
            rustix::fs::fchmod(&self.hashes, mode).map_err(io::Error::from)?;
            rustix::fs::fchmod(&self.hashes_l1, mode).map_err(io::Error::from)?;
        }
        #[cfg(not(unix))]
        let _ = writable;
        Ok(())
    }

    pub fn resize(&mut self, new_logical_size: u64) -> Result<()> {
        self.require_writable()?;
        if new_logical_size > MAX_BLOCK_SIZE_BYTES {
            return Err(Error::InvalidGeometry(format!(
                "logical_size {new_logical_size} exceeds maximum {MAX_BLOCK_SIZE_BYTES}"
            )));
        }
        let old_size = self.logical_size;
        if new_logical_size == old_size {
            return Ok(());
        }
        // Flush any staged writes before resizing so boundary rehashing reads durable `data`.
        self.checkpoint()?;

        let bs = self.block_size as u64;
        let gb = self.group_blocks as u64;
        let old_blocks = block_count(old_size, self.block_size);
        let new_blocks = block_count(new_logical_size, self.block_size);
        let new_groups = group_count(new_blocks, self.group_blocks);

        let l0_hdr = ManifestHeader::new_l0(self.block_size, self.group_blocks, new_logical_size);
        let l1_hdr = ManifestHeader::new_l1(self.block_size, self.group_blocks, new_logical_size);
        let l0_len = l0_hdr.expected_file_len()?;
        let l1_len = l1_hdr.expected_file_len()?;

        if new_logical_size > old_size {
            // Grow: make data + extended L0 entries + rehashed old partial tail durable before
            // committing l0_hdr(new). A crash before the header write leaves actual_l0 >= expected_l0,
            // which rebuild_l1_from_l0 truncates and rehashes back to old_size.
            file_truncate(&self.data, new_logical_size)?;
            file_datasync(&self.data)?;

            file_truncate(&self.hashes, l0_len)?;
            if !old_size.is_multiple_of(bs) {
                let tail_idx = old_blocks - 1;
                let len = block_len(new_logical_size, self.block_size, tail_idx);
                self.pread_data(tail_idx * bs, len)?;
                let h = canonical_hash(&self.io_buf[..len]);
                pwrite_all(&self.hashes, HEADER_LEN as u64 + tail_idx * HASH_LEN as u64, &h)?;
            }
            file_datasync(&self.hashes)?;
            pwrite_all(&self.hashes, 0, &l0_hdr.encode())?;
            file_datasync(&self.hashes)?;

            self.logical_size = new_logical_size;
            file_truncate(&self.hashes_l1, l1_len)?;
            if old_blocks > 0 {
                self.dirty_l1_groups.insert((old_blocks - 1) / gb);
            }
            self.header_dirty = true;
            self.checkpoint()?;
        } else {
            // Shrink: commit l0_hdr(new) + fdatasync(hashes) BEFORE truncating hashes or data so
            // a crash at any step leaves actual_l0 >= expected_l0 and data >= new_size for
            // rebuild_l1_from_l0 to finish truncating and rehashing the new partial tail.
            pwrite_all(&self.hashes, 0, &l0_hdr.encode())?;
            file_datasync(&self.hashes)?;

            file_truncate(&self.hashes, l0_len)?;
            if !new_logical_size.is_multiple_of(bs) {
                let last_idx = new_blocks - 1;
                let len = block_len(new_logical_size, self.block_size, last_idx);
                self.pread_data(last_idx * bs, len)?;
                let h = canonical_hash(&self.io_buf[..len]);
                pwrite_all(&self.hashes, HEADER_LEN as u64 + last_idx * HASH_LEN as u64, &h)?;
            }
            file_datasync(&self.hashes)?;

            self.logical_size = new_logical_size;
            self.dirty_l0.retain(|&idx, _| idx < new_blocks);
            self.dirty_l1_groups.retain(|&g| g < new_groups);
            file_truncate(&self.hashes_l1, l1_len)?;
            if new_blocks > 0 {
                self.dirty_l1_groups.insert((new_blocks - 1) / gb);
            }
            self.header_dirty = true;
            self.checkpoint()?;

            file_truncate(&self.data, new_logical_size)?;
            file_datasync(&self.data)?;
        }
        Ok(())
    }

    pub fn write_extent(&mut self, offset: u64, data: &[u8], expected_hashes: &[[u8; 16]]) -> Result<()> {
        self.write_extent_inner(offset, data, expected_hashes, true, true)
    }

    fn write_extent_inner(
        &mut self,
        offset: u64,
        data: &[u8],
        expected_hashes: &[[u8; 16]],
        verify_hashes: bool,
        sync_flush: bool,
    ) -> Result<()> {
        self.require_writable()?;
        if data.len() > MAX_EXTENT_BYTES {
            return Err(Error::InvalidGeometry(format!("extent length {} exceeds {MAX_EXTENT_BYTES}", data.len())));
        }
        let (first_block, n_blocks) =
            validate_block_range(offset, data.len() as u64, self.logical_size, self.block_size, "extent")?;
        let n_blocks = n_blocks as usize;
        if expected_hashes.len() != n_blocks {
            return Err(Error::InvalidGeometry(format!(
                "expected {n_blocks} hashes for {} bytes, got {}",
                data.len(),
                expected_hashes.len()
            )));
        }
        let bs_usize = self.block_size as usize;

        if verify_hashes {
            // Verify all block hashes before modifying `data` so a mismatch leaves no partial write.
            for (i, &expected) in expected_hashes.iter().enumerate() {
                let start = i * bs_usize;
                let end_slice = (start + bs_usize).min(data.len());
                let actual = canonical_hash(&data[start..end_slice]);
                if actual != expected {
                    return Err(Error::HashMismatch { block: first_block + i as u64 });
                }
            }
        }

        let mut i = 0usize;
        while i < n_blocks {
            if expected_hashes[i] == HASH_ZERO {
                let run_start = i;
                while i < n_blocks && expected_hashes[i] == HASH_ZERO {
                    i += 1;
                }
                let byte_start = run_start * bs_usize;
                let byte_end = (i * bs_usize).min(data.len());
                self.punch_or_zero(offset + byte_start as u64, (byte_end - byte_start) as u64)?;
            } else {
                let run_start = i;
                while i < n_blocks && expected_hashes[i] != HASH_ZERO {
                    i += 1;
                }
                let byte_start = run_start * bs_usize;
                let byte_end = (i * bs_usize).min(data.len());
                let slice = &data[byte_start..byte_end];
                self.all_zero = false;
                self.pwrite_data(offset + byte_start as u64, slice)?;
            }
        }

        for (i, &h) in expected_hashes.iter().enumerate() {
            self.dirty_l0.insert(first_block + i as u64, h);
        }
        if self.dirty_l0.len() >= MAX_DIRTY_L0 {
            if sync_flush {
                self.checkpoint()?;
            } else {
                self.flush_dirty_nosync()?;
            }
        }
        Ok(())
    }

    pub fn discard(&mut self, offset: u64, len: u64) -> Result<()> {
        self.discard_inner(offset, len, true)
    }

    fn discard_inner(&mut self, offset: u64, len: u64, sync_flush: bool) -> Result<()> {
        self.require_writable()?;
        if len > MAX_DISCARD_BYTES {
            return Err(Error::InvalidGeometry(format!("discard length {len} exceeds {MAX_DISCARD_BYTES}")));
        }
        let (first_block, n_blocks) = validate_block_range(offset, len, self.logical_size, self.block_size, "discard")?;
        self.punch_or_zero(offset, len)?;
        for i in 0..n_blocks {
            self.dirty_l0.insert(first_block + i, HASH_ZERO);
        }
        if self.dirty_l0.len() >= MAX_DIRTY_L0 {
            if sync_flush {
                self.checkpoint()?;
            } else {
                self.flush_dirty_nosync()?;
            }
        }
        Ok(())
    }

    pub fn checkpoint(&mut self) -> Result<()> {
        self.flush_dirty(true)
    }

    fn flush_dirty_nosync(&mut self) -> Result<()> {
        self.flush_dirty(false)
    }

    fn flush_dirty(&mut self, sync: bool) -> Result<()> {
        self.require_writable()?;
        if self.dirty_l0.is_empty() && self.dirty_l1_groups.is_empty() && !(sync && self.header_dirty) {
            return Ok(());
        }

        if sync {
            // Strict crash-safety order: data -> L0 hashes -> L1 group hashes.
            file_datasync(&self.data)?;
        }

        let gb = self.group_blocks as u64;
        let mut affected_groups = self.dirty_l1_groups.clone();
        for &idx in self.dirty_l0.keys() {
            affected_groups.insert(idx / gb);
        }

        let mut run_start: Option<u64> = None;
        let mut run_bytes: Vec<u8> = Vec::new();
        for (&idx, &h) in &self.dirty_l0 {
            match run_start {
                Some(s) if s + (run_bytes.len() / HASH_LEN) as u64 == idx => {
                    run_bytes.extend_from_slice(&h);
                }
                Some(s) => {
                    pwrite_all(&self.hashes, HEADER_LEN as u64 + s * HASH_LEN as u64, &run_bytes)?;
                    run_bytes.clear();
                    run_start = Some(idx);
                    run_bytes.extend_from_slice(&h);
                }
                None => {
                    run_start = Some(idx);
                    run_bytes.extend_from_slice(&h);
                }
            }
        }
        if let Some(s) = run_start {
            pwrite_all(&self.hashes, HEADER_LEN as u64 + s * HASH_LEN as u64, &run_bytes)?;
        }
        if sync {
            let l0_hdr = ManifestHeader::new_l0(self.block_size, self.group_blocks, self.logical_size);
            pwrite_all(&self.hashes, 0, &l0_hdr.encode())?;
            file_datasync(&self.hashes)?;
        }

        let n_blocks = self.block_count();
        let n_groups = group_count(n_blocks, self.group_blocks);
        let mut l0_buf: Vec<u8> = Vec::new();
        let mut l1_buf: Vec<u8> = Vec::new();

        let mut l1_run: Option<(u64, u64)> = None;
        for g in affected_groups.into_iter().take_while(|&g| g < n_groups) {
            match l1_run {
                Some((s, len)) if s + len == g && len < VERIFY_L1_CHUNK_GROUPS => {
                    l1_run = Some((s, len + 1));
                }
                Some((s, len)) => {
                    self.recompute_l1_range(s, len, n_blocks, &mut l0_buf, &mut l1_buf)?;
                    l1_run = Some((g, 1));
                }
                None => l1_run = Some((g, 1)),
            }
        }
        if let Some((s, len)) = l1_run {
            self.recompute_l1_range(s, len, n_blocks, &mut l0_buf, &mut l1_buf)?;
        }
        if sync {
            let l1_hdr = ManifestHeader::new_l1(self.block_size, self.group_blocks, self.logical_size);
            pwrite_all(&self.hashes_l1, 0, &l1_hdr.encode())?;
            file_datasync(&self.hashes_l1)?;
        }

        self.dirty_l0.clear();
        self.dirty_l1_groups.clear();
        // Keep `header_dirty` set after a nosync flush so the final `checkpoint()` still
        // fdatasyncs `data`, `hashes`, and `hashes.l1` even if no further blocks are dirtied.
        self.header_dirty = !sync;
        Ok(())
    }

    fn recompute_l1_range(
        &self,
        start_g: u64,
        count_g: u64,
        n_blocks: u64,
        l0_buf: &mut Vec<u8>,
        l1_buf: &mut Vec<u8>,
    ) -> Result<()> {
        let gb = self.group_blocks as u64;
        let start_b = start_g * gb;
        let end_b = ((start_g + count_g) * gb).min(n_blocks);
        l0_buf.resize((end_b - start_b) as usize * HASH_LEN, 0);
        pread_exact(&self.hashes, HEADER_LEN as u64 + start_b * HASH_LEN as u64, l0_buf)?;
        let l0_hashes = l0_buf.as_chunks::<HASH_LEN>().0;
        l1_buf.clear();
        l1_buf.reserve(count_g as usize * HASH_LEN);
        for gi in 0..count_g {
            let rel_start = (gi * gb) as usize;
            let rel_end = ((gi + 1) * gb).min(end_b - start_b) as usize;
            l1_buf.extend_from_slice(&group_hash(&l0_hashes[rel_start..rel_end]));
        }
        pwrite_all(&self.hashes_l1, HEADER_LEN as u64 + start_g * HASH_LEN as u64, l1_buf)?;
        Ok(())
    }

    fn recompute_l1_range_sparse(
        &self,
        start_g: u64,
        count_g: u64,
        n_blocks: u64,
        l0_buf: &mut Vec<u8>,
        l1_buf: &mut Vec<u8>,
    ) -> Result<()> {
        let gb = u64::from(self.group_blocks);
        let start_b = start_g * gb;
        let end_b = ((start_g + count_g) * gb).min(n_blocks);
        l0_buf.resize((end_b - start_b) as usize * HASH_LEN, 0);
        pread_exact(&self.hashes, HEADER_LEN as u64 + start_b * HASH_LEN as u64, l0_buf)?;
        let l0_hashes = l0_buf.as_chunks::<HASH_LEN>().0;
        l1_buf.clear();
        let mut run_start: Option<u64> = None;
        for gi in 0..count_g {
            let rel_start = (gi * gb) as usize;
            let rel_end = ((gi + 1) * gb).min(end_b - start_b) as usize;
            let h = group_hash(&l0_hashes[rel_start..rel_end]);
            if h != HASH_ZERO {
                if run_start.is_none() {
                    run_start = Some(start_g + gi);
                }
                l1_buf.extend_from_slice(&h);
            } else if let Some(rs) = run_start.take() {
                pwrite_all(&self.hashes_l1, HEADER_LEN as u64 + rs * HASH_LEN as u64, l1_buf)?;
                l1_buf.clear();
            }
        }
        if let Some(rs) = run_start {
            pwrite_all(&self.hashes_l1, HEADER_LEN as u64 + rs * HASH_LEN as u64, l1_buf)?;
        }
        Ok(())
    }

    pub fn next_l1_data_group(&self, from_group: u64) -> Result<Option<u64>> {
        let n_blocks = self.block_count();
        let n_groups = group_count(n_blocks, self.group_blocks);
        if from_group >= n_groups {
            return Ok(None);
        }
        let l1_file_len = HEADER_LEN as u64 + n_groups * HASH_LEN as u64;
        let l1_off = HEADER_LEN as u64 + from_group * HASH_LEN as u64;
        // Align DOWN to the enclosing L1 group boundary so a data extent starting mid-entry
        // can never be skipped.
        let disk_g = seek_data_offset(&self.hashes_l1, l1_off, l1_file_len)?
            .map(|pos| (pos - HEADER_LEN as u64) / HASH_LEN as u64);
        let dirty_l1_g = self.dirty_l1_groups.range(from_group..n_groups).next().copied();
        let dirty_l0_g = if self.dirty_l0.is_empty() {
            None
        } else {
            let gb = u64::from(self.group_blocks);
            let from_block = from_group.saturating_mul(gb);
            self.dirty_l0.range(from_block..n_blocks).next().map(|(&b, _)| b / gb)
        };
        Ok(min_opt(disk_g, min_opt(dirty_l1_g, dirty_l0_g)))
    }

    pub fn rebuild_l1_from_l0(&mut self, cancel: Option<&AtomicBool>) -> Result<()> {
        self.rebuild_l1_from_l0_impl(cancel, || {})
    }

    fn rebuild_l1_from_l0_impl(&mut self, cancel: Option<&AtomicBool>, mut on_zero_chunk: impl FnMut()) -> Result<()> {
        self.require_writable()?;
        check_cancel(cancel)?;
        let mut raw = [0u8; HEADER_LEN];
        pread_exact(&self.hashes, 0, &mut raw)
            .map_err(|e| Error::Corrupt(format!("reading hashes header during L1 rebuild: {e}")))?;
        let l0_hdr = ManifestHeader::decode(&raw)?;
        l0_hdr.validate(MAGIC_L0)?;
        let expected_l0 = l0_hdr.expected_file_len()?;
        let actual_l0 = file_len(&self.hashes)?;
        if actual_l0 < expected_l0 {
            return Err(Error::Corrupt(format!("hashes length {actual_l0} < expected {expected_l0}")));
        }

        self.logical_size = l0_hdr.logical_size;
        self.block_size = l0_hdr.block_size;
        self.group_blocks = l0_hdr.group_blocks;
        self.dirty_l0.clear();
        self.dirty_l1_groups.clear();
        self.header_dirty = false;
        self.all_zero = false;

        // Durably invalidate hashes.l1 before mutating hashes or data so any mid-rebuild
        // cancellation or crash fails strict open and forces recovery.
        file_truncate(&self.hashes_l1, 0)?;
        file_datasync(&self.hashes_l1)?;

        let mut hashes_dirty = false;
        if actual_l0 > expected_l0 {
            file_truncate(&self.hashes, expected_l0)?;
            hashes_dirty = true;
        }

        let bs = self.block_size as u64;
        let n_blocks = block_count(self.logical_size, self.block_size);
        let actual_data = file_len(&self.data)?;
        if actual_data > self.logical_size {
            file_truncate(&self.data, self.logical_size)?;
            file_datasync(&self.data)?;
        } else if actual_data < self.logical_size {
            // Rehash any partial boundary block from existing `data` bytes and durably zero
            // trailing L0 entries BEFORE extending `data`, keeping `actual_data < logical_size`
            // across any crash or cancellation so retries stay idempotent.
            let mut first_zero_block = actual_data / bs;
            if !actual_data.is_multiple_of(bs) {
                let block_off = first_zero_block * bs;
                let blen = block_len(self.logical_size, self.block_size, first_zero_block);
                let avail = (actual_data - block_off) as usize;
                self.ensure_io_buf(blen);
                self.pread_data(block_off, avail)?;
                self.ensure_io_buf(blen);
                self.io_buf[avail..blen].fill(0);
                let h = canonical_hash(&self.io_buf[..blen]);
                pwrite_all(&self.hashes, HEADER_LEN as u64 + first_zero_block * HASH_LEN as u64, &h)?;
                first_zero_block += 1;
            }
            if first_zero_block < n_blocks {
                zero_file_range_sparse(
                    &self.hashes,
                    HEADER_LEN as u64 + first_zero_block * HASH_LEN as u64,
                    expected_l0,
                    cancel,
                    &mut on_zero_chunk,
                )?;
            }
            file_datasync(&self.hashes)?;
            hashes_dirty = false;

            file_truncate(&self.data, self.logical_size)?;
            file_datasync(&self.data)?;
        }
        // Unconditionally rehash the single partial tail block so a crash mid-resize cannot leave
        // a stale pre-grow or pre-shrink tail hash in L0.
        if !self.logical_size.is_multiple_of(bs) {
            let tail_idx = n_blocks - 1;
            let blen = block_len(self.logical_size, self.block_size, tail_idx);
            self.pread_data(tail_idx * bs, blen)?;
            let h = canonical_hash(&self.io_buf[..blen]);
            pwrite_all(&self.hashes, HEADER_LEN as u64 + tail_idx * HASH_LEN as u64, &h)?;
            hashes_dirty = true;
        }
        if hashes_dirty {
            file_datasync(&self.hashes)?;
        }

        let n_groups = group_count(n_blocks, self.group_blocks);
        let l1_hdr = ManifestHeader::new_l1(self.block_size, self.group_blocks, self.logical_size);
        let l1_len = l1_hdr.expected_file_len()?;
        // Extending from the 0-byte invalidated file turns all L1 entries into sparse holes in
        // O(1) while keeping the header invalid (`[0; 64]`) until the rebuild completes cleanly.
        file_truncate(&self.hashes_l1, l1_len)?;

        let gb = u64::from(self.group_blocks);
        let group_l0_bytes = gb * HASH_LEN as u64;
        let mut l0_chunk = Vec::new();
        let mut l1_chunk = Vec::new();
        let mut g = 0u64;
        while g < n_groups {
            check_cancel(cancel)?;
            let l0_off = HEADER_LEN as u64 + g * group_l0_bytes;
            let Some(pos) = seek_data_offset(&self.hashes, l0_off, expected_l0)? else {
                break;
            };
            // Align DOWN to the enclosing L1-group boundary so a data extent starting mid-group
            // never skips blocks of that group.
            g = (pos - HEADER_LEN as u64) / group_l0_bytes;
            let hole_pos = seek_hole_offset(&self.hashes, pos, expected_l0)?;
            let extent_end_g = (hole_pos - HEADER_LEN as u64).div_ceil(group_l0_bytes).min(n_groups);
            while g < extent_end_g {
                check_cancel(cancel)?;
                let chunk_groups = (extent_end_g - g).min(REBUILD_CHUNK_GROUPS);
                self.recompute_l1_range_sparse(g, chunk_groups, n_blocks, &mut l0_chunk, &mut l1_chunk)?;
                g += chunk_groups;
            }
        }

        check_cancel(cancel)?;
        pwrite_all(&self.hashes_l1, 0, &l1_hdr.encode())?;
        file_datasync(&self.hashes_l1)?;
        Ok(())
    }

    pub fn read_hash_range(&self, level: u8, start_index: u64, count: u32) -> Result<Vec<[u8; 16]>> {
        if level > 1 {
            return Err(Error::InvalidGeometry(format!("invalid hash level {level}")));
        }
        if count == 0 {
            return Ok(Vec::new());
        }
        let n_blocks = self.block_count();
        let n_groups = group_count(n_blocks, self.group_blocks);
        let total = if level == 0 { n_blocks } else { n_groups };
        if start_index >= total {
            return Ok(Vec::new());
        }
        let actual = (total - start_index).min(count as u64) as usize;

        if level == 0 {
            let mut out = vec![[0u8; HASH_LEN]; actual];
            pread_exact(&self.hashes, HEADER_LEN as u64 + start_index * HASH_LEN as u64, out.as_flattened_mut())?;
            for (&idx, &h) in self.dirty_l0.range(start_index..start_index + actual as u64) {
                out[(idx - start_index) as usize] = h;
            }
            Ok(out)
        } else {
            let mut out = vec![[0u8; HASH_LEN]; actual];
            pread_exact(&self.hashes_l1, HEADER_LEN as u64 + start_index * HASH_LEN as u64, out.as_flattened_mut())?;
            if !self.dirty_l0.is_empty() || !self.dirty_l1_groups.is_empty() {
                let gb = self.group_blocks as u64;
                for (i, slot) in out.iter_mut().enumerate() {
                    let g = start_index + i as u64;
                    let g_start = g * gb;
                    let g_end = (g_start + gb).min(n_blocks);
                    let dirty =
                        self.dirty_l1_groups.contains(&g) || self.dirty_l0.range(g_start..g_end).next().is_some();
                    if dirty {
                        let l0 = self.read_hash_range(0, g_start, (g_end - g_start) as u32)?;
                        *slot = group_hash(&l0);
                    }
                }
            }
            Ok(out)
        }
    }

    /// Reads block `block_idx` into `out` and verifies its canonical XXH3-128 hash. When the
    /// manifest records `HASH_ZERO`, leaves `out` empty without reading `data`.
    pub fn read_block(&mut self, block_idx: u64, out: &mut Vec<u8>) -> Result<[u8; 16]> {
        let n_blocks = self.block_count();
        if block_idx >= n_blocks {
            return Err(Error::InvalidGeometry(format!("block_idx {block_idx} out of range (count {n_blocks})")));
        }
        let expected = match self.dirty_l0.get(&block_idx) {
            Some(&h) => h,
            None => {
                let mut raw = [0u8; HASH_LEN];
                pread_exact(&self.hashes, HEADER_LEN as u64 + block_idx * HASH_LEN as u64, &mut raw)?;
                raw
            }
        };
        if expected == HASH_ZERO {
            out.clear();
            return Ok(HASH_ZERO);
        }
        let len = block_len(self.logical_size, self.block_size, block_idx);
        let offset = block_idx * self.block_size as u64;
        self.pread_data(offset, len)?;
        let actual = canonical_hash(&self.io_buf[..len]);
        if actual != expected {
            return Err(Error::HashMismatch { block: block_idx });
        }
        out.clear();
        out.extend_from_slice(&self.io_buf[..len]);
        Ok(actual)
    }

    /// Reads a contiguous non-zero run of blocks starting at `start_block` into `io_buf` in a
    /// single `pread`, verifies each block against `expected_l0`, and returns the borrowed slice.
    pub fn read_extent_slice(&mut self, start_block: u64, expected_l0: &[[u8; 16]]) -> Result<&[u8]> {
        if expected_l0.is_empty() {
            return Ok(&[]);
        }
        let n_blocks = self.block_count();
        let end_block = start_block
            .checked_add(expected_l0.len() as u64)
            .ok_or_else(|| Error::InvalidGeometry("extent block range overflow".into()))?;
        if end_block > n_blocks {
            return Err(Error::InvalidGeometry(format!(
                "extent block range {start_block}..{end_block} out of range (count {n_blocks})"
            )));
        }
        for (i, &h) in expected_l0.iter().enumerate() {
            if h == HASH_ZERO {
                return Err(Error::InvalidGeometry(format!(
                    "read_extent_slice requires non-zero expected hash at block {}",
                    start_block + i as u64
                )));
            }
        }
        let bs = self.block_size as u64;
        let bs_u = self.block_size as usize;
        let start_off = start_block * bs;
        let end_off = (end_block * bs).min(self.logical_size);
        let total_len = usize::try_from(end_off - start_off)
            .map_err(|_| Error::InvalidGeometry("extent byte length overflow".into()))?;
        if total_len > MAX_EXTENT_BYTES {
            return Err(Error::InvalidGeometry(format!("extent byte length {total_len} exceeds {MAX_EXTENT_BYTES}")));
        }
        self.pread_data(start_off, total_len)?;
        for (i, &expected) in expected_l0.iter().enumerate() {
            let slice_start = i * bs_u;
            let slice_end = (slice_start + bs_u).min(total_len);
            let actual = canonical_hash(&self.io_buf[slice_start..slice_end]);
            if actual != expected {
                return Err(Error::HashMismatch { block: start_block + i as u64 });
            }
        }
        Ok(&self.io_buf[..total_len])
    }

    pub fn copy_to(&mut self, dst: &mut BlockStore, cancel: Option<&AtomicBool>) -> Result<()> {
        self.copy_to_inner(dst, cancel, MAX_DST_L1_RANGES)
    }

    fn copy_to_inner(
        &mut self,
        dst: &mut BlockStore,
        cancel: Option<&AtomicBool>,
        max_dst_l1_ranges: usize,
    ) -> Result<()> {
        check_cancel(cancel)?;
        if self.block_size != dst.block_size {
            return Err(Error::InvalidGeometry(format!(
                "copy_to block_size mismatch: src {} vs dst {}",
                self.block_size, dst.block_size
            )));
        }
        if dst.logical_size != self.logical_size {
            dst.resize(self.logical_size)?;
        }
        let n_blocks = self.block_count();
        let n_groups = self.group_count();
        let bs = self.block_size as u64;
        let gb = self.group_blocks as u64;
        let max_run_blocks = (MAX_EXTENT_BYTES / self.block_size as usize).max(1);

        let discard_chunked = |dst: &mut BlockStore, mut off: u64, mut len: u64| -> Result<()> {
            while len > 0 {
                check_cancel(cancel)?;
                let take = len.min(MAX_DISCARD_BYTES);
                dst.discard_inner(off, take, false)?;
                off += take;
                len -= take;
            }
            Ok(())
        };

        // Snapshot clean dst L1 extents once before writing so mid-copy `flush_dirty_nosync` never
        // triggers OpenZFS `lseek(SEEK_DATA)` -> `txg_wait_synced()` stalls on dirty `dst.hashes_l1`.
        let mut dst_cursor = DstL1Cursor::build(dst, max_dst_l1_ranges, cancel)?;

        let mut g = 0u64;
        while g < n_groups {
            check_cancel(cancel)?;
            // Take min across both src and dst so stale non-zero groups in dst over a sparse hole
            // in src are still discarded rather than skipped.
            let Some(next_g) = min_opt(self.next_l1_data_group(g)?, dst_cursor.next_group(g, n_groups)) else {
                break;
            };
            g = next_g;
            let chunk = (n_groups - g).min(256) as u32;
            let src_l1 = self.read_hash_range(1, g, chunk)?;
            let dst_l1 = if dst_cursor.intersects(g, g + u64::from(chunk)) {
                Some(dst.read_hash_range(1, g, chunk)?)
            } else {
                None
            };
            let mut gi = 0usize;
            while gi < src_l1.len() {
                check_cancel(cancel)?;
                let sh = src_l1[gi];
                let dh = dst_l1.as_ref().map_or(HASH_ZERO, |v| v[gi]);
                if sh == dh {
                    gi += 1;
                    continue;
                }
                if sh == HASH_ZERO {
                    let start_b = (g + gi as u64) * gb;
                    let end_b = (start_b + gb).min(n_blocks);
                    let start_off = start_b * bs;
                    let end_off = (end_b * bs).min(self.logical_size);
                    discard_chunked(dst, start_off, end_off - start_off)?;
                    gi += 1;
                    continue;
                }
                let run_g_start = gi;
                while gi < src_l1.len()
                    && src_l1[gi] != HASH_ZERO
                    && src_l1[gi] != dst_l1.as_ref().map_or(HASH_ZERO, |v| v[gi])
                {
                    gi += 1;
                }
                let run_start_b = (g + run_g_start as u64) * gb;
                let run_end_b = ((g + gi as u64) * gb).min(n_blocks);
                let src_l0 = self.read_hash_range(0, run_start_b, (run_end_b - run_start_b) as u32)?;

                let mut i = 0usize;
                while i < src_l0.len() {
                    check_cancel(cancel)?;
                    if src_l0[i] == HASH_ZERO {
                        let mut z_off: Option<(u64, u64)> = None;
                        while i < src_l0.len() && src_l0[i] == HASH_ZERO {
                            let b = run_start_b + i as u64;
                            if dst_l1.as_ref().is_some_and(|v| v[(b / gb - g) as usize] != HASH_ZERO) {
                                let off = b * bs;
                                let len = block_len(self.logical_size, self.block_size, b) as u64;
                                match &mut z_off {
                                    Some((s, l)) if *s + *l == off => *l += len,
                                    Some((s, l)) => {
                                        let (so, sl) = (*s, *l);
                                        discard_chunked(dst, so, sl)?;
                                        z_off = Some((off, len));
                                    }
                                    None => z_off = Some((off, len)),
                                }
                            }
                            i += 1;
                        }
                        if let Some((so, sl)) = z_off {
                            discard_chunked(dst, so, sl)?;
                        }
                    } else {
                        let run_start = i;
                        let limit = (run_start + max_run_blocks).min(src_l0.len());
                        while i < limit && src_l0[i] != HASH_ZERO {
                            i += 1;
                        }
                        let blk = run_start_b + run_start as u64;
                        let hashes = &src_l0[run_start..i];
                        let data = self.read_extent_slice(blk, hashes)?;
                        dst.write_extent_inner(blk * bs, data, hashes, false, false)?;
                    }
                }
            }
            g += u64::from(chunk);
        }
        check_cancel(cancel)?;
        dst.checkpoint()
    }

    pub fn verify(&mut self, mode: VerifyMode) -> Result<BlockVerifyReport> {
        if !self.dirty_l0.is_empty() || !self.dirty_l1_groups.is_empty() || self.header_dirty {
            return Err(Error::InvalidGeometry("cannot verify BlockStore with unflushed dirty state".into()));
        }

        let l0_hdr = validate_manifest_files(&self.data, &self.hashes, &self.hashes_l1, true)?;
        if l0_hdr.logical_size != self.logical_size
            || l0_hdr.block_size != self.block_size
            || l0_hdr.group_blocks != self.group_blocks
        {
            return Err(Error::Corrupt("on-disk hashes header geometry disagrees with opened BlockStore".into()));
        }

        let mut report = BlockVerifyReport::default();
        let n_blocks = self.block_count();
        let n_groups = self.group_count();
        let gb = u64::from(self.group_blocks);
        let group_l0_bytes = gb * HASH_LEN as u64;
        let l0_file_len = HEADER_LEN as u64 + n_blocks * HASH_LEN as u64;
        let l1_file_len = HEADER_LEN as u64 + n_groups * HASH_LEN as u64;

        let mut l0_chunk = Vec::new();
        let mut l1_chunk = Vec::new();
        let mut g = 0u64;
        while g < n_groups {
            // Take the minimum across BOTH `hashes.l1` and `hashes` (aligned DOWN to group
            // boundaries) so a corrupt non-zero entry in either manifest over a sparse hole in the
            // other is never skipped.
            let next_l1 = seek_data_offset(&self.hashes_l1, HEADER_LEN as u64 + g * HASH_LEN as u64, l1_file_len)?
                .map(|pos| (pos - HEADER_LEN as u64) / HASH_LEN as u64);
            let next_l0 = seek_data_offset(&self.hashes, HEADER_LEN as u64 + g * group_l0_bytes, l0_file_len)?
                .map(|pos| (pos - HEADER_LEN as u64) / group_l0_bytes);
            let Some(next_g) = min_opt(next_l1, next_l0) else {
                report.groups_checked += n_groups - g;
                if mode == VerifyMode::Metadata {
                    report.zero_blocks += n_blocks - g * gb;
                }
                break;
            };
            if next_g > g {
                report.groups_checked += next_g - g;
                if mode == VerifyMode::Metadata {
                    report.zero_blocks += (next_g * gb).min(n_blocks) - g * gb;
                }
                g = next_g;
            }
            let chunk_groups = (n_groups - g).min(VERIFY_L1_CHUNK_GROUPS);
            let start_b = g * gb;
            let end_b = ((g + chunk_groups) * gb).min(n_blocks);
            l0_chunk.resize((end_b - start_b) as usize * HASH_LEN, 0);
            l1_chunk.resize(chunk_groups as usize * HASH_LEN, 0);
            pread_exact(&self.hashes, HEADER_LEN as u64 + start_b * HASH_LEN as u64, &mut l0_chunk)?;
            pread_exact(&self.hashes_l1, HEADER_LEN as u64 + g * HASH_LEN as u64, &mut l1_chunk)?;

            let l0_hashes = l0_chunk.as_chunks::<HASH_LEN>().0;
            let l1_hashes = l1_chunk.as_chunks::<HASH_LEN>().0;
            for gi in 0..chunk_groups {
                let rel_start = (gi * gb) as usize;
                let rel_end = ((gi + 1) * gb).min(end_b - start_b) as usize;
                let expected = group_hash(&l0_hashes[rel_start..rel_end]);
                report.groups_checked += 1;
                if l1_hashes[gi as usize] != expected {
                    report.l1_mismatch_count += 1;
                    if report.l1_mismatches.len() < MAX_VERIFY_MISMATCHES {
                        report.l1_mismatches.push(g + gi);
                    }
                }
                if mode == VerifyMode::Metadata {
                    for h in &l0_hashes[rel_start..rel_end] {
                        if *h == HASH_ZERO {
                            report.zero_blocks += 1;
                        } else {
                            report.allocated_blocks += 1;
                        }
                    }
                }
            }
            g += chunk_groups;
        }

        if mode == VerifyMode::Metadata || n_blocks == 0 {
            return Ok(report);
        }

        #[cfg(target_os = "linux")]
        {
            use rustix::fs::SeekFrom;
            use rustix::io::Errno;

            let bs = self.block_size as u64;
            let mut cur_block = 0u64;
            while cur_block < n_blocks {
                let cur_off = cur_block * bs;
                match rustix::fs::seek(&self.data, SeekFrom::Data(cur_off)) {
                    Ok(data_off) if data_off < cur_off => {
                        self.verify_data_range(cur_block, n_blocks, &mut l0_chunk, &mut report)?;
                        break;
                    }
                    Ok(data_off) if data_off >= self.logical_size => {
                        self.verify_hole_range(cur_block, n_blocks, &mut l0_chunk, &mut report)?;
                        break;
                    }
                    Ok(data_off) => {
                        let data_start_block = (data_off / bs).max(cur_block);
                        if data_start_block > cur_block {
                            self.verify_hole_range(cur_block, data_start_block, &mut l0_chunk, &mut report)?;
                        }
                        cur_block = data_start_block;
                        let hole_off = match rustix::fs::seek(&self.data, SeekFrom::Hole(data_off)) {
                            Ok(h) if h <= data_off => {
                                self.verify_data_range(cur_block, n_blocks, &mut l0_chunk, &mut report)?;
                                break;
                            }
                            Ok(h) => h.min(self.logical_size),
                            Err(Errno::NXIO) => self.logical_size,
                            Err(Errno::INVAL | Errno::OPNOTSUPP | Errno::NOSYS) => {
                                self.verify_data_range(cur_block, n_blocks, &mut l0_chunk, &mut report)?;
                                break;
                            }
                            Err(e) => return Err(Error::Io(e.into())),
                        };
                        let data_end_block = hole_off.div_ceil(bs).clamp(cur_block + 1, n_blocks);
                        self.verify_data_range(cur_block, data_end_block, &mut l0_chunk, &mut report)?;
                        cur_block = data_end_block;
                    }
                    Err(Errno::NXIO) => {
                        self.verify_hole_range(cur_block, n_blocks, &mut l0_chunk, &mut report)?;
                        break;
                    }
                    Err(Errno::INVAL | Errno::OPNOTSUPP | Errno::NOSYS) => {
                        self.verify_data_range(cur_block, n_blocks, &mut l0_chunk, &mut report)?;
                        break;
                    }
                    Err(e) => return Err(Error::Io(e.into())),
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.verify_data_range(0, n_blocks, &mut l0_chunk, &mut report)?;
        }

        Ok(report)
    }

    #[cfg(target_os = "linux")]
    fn verify_hole_range(
        &self,
        start_block: u64,
        end_block: u64,
        l0_buf: &mut Vec<u8>,
        report: &mut BlockVerifyReport,
    ) -> Result<()> {
        let end_off = HEADER_LEN as u64 + end_block * HASH_LEN as u64;
        let mut b = start_block;
        while b < end_block {
            let cur_off = HEADER_LEN as u64 + b * HASH_LEN as u64;
            let Some(pos) = seek_data_offset(&self.hashes, cur_off, end_off)? else {
                let skipped = end_block - b;
                report.blocks_checked += skipped;
                report.zero_blocks += skipped;
                break;
            };
            // Align DOWN to the enclosing L0 entry boundary so a non-zero hash at the start of an
            // allocated manifest extent over a data hole is never skipped.
            let next_b = (pos - HEADER_LEN as u64) / HASH_LEN as u64;
            if next_b > b {
                let skipped = next_b - b;
                report.blocks_checked += skipped;
                report.zero_blocks += skipped;
                b = next_b;
            }
            let hole_pos = seek_hole_offset(&self.hashes, pos, end_off)?;
            let extent_end_b = ((hole_pos - HEADER_LEN as u64).div_ceil(HASH_LEN as u64)).min(end_block);
            while b < extent_end_b {
                let take = (extent_end_b - b).min(VERIFY_HOLE_L0_CHUNK);
                l0_buf.resize(take as usize * HASH_LEN, 0);
                pread_exact(&self.hashes, HEADER_LEN as u64 + b * HASH_LEN as u64, l0_buf)?;
                for (i, h) in l0_buf.as_chunks::<HASH_LEN>().0.iter().enumerate() {
                    report.blocks_checked += 1;
                    report.zero_blocks += 1;
                    if *h != HASH_ZERO {
                        report.data_mismatch_count += 1;
                        if report.data_mismatches.len() < MAX_VERIFY_MISMATCHES {
                            report.data_mismatches.push(b + i as u64);
                        }
                    }
                }
                b += take;
            }
        }
        Ok(())
    }

    fn verify_data_range(
        &mut self,
        start_block: u64,
        end_block: u64,
        l0_buf: &mut Vec<u8>,
        report: &mut BlockVerifyReport,
    ) -> Result<()> {
        let n_blocks = self.block_count();
        let bs = self.block_size as u64;
        let bs_u = self.block_size as usize;
        let max_chunk_blocks = (MAX_EXTENT_BYTES / bs_u).max(1) as u64;

        let mut b = start_block;
        while b < end_block {
            let mut chunk_end = (b + max_chunk_blocks).min(end_block);
            // Keep a partial tail block in its own read so full preceding blocks stay O_DIRECT.
            if chunk_end == n_blocks && !self.logical_size.is_multiple_of(bs) && chunk_end - b > 1 {
                chunk_end -= 1;
            }
            let take = (chunk_end - b) as usize;
            l0_buf.resize(take * HASH_LEN, 0);
            pread_exact(&self.hashes, HEADER_LEN as u64 + b * HASH_LEN as u64, l0_buf)?;
            let l0_hashes = l0_buf.as_chunks::<HASH_LEN>().0;

            let start_off = b * bs;
            let end_off = (chunk_end * bs).min(self.logical_size);
            let total_len = (end_off - start_off) as usize;
            self.pread_data(start_off, total_len)?;

            for (i, expected) in l0_hashes.iter().enumerate() {
                let s = i * bs_u;
                let e = (s + bs_u).min(total_len);
                let actual = canonical_hash(&self.io_buf[s..e]);
                report.blocks_checked += 1;
                if actual == HASH_ZERO {
                    report.zero_blocks += 1;
                } else {
                    report.allocated_blocks += 1;
                }
                if actual != *expected {
                    report.data_mismatch_count += 1;
                    if report.data_mismatches.len() < MAX_VERIFY_MISMATCHES {
                        report.data_mismatches.push(b + i as u64);
                    }
                }
            }
            b = chunk_end;
        }
        Ok(())
    }

    fn require_writable(&self) -> Result<()> {
        if self.readonly {
            return Err(Error::InvalidGeometry("BlockStore is opened read-only".into()));
        }
        Ok(())
    }

    fn ensure_io_buf(&mut self, len: usize) {
        if len > self.io_buf.capacity() {
            self.io_buf = AlignedBuf::new_zeroed(len.max(MAX_EXTENT_BYTES));
        }
        self.io_buf.ensure_len(len);
    }

    fn pread_data(&mut self, offset: u64, len: usize) -> Result<()> {
        self.ensure_io_buf(len);
        match pread_exact(&self.data, offset, &mut self.io_buf[..len]) {
            Ok(()) => Ok(()),
            // Non-ZFS filesystems reject unaligned tail-block lengths under O_DIRECT with EINVAL.
            #[cfg(unix)]
            Err(e)
                if self.direct_io
                    && !len.is_multiple_of(DIRECT_ALIGN)
                    && e.raw_os_error() == Some(rustix::io::Errno::INVAL.raw_os_error()) =>
            {
                with_direct_disabled(&self.data, || pread_exact(&self.data, offset, &mut self.io_buf[..len]))
                    .map_err(Error::Io)
            }
            Err(e) => Err(Error::Io(e)),
        }
    }

    fn pwrite_io_buf(&mut self, offset: u64, len: usize) -> Result<()> {
        match pwrite_all(&self.data, offset, &self.io_buf[..len]) {
            Ok(()) => Ok(()),
            // Non-ZFS filesystems reject unaligned tail-block lengths under O_DIRECT with EINVAL.
            #[cfg(unix)]
            Err(e)
                if self.direct_io
                    && !len.is_multiple_of(DIRECT_ALIGN)
                    && e.raw_os_error() == Some(rustix::io::Errno::INVAL.raw_os_error()) =>
            {
                with_direct_disabled(&self.data, || pwrite_all(&self.data, offset, &self.io_buf[..len]))
                    .map_err(Error::Io)
            }
            Err(e) => Err(Error::Io(e)),
        }
    }

    fn pwrite_data(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        self.ensure_io_buf(data.len());
        self.io_buf[..data.len()].copy_from_slice(data);
        self.pwrite_io_buf(offset, data.len())
    }

    fn punch_or_zero(&mut self, offset: u64, len: u64) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::FallocateFlags;
            use rustix::io::Errno;
            loop {
                match rustix::fs::fallocate(
                    &self.data,
                    FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE,
                    offset,
                    len,
                ) {
                    Ok(()) => return Ok(()),
                    Err(Errno::INTR) => continue,
                    Err(Errno::OPNOTSUPP | Errno::NOSYS | Errno::INVAL) => break,
                    Err(e) => return Err(Error::Io(e.into())),
                }
            }
        }
        let chunk_max = MAX_EXTENT_BYTES as u64;
        let buf_len = chunk_max.min(len) as usize;
        self.ensure_io_buf(buf_len);
        self.io_buf[..buf_len].fill(0);
        let mut pos = offset;
        let mut rem = len;
        while rem > 0 {
            let n = rem.min(chunk_max) as usize;
            self.pwrite_io_buf(pos, n)?;
            pos += n as u64;
            rem -= n as u64;
        }
        Ok(())
    }
}

enum DstL1Cursor {
    AllZero,
    Ranges { ranges: Vec<(u64, u64)>, idx: usize },
    Sequential,
}

impl DstL1Cursor {
    fn build(dst: &BlockStore, max_ranges: usize, cancel: Option<&AtomicBool>) -> Result<Self> {
        if dst.all_zero {
            return Ok(Self::AllZero);
        }
        let n_blocks = dst.block_count();
        let n_groups = group_count(n_blocks, dst.group_blocks);
        let l1_file_len = HEADER_LEN as u64 + n_groups * HASH_LEN as u64;
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        let mut cur_g = 0u64;
        while cur_g < n_groups {
            check_cancel(cancel)?;
            let l1_off = HEADER_LEN as u64 + cur_g * HASH_LEN as u64;
            let Some(pos) = seek_data_offset(&dst.hashes_l1, l1_off, l1_file_len)? else {
                break;
            };
            // Align DOWN to enclosing L1 entry and UP at hole end so no boundary group is skipped.
            let start_g = ((pos - HEADER_LEN as u64) / HASH_LEN as u64).max(cur_g);
            let hole_pos = seek_hole_offset(&dst.hashes_l1, pos, l1_file_len)?;
            let end_g = (hole_pos - HEADER_LEN as u64).div_ceil(HASH_LEN as u64).min(n_groups);
            if let Some(last) = ranges.last_mut()
                && start_g <= last.1
            {
                last.1 = last.1.max(end_g);
            } else {
                if ranges.len() >= max_ranges {
                    return Ok(Self::Sequential);
                }
                ranges.push((start_g, end_g));
            }
            cur_g = end_g;
        }
        if !dst.dirty_l1_groups.is_empty() || !dst.dirty_l0.is_empty() {
            let gb = u64::from(dst.group_blocks);
            let dirty_cap = max_ranges.saturating_mul(2).max(1);
            let mut push_dirty_runs = |groups: &mut dyn Iterator<Item = u64>| -> bool {
                let mut run: Option<(u64, u64)> = None;
                for g in groups {
                    if g >= n_groups {
                        break;
                    }
                    match &mut run {
                        Some((_, e)) if *e == g => *e = g + 1,
                        Some((_, e)) if g < *e => {}
                        Some(_) => {
                            if ranges.len() >= dirty_cap {
                                return false;
                            }
                            ranges.push(run.take().unwrap());
                            run = Some((g, g + 1));
                        }
                        None => run = Some((g, g + 1)),
                    }
                }
                if let Some(r) = run {
                    if ranges.len() >= dirty_cap {
                        return false;
                    }
                    ranges.push(r);
                }
                true
            };
            if !push_dirty_runs(&mut dst.dirty_l1_groups.iter().copied())
                || !push_dirty_runs(&mut dst.dirty_l0.keys().map(|&b| b / gb))
            {
                return Ok(Self::Sequential);
            }
            ranges.sort_unstable_by_key(|&(s, _)| s);
            let mut write = 0usize;
            for i in 0..ranges.len() {
                let (s, e) = ranges[i];
                if write > 0 && s <= ranges[write - 1].1 {
                    ranges[write - 1].1 = ranges[write - 1].1.max(e);
                } else {
                    ranges[write] = (s, e);
                    write += 1;
                }
            }
            ranges.truncate(write);
            if ranges.len() > max_ranges {
                return Ok(Self::Sequential);
            }
        }
        Ok(Self::Ranges { ranges, idx: 0 })
    }

    fn next_group(&mut self, from_group: u64, n_groups: u64) -> Option<u64> {
        match self {
            Self::AllZero => None,
            Self::Ranges { ranges, idx } => {
                while *idx < ranges.len() && ranges[*idx].1 <= from_group {
                    *idx += 1;
                }
                ranges.get(*idx).map(|&(s, _)| s.max(from_group))
            }
            Self::Sequential => (from_group < n_groups).then_some(from_group),
        }
    }

    fn intersects(&mut self, start_g: u64, end_g: u64) -> bool {
        match self {
            Self::AllZero => false,
            Self::Ranges { ranges, idx } => {
                while *idx < ranges.len() && ranges[*idx].1 <= start_g {
                    *idx += 1;
                }
                ranges.get(*idx).is_some_and(|&(s, _)| s < end_g)
            }
            Self::Sequential => true,
        }
    }
}

fn validate_manifest_files(data: &File, hashes: &File, hashes_l1: &File, strict: bool) -> Result<ManifestHeader> {
    let mut raw_l0 = [0u8; HEADER_LEN];
    pread_exact(hashes, 0, &mut raw_l0).map_err(|e| Error::Corrupt(format!("reading hashes header: {e}")))?;
    let l0_hdr = ManifestHeader::decode(&raw_l0)?;
    l0_hdr.validate(MAGIC_L0)?;
    let expected_l0 = l0_hdr.expected_file_len()?;
    let actual_l0 = file_len(hashes)?;
    if strict {
        if actual_l0 != expected_l0 {
            return Err(Error::Corrupt(format!("hashes length {actual_l0} != expected {expected_l0}")));
        }
    } else if actual_l0 < expected_l0 {
        return Err(Error::Corrupt(format!("hashes length {actual_l0} < expected {expected_l0}")));
    }

    if strict {
        let mut raw_l1 = [0u8; HEADER_LEN];
        pread_exact(hashes_l1, 0, &mut raw_l1).map_err(|e| Error::Corrupt(format!("reading hashes.l1 header: {e}")))?;
        let l1_hdr = ManifestHeader::decode(&raw_l1)?;
        l1_hdr.validate(MAGIC_L1)?;
        if l1_hdr.block_size != l0_hdr.block_size
            || l1_hdr.group_blocks != l0_hdr.group_blocks
            || l1_hdr.logical_size != l0_hdr.logical_size
        {
            return Err(Error::Corrupt("hashes.l1 header geometry disagrees with hashes".into()));
        }
        let expected_l1 = l1_hdr.expected_file_len()?;
        let actual_l1 = file_len(hashes_l1)?;
        if actual_l1 != expected_l1 {
            return Err(Error::Corrupt(format!("hashes.l1 length {actual_l1} != expected {expected_l1}")));
        }
        let actual_data = file_len(data)?;
        if actual_data != l0_hdr.logical_size {
            return Err(Error::Corrupt(format!("data length {actual_data} != logical_size {}", l0_hdr.logical_size)));
        }
    }
    Ok(l0_hdr)
}

#[cfg(unix)]
fn open_file_at(
    dir_fd: BorrowedFd<'_>,
    name: &str,
    readonly: bool,
    create: bool,
    want_direct: bool,
) -> io::Result<(File, bool)> {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;

    let mode = Mode::from_raw_mode(0o600);
    let base = OFlags::NOFOLLOW
        | OFlags::CLOEXEC
        | if readonly { OFlags::RDONLY } else { OFlags::RDWR }
        | if create { OFlags::CREATE } else { OFlags::empty() };

    let try_open = |flags: OFlags| -> rustix::io::Result<OwnedFd> {
        match rustix::fs::openat(dir_fd, name, flags, mode) {
            Ok(fd) => Ok(fd),
            Err(Errno::ACCESS) if !readonly => {
                // Files rest at 0400 between sessions; raise owner write bit on the O_NOFOLLOW fd.
                let ro = rustix::fs::openat(
                    dir_fd,
                    name,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )?;
                rustix::fs::fchmod(&ro, mode)?;
                drop(ro);
                rustix::fs::openat(dir_fd, name, flags, mode)
            }
            Err(e) => Err(e),
        }
    };

    if want_direct {
        match try_open(base | OFlags::DIRECT) {
            Ok(fd) => return Ok((File::from(fd), true)),
            Err(Errno::INVAL) => {}
            Err(e) => return Err(e.into()),
        }
    }
    let fd = try_open(base).map_err(io::Error::from)?;
    Ok((File::from(fd), false))
}

#[cfg(unix)]
fn with_direct_disabled<T>(f: &File, op: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    use rustix::fs::OFlags;
    let fl = rustix::fs::fcntl_getfl(f).map_err(io::Error::from)?;
    rustix::fs::fcntl_setfl(f, fl - OFlags::DIRECT).map_err(io::Error::from)?;
    let res = op();
    let restore = rustix::fs::fcntl_setfl(f, fl).map_err(io::Error::from);
    res.and_then(|v| restore.map(|()| v))
}

fn pread_exact(f: &File, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use rustix::io::Errno;
        while !buf.is_empty() {
            match rustix::io::pread(f, &mut *buf, offset) {
                Ok(0) => return Err(io::Error::new(ErrorKind::UnexpectedEof, "unexpected EOF on pread")),
                Ok(n) => {
                    offset += n as u64;
                    buf = &mut buf[n..];
                }
                Err(Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        while !buf.is_empty() {
            match f.seek_read(buf, offset) {
                Ok(0) => return Err(io::Error::new(ErrorKind::UnexpectedEof, "unexpected EOF on seek_read")),
                Ok(n) => {
                    offset += n as u64;
                    buf = &mut buf[n..];
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

fn pwrite_all(f: &File, mut offset: u64, mut buf: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use rustix::io::Errno;
        while !buf.is_empty() {
            match rustix::io::pwrite(f, buf, offset) {
                Ok(0) => return Err(io::Error::new(ErrorKind::WriteZero, "zero-byte pwrite")),
                Ok(n) => {
                    offset += n as u64;
                    buf = &buf[n..];
                }
                Err(Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        while !buf.is_empty() {
            match f.seek_write(buf, offset) {
                Ok(0) => return Err(io::Error::new(ErrorKind::WriteZero, "zero-byte seek_write")),
                Ok(n) => {
                    offset += n as u64;
                    buf = &buf[n..];
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

fn file_truncate(f: &File, len: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        rustix::fs::ftruncate(f, len).map_err(io::Error::from)
    }
    #[cfg(not(unix))]
    {
        f.set_len(len)
    }
}

fn file_datasync(f: &File) -> io::Result<()> {
    #[cfg(unix)]
    {
        rustix::fs::fdatasync(f).map_err(io::Error::from)
    }
    #[cfg(not(unix))]
    {
        f.sync_data()
    }
}

fn file_len(f: &File) -> io::Result<u64> {
    #[cfg(unix)]
    {
        Ok(rustix::fs::fstat(f).map_err(io::Error::from)?.st_size as u64)
    }
    #[cfg(not(unix))]
    {
        Ok(f.metadata()?.len())
    }
}

fn check_cancel(cancel: Option<&AtomicBool>) -> Result<()> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(Error::Cancelled);
    }
    Ok(())
}

fn min_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, y) => x.or(y),
    }
}

fn seek_data_offset(file: &File, offset: u64, file_len: u64) -> io::Result<Option<u64>> {
    if offset >= file_len {
        return Ok(None);
    }
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::SeekFrom;
        use rustix::io::Errno;

        match rustix::fs::seek(file, SeekFrom::Data(offset)) {
            Ok(pos) if pos >= file_len => Ok(None),
            Ok(pos) => Ok(Some(pos.max(offset))),
            Err(Errno::NXIO) => Ok(None),
            Err(Errno::INVAL | Errno::OPNOTSUPP | Errno::NOSYS) => Ok(Some(offset)),
            Err(e) => Err(e.into()),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        Ok(Some(offset))
    }
}

fn seek_hole_offset(file: &File, offset: u64, file_len: u64) -> io::Result<u64> {
    if offset >= file_len {
        return Ok(file_len);
    }
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::SeekFrom;
        use rustix::io::Errno;

        match rustix::fs::seek(file, SeekFrom::Hole(offset)) {
            Ok(pos) if pos <= offset => Ok(file_len),
            Ok(pos) => Ok(pos.min(file_len)),
            Err(Errno::NXIO | Errno::INVAL | Errno::OPNOTSUPP | Errno::NOSYS) => Ok(file_len),
            Err(e) => Err(e.into()),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        Ok(file_len)
    }
}

// Batch read-only `SEEK_DATA`/`SEEK_HOLE` scans before punching so OpenZFS
// (`zfs_dmu_offset_next_sync=1`) does not stall on `txg_wait_synced()` after every extent.
// 4,096 x 16 B = 64 KiB temporary RAM.
const ZERO_SPARSE_EXTENT_BATCH: usize = 4_096;

fn zero_file_range_sparse(
    file: &File,
    start: u64,
    end: u64,
    cancel: Option<&AtomicBool>,
    on_chunk: &mut impl FnMut(),
) -> Result<()> {
    zero_file_range_sparse_with_batch(file, start, end, ZERO_SPARSE_EXTENT_BATCH, cancel, on_chunk)
}

fn zero_file_range_sparse_with_batch(
    file: &File,
    start: u64,
    end: u64,
    batch_cap: usize,
    cancel: Option<&AtomicBool>,
    on_chunk: &mut impl FnMut(),
) -> Result<()> {
    let batch_cap = batch_cap.max(1);
    let mut off = start;
    let mut extents: Vec<(u64, u64)> = Vec::new();
    let mut zero_buf = Vec::new();
    while off < end {
        extents.clear();
        while off < end && extents.len() < batch_cap {
            check_cancel(cancel)?;
            let Some(pos) = seek_data_offset(file, off, end)? else {
                off = end;
                break;
            };
            let hole_pos = seek_hole_offset(file, pos, end)?;
            extents.push((pos, hole_pos));
            off = hole_pos;
        }
        if extents.is_empty() {
            break;
        }
        for &(pos, hole_pos) in &extents {
            let mut cur = pos;
            while cur < hole_pos {
                check_cancel(cancel)?;
                let len = (hole_pos - cur).min(MAX_DISCARD_BYTES);
                #[cfg(target_os = "linux")]
                let punched = {
                    use rustix::fs::FallocateFlags;
                    use rustix::io::Errno;
                    loop {
                        match rustix::fs::fallocate(
                            file,
                            FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE,
                            cur,
                            len,
                        ) {
                            Ok(()) => break true,
                            Err(Errno::INTR) => continue,
                            Err(Errno::OPNOTSUPP | Errno::NOSYS | Errno::INVAL) => break false,
                            Err(e) => return Err(Error::Io(e.into())),
                        }
                    }
                };
                #[cfg(not(target_os = "linux"))]
                let punched = false;

                if !punched {
                    if zero_buf.is_empty() {
                        zero_buf.resize(64 * 1024, 0);
                    }
                    let mut rem = len;
                    let mut w_off = cur;
                    while rem > 0 {
                        check_cancel(cancel)?;
                        let take = rem.min(zero_buf.len() as u64) as usize;
                        pwrite_all(file, w_off, &zero_buf[..take])?;
                        w_off += take as u64;
                        rem -= take as u64;
                        on_chunk();
                    }
                } else {
                    on_chunk();
                }
                cur += len;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::MIN_BLOCK_SIZE;

    #[test]
    fn write_discard_resize_checkpoint_and_hash_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let bs = MIN_BLOCK_SIZE;
        let init_size = bs as u64 * 2 + 1234;
        let mut st = BlockStore::open_path(dir.path(), false, Some((init_size, bs))).unwrap();

        let b0 = vec![0x11u8; bs as usize];
        let b1 = vec![0x22u8; bs as usize];
        let tail = vec![0x33u8; 1234];
        let h0 = canonical_hash(&b0);
        let h1 = canonical_hash(&b1);
        let h_tail = canonical_hash(&tail);

        // Wrong expected hash is rejected without mutating data or hashes.
        let bad_res = st.write_extent(0, &b0, &[[0xFF; 16]]);
        assert!(matches!(bad_res, Err(Error::HashMismatch { block: 0 })));
        let mut out = Vec::new();
        assert_eq!(st.read_block(0, &mut out).unwrap(), HASH_ZERO);
        assert!(out.is_empty());

        let mut ext = Vec::new();
        ext.extend_from_slice(&b0);
        ext.extend_from_slice(&b1);
        ext.extend_from_slice(&tail);
        st.write_extent(0, &ext, &[h0, h1, h_tail]).unwrap();

        // Staged hashes are visible in RAM via read_hash_range, but NOT persisted until checkpoint().
        assert_eq!(st.read_hash_range(0, 0, 3).unwrap(), vec![h0, h1, h_tail]);
        let raw_on_disk = std::fs::read(dir.path().join("hashes")).unwrap();
        assert_eq!(&raw_on_disk[HEADER_LEN..HEADER_LEN + HASH_LEN], &HASH_ZERO);

        st.checkpoint().unwrap();
        let raw_on_disk = std::fs::read(dir.path().join("hashes")).unwrap();
        assert_eq!(&raw_on_disk[HEADER_LEN..HEADER_LEN + HASH_LEN], &h0);

        // Discard middle block and verify fast zero read.
        st.discard(bs as u64, bs as u64).unwrap();
        st.checkpoint().unwrap();
        assert_eq!(st.read_block(1, &mut out).unwrap(), HASH_ZERO);
        assert!(out.is_empty());
        assert_eq!(st.read_block(2, &mut out).unwrap(), h_tail);
        assert_eq!(out, tail);

        // Grow past existing partial tail block: block 2 gains zero bytes and must rehash.
        st.resize(bs as u64 * 3).unwrap();
        let mut grown_b2 = tail.clone();
        grown_b2.resize(bs as usize, 0);
        let h_grown = canonical_hash(&grown_b2);
        assert_eq!(st.read_hash_range(0, 2, 1).unwrap(), vec![h_grown]);
        st.checkpoint().unwrap();

        // Shrink into the middle of block 0: block 0 must rehash to the truncated prefix.
        st.resize(500).unwrap();
        let h_shrunk = canonical_hash(&b0[..500]);
        assert_eq!(st.read_hash_range(0, 0, 1).unwrap(), vec![h_shrunk]);
        st.checkpoint().unwrap();
        assert_eq!(st.read_block(0, &mut out).unwrap(), h_shrunk);
        assert_eq!(out, &b0[..500]);

        // Mode 0400 between sessions reopens cleanly for read-only and read-write.
        st.set_writable(false).unwrap();
        drop(st);
        let mut ro = BlockStore::open_path(dir.path(), true, None).unwrap();
        assert_eq!(ro.read_block(0, &mut out).unwrap(), h_shrunk);
        drop(ro);
        let mut rw = BlockStore::open_path(dir.path(), false, None).unwrap();
        assert_eq!(rw.read_block(0, &mut out).unwrap(), h_shrunk);
    }

    #[test]
    fn crash_resume_stale_l1_rebuilt_from_l0() {
        let dir = tempfile::tempdir().unwrap();
        let bs = MIN_BLOCK_SIZE;
        let size = bs as u64 * 20;
        let mut st = BlockStore::open_path(dir.path(), false, Some((size, bs))).unwrap();

        let orig = vec![0xAAu8; bs as usize];
        let h_orig = canonical_hash(&orig);
        st.write_extent(0, &orig, &[h_orig]).unwrap();
        st.checkpoint().unwrap();
        let l1_orig = st.read_hash_range(1, 0, 2).unwrap();

        // Simulate a crash after updating data + L0 hashes (e.g. block 0 changed to B),
        // while hashes.l1 stayed stale (still claiming l1_orig[0]).
        let updated = vec![0xBBu8; bs as usize];
        let h_updated = canonical_hash(&updated);
        st.write_extent(0, &updated, &[h_updated]).unwrap();
        st.checkpoint().unwrap();
        let l1_updated = st.read_hash_range(1, 0, 2).unwrap();
        assert_ne!(l1_updated[0], l1_orig[0]);
        drop(st);

        // Corrupt hashes.l1 group 0 back to stale l1_orig[0] to mimic power loss between
        // fdatasync(hashes) and fdatasync(hashes.l1).
        let l1_path = dir.path().join("hashes.l1");
        let mut l1_raw = std::fs::read(&l1_path).unwrap();
        l1_raw[HEADER_LEN..HEADER_LEN + HASH_LEN].copy_from_slice(&l1_orig[0]);
        std::fs::write(&l1_path, &l1_raw).unwrap();

        let mut resumed = BlockStore::open_path(dir.path(), false, None).unwrap();
        assert_eq!(resumed.read_hash_range(1, 0, 1).unwrap()[0], l1_orig[0]);

        // Rebuilding L1 from L0 eliminates the stale L1 entry so resync sees the true L0 state.
        resumed.rebuild_l1_from_l0(None).unwrap();
        assert_eq!(resumed.read_hash_range(1, 0, 2).unwrap(), l1_updated);
    }

    #[test]
    fn copy_to_preserves_data_and_detects_bitrot() {
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let bs = MIN_BLOCK_SIZE;
        let size = bs as u64 * 18 + 777;

        let mut src = BlockStore::open_path(src_dir.path(), false, Some((size, bs))).unwrap();
        let b0 = vec![0x42u8; bs as usize];
        let b17 = vec![0x99u8; bs as usize];
        let tail = vec![0x77u8; 777];
        src.write_extent(0, &b0, &[canonical_hash(&b0)]).unwrap();
        src.write_extent(bs as u64 * 17, &b17, &[canonical_hash(&b17)]).unwrap();
        src.write_extent(bs as u64 * 18, &tail, &[canonical_hash(&tail)]).unwrap();
        src.checkpoint().unwrap();
        src.set_writable(false).unwrap();
        drop(src);

        let mut ro_src = BlockStore::open_path(src_dir.path(), true, None).unwrap();
        let mut dst = BlockStore::open_path(dst_dir.path(), false, Some((0, bs))).unwrap();
        ro_src.copy_to(&mut dst, None).unwrap();

        assert_eq!(dst.logical_size(), size);
        assert_eq!(dst.read_hash_range(0, 0, 19).unwrap(), ro_src.read_hash_range(0, 0, 19).unwrap());
        assert_eq!(dst.read_hash_range(1, 0, 2).unwrap(), ro_src.read_hash_range(1, 0, 2).unwrap());
        let mut out = Vec::new();
        assert_eq!(dst.read_block(18, &mut out).unwrap(), canonical_hash(&tail));
        assert_eq!(out, tail);
        assert_eq!(dst.read_block(5, &mut out).unwrap(), HASH_ZERO);
        assert!(out.is_empty());

        // Inject 1-byte bit-rot into dst/data and verify read_block catches it.
        drop(dst);
        let data_path = dst_dir.path().join("data");
        let mut raw = std::fs::read(&data_path).unwrap();
        raw[0] ^= 0x01;
        std::fs::write(&data_path, &raw).unwrap();
        let mut ro_dst = BlockStore::open_path(dst_dir.path(), true, None).unwrap();
        assert!(matches!(ro_dst.read_block(0, &mut out), Err(Error::HashMismatch { block: 0 })));
    }

    #[test]
    fn rebuild_l1_reconciles_data_length_and_caps() {
        let dir = tempfile::tempdir().unwrap();
        let bs = MIN_BLOCK_SIZE;
        assert!(matches!(
            BlockStore::open_path(dir.path(), false, Some((MAX_BLOCK_SIZE_BYTES + 1, bs))),
            Err(Error::InvalidGeometry(_))
        ));

        let size = bs as u64 * 3;
        let mut st = BlockStore::open_path(dir.path(), false, Some((size, bs))).unwrap();
        assert!(matches!(st.resize(MAX_BLOCK_SIZE_BYTES + 1), Err(Error::InvalidGeometry(_))));
        assert!(matches!(st.discard(0, MAX_DISCARD_BYTES + bs as u64), Err(Error::InvalidGeometry(_))));
        assert!(
            matches!(st.write_extent(0, &[], &[]), Err(Error::InvalidGeometry(ref m)) if m.contains("zero-length"))
        );
        assert!(matches!(st.discard(0, 0), Err(Error::InvalidGeometry(ref m)) if m.contains("zero-length")));

        let b0 = vec![0x11u8; bs as usize];
        let b1 = vec![0x22u8; bs as usize];
        let b2 = vec![0x33u8; bs as usize];
        let mut all = Vec::new();
        all.extend_from_slice(&b0);
        all.extend_from_slice(&b1);
        all.extend_from_slice(&b2);
        st.write_extent(0, &all, &[canonical_hash(&b0), canonical_hash(&b1), canonical_hash(&b2)]).unwrap();
        st.checkpoint().unwrap();
        drop(st);

        // Crash leaving `data` shorter than `l0_hdr.logical_size` mid-block 1.
        let data_path = dir.path().join("data");
        std::fs::OpenOptions::new().write(true).open(&data_path).unwrap().set_len(bs as u64 + 700).unwrap();
        let mut resumed = BlockStore::open_path(dir.path(), false, None).unwrap();
        resumed.rebuild_l1_from_l0(None).unwrap();
        assert_eq!(std::fs::metadata(&data_path).unwrap().len(), size);
        let mut expect_b1 = vec![0u8; bs as usize];
        expect_b1[..700].fill(0x22);
        let mut out = Vec::new();
        assert_eq!(resumed.read_block(0, &mut out).unwrap(), canonical_hash(&b0));
        assert_eq!(resumed.read_block(1, &mut out).unwrap(), canonical_hash(&expect_b1));
        assert_eq!(resumed.read_block(2, &mut out).unwrap(), HASH_ZERO);
        drop(resumed);

        // Crash leaving `data` longer than `l0_hdr.logical_size` (e.g. mid-shrink before data truncate).
        std::fs::OpenOptions::new().write(true).open(&data_path).unwrap().set_len(size + bs as u64).unwrap();
        let mut resumed2 = BlockStore::open_path(dir.path(), false, None).unwrap();
        resumed2.rebuild_l1_from_l0(None).unwrap();
        assert_eq!(std::fs::metadata(&data_path).unwrap().len(), size);
    }

    #[test]
    fn read_extent_slice_handles_tail_and_detects_bitrot() {
        let dir = tempfile::tempdir().unwrap();
        let bs = MIN_BLOCK_SIZE;
        let size = bs as u64 * 2 + 777;
        let mut st = BlockStore::open_path(dir.path(), false, Some((size, bs))).unwrap();

        let b0 = vec![0x11u8; bs as usize];
        let b1 = vec![0x22u8; bs as usize];
        let tail = vec![0x33u8; 777];
        let hashes = [canonical_hash(&b0), canonical_hash(&b1), canonical_hash(&tail)];
        let mut combined = Vec::new();
        combined.extend_from_slice(&b0);
        combined.extend_from_slice(&b1);
        combined.extend_from_slice(&tail);
        st.write_extent(0, &combined, &hashes).unwrap();
        st.checkpoint().unwrap();

        assert_eq!(st.read_extent_slice(0, &hashes).unwrap(), combined.as_slice());
        assert_eq!(st.read_extent_slice(2, &hashes[2..]).unwrap(), tail.as_slice());
        assert!(matches!(st.read_extent_slice(0, &[HASH_ZERO]), Err(Error::InvalidGeometry(_))));
        assert!(matches!(st.read_extent_slice(2, &hashes[..2]), Err(Error::InvalidGeometry(_))));

        // Corrupt a byte in block 1 and verify HashMismatch identifies block 1.
        drop(st);
        let data_path = dir.path().join("data");
        let mut raw = std::fs::read(&data_path).unwrap();
        raw[bs as usize + 10] ^= 0xFF;
        std::fs::write(&data_path, &raw).unwrap();
        let mut ro = BlockStore::open_path(dir.path(), true, None).unwrap();
        assert!(matches!(ro.read_extent_slice(0, &hashes), Err(Error::HashMismatch { block: 1 })));
    }

    #[test]
    fn resize_crash_recovery_truncates_oversized_l0_and_rehashes_partial_tail() {
        let dir = tempfile::tempdir().unwrap();
        let bs = MIN_BLOCK_SIZE;
        let bs_u = bs as usize;
        let orig_size = bs as u64 * 2 + 1234;
        let mut st = BlockStore::open_path(dir.path(), false, Some((orig_size, bs))).unwrap();

        let b0 = vec![0x11u8; bs_u];
        let b1 = vec![0x22u8; bs_u];
        let tail = vec![0x33u8; 1234];
        let h_b0 = canonical_hash(&b0);
        let h_b1 = canonical_hash(&b1);
        let h_tail = canonical_hash(&tail);
        let mut all = Vec::new();
        all.extend_from_slice(&b0);
        all.extend_from_slice(&b1);
        all.extend_from_slice(&tail);
        st.write_extent(0, &all, &[h_b0, h_b1, h_tail]).unwrap();
        st.checkpoint().unwrap();
        drop(st);

        // Simulate crash mid-grow after extending data + hashes and rehashing block 2, before
        // committing l0_hdr(new): header still records orig_size, hashes/data are oversized.
        let data_path = dir.path().join("data");
        let hashes_path = dir.path().join("hashes");
        let grown_size = bs as u64 * 4;
        std::fs::OpenOptions::new().write(true).open(&data_path).unwrap().set_len(grown_size).unwrap();
        let mut h_raw = std::fs::read(&hashes_path).unwrap();
        h_raw.resize(HEADER_LEN + 4 * HASH_LEN, 0);
        let mut padded_tail = tail.clone();
        padded_tail.resize(bs_u, 0);
        h_raw[HEADER_LEN + 2 * HASH_LEN..HEADER_LEN + 3 * HASH_LEN].copy_from_slice(&canonical_hash(&padded_tail));
        std::fs::write(&hashes_path, &h_raw).unwrap();

        assert!(matches!(BlockStore::open_path(dir.path(), true, None), Err(Error::Corrupt(_))));
        let mut rw = BlockStore::open_path(dir.path(), false, None).unwrap();
        rw.rebuild_l1_from_l0(None).unwrap();
        assert_eq!(std::fs::metadata(&data_path).unwrap().len(), orig_size);
        assert_eq!(std::fs::metadata(&hashes_path).unwrap().len(), (HEADER_LEN + 3 * HASH_LEN) as u64);
        let mut out = Vec::new();
        assert_eq!(rw.read_block(2, &mut out).unwrap(), h_tail);
        assert_eq!(out, tail);
        drop(rw);
        assert!(BlockStore::open_path(dir.path(), true, None).is_ok());

        // Simulate crash mid-shrink immediately after writing l0_hdr(new), before truncating
        // hashes/data or rehashing the new partial tail block 1.
        let shrunk_size = bs as u64 + 500;
        let new_hdr = ManifestHeader::new_l0(bs, GROUP_BLOCKS, shrunk_size).encode();
        let mut h_raw = std::fs::read(&hashes_path).unwrap();
        h_raw[..HEADER_LEN].copy_from_slice(&new_hdr);
        std::fs::write(&hashes_path, &h_raw).unwrap();

        assert!(matches!(BlockStore::open_path(dir.path(), true, None), Err(Error::Corrupt(_))));
        let mut rw2 = BlockStore::open_path(dir.path(), false, None).unwrap();
        rw2.rebuild_l1_from_l0(None).unwrap();
        assert_eq!(std::fs::metadata(&data_path).unwrap().len(), shrunk_size);
        assert_eq!(std::fs::metadata(&hashes_path).unwrap().len(), (HEADER_LEN + 2 * HASH_LEN) as u64);
        let h_shrunk_b1 = canonical_hash(&b1[..500]);
        assert_eq!(rw2.read_block(1, &mut out).unwrap(), h_shrunk_b1);
        assert_eq!(out, &b1[..500]);
        drop(rw2);
        assert!(BlockStore::open_path(dir.path(), true, None).is_ok());
    }

    #[test]
    fn verify_clean_l1_bitflip_data_bitflip_nonzero_in_zero_and_punched_hole() {
        let dir = tempfile::tempdir().unwrap();
        let bs = MIN_BLOCK_SIZE;
        let bs_u = bs as usize;
        // 20 full blocks + 777-byte partial tail (21 blocks, 2 L1 groups).
        let size = bs as u64 * 20 + 777;
        let mut st = BlockStore::open_path(dir.path(), false, Some((size, bs))).unwrap();

        let b0 = vec![0x11u8; bs_u];
        let b2 = vec![0x22u8; bs_u];
        let b17 = vec![0x44u8; bs_u];
        let tail = vec![0x77u8; 777];
        st.write_extent(0, &b0, &[canonical_hash(&b0)]).unwrap();
        st.write_extent(bs as u64 * 2, &b2, &[canonical_hash(&b2)]).unwrap();
        st.write_extent(bs as u64 * 17, &b17, &[canonical_hash(&b17)]).unwrap();
        st.write_extent(bs as u64 * 20, &tail, &[canonical_hash(&tail)]).unwrap();
        st.checkpoint().unwrap();
        drop(st);

        let mut ro = BlockStore::open_path(dir.path(), true, None).unwrap();
        let meta = ro.verify(VerifyMode::Metadata).unwrap();
        assert!(meta.is_ok(), "{meta:?}");
        assert_eq!(meta.groups_checked, 2);
        assert_eq!(meta.blocks_checked, 0);
        assert_eq!(meta.allocated_blocks, 4);
        assert_eq!(meta.zero_blocks, 17);

        let full = ro.verify(VerifyMode::FullData).unwrap();
        assert!(full.is_ok(), "{full:?}");
        assert_eq!(full.groups_checked, 2);
        assert_eq!(full.blocks_checked, 21);
        assert_eq!(full.allocated_blocks, 4);
        assert_eq!(full.zero_blocks, 17);
        drop(ro);

        let l1_path = dir.path().join("hashes.l1");
        let orig_l1 = std::fs::read(&l1_path).unwrap();
        let mut bad_l1 = orig_l1.clone();
        bad_l1[HEADER_LEN + HASH_LEN] ^= 0x80;
        std::fs::write(&l1_path, &bad_l1).unwrap();
        let mut ro = BlockStore::open_path(dir.path(), true, None).unwrap();
        let r = ro.verify(VerifyMode::Metadata).unwrap();
        assert!(!r.is_ok());
        assert_eq!(r.l1_mismatch_count, 1);
        assert_eq!(r.l1_mismatches, vec![1]);
        assert_eq!(r.data_mismatch_count, 0);
        drop(ro);
        std::fs::write(&l1_path, &orig_l1).unwrap();

        let data_path = dir.path().join("data");
        {
            let f = std::fs::OpenOptions::new().read(true).write(true).open(&data_path).unwrap();
            pwrite_all(&f, bs as u64 * 2 + 17, &[0x22 ^ 0x01]).unwrap();
            pwrite_all(&f, bs as u64 * 20 + 100, &[0x77 ^ 0x01]).unwrap();
        }
        let mut ro = BlockStore::open_path(dir.path(), true, None).unwrap();
        assert!(ro.verify(VerifyMode::Metadata).unwrap().is_ok());
        let r = ro.verify(VerifyMode::FullData).unwrap();
        assert_eq!(r.data_mismatch_count, 2);
        assert_eq!(r.data_mismatches, vec![2, 20]);
        drop(ro);
        {
            let f = std::fs::OpenOptions::new().read(true).write(true).open(&data_path).unwrap();
            pwrite_all(&f, bs as u64 * 2 + 17, &[0x22]).unwrap();
            pwrite_all(&f, bs as u64 * 20 + 100, &[0x77]).unwrap();
        }

        {
            let f = std::fs::OpenOptions::new().read(true).write(true).open(&data_path).unwrap();
            pwrite_all(&f, bs as u64 * 5 + 123, &[0xAB]).unwrap();
        }
        let mut ro = BlockStore::open_path(dir.path(), true, None).unwrap();
        let r = ro.verify(VerifyMode::FullData).unwrap();
        assert_eq!(r.data_mismatch_count, 1);
        assert_eq!(r.data_mismatches, vec![5]);
        drop(ro);
        {
            let f = std::fs::OpenOptions::new().read(true).write(true).open(&data_path).unwrap();
            pwrite_all(&f, bs as u64 * 5 + 123, &[0x00]).unwrap();
        }

        {
            let f = std::fs::OpenOptions::new().read(true).write(true).open(&data_path).unwrap();
            #[cfg(target_os = "linux")]
            {
                use rustix::fs::FallocateFlags;
                let _ = rustix::fs::fallocate(
                    &f,
                    FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE,
                    bs as u64 * 17,
                    bs as u64,
                );
            }
            #[cfg(not(target_os = "linux"))]
            {
                pwrite_all(&f, bs as u64 * 17, &vec![0u8; bs_u]).unwrap();
            }
        }
        let mut ro = BlockStore::open_path(dir.path(), true, None).unwrap();
        let r = ro.verify(VerifyMode::FullData).unwrap();
        assert_eq!(r.data_mismatch_count, 1);
        assert_eq!(r.data_mismatches, vec![17]);
        drop(ro);

        let big_dir = tempfile::tempdir().unwrap();
        let n_bad = (MAX_VERIFY_MISMATCHES + 10) as u64;
        let mut big = BlockStore::open_path(big_dir.path(), false, Some((n_bad * bs as u64, bs))).unwrap();
        let nonzero = vec![0x55u8; bs_u];
        let h_nz = canonical_hash(&nonzero);
        for b in 0..n_bad {
            big.write_extent(b * bs as u64, &nonzero, &[h_nz]).unwrap();
        }
        big.checkpoint().unwrap();
        drop(big);
        {
            let f = std::fs::OpenOptions::new().read(true).write(true).open(big_dir.path().join("data")).unwrap();
            for b in 0..n_bad {
                pwrite_all(&f, b * bs as u64, &[0x55 ^ 0xFF]).unwrap();
            }
        }
        let mut ro_big = BlockStore::open_path(big_dir.path(), true, None).unwrap();
        let rep = ro_big.verify(VerifyMode::FullData).unwrap();
        assert_eq!(rep.data_mismatch_count, n_bad);
        assert_eq!(rep.data_mismatches.len(), MAX_VERIFY_MISMATCHES);
        assert_eq!(rep.data_mismatches[0], 0);
        assert_eq!(rep.data_mismatches[MAX_VERIFY_MISMATCHES - 1], (MAX_VERIFY_MISMATCHES - 1) as u64);

        // Concurrent external geometry change after open is caught by verify().
        let mut rw_resize = BlockStore::open_path(big_dir.path(), false, None).unwrap();
        rw_resize.resize(bs as u64).unwrap();
        drop(rw_resize);
        assert!(matches!(ro_big.verify(VerifyMode::Metadata), Err(Error::Corrupt(_))));
    }

    #[test]
    fn copy_to_and_flush_dirty_nosync_produce_verify_clean_store() {
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let bs = MIN_BLOCK_SIZE;
        let bs_u = bs as usize;
        // 33 full blocks + partial tail spans 3 L1 groups with mid-group nosync flushes.
        let size = bs as u64 * 33 + 513;

        let mut src = BlockStore::open_path(src_dir.path(), false, Some((size, bs))).unwrap();
        let b0 = vec![0x11u8; bs_u];
        let b1 = vec![0x22u8; bs_u];
        let b16 = vec![0x33u8; bs_u];
        let tail = vec![0x44u8; 513];
        src.write_extent(0, &b0, &[canonical_hash(&b0)]).unwrap();
        src.flush_dirty_nosync().unwrap();
        assert!(src.dirty_l0.is_empty());
        assert!(src.header_dirty, "nosync flush must keep header_dirty set until checkpoint");
        assert!(matches!(src.verify(VerifyMode::Metadata), Err(Error::InvalidGeometry(_))));

        // Second half of group 0 + group 1 + partial tail, then exact-boundary nosync flush before checkpoint.
        src.write_extent(bs as u64, &b1, &[canonical_hash(&b1)]).unwrap();
        src.write_extent(bs as u64 * 16, &b16, &[canonical_hash(&b16)]).unwrap();
        src.write_extent(bs as u64 * 33, &tail, &[canonical_hash(&tail)]).unwrap();
        src.flush_dirty_nosync().unwrap();
        assert!(src.dirty_l0.is_empty() && src.header_dirty);
        src.checkpoint().unwrap();
        assert!(!src.header_dirty);
        let src_rep = src.verify(VerifyMode::FullData).unwrap();
        assert!(src_rep.is_ok(), "{src_rep:?}");

        // Seed dst with stale blocks so copy_to exercises both writes and discards.
        let mut dst = BlockStore::open_path(dst_dir.path(), false, Some((size, bs))).unwrap();
        let stale = vec![0xEEu8; bs_u];
        let h_stale = canonical_hash(&stale);
        dst.write_extent(bs as u64 * 2, &stale, &[h_stale]).unwrap();
        dst.write_extent(bs as u64 * 17, &stale, &[h_stale]).unwrap();
        dst.checkpoint().unwrap();

        src.copy_to(&mut dst, None).unwrap();
        assert!(!dst.header_dirty);
        let dst_rep = dst.verify(VerifyMode::FullData).unwrap();
        assert_eq!(dst_rep, src_rep);
        assert_eq!(dst.read_hash_range(0, 0, 34).unwrap(), src.read_hash_range(0, 0, 34).unwrap());
        assert_eq!(dst.read_hash_range(1, 0, 3).unwrap(), src.read_hash_range(1, 0, 3).unwrap());

        drop(dst);
        let mut ro_dst = BlockStore::open_path(dst_dir.path(), true, None).unwrap();
        assert_eq!(ro_dst.verify(VerifyMode::FullData).unwrap(), src_rep);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn large_sparse_store_copy_rebuild_verify_and_min_corruption() {
        use crate::hash::DEFAULT_BLOCK_SIZE;
        use std::time::{Duration, Instant};

        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let bs = DEFAULT_BLOCK_SIZE;
        let bs_u = bs as usize;
        // 1 TiB logical size: 16,777,216 blocks and 1,048,576 L1 groups.
        let size: u64 = 1u64 << 40;
        let n_blocks = size / u64::from(bs);
        let n_groups = n_blocks / u64::from(GROUP_BLOCKS);

        let mut src = BlockStore::open_path(src_dir.path(), false, Some((size, bs))).unwrap();
        let b_first = vec![0xA5u8; bs_u];
        let b_last = vec![0x5Au8; bs_u];
        let h_first = canonical_hash(&b_first);
        let h_last = canonical_hash(&b_last);
        src.write_extent(0, &b_first, &[h_first]).unwrap();
        src.write_extent((n_blocks - 1) * u64::from(bs), &b_last, &[h_last]).unwrap();
        src.checkpoint().unwrap();

        let jumped = src.next_l1_data_group(256).unwrap().expect("last group must be found");
        assert!(jumped > 256 && jumped < n_groups, "expected sparse jump near tail, got {jumped}");

        let mut dst = BlockStore::open_path(dst_dir.path(), false, Some((0, bs))).unwrap();
        let t0 = Instant::now();
        src.copy_to(&mut dst, None).unwrap();
        assert!(t0.elapsed() < Duration::from_secs(1), "sparse 1 TiB copy_to took {:?}", t0.elapsed());

        let mut out = Vec::new();
        assert_eq!(dst.read_block(0, &mut out).unwrap(), h_first);
        assert_eq!(out, b_first);
        assert_eq!(dst.read_block(n_blocks - 1, &mut out).unwrap(), h_last);
        assert_eq!(out, b_last);
        assert_eq!(dst.read_block(n_blocks / 2, &mut out).unwrap(), HASH_ZERO);

        let t0 = Instant::now();
        dst.rebuild_l1_from_l0(None).unwrap();
        assert!(t0.elapsed() < Duration::from_secs(1), "sparse 1 TiB rebuild_l1_from_l0 took {:?}", t0.elapsed());

        let t0 = Instant::now();
        let meta = dst.verify(VerifyMode::Metadata).unwrap();
        assert!(t0.elapsed() < Duration::from_secs(1), "sparse 1 TiB verify(Metadata) took {:?}", t0.elapsed());
        assert!(meta.is_ok(), "{meta:?}");
        assert_eq!(meta.groups_checked, n_groups);
        assert_eq!(meta.allocated_blocks, 2);
        assert_eq!(meta.zero_blocks, n_blocks - 2);

        let t0 = Instant::now();
        let full = dst.verify(VerifyMode::FullData).unwrap();
        assert!(t0.elapsed() < Duration::from_secs(1), "sparse 1 TiB verify(FullData) took {:?}", t0.elapsed());
        assert!(full.is_ok(), "{full:?}");
        assert_eq!(full.blocks_checked, n_blocks);
        assert_eq!(full.allocated_blocks, 2);
        assert_eq!(full.zero_blocks, n_blocks - 2);

        // Corrupt a non-zero hashes.l1 entry over a sparse hashes hole: min() must catch it.
        let mid_g = n_groups / 2;
        {
            let f = std::fs::OpenOptions::new().read(true).write(true).open(dst_dir.path().join("hashes.l1")).unwrap();
            pwrite_all(&f, HEADER_LEN as u64 + mid_g * HASH_LEN as u64, &[0xCC; HASH_LEN]).unwrap();
        }
        let t0 = Instant::now();
        let r = dst.verify(VerifyMode::Metadata).unwrap();
        assert!(t0.elapsed() < Duration::from_secs(1));
        assert_eq!(r.l1_mismatch_count, 1);
        assert_eq!(r.l1_mismatches, vec![mid_g]);

        // rebuild_l1_from_l0 must wipe that stray L1 garbage sparsely in < 1s.
        let t0 = Instant::now();
        dst.rebuild_l1_from_l0(None).unwrap();
        assert!(t0.elapsed() < Duration::from_secs(1));
        assert!(dst.verify(VerifyMode::Metadata).unwrap().is_ok());

        // Corrupt a non-zero hashes (L0) entry over a sparse hashes.l1 hole: min() must catch it.
        let mid_g2 = n_groups / 3;
        let bad_blk = mid_g2 * u64::from(GROUP_BLOCKS) + 5;
        {
            let f = std::fs::OpenOptions::new().read(true).write(true).open(dst_dir.path().join("hashes")).unwrap();
            pwrite_all(&f, HEADER_LEN as u64 + bad_blk * HASH_LEN as u64, &[0xDD; HASH_LEN]).unwrap();
        }
        let t0 = Instant::now();
        let r = dst.verify(VerifyMode::Metadata).unwrap();
        assert!(t0.elapsed() < Duration::from_secs(1));
        assert_eq!(r.l1_mismatch_count, 1);
        assert_eq!(r.l1_mismatches, vec![mid_g2]);
        let r_full = dst.verify(VerifyMode::FullData).unwrap();
        assert_eq!(r_full.data_mismatch_count, 1);
        assert_eq!(r_full.data_mismatches, vec![bad_blk]);

        // Truncating data far below logical_size must zero sparse L0 entries in < 1s.
        {
            let f = std::fs::OpenOptions::new().read(true).write(true).open(dst_dir.path().join("data")).unwrap();
            f.set_len(u64::from(bs)).unwrap();
        }
        let t0 = Instant::now();
        dst.rebuild_l1_from_l0(None).unwrap();
        assert!(t0.elapsed() < Duration::from_secs(1));
        let rep = dst.verify(VerifyMode::FullData).unwrap();
        assert!(rep.is_ok(), "{rep:?}");
        assert_eq!(rep.allocated_blocks, 1);
        assert_eq!(dst.read_block(n_blocks - 1, &mut out).unwrap(), HASH_ZERO);
    }

    #[test]
    fn copy_to_and_rebuild_l1_honor_cancel_and_discard_stale_dst_over_src_hole() {
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let bs = MIN_BLOCK_SIZE;
        let bs_u = bs as usize;
        // 512 groups spans multiple 4 KiB pages in both `hashes` and `hashes.l1`.
        let n_groups = 512u64;
        let size = n_groups * u64::from(GROUP_BLOCKS) * u64::from(bs);

        let mut src = BlockStore::open_path(src_dir.path(), false, Some((size, bs))).unwrap();
        let b0 = vec![0x11u8; bs_u];
        let h0 = canonical_hash(&b0);
        src.write_extent(0, &b0, &[h0]).unwrap();
        src.checkpoint().unwrap();

        let mut dst = BlockStore::open_path(dst_dir.path(), false, Some((size, bs))).unwrap();
        let stale_blk = 400u64 * u64::from(GROUP_BLOCKS) + 3;
        let stale = vec![0xEEu8; bs_u];
        dst.write_extent(stale_blk * u64::from(bs), &stale, &[canonical_hash(&stale)]).unwrap();
        dst.checkpoint().unwrap();

        // Pre-cancelled copy_to and rebuild_l1_from_l0 return Error::Cancelled immediately.
        let cancelled = AtomicBool::new(true);
        assert!(matches!(src.copy_to(&mut dst, Some(&cancelled)), Err(Error::Cancelled)));
        assert!(matches!(dst.rebuild_l1_from_l0(Some(&cancelled)), Err(Error::Cancelled)));

        // Uncancelled copy_to must still discard dst's stale block at group 400 even though src
        // has a sparse hole there.
        src.copy_to(&mut dst, None).unwrap();
        let mut out = Vec::new();
        assert_eq!(dst.read_block(0, &mut out).unwrap(), h0);
        assert_eq!(dst.read_block(stale_blk, &mut out).unwrap(), HASH_ZERO);
        assert!(dst.verify(VerifyMode::FullData).unwrap().is_ok());

        // Asymmetric manifest corruption in group 400 is caught on all platforms.
        {
            let f = std::fs::OpenOptions::new().read(true).write(true).open(dst_dir.path().join("hashes.l1")).unwrap();
            pwrite_all(&f, HEADER_LEN as u64 + 400 * HASH_LEN as u64, &[0xAB; HASH_LEN]).unwrap();
        }
        let r = dst.verify(VerifyMode::Metadata).unwrap();
        assert_eq!(r.l1_mismatches, vec![400]);
        dst.rebuild_l1_from_l0(None).unwrap();
        assert!(dst.verify(VerifyMode::Metadata).unwrap().is_ok());

        {
            let f = std::fs::OpenOptions::new().read(true).write(true).open(dst_dir.path().join("hashes")).unwrap();
            pwrite_all(&f, HEADER_LEN as u64 + stale_blk * HASH_LEN as u64, &[0xCD; HASH_LEN]).unwrap();
        }
        let r = dst.verify(VerifyMode::Metadata).unwrap();
        assert_eq!(r.l1_mismatches, vec![400]);
    }

    #[test]
    fn rebuild_l1_from_l0_truncated_data_is_cancel_safe_and_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let bs = MIN_BLOCK_SIZE;
        let bs_u = bs as usize;
        let bs_u64 = u64::from(bs);
        let far_blk = 5000u64;
        let tail_blk = far_blk + 1;
        let tail_len = 500usize;
        let logical_size = tail_blk * bs_u64 + tail_len as u64;

        let mut store = BlockStore::open_path(dir.path(), false, Some((logical_size, bs))).unwrap();
        let b0 = vec![0x11u8; bs_u];
        let mut b1 = vec![0x22u8; bs_u];
        b1[1234..].fill(0x33);
        let b2 = vec![0x44u8; bs_u];
        let b_far = vec![0x55u8; bs_u];
        let b_tail = vec![0x66u8; tail_len];

        let h0 = canonical_hash(&b0);
        store.write_extent(0, &b0, &[h0]).unwrap();
        store.write_extent(bs_u64, &b1, &[canonical_hash(&b1)]).unwrap();
        store.write_extent(2 * bs_u64, &b2, &[canonical_hash(&b2)]).unwrap();
        store.write_extent(far_blk * bs_u64, &b_far, &[canonical_hash(&b_far)]).unwrap();
        store.write_extent(tail_blk * bs_u64, &b_tail, &[canonical_hash(&b_tail)]).unwrap();
        store.checkpoint().unwrap();
        assert!(store.verify(VerifyMode::FullData).unwrap().is_ok());

        // Truncate `data` mid-way through block 1 so recovery must rehash block 1 over 1234 bytes
        // + trailing zeros and zero L0 entries for blocks 2..=tail_blk.
        let truncated_len = bs_u64 + 1234;
        {
            let f = std::fs::OpenOptions::new().read(true).write(true).open(dir.path().join("data")).unwrap();
            f.set_len(truncated_len).unwrap();
        }

        let cancel = AtomicBool::new(false);
        let err = store.rebuild_l1_from_l0_impl(Some(&cancel), || cancel.store(true, Ordering::Release)).unwrap_err();
        assert!(matches!(err, Error::Cancelled), "got {err:?}");

        // `data` must still be truncated, `hashes.l1` invalidated, strict open must fail, and the
        // far L0 entry must still be non-zero (proving cancellation occurred mid-zero).
        assert_eq!(std::fs::metadata(dir.path().join("data")).unwrap().len(), truncated_len);
        assert_eq!(std::fs::metadata(dir.path().join("hashes.l1")).unwrap().len(), 0);
        assert!(matches!(BlockStore::open_path(dir.path(), true, None), Err(Error::Corrupt(_))));
        assert_ne!(store.read_hash_range(0, far_blk, 1).unwrap()[0], HASH_ZERO);
        drop(store);

        // Reopen writable and finish recovery without cancel: must restore exact hashes and pass FullData.
        let mut recovered = BlockStore::open_path(dir.path(), false, None).unwrap();
        recovered.rebuild_l1_from_l0(None).unwrap();
        assert_eq!(std::fs::metadata(dir.path().join("data")).unwrap().len(), logical_size);

        let mut expected_b1 = vec![0u8; bs_u];
        expected_b1[..1234].copy_from_slice(&b1[..1234]);
        let expected_h1 = canonical_hash(&expected_b1);

        let mut out = Vec::new();
        assert_eq!(recovered.read_block(0, &mut out).unwrap(), h0);
        assert_eq!(out, b0);
        assert_eq!(recovered.read_block(1, &mut out).unwrap(), expected_h1);
        assert_eq!(out, expected_b1);
        assert_eq!(recovered.read_block(2, &mut out).unwrap(), HASH_ZERO);
        assert_eq!(recovered.read_block(far_blk, &mut out).unwrap(), HASH_ZERO);
        assert_eq!(recovered.read_block(tail_blk, &mut out).unwrap(), HASH_ZERO);

        let rep = recovered.verify(VerifyMode::FullData).unwrap();
        assert!(rep.is_ok(), "{rep:?}");
        assert_eq!(rep.allocated_blocks, 2);

        drop(recovered);
        let mut strict = BlockStore::open_path(dir.path(), true, None).unwrap();
        assert!(strict.verify(VerifyMode::FullData).unwrap().is_ok());
    }

    #[test]
    fn copy_to_all_zero_fast_path_dirty_dst_and_sequential_fallback() {
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let bs = MIN_BLOCK_SIZE;
        let bs_u = bs as usize;
        let gb = u64::from(GROUP_BLOCKS);
        let n_groups = 1024u64;
        let size = n_groups * gb * u64::from(bs);

        let mut src = BlockStore::open_path(src_dir.path(), false, Some((size, bs))).unwrap();
        assert!(src.all_zero);
        let b_src = vec![0x3Au8; bs_u];
        let h_src = canonical_hash(&b_src);
        src.write_extent(0, &b_src, &[h_src]).unwrap();
        assert!(!src.all_zero);
        src.checkpoint().unwrap();

        // Fresh init_new -> resize (grow + shrink + grow) + discard preserves all_zero fast path.
        let mut dst = BlockStore::open_path(dst_dir.path(), false, Some((0, bs))).unwrap();
        assert!(dst.all_zero);
        dst.resize(size + u64::from(bs)).unwrap();
        dst.resize(size).unwrap();
        dst.discard(0, u64::from(bs)).unwrap();
        assert!(dst.all_zero);
        assert!(matches!(DstL1Cursor::build(&dst, MAX_DST_L1_RANGES, None).unwrap(), DstL1Cursor::AllZero));

        src.copy_to(&mut dst, None).unwrap();
        assert!(!dst.all_zero);
        assert!(dst.verify(VerifyMode::FullData).unwrap().is_ok());

        // Reopen existing -> all_zero is false; seed both on-disk and unflushed dirty_l0 stale groups
        // spaced > 4 KiB apart in hashes.l1 so both Ranges and cap-triggered Sequential paths execute.
        drop(dst);
        let mut dst2 = BlockStore::open_path(dst_dir.path(), false, None).unwrap();
        assert!(!dst2.all_zero);
        let stale = vec![0xCCu8; bs_u];
        let h_stale = canonical_hash(&stale);
        let stale_groups = [300u64, 600, 900];
        for &g in &stale_groups[..2] {
            dst2.write_extent(g * gb * u64::from(bs), &stale, &[h_stale]).unwrap();
        }
        dst2.checkpoint().unwrap();
        // Leave group 900 unflushed in dirty_l0 so pre-copy collection must include it too.
        dst2.write_extent(stale_groups[2] * gb * u64::from(bs), &stale, &[h_stale]).unwrap();

        assert!(matches!(DstL1Cursor::build(&dst2, MAX_DST_L1_RANGES, None).unwrap(), DstL1Cursor::Ranges { .. }));
        assert!(matches!(DstL1Cursor::build(&dst2, 0, None).unwrap(), DstL1Cursor::Sequential));
        #[cfg(target_os = "linux")]
        assert!(matches!(DstL1Cursor::build(&dst2, 1, None).unwrap(), DstL1Cursor::Sequential));

        // First verify Sequential fallback discards all three stale groups.
        src.copy_to_inner(&mut dst2, None, 0).unwrap();
        let mut out = Vec::new();
        assert_eq!(dst2.read_block(0, &mut out).unwrap(), h_src);
        for &g in &stale_groups {
            assert_eq!(dst2.read_block(g * gb, &mut out).unwrap(), HASH_ZERO);
        }
        assert!(dst2.verify(VerifyMode::FullData).unwrap().is_ok());

        // Re-seed unflushed dirty_l0 stale group and verify Ranges path discards it too.
        dst2.write_extent(stale_groups[2] * gb * u64::from(bs), &stale, &[h_stale]).unwrap();
        src.copy_to(&mut dst2, None).unwrap();
        assert_eq!(dst2.read_block(stale_groups[2] * gb, &mut out).unwrap(), HASH_ZERO);
        assert!(dst2.verify(VerifyMode::FullData).unwrap().is_ok());
    }

    #[test]
    fn zero_file_range_sparse_batches_extents_preserves_boundaries_and_honors_cancel() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sparse.bin");
        let unit = 64 * 1024usize;
        let total = 10 * unit;
        let f = std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&path).unwrap();
        f.set_len(total as u64).unwrap();

        let seed = |f: &File| {
            for i in 0..5usize {
                let off = (i * 2 * unit) as u64;
                pwrite_all(f, off, &vec![0xA1 + i as u8; unit]).unwrap();
            }
        };
        seed(&f);

        // Partial head overlap inside extent 0 and partial tail overlap inside extent 4 across
        // 5 extents with `batch_cap = 2` (3 scan-then-punch batches).
        let start = (unit / 2 + 123) as u64;
        let end = (8 * unit + 4096 + 77) as u64;
        let mut chunks = 0usize;
        zero_file_range_sparse_with_batch(&f, start, end, 2, None, &mut || chunks += 1).unwrap();
        assert!(chunks >= 1);

        let mut got = vec![0u8; total];
        pread_exact(&f, 0, &mut got).unwrap();
        assert!(got[..start as usize].iter().all(|&b| b == 0xA1), "head before `start` must remain untouched");
        assert!(got[start as usize..end as usize].iter().all(|&b| b == 0), "`start..end` must be zeroed");
        assert!(got[end as usize..9 * unit].iter().all(|&b| b == 0xA5), "tail after `end` must remain untouched");

        // Pre-set cancel aborts during the scan phase with zero chunks punched.
        seed(&f);
        let cancel_scan = AtomicBool::new(true);
        let mut scan_chunks = 0usize;
        let err = zero_file_range_sparse_with_batch(&f, start, end, 2, Some(&cancel_scan), &mut || scan_chunks += 1)
            .unwrap_err();
        assert!(matches!(err, Error::Cancelled));
        assert_eq!(scan_chunks, 0);
        let mut probe = [0u8; 16];
        pread_exact(&f, 8 * unit as u64, &mut probe).unwrap();
        assert_eq!(probe, [0xA5; 16]);

        // Cancel inside `on_chunk` aborts mid-punch before reaching later batches.
        let cancel_punch = AtomicBool::new(false);
        let err = zero_file_range_sparse_with_batch(&f, start, end, 2, Some(&cancel_punch), &mut || {
            cancel_punch.store(true, Ordering::Release);
        })
        .unwrap_err();
        assert!(matches!(err, Error::Cancelled));
        pread_exact(&f, 8 * unit as u64, &mut probe).unwrap();
        assert_eq!(probe, [0xA5; 16], "later batch extent must remain untouched after cancel");
    }
}
