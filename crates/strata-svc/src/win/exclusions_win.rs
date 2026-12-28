//! Win32 shadow-copy cluster exclusion collector: `$BadClus:$Bad` (via volume handle),
//! built-in system files (`pagefile.sys`, `swapfile.sys`, `hiberfil.sys`, `DumpStack.log.tmp`,
//! `Memory.dmp`, VSS diff-area), `FilesNotToSnapshot` registry rules, and user `excludeGlobs`.

use std::collections::BTreeSet;
use std::mem::{offset_of, size_of};
use std::ops::{ControlFlow, Range};
use std::ptr::null;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::bail;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_HANDLE_EOF, ERROR_INVALID_FUNCTION, ERROR_MORE_DATA,
    ERROR_NO_MORE_ITEMS, ERROR_NOT_SUPPORTED, ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION, ERROR_SUCCESS,
    GENERIC_READ,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, GetFileAttributesW, GetFileInformationByHandle,
    INVALID_FILE_ATTRIBUTES, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows_sys::Win32::System::Ioctl::{
    FSCTL_GET_RETRIEVAL_POINTERS, RETRIEVAL_POINTERS_BUFFER, RETRIEVAL_POINTERS_BUFFER_0, STARTING_VCN_INPUT_BUFFER,
};
use windows_sys::Win32::System::Registry::{REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ, RegEnumValueW};

use crate::exclusions::{
    BUILTIN_VOLUME_EXCLUSIONS, ExclusionSet, SnapshotExclusionRule, parse_files_not_to_snapshot_entry,
    wildcard_match_ci,
};
use crate::file_cbt::{MAX_EXTENT_MAP_ENTRIES, RetrievalExtent, RetrievalExtents};
use crate::win::{
    FILE_SHARE_ALL, FindHandle, OwnedHandle, OwnedRegKey, device_io_control, from_wide, last_win32_error,
    open_existing_raw, to_wide, win32_io_error,
};

const MAX_WALK_DEPTH: usize = 64;
// Bound optional `FilesNotToSnapshot` / `excludeGlobs` traversal so hostile or heavily fragmented
// user-writable directories cannot stall an open VSS snapshot or spike RAM (~16 MiB at 1M ranges).
const MAX_EXCLUSION_WALK_ENTRIES: usize = 100_000;
const MAX_EXCLUSION_RANGES: usize = 1_000_000;
// 64 KiB, 8-byte aligned for `RETRIEVAL_POINTERS_BUFFER`.
const RETRIEVAL_BUF_WORDS: usize = 8_192;
const MAX_PROFILE_SUBKEY_CHARS: usize = 4_096;

fn expand_env_string(raw: &str) -> Option<String> {
    let wide = to_wide(raw);
    let mut cap = 260usize;
    loop {
        let mut buf = vec![0u16; cap];
        // SAFETY: `wide` is NUL-terminated UTF-16 and `buf` holds `cap` writable `u16` elements.
        let needed = unsafe { ExpandEnvironmentStringsW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if needed == 0 {
            return None;
        }
        if needed > buf.len() {
            cap = needed.min(32_768);
            if needed > 32_768 {
                return None;
            }
            continue;
        }
        return Some(from_wide(&buf[..needed]));
    }
}

fn expand_single_env_var(var: &str) -> Option<String> {
    let token = format!("%{var}%");
    let expanded = expand_env_string(&token)?;
    if expanded.eq_ignore_ascii_case(&token) { None } else { Some(expanded) }
}

fn decode_utf16_bytes(bytes: &[u8]) -> Vec<u16> {
    bytes.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect()
}

fn parse_reg_multi_sz(bytes: &[u8]) -> Vec<String> {
    let units = decode_utf16_bytes(bytes);
    let mut out = Vec::new();
    for slice in units.split(|&c| c == 0) {
        if slice.is_empty() {
            break;
        }
        out.push(String::from_utf16_lossy(slice));
    }
    out
}

fn collect_user_profiles() -> Vec<String> {
    if let Some(settings) = OwnedRegKey::open_hklm_read(r"SYSTEM\CurrentControlSet\Services\Vss\Settings")
        && settings.query_dword("DisableUserProfileExpansion").ok().flatten().unwrap_or(0) != 0
    {
        return Vec::new();
    }

    let Some(profile_list) = OwnedRegKey::open_hklm_read(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList")
    else {
        return Vec::new();
    };

    let mut profiles = Vec::new();
    let mut name_buf = Vec::new();

    for idx in 0..=u32::MAX {
        match profile_list.enum_subkey_into(idx, &mut name_buf, MAX_PROFILE_SUBKEY_CHARS) {
            Ok(None) => break,
            Ok(Some(_)) => {}
            Err(ERROR_MORE_DATA) => continue,
            Err(_) => break,
        }
        if let Some(sub) = profile_list.open_subkey_read(&name_buf)
            && let Some(reg) = sub.query_string("ProfileImagePath").ok().flatten()
            && !reg.value.is_empty()
        {
            let path = if reg.expand_sz || reg.value.contains('%') {
                expand_env_string(&reg.value).unwrap_or(reg.value)
            } else {
                reg.value
            };
            if !path.is_empty() {
                profiles.push(path);
            }
        }
    }
    profiles
}

fn read_files_not_to_snapshot_entries() -> Vec<String> {
    let Some(key) = OwnedRegKey::open_hklm_read(r"SYSTEM\CurrentControlSet\Control\BackupRestore\FilesNotToSnapshot")
    else {
        return Vec::new();
    };

    let mut entries = Vec::new();
    let mut idx = 0u32;
    let mut name_buf = vec![0u16; 256];
    let mut data_buf = vec![0u8; 4096];

    loop {
        let mut name_len = name_buf.len() as u32;
        let mut data_len = data_buf.len() as u32;
        let mut val_type = 0u32;
        // SAFETY: `key` is an open `HKEY`; `name_buf` and `data_buf` are writable for `name_len`/`data_len`.
        let status = unsafe {
            RegEnumValueW(
                key.as_raw(),
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null(),
                &mut val_type,
                data_buf.as_mut_ptr(),
                &mut data_len,
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status == ERROR_MORE_DATA {
            let mut grew = false;
            if (data_len as usize) > data_buf.len() && (data_len as usize) <= 1024 * 1024 {
                data_buf.resize(data_len as usize, 0);
                grew = true;
            }
            if name_buf.len() < 4096 && !grew {
                name_buf.resize(name_buf.len() * 2, 0);
                grew = true;
            }
            if grew {
                continue;
            }
        }
        idx += 1;
        if status != ERROR_SUCCESS {
            continue;
        }
        let slice = &data_buf[..(data_len as usize).min(data_buf.len())];
        match val_type {
            REG_MULTI_SZ => entries.extend(parse_reg_multi_sz(slice)),
            REG_SZ | REG_EXPAND_SZ => {
                let s = from_wide(&decode_utf16_bytes(slice));
                if !s.is_empty() {
                    entries.push(s);
                }
            }
            _ => {}
        }
    }
    entries
}

enum RetrievalErr {
    Cancelled,
    Truncated,
    Win32(u32),
}

enum RetrievalOutcome {
    Complete,
    EmptyFirstPage,
    StoppedEarly,
}

fn query_retrieval_pointers_raw(
    handle: &OwnedHandle,
    scratch: &mut [u64],
    cancel: Option<&AtomicBool>,
    mut on_extent: impl FnMut(RetrievalExtent) -> ControlFlow<()>,
) -> Result<RetrievalOutcome, RetrievalErr> {
    let header_len = offset_of!(RETRIEVAL_POINTERS_BUFFER, Extents);
    let elem_len = size_of::<RETRIEVAL_POINTERS_BUFFER_0>();
    let buf_bytes = std::mem::size_of_val(scratch);
    let mut input = STARTING_VCN_INPUT_BUFFER { StartingVcn: 0 };
    let mut saw_any_page = false;

    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(RetrievalErr::Cancelled);
        }
        // SAFETY: `input` is initialized and `scratch` is 8-byte aligned and writable for `buf_bytes`.
        let (returned, more) = match unsafe {
            device_io_control(
                handle,
                None,
                FSCTL_GET_RETRIEVAL_POINTERS,
                (&raw const input).cast(),
                size_of::<STARTING_VCN_INPUT_BUFFER>() as u32,
                scratch.as_mut_ptr().cast(),
                buf_bytes as u32,
            )
        } {
            Ok(n) => (n, false),
            Err((ERROR_HANDLE_EOF, _)) => {
                return Ok(if saw_any_page { RetrievalOutcome::Complete } else { RetrievalOutcome::EmptyFirstPage });
            }
            Err((ERROR_MORE_DATA, n)) => (n, true),
            Err((err, _)) => return Err(RetrievalErr::Win32(err)),
        };

        saw_any_page = true;
        let returned = returned as usize;
        if returned < header_len || returned > buf_bytes {
            return Err(RetrievalErr::Truncated);
        }
        let base = scratch.as_ptr().cast::<u8>();
        // SAFETY: `scratch` has length `buf_bytes >= returned >= header_len` (16 bytes on x64),
        // covering `ExtentCount` (offset 0, `u32`).
        let extent_count = unsafe { std::ptr::read_unaligned(base.cast::<u32>()) } as usize;
        // SAFETY: `offset_of!(RETRIEVAL_POINTERS_BUFFER, StartingVcn) + size_of::<i64>() <= header_len <= returned <= buf_bytes`.
        let starting_vcn = unsafe {
            std::ptr::read_unaligned(base.add(offset_of!(RETRIEVAL_POINTERS_BUFFER, StartingVcn)).cast::<i64>())
        };
        let max_fit = (returned - header_len) / elem_len;
        if extent_count > max_fit {
            return Err(RetrievalErr::Truncated);
        }

        let mut prev_vcn = starting_vcn;
        for i in 0..extent_count {
            // SAFETY: `i < extent_count <= max_fit` implies `header_len + (i + 1) * elem_len <= returned <= buf_bytes`.
            let ext = unsafe {
                std::ptr::read_unaligned(base.add(header_len + i * elem_len).cast::<RETRIEVAL_POINTERS_BUFFER_0>())
            };
            if prev_vcn < 0 || ext.NextVcn < prev_vcn {
                return Err(RetrievalErr::Truncated);
            }
            let run_clusters = ext.NextVcn - prev_vcn;
            if run_clusters > 0 {
                let lcn = if ext.Lcn < 0 { None } else { Some(ext.Lcn as u64) };
                if on_extent(RetrievalExtent { vcn_start: prev_vcn as u64, cluster_count: run_clusters as u64, lcn })
                    .is_break()
                {
                    return Ok(RetrievalOutcome::StoppedEarly);
                }
            }
            prev_vcn = ext.NextVcn;
        }

        if !more {
            break;
        }
        if extent_count == 0 || prev_vcn <= input.StartingVcn {
            return Err(RetrievalErr::Truncated);
        }
        input.StartingVcn = prev_vcn;
    }
    Ok(RetrievalOutcome::Complete)
}

pub fn query_retrieval_extents_cancellable(
    handle: &OwnedHandle,
    file_size: u64,
    cancel: &AtomicBool,
) -> anyhow::Result<RetrievalExtents> {
    let mut scratch = vec![0u64; RETRIEVAL_BUF_WORDS];
    let mut extents = Vec::new();
    match query_retrieval_pointers_raw(handle, &mut scratch, Some(cancel), |ext| {
        if extents.len() >= MAX_EXTENT_MAP_ENTRIES {
            return ControlFlow::Break(());
        }
        extents.push(ext);
        ControlFlow::Continue(())
    }) {
        Ok(RetrievalOutcome::StoppedEarly) => {
            log::warn!(
                "FSCTL_GET_RETRIEVAL_POINTERS exceeded {MAX_EXTENT_MAP_ENTRIES} extents; failing closed to full checksum resync"
            );
            Ok(RetrievalExtents::Unsupported)
        }
        Ok(RetrievalOutcome::EmptyFirstPage) if file_size > 0 => Ok(RetrievalExtents::Resident),
        Ok(RetrievalOutcome::EmptyFirstPage | RetrievalOutcome::Complete) => Ok(RetrievalExtents::Mapped(extents)),
        Err(RetrievalErr::Cancelled) => bail!("file retrieval extent query cancelled"),
        Err(RetrievalErr::Truncated) => {
            log::warn!(
                "FSCTL_GET_RETRIEVAL_POINTERS returned truncated/malformed extent page; failing closed to full checksum resync"
            );
            Ok(RetrievalExtents::Unsupported)
        }
        Err(RetrievalErr::Win32(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED)) => Ok(RetrievalExtents::Unsupported),
        Err(RetrievalErr::Win32(err)) => {
            Err(anyhow::Error::new(win32_io_error(err)).context("FSCTL_GET_RETRIEVAL_POINTERS"))
        }
    }
}

#[derive(Clone, Copy)]
enum ExclusionLimit {
    WalkEntries,
    Ranges,
}

struct ExclusionCollector<'a> {
    shadow_root: &'a str,
    cluster_bytes: u64,
    scratch: Vec<u64>,
    ranges: Vec<Range<u64>>,
    cancel: &'a AtomicBool,
    enforce_limits: bool,
    walk_entries: usize,
    limit_hit: Option<ExclusionLimit>,
}

impl<'a> ExclusionCollector<'a> {
    fn new(shadow_root: &'a str, cluster_bytes: u64, cancel: &'a AtomicBool) -> Self {
        Self {
            shadow_root,
            cluster_bytes,
            scratch: vec![0u64; RETRIEVAL_BUF_WORDS],
            ranges: Vec::new(),
            cancel,
            enforce_limits: false,
            walk_entries: 0,
            limit_hit: None,
        }
    }

    fn check_cancel(&self) -> anyhow::Result<()> {
        if self.cancel.load(Ordering::Acquire) {
            bail!("volume exclusion collection cancelled");
        }
        Ok(())
    }

    fn is_capped(&self) -> bool {
        self.enforce_limits && self.limit_hit.is_some()
    }

    fn consume_walk_entry(&mut self) -> bool {
        if !self.enforce_limits {
            return true;
        }
        if self.limit_hit.is_some() {
            return false;
        }
        if self.walk_entries >= MAX_EXCLUSION_WALK_ENTRIES {
            self.limit_hit = Some(ExclusionLimit::WalkEntries);
            return false;
        }
        self.walk_entries += 1;
        true
    }

    fn query_retrieval_pointers(&mut self, handle: &OwnedHandle) -> Result<(), RetrievalErr> {
        let cluster_bytes = self.cluster_bytes;
        let enforce_limits = self.enforce_limits;
        let ranges = &mut self.ranges;
        let ranges_before = ranges.len();
        let outcome = query_retrieval_pointers_raw(handle, &mut self.scratch, Some(self.cancel), |ext| {
            if let Some(lcn) = ext.lcn {
                let start = lcn.saturating_mul(cluster_bytes);
                let len = ext.cluster_count.saturating_mul(cluster_bytes);
                let end = start.saturating_add(len);
                if end > start {
                    if enforce_limits && ranges.len() >= MAX_EXCLUSION_RANGES {
                        return ControlFlow::Break(());
                    }
                    ranges.push(start..end);
                }
            }
            ControlFlow::Continue(())
        })?;
        if matches!(outcome, RetrievalOutcome::StoppedEarly) {
            // Drop partial extents from the capped file so it is backed up intact rather than half-zeroed.
            ranges.truncate(ranges_before);
            self.limit_hit = Some(ExclusionLimit::Ranges);
        }
        Ok(())
    }

    fn collect_bad_clusters(&mut self, live_vol_dev: &str) -> anyhow::Result<()> {
        self.check_cancel()?;
        // NTFS forbids `CreateFileW` on `\$BadClus:$Bad`; issuing `FSCTL_GET_RETRIEVAL_POINTERS`
        // directly on the volume handle with `SeManageVolumePrivilege` returns `$BadClus:$Bad` extents.
        let shadow_err = match open_existing_raw(self.shadow_root, GENERIC_READ, FILE_SHARE_ALL, 0) {
            Ok(h) => match self.query_retrieval_pointers(&h) {
                Ok(()) | Err(RetrievalErr::Truncated) => return Ok(()),
                Err(RetrievalErr::Cancelled) => bail!("volume exclusion collection cancelled"),
                Err(RetrievalErr::Win32(err)) => err,
            },
            Err(err) => err,
        };

        self.check_cancel()?;
        let live_trimmed = live_vol_dev.trim_end_matches('\\');
        match open_existing_raw(live_trimmed, GENERIC_READ, FILE_SHARE_ALL, 0) {
            Ok(h) => match self.query_retrieval_pointers(&h) {
                Ok(()) | Err(RetrievalErr::Truncated) => {}
                Err(RetrievalErr::Cancelled) => bail!("volume exclusion collection cancelled"),
                Err(RetrievalErr::Win32(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED)) => {
                    log::debug!("volume {live_trimmed} does not support volume-handle $BadClus query (non-NTFS)");
                }
                Err(RetrievalErr::Win32(err)) => {
                    log::warn!(
                        "FSCTL_GET_RETRIEVAL_POINTERS($BadClus:$Bad) failed on both shadow (win32 error {shadow_err}) and live volume {live_trimmed} (win32 error {err})"
                    );
                }
            },
            Err(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) => {
                log::debug!("volume {live_trimmed} does not support volume-handle $BadClus query (non-NTFS)");
            }
            Err(err) => {
                log::warn!(
                    "FSCTL_GET_RETRIEVAL_POINTERS($BadClus:$Bad) failed on both shadow (win32 error {shadow_err}) and live volume {live_trimmed} (win32 error {err})"
                );
            }
        }
        Ok(())
    }

    fn collect_file_extents(&mut self, full_path: &str) -> anyhow::Result<()> {
        self.check_cancel()?;
        if self.is_capped() {
            return Ok(());
        }
        // `FILE_FLAG_OPEN_REPARSE_POINT` prevents following symlinks/junctions out of the shadow copy.
        let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
        let open_res = open_existing_raw(full_path, GENERIC_READ, FILE_SHARE_ALL, flags).or_else(|err| {
            if err == ERROR_ACCESS_DENIED {
                open_existing_raw(full_path, FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, flags)
            } else {
                Err(err)
            }
        });
        let handle = match open_res {
            Ok(h) => h,
            Err(err) => {
                if !matches!(err, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
                    log::debug!("skipping exclusion file {full_path}: CreateFileW error {err}");
                }
                return Ok(());
            }
        };

        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `handle` is an open Win32 file/directory handle and `info` is a writable stack local.
        if unsafe { GetFileInformationByHandle(handle.as_raw(), &mut info) } == 0 {
            log::debug!("GetFileInformationByHandle({full_path}) failed: error {}", last_win32_error());
            return Ok(());
        }
        if (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 {
            return Ok(());
        }
        // Excluding clusters of a hard-linked file would zero data shared with non-excluded links.
        if info.nNumberOfLinks > 1 {
            log::debug!(
                "skipping cluster exclusion for hard-linked file {full_path} (nNumberOfLinks={})",
                info.nNumberOfLinks
            );
            return Ok(());
        }

        match self.query_retrieval_pointers(&handle) {
            Ok(()) | Err(RetrievalErr::Truncated) => {}
            Err(RetrievalErr::Cancelled) => bail!("volume exclusion collection cancelled"),
            Err(RetrievalErr::Win32(err))
                if !matches!(
                    err,
                    ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION
                ) =>
            {
                log::debug!("FSCTL_GET_RETRIEVAL_POINTERS({full_path}) error {err}");
            }
            Err(RetrievalErr::Win32(_)) => {}
        }
        Ok(())
    }

    fn walk_all_files(&mut self, rel_dir: &str, depth: usize) -> anyhow::Result<()> {
        self.check_cancel()?;
        if self.is_capped() || depth >= MAX_WALK_DEPTH {
            return Ok(());
        }
        let pattern = format!(r"{}\*", join_shadow(self.shadow_root, rel_dir));
        let mut data = WIN32_FIND_DATAW::default();
        let Ok(find) = FindHandle::open(&pattern, &mut data) else {
            return Ok(());
        };

        loop {
            self.check_cancel()?;
            if self.is_capped() {
                break;
            }
            let name = from_wide(&data.cFileName);
            if name != "." && name != ".." {
                if !self.consume_walk_entry() {
                    break;
                }
                if (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
                    let child_rel = join_rel(rel_dir, &name);
                    if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                        self.walk_all_files(&child_rel, depth + 1)?;
                    } else {
                        self.collect_file_extents(&join_shadow(self.shadow_root, &child_rel))?;
                    }
                    if self.is_capped() {
                        break;
                    }
                }
            }
            match find.next(&mut data) {
                Ok(true) => {}
                Ok(false) => break,
                Err(err) => {
                    log::debug!("FindNextFileW under {rel_dir}: error {err}");
                    break;
                }
            }
        }
        Ok(())
    }

    fn walk_leaf(&mut self, rel_dir: &str, leaf: &str, recursive: bool, depth: usize) -> anyhow::Result<()> {
        self.check_cancel()?;
        if self.is_capped() || depth >= MAX_WALK_DEPTH {
            return Ok(());
        }
        if !recursive && !has_wildcard(leaf) {
            if !self.consume_walk_entry() {
                return Ok(());
            }
            let target = join_shadow(self.shadow_root, &join_rel(rel_dir, leaf));
            return self.collect_file_extents(&target);
        }

        if !self.consume_walk_entry() {
            return Ok(());
        }
        let pattern = format!(r"{}\*", join_shadow(self.shadow_root, rel_dir));
        let mut data = WIN32_FIND_DATAW::default();
        let Ok(find) = FindHandle::open(&pattern, &mut data) else {
            return Ok(());
        };

        loop {
            self.check_cancel()?;
            if self.is_capped() {
                break;
            }
            let name = from_wide(&data.cFileName);
            if name != "." && name != ".." {
                if !self.consume_walk_entry() {
                    break;
                }
                if (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
                    let child_rel = join_rel(rel_dir, &name);
                    let matches = leaf == "*.*" || wildcard_match_ci(leaf, &name);
                    if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                        if recursive {
                            if leaf == "*" || leaf == "*.*" || matches {
                                self.walk_all_files(&child_rel, depth + 1)?;
                            } else {
                                self.walk_leaf(&child_rel, leaf, true, depth + 1)?;
                            }
                        }
                    } else if matches {
                        self.collect_file_extents(&join_shadow(self.shadow_root, &child_rel))?;
                    }
                    if self.is_capped() {
                        break;
                    }
                }
            }
            if !matches!(find.next(&mut data), Ok(true)) {
                break;
            }
        }
        Ok(())
    }

    fn walk_rule(&mut self, rel_dir: &str, segs: &[&str], recursive: bool, depth: usize) -> anyhow::Result<()> {
        self.check_cancel()?;
        if self.is_capped() || depth >= MAX_WALK_DEPTH || segs.is_empty() {
            return Ok(());
        }
        if segs.len() == 1 {
            return self.walk_leaf(rel_dir, segs[0], recursive, depth);
        }

        let seg = segs[0];
        let rest = &segs[1..];
        if !has_wildcard(seg) {
            if !self.consume_walk_entry() {
                return Ok(());
            }
            let next_rel = join_rel(rel_dir, seg);
            let full = join_shadow(self.shadow_root, &next_rel);
            let wide = to_wide(&full);
            // SAFETY: `wide` is a NUL-terminated UTF-16 path string valid for this call.
            let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
            if attrs != INVALID_FILE_ATTRIBUTES
                && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0
                && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0
            {
                self.walk_rule(&next_rel, rest, recursive, depth + 1)?;
            }
            return Ok(());
        }

        if !self.consume_walk_entry() {
            return Ok(());
        }
        let pattern = format!(r"{}\*", join_shadow(self.shadow_root, rel_dir));
        let mut data = WIN32_FIND_DATAW::default();
        let Ok(find) = FindHandle::open(&pattern, &mut data) else {
            return Ok(());
        };
        loop {
            self.check_cancel()?;
            if self.is_capped() {
                break;
            }
            let name = from_wide(&data.cFileName);
            if name != "." && name != ".." {
                if !self.consume_walk_entry() {
                    break;
                }
                if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
                    && (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0
                    && wildcard_match_ci(seg, &name)
                {
                    let next_rel = join_rel(rel_dir, &name);
                    self.walk_rule(&next_rel, rest, recursive, depth + 1)?;
                    if self.is_capped() {
                        break;
                    }
                }
            }
            if !matches!(find.next(&mut data), Ok(true)) {
                break;
            }
        }
        Ok(())
    }
}

fn join_shadow(shadow_root: &str, rel: &str) -> String {
    if rel.is_empty() { shadow_root.to_string() } else { format!(r"{shadow_root}\{rel}") }
}

fn join_rel(dir: &str, child: &str) -> String {
    if dir.is_empty() { child.to_string() } else { format!(r"{dir}\{child}") }
}

fn has_wildcard(seg: &str) -> bool {
    seg.contains('*') || seg.contains('?')
}

fn parse_extra_glob(raw: &str, drive_letter: Option<char>, user_profiles: &[String]) -> Vec<SnapshotExclusionRule> {
    let rules = parse_files_not_to_snapshot_entry(raw, drive_letter, user_profiles, expand_single_env_var);
    if !rules.is_empty() {
        return rules;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with(['\\', '/', '$', '%']) {
        return Vec::new();
    }
    let b = trimmed.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return Vec::new();
    }
    parse_files_not_to_snapshot_entry(&format!(r"\{trimmed}"), drive_letter, user_profiles, expand_single_env_var)
}

fn resolve_volume_drive_letters(volume_guid: &str) -> Vec<char> {
    strata_disk::win::query_volume_mount_points(volume_guid)
        .into_iter()
        .filter_map(|mount| crate::config::volume_drive_letter(&mount))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

pub fn collect_volume_exclusions(
    shadow_dev: &str,
    volume_guid: &str,
    drive_letter: Option<char>,
    cluster_bytes: u64,
    logical_size: u64,
    extra_globs: &[String],
    cancel: &AtomicBool,
) -> anyhow::Result<ExclusionSet> {
    if cancel.load(Ordering::Acquire) {
        bail!("volume exclusion collection cancelled");
    }
    if cluster_bytes == 0 || logical_size == 0 {
        return Ok(ExclusionSet::empty());
    }
    let shadow_root = shadow_dev.trim_end_matches('\\');
    let mut collector = ExclusionCollector::new(shadow_root, cluster_bytes, cancel);
    let mut seen: BTreeSet<(String, bool)> = BTreeSet::new();

    // Collect required `$BadClus:$Bad` media-error masking and core OS/VSS exclusions before
    // enforcing optional traversal/range limits so user-writable directories cannot starve them.
    collector.collect_bad_clusters(volume_guid)?;
    for &pat in BUILTIN_VOLUME_EXCLUSIONS {
        collector.check_cancel()?;
        let key = (pat.to_ascii_lowercase(), false);
        if !seen.insert(key) {
            continue;
        }
        let segs: Vec<&str> = pat.split('\\').filter(|s| !s.is_empty()).collect();
        collector.walk_rule("", &segs, false, 0)?;
    }

    // Resolve mounted drive letters from `volume_guid` so `\\?\Volume{uuid}\` sources still match
    // `%SystemRoot%`, `%SystemDrive%`, `%ProgramData%`, and `$UserProfile$` rules.
    let mut target_drives: BTreeSet<char> = resolve_volume_drive_letters(volume_guid).into_iter().collect();
    if let Some(d) = drive_letter {
        target_drives.insert(d.to_ascii_uppercase());
    }
    let drive_targets: Vec<Option<char>> =
        if target_drives.is_empty() { vec![None] } else { target_drives.into_iter().map(Some).collect() };

    let user_profiles = collect_user_profiles();
    let fnts_entries = read_files_not_to_snapshot_entries();
    let mut optional_rules = Vec::new();
    for &dl in &drive_targets {
        for entry in &fnts_entries {
            optional_rules.extend(parse_files_not_to_snapshot_entry(entry, dl, &user_profiles, expand_single_env_var));
        }
        for glob in extra_globs {
            optional_rules.extend(parse_extra_glob(glob, dl, &user_profiles));
        }
    }

    collector.enforce_limits = true;
    for rule in optional_rules {
        collector.check_cancel()?;
        if collector.is_capped() {
            break;
        }
        let key = (rule.relative_pattern.to_ascii_lowercase(), rule.recursive);
        if !seen.insert(key) {
            continue;
        }
        if collector.ranges.len() >= MAX_EXCLUSION_RANGES {
            collector.limit_hit = Some(ExclusionLimit::Ranges);
            break;
        }
        let segs: Vec<&str> = rule.relative_pattern.split('\\').filter(|s| !s.is_empty()).collect();
        collector.walk_rule("", &segs, rule.recursive, 0)?;
    }

    if let Some(limit) = collector.limit_hit {
        match limit {
            ExclusionLimit::WalkEntries => log::warn!(
                "volume {volume_guid}: optional exclusion walk reached {MAX_EXCLUSION_WALK_ENTRIES} entries; skipping remaining optional exclusions and backing up remaining files intact"
            ),
            ExclusionLimit::Ranges => log::warn!(
                "volume {volume_guid}: optional exclusion extent count reached {MAX_EXCLUSION_RANGES} ranges; skipping remaining optional exclusions and backing up remaining files intact"
            ),
        }
    }

    Ok(ExclusionSet::from_ranges(collector.ranges, logical_size))
}
