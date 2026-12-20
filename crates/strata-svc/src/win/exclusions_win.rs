//! Win32 shadow-copy cluster exclusion collector: `$BadClus:$Bad` (via volume handle),
//! built-in system files (`pagefile.sys`, `swapfile.sys`, `hiberfil.sys`, `DumpStack.log.tmp`,
//! `Memory.dmp`, VSS diff-area), `FilesNotToSnapshot` registry rules, and user `excludeGlobs`.

use std::collections::BTreeSet;
use std::mem::{offset_of, size_of};
use std::ops::Range;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_HANDLE_EOF, ERROR_INVALID_FUNCTION, ERROR_MORE_DATA,
    ERROR_NO_MORE_FILES, ERROR_NO_MORE_ITEMS, ERROR_NOT_SUPPORTED, ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION,
    ERROR_SUCCESS, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FIND_FIRST_EX_LARGE_FETCH, FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW,
    FindNextFileW, GetFileAttributesW, GetFileInformationByHandle, GetVolumePathNamesForVolumeNameW,
    INVALID_FILE_ATTRIBUTES, OPEN_EXISTING, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    FSCTL_GET_RETRIEVAL_POINTERS, RETRIEVAL_POINTERS_BUFFER, RETRIEVAL_POINTERS_BUFFER_0, STARTING_VCN_INPUT_BUFFER,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ, RegCloseKey, RegEnumKeyExW,
    RegEnumValueW, RegOpenKeyExW, RegQueryValueExW,
};
use windows_sys::core::{PCWSTR, w};

use crate::exclusions::{
    BUILTIN_VOLUME_EXCLUSIONS, ExclusionSet, SnapshotExclusionRule, parse_files_not_to_snapshot_entry,
    wildcard_match_ci,
};
use crate::win::{OwnedHandle, from_wide, last_win32_error, to_wide};

const MAX_WALK_DEPTH: usize = 64;
const RETRIEVAL_BUF_WORDS: usize = 8_192; // 64 KiB, 8-byte aligned

struct RegKey(HKEY);

impl RegKey {
    fn open_hklm(subkey: PCWSTR) -> Option<Self> {
        let mut hkey: HKEY = null_mut();
        // SAFETY: `HKEY_LOCAL_MACHINE` is a predefined root handle and `subkey` is NUL-terminated UTF-16.
        let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ, &mut hkey) };
        if status == ERROR_SUCCESS && !hkey.is_null() { Some(Self(hkey)) } else { None }
    }

    fn open_subkey(&self, name: &[u16]) -> Option<Self> {
        let mut hkey: HKEY = null_mut();
        // SAFETY: `self.0` is an open registry key and `name` is NUL-terminated UTF-16.
        let status = unsafe { RegOpenKeyExW(self.0, name.as_ptr(), 0, KEY_READ, &mut hkey) };
        if status == ERROR_SUCCESS && !hkey.is_null() { Some(Self(hkey)) } else { None }
    }

    fn as_raw(&self) -> HKEY {
        self.0
    }
}

impl Drop for RegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was opened via `RegOpenKeyExW` and is closed once.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

struct FindHandle(HANDLE);

impl FindHandle {
    fn open(pattern: &[u16], data: &mut WIN32_FIND_DATAW) -> Result<Self, u32> {
        // SAFETY: `pattern` is NUL-terminated UTF-16 and `data` is a writable `WIN32_FIND_DATAW`.
        let h = unsafe {
            FindFirstFileExW(
                pattern.as_ptr(),
                FindExInfoBasic,
                (data as *mut WIN32_FIND_DATAW).cast(),
                FindExSearchNameMatch,
                null(),
                FIND_FIRST_EX_LARGE_FETCH,
            )
        };
        if h.is_null() || h == INVALID_HANDLE_VALUE { Err(last_win32_error()) } else { Ok(Self(h)) }
    }

    fn next(&self, data: &mut WIN32_FIND_DATAW) -> bool {
        // SAFETY: `self.0` is a valid search handle from `FindFirstFileExW`.
        unsafe { FindNextFileW(self.0, data) != 0 }
    }
}

impl Drop for FindHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid search handle closed once with `FindClose`.
        unsafe {
            FindClose(self.0);
        }
    }
}

fn expand_env_string(raw: &str) -> Option<String> {
    let wide = to_wide(raw);
    let mut cap = 260usize;
    loop {
        let mut buf = vec![0u16; cap];
        // SAFETY: `wide` is NUL-terminated UTF-16 and `buf` holds `cap` `u16` elements.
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

fn query_reg_dword(key: &RegKey, value_name: PCWSTR) -> Option<u32> {
    let mut val_type = 0u32;
    let mut val = 0u32;
    let mut cb = size_of::<u32>() as u32;
    // SAFETY: `key` is valid, `value_name` is NUL-terminated UTF-16, and `val` has size 4 bytes.
    let status =
        unsafe { RegQueryValueExW(key.as_raw(), value_name, null(), &mut val_type, (&raw mut val).cast(), &mut cb) };
    if status == ERROR_SUCCESS && val_type == REG_DWORD && cb == 4 { Some(val) } else { None }
}

fn query_reg_string(key: &RegKey, value_name: PCWSTR) -> Option<String> {
    let mut val_type = 0u32;
    let mut cb = 0u32;
    // SAFETY: Sizing query with null output buffer.
    let status = unsafe { RegQueryValueExW(key.as_raw(), value_name, null(), &mut val_type, null_mut(), &mut cb) };
    if status != ERROR_SUCCESS || cb == 0 || cb > 65_536 || !matches!(val_type, REG_SZ | REG_EXPAND_SZ) {
        return None;
    }
    let mut buf = vec![0u8; cb as usize];
    // SAFETY: `buf` is writable for `cb` bytes.
    let status =
        unsafe { RegQueryValueExW(key.as_raw(), value_name, null(), &mut val_type, buf.as_mut_ptr(), &mut cb) };
    if status != ERROR_SUCCESS {
        return None;
    }
    let s = from_wide(&decode_utf16_bytes(&buf[..(cb as usize).min(buf.len())]));
    if val_type == REG_EXPAND_SZ || s.contains('%') { expand_env_string(&s).or(Some(s)) } else { Some(s) }
}

fn collect_user_profiles() -> Vec<String> {
    if let Some(settings) = RegKey::open_hklm(w!(r"SYSTEM\CurrentControlSet\Services\Vss\Settings"))
        && query_reg_dword(&settings, w!("DisableUserProfileExpansion")).unwrap_or(0) != 0
    {
        return Vec::new();
    }

    let Some(profile_list) = RegKey::open_hklm(w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList")) else {
        return Vec::new();
    };

    let mut profiles = Vec::new();
    let mut idx = 0u32;
    let mut name_buf = vec![0u16; 256];

    loop {
        let mut name_len = name_buf.len() as u32;
        // SAFETY: `profile_list` is open and `name_buf` holds `name_len` UTF-16 code units.
        let status = unsafe {
            RegEnumKeyExW(
                profile_list.as_raw(),
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status == ERROR_MORE_DATA && name_buf.len() < 4096 {
            name_buf.resize(name_buf.len() * 2, 0);
            continue;
        }
        idx += 1;
        if status != ERROR_SUCCESS {
            continue;
        }
        let subkey_len = (name_len as usize).min(name_buf.len().saturating_sub(1));
        let mut subkey_wide = Vec::with_capacity(subkey_len + 1);
        subkey_wide.extend_from_slice(&name_buf[..subkey_len]);
        subkey_wide.push(0);
        if let Some(sub) = profile_list.open_subkey(&subkey_wide)
            && let Some(path) = query_reg_string(&sub, w!("ProfileImagePath"))
            && !path.is_empty()
        {
            profiles.push(path);
        }
    }
    profiles
}

fn read_files_not_to_snapshot_entries() -> Vec<String> {
    let Some(key) = RegKey::open_hklm(w!(r"SYSTEM\CurrentControlSet\Control\BackupRestore\FilesNotToSnapshot")) else {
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
        // SAFETY: `key` is open; `name_buf` and `data_buf` are writable for their reported lengths.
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

fn query_retrieval_pointers(handle: HANDLE, cluster_bytes: u64, ranges: &mut Vec<Range<u64>>) -> Result<(), u32> {
    let header_len = offset_of!(RETRIEVAL_POINTERS_BUFFER, Extents);
    let elem_len = size_of::<RETRIEVAL_POINTERS_BUFFER_0>();
    let mut out_words = vec![0u64; RETRIEVAL_BUF_WORDS];
    let mut input = STARTING_VCN_INPUT_BUFFER { StartingVcn: 0 };

    loop {
        let mut returned = 0u32;
        // SAFETY: `handle` is valid, `input` is initialized, and `out_words` is 8-byte aligned and writable.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_GET_RETRIEVAL_POINTERS,
                (&raw const input).cast(),
                size_of::<STARTING_VCN_INPUT_BUFFER>() as u32,
                out_words.as_mut_ptr().cast(),
                (out_words.len() * size_of::<u64>()) as u32,
                &mut returned,
                null_mut(),
            )
        };
        let more = if ok != 0 {
            false
        } else {
            let err = last_win32_error();
            if err == ERROR_HANDLE_EOF {
                return Ok(());
            }
            if err == ERROR_MORE_DATA {
                true
            } else {
                return Err(err);
            }
        };

        if (returned as usize) < header_len {
            break;
        }
        let base = out_words.as_ptr().cast::<u8>();
        // SAFETY: `returned >= header_len` (16 bytes on x64), so `ExtentCount` and `StartingVcn` are valid.
        let extent_count = unsafe { std::ptr::read_unaligned(base.cast::<u32>()) } as usize;
        // SAFETY: `StartingVcn` lies at `offset_of!(RETRIEVAL_POINTERS_BUFFER, StartingVcn) < header_len`.
        let starting_vcn = unsafe {
            std::ptr::read_unaligned(base.add(offset_of!(RETRIEVAL_POINTERS_BUFFER, StartingVcn)).cast::<i64>())
        };
        let max_fit = (returned as usize - header_len) / elem_len;
        let n = extent_count.min(max_fit);

        let mut prev_vcn = starting_vcn;
        for i in 0..n {
            // SAFETY: `header_len + (i + 1) * elem_len <= returned <= buffer byte length`.
            let ext = unsafe {
                std::ptr::read_unaligned(base.add(header_len + i * elem_len).cast::<RETRIEVAL_POINTERS_BUFFER_0>())
            };
            let run_clusters = ext.NextVcn.saturating_sub(prev_vcn);
            if ext.Lcn >= 0 && run_clusters > 0 {
                let start = (ext.Lcn as u64).saturating_mul(cluster_bytes);
                let len = (run_clusters as u64).saturating_mul(cluster_bytes);
                let end = start.saturating_add(len);
                if end > start {
                    ranges.push(start..end);
                }
            }
            prev_vcn = ext.NextVcn;
        }

        if !more || n == 0 || prev_vcn <= input.StartingVcn {
            break;
        }
        input.StartingVcn = prev_vcn;
    }
    Ok(())
}

fn open_volume_for_badclus(device_path: &str) -> Result<OwnedHandle, u32> {
    let wide = to_wide(device_path);
    // SAFETY: `wide` is NUL-terminated UTF-16.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    // SAFETY: `CreateFileW` returns either `INVALID_HANDLE_VALUE` or a newly owned volume handle.
    unsafe { OwnedHandle::from_raw(raw) }.ok_or_else(last_win32_error)
}

fn collect_bad_clusters(shadow_root: &str, live_vol_dev: &str, cluster_bytes: u64, ranges: &mut Vec<Range<u64>>) {
    // NTFS forbids `CreateFileW` on `\$BadClus:$Bad`; issuing `FSCTL_GET_RETRIEVAL_POINTERS`
    // directly on the volume handle with `SeManageVolumePrivilege` returns `$BadClus:$Bad` extents.
    let shadow_attempt =
        open_volume_for_badclus(shadow_root).and_then(|h| query_retrieval_pointers(h.as_raw(), cluster_bytes, ranges));
    if shadow_attempt.is_ok() {
        return;
    }

    let live_trimmed = live_vol_dev.trim_end_matches('\\');
    match open_volume_for_badclus(live_trimmed)
        .and_then(|h| query_retrieval_pointers(h.as_raw(), cluster_bytes, ranges))
    {
        Ok(()) => {}
        Err(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) => {
            log::debug!("volume {live_trimmed} does not support volume-handle $BadClus query (non-NTFS)");
        }
        Err(err) => {
            log::warn!(
                "FSCTL_GET_RETRIEVAL_POINTERS($BadClus:$Bad) failed on both shadow ({shadow_attempt:?}) and live volume {live_trimmed} (win32 error {err})"
            );
        }
    }
}

fn collect_file_extents(full_path: &str, cluster_bytes: u64, ranges: &mut Vec<Range<u64>>) {
    let wide = to_wide(full_path);
    let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
    // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_FLAG_OPEN_REPARSE_POINT` prevents following symlinks/junctions.
    let mut raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            flags,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE && last_win32_error() == ERROR_ACCESS_DENIED {
        // SAFETY: Retry with `FILE_READ_ATTRIBUTES` for files with restrictive DACLs.
        raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                flags,
                null_mut(),
            )
        };
    }
    // SAFETY: `CreateFileW` returns either `INVALID_HANDLE_VALUE` or a newly owned file handle.
    let Some(handle) = (unsafe { OwnedHandle::from_raw(raw) }) else {
        let err = last_win32_error();
        if !matches!(err, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
            log::debug!("skipping exclusion file {full_path}: CreateFileW error {err}");
        }
        return;
    };

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is valid and `info` is writable.
    if unsafe { GetFileInformationByHandle(handle.as_raw(), &mut info) } != 0
        && (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0
    {
        return;
    }

    if let Err(err) = query_retrieval_pointers(handle.as_raw(), cluster_bytes, ranges)
        && !matches!(err, ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
    {
        log::debug!("FSCTL_GET_RETRIEVAL_POINTERS({full_path}) error {err}");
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

fn walk_all_files(shadow_root: &str, rel_dir: &str, depth: usize, cluster_bytes: u64, ranges: &mut Vec<Range<u64>>) {
    if depth >= MAX_WALK_DEPTH {
        return;
    }
    let pattern = to_wide(&format!(r"{}\*", join_shadow(shadow_root, rel_dir)));
    let mut data = WIN32_FIND_DATAW::default();
    let Ok(find) = FindHandle::open(&pattern, &mut data) else {
        return;
    };

    loop {
        let name = from_wide(&data.cFileName);
        if name != "." && name != ".." && (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
            let child_rel = join_rel(rel_dir, &name);
            if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                walk_all_files(shadow_root, &child_rel, depth + 1, cluster_bytes, ranges);
            } else {
                collect_file_extents(&join_shadow(shadow_root, &child_rel), cluster_bytes, ranges);
            }
        }
        if !find.next(&mut data) {
            let err = last_win32_error();
            if err != ERROR_NO_MORE_FILES {
                log::debug!("FindNextFileW under {rel_dir}: error {err}");
            }
            break;
        }
    }
}

fn walk_leaf(
    shadow_root: &str,
    rel_dir: &str,
    leaf: &str,
    recursive: bool,
    depth: usize,
    cluster_bytes: u64,
    ranges: &mut Vec<Range<u64>>,
) {
    if depth >= MAX_WALK_DEPTH {
        return;
    }
    if !recursive && !has_wildcard(leaf) {
        let target = join_shadow(shadow_root, &join_rel(rel_dir, leaf));
        let wide = to_wide(&target);
        // SAFETY: `wide` is NUL-terminated UTF-16.
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attrs != INVALID_FILE_ATTRIBUTES && (attrs & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) == 0
        {
            collect_file_extents(&target, cluster_bytes, ranges);
        }
        return;
    }

    let pattern = to_wide(&format!(r"{}\*", join_shadow(shadow_root, rel_dir)));
    let mut data = WIN32_FIND_DATAW::default();
    let Ok(find) = FindHandle::open(&pattern, &mut data) else {
        return;
    };

    loop {
        let name = from_wide(&data.cFileName);
        if name != "." && name != ".." && (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
            let child_rel = join_rel(rel_dir, &name);
            let matches = leaf == "*.*" || wildcard_match_ci(leaf, &name);
            if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                if recursive {
                    if leaf == "*" || leaf == "*.*" || matches {
                        walk_all_files(shadow_root, &child_rel, depth + 1, cluster_bytes, ranges);
                    } else {
                        walk_leaf(shadow_root, &child_rel, leaf, true, depth + 1, cluster_bytes, ranges);
                    }
                }
            } else if matches {
                collect_file_extents(&join_shadow(shadow_root, &child_rel), cluster_bytes, ranges);
            }
        }
        if !find.next(&mut data) {
            break;
        }
    }
}

fn walk_rule(
    shadow_root: &str,
    rel_dir: &str,
    segs: &[&str],
    recursive: bool,
    depth: usize,
    cluster_bytes: u64,
    ranges: &mut Vec<Range<u64>>,
) {
    if depth >= MAX_WALK_DEPTH || segs.is_empty() {
        return;
    }
    if segs.len() == 1 {
        walk_leaf(shadow_root, rel_dir, segs[0], recursive, depth, cluster_bytes, ranges);
        return;
    }

    let seg = segs[0];
    let rest = &segs[1..];
    if !has_wildcard(seg) {
        let next_rel = join_rel(rel_dir, seg);
        let full = join_shadow(shadow_root, &next_rel);
        let wide = to_wide(&full);
        // SAFETY: `wide` is NUL-terminated UTF-16.
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attrs != INVALID_FILE_ATTRIBUTES
            && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0
            && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0
        {
            walk_rule(shadow_root, &next_rel, rest, recursive, depth + 1, cluster_bytes, ranges);
        }
        return;
    }

    let pattern = to_wide(&format!(r"{}\*", join_shadow(shadow_root, rel_dir)));
    let mut data = WIN32_FIND_DATAW::default();
    let Ok(find) = FindHandle::open(&pattern, &mut data) else {
        return;
    };
    loop {
        let name = from_wide(&data.cFileName);
        if name != "."
            && name != ".."
            && (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
            && (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0
            && wildcard_match_ci(seg, &name)
        {
            let next_rel = join_rel(rel_dir, &name);
            walk_rule(shadow_root, &next_rel, rest, recursive, depth + 1, cluster_bytes, ranges);
        }
        if !find.next(&mut data) {
            break;
        }
    }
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
    let guid_with_slash =
        if volume_guid.ends_with('\\') { volume_guid.to_string() } else { format!(r"{volume_guid}\") };
    let wide_guid = to_wide(&guid_with_slash);
    let mut cap = 260usize;
    loop {
        let mut buf = vec![0u16; cap];
        let mut returned = 0u32;
        // SAFETY: `wide_guid` is NUL-terminated UTF-16 and `buf` holds `cap` `u16` elements.
        let ok = unsafe {
            GetVolumePathNamesForVolumeNameW(wide_guid.as_ptr(), buf.as_mut_ptr(), buf.len() as u32, &mut returned)
        };
        if ok == 0 {
            if last_win32_error() == ERROR_MORE_DATA && (returned as usize) > buf.len() && (returned as usize) <= 32_768
            {
                cap = returned as usize;
                continue;
            }
            return Vec::new();
        }
        let used = (returned as usize).min(buf.len());
        let mut letters = BTreeSet::new();
        for slice in buf[..used].split(|&c| c == 0) {
            if slice.is_empty() {
                break;
            }
            let mount = String::from_utf16_lossy(slice);
            if let Some(d) = crate::config::volume_drive_letter(&mount) {
                letters.insert(d);
            }
        }
        return letters.into_iter().collect();
    }
}

/// Collects all excluded byte ranges on `shadow_dev`: `$BadClus:$Bad`, built-in paging/hibernation/
/// VSS diff-area files, `FilesNotToSnapshot` registry rules, and user-configured `extra_globs`.
pub fn collect_volume_exclusions(
    shadow_dev: &str,
    volume_guid: &str,
    drive_letter: Option<char>,
    cluster_bytes: u64,
    logical_size: u64,
    extra_globs: &[String],
) -> anyhow::Result<ExclusionSet> {
    if cluster_bytes == 0 || logical_size == 0 {
        return Ok(ExclusionSet::empty());
    }
    let shadow_root = shadow_dev.trim_end_matches('\\');
    let mut ranges: Vec<Range<u64>> = Vec::new();

    collect_bad_clusters(shadow_root, volume_guid, cluster_bytes, &mut ranges);

    let mut rules: Vec<SnapshotExclusionRule> = BUILTIN_VOLUME_EXCLUSIONS
        .iter()
        .map(|&pat| SnapshotExclusionRule { relative_pattern: pat.to_string(), recursive: false })
        .collect();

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
    for &dl in &drive_targets {
        for entry in &fnts_entries {
            rules.extend(parse_files_not_to_snapshot_entry(entry, dl, &user_profiles, expand_single_env_var));
        }
        for glob in extra_globs {
            rules.extend(parse_extra_glob(glob, dl, &user_profiles));
        }
    }

    let mut seen: BTreeSet<(String, bool)> = BTreeSet::new();
    for rule in rules {
        let key = (rule.relative_pattern.to_ascii_lowercase(), rule.recursive);
        if !seen.insert(key) {
            continue;
        }
        let segs: Vec<&str> = rule.relative_pattern.split('\\').filter(|s| !s.is_empty()).collect();
        walk_rule(shadow_root, "", &segs, rule.recursive, 0, cluster_bytes, &mut ranges);
    }

    Ok(ExclusionSet::from_ranges(ranges, logical_size))
}
