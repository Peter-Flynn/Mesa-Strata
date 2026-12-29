//! Portable atomic file writing, bounded secret reading, and Unix filesystem/subprocess helpers.

#[cfg(unix)]
use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(unix)]
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

#[cfg(unix)]
pub const ZFS_SUPER_MAGIC: u64 = 0x2fc1_2fc1;

fn atomic_stage_and_replace<T>(
    path: &Path,
    #[cfg_attr(not(unix), allow(unused_variables))] initial_mode: Option<u32>,
    populate: impl FnOnce(&mut File) -> io::Result<T>,
) -> io::Result<T> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| io::Error::other(format!("getrandom failed: {e}")))?;
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("strata");
    let tmp = parent.join(format!(".{fname}.{}.tmp", hex::encode(rnd)));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if let Some(mode) = initial_mode {
        opts.mode(mode);
    }

    let write_res: io::Result<T> = (|| {
        let mut f = opts.open(&tmp)?;
        let out = populate(&mut f)?;
        f.sync_all()?;
        Ok(out)
    })();

    let out = match write_res {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    };

    if let Err(e) = replace_file(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }

    #[cfg(unix)]
    sync_parent_dir(parent)?;

    Ok(out)
}

/// Writes `data` to a unique sibling temp file, applies `fchmod`/`fchown` (Unix), fsyncs the
/// file, atomically replaces `path` (`rename` + parent-dir fsync on Unix, `MoveFileExW` with
/// `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH` on Windows).
pub fn atomic_write_file_opts(
    path: &Path,
    data: &[u8],
    #[cfg_attr(not(unix), allow(unused_variables))] mode: u32,
    #[cfg_attr(not(unix), allow(unused_variables))] owner: Option<(u32, u32)>,
) -> io::Result<()> {
    atomic_stage_and_replace(path, Some(mode), |f| {
        f.write_all(data)?;
        #[cfg(unix)]
        {
            f.set_permissions(std::fs::Permissions::from_mode(mode))?;
            if let Some((uid, gid)) = owner {
                rustix::fs::fchown(
                    &*f,
                    Some(rustix::process::Uid::from_raw(uid)),
                    Some(rustix::process::Gid::from_raw(gid)),
                )
                .map_err(io::Error::from)?;
            }
        }
        Ok(())
    })
}

pub fn atomic_write_file(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    atomic_write_file_opts(path, data, mode, None)
}

pub fn atomic_copy_file(src: &Path, dst: &Path) -> io::Result<u64> {
    let mut src_file = File::open(src)?;
    #[cfg(unix)]
    let src_mode = src_file.metadata().ok().map(|m| m.permissions().mode() & 0o777);
    #[cfg(not(unix))]
    let src_mode: Option<u32> = None;

    atomic_stage_and_replace(dst, src_mode, |tmp| {
        let copied = io::copy(&mut src_file, tmp)?;
        #[cfg(unix)]
        if let Some(mode) = src_mode {
            // Best-effort: removable FAT/exFAT targets reject fchmod while still accepting writes.
            let _ = tmp.set_permissions(std::fs::Permissions::from_mode(mode));
        }
        Ok(copied)
    })
}

pub(crate) fn read_exact_bounded(mut reader: impl Read, dst: &mut [u8]) -> io::Result<Option<usize>> {
    assert!(!dst.is_empty(), "read_exact_bounded requires capacity >= 1");
    let mut len = 0usize;
    while len < dst.len() {
        match reader.read(&mut dst[len..]) {
            Ok(0) => return Ok(Some(len)),
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

/// Reads up to `max_bytes` from `reader` into a preallocated `Zeroizing<Vec<u8>>` without
/// reallocating (avoiding unzeroized heap copies of secret bytes), retrying `EINTR` and
/// failing with `InvalidData` if the stream exceeds `max_bytes`.
pub fn read_bounded_secret_from(reader: impl Read, max_bytes: usize, label: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    let cap =
        max_bytes.checked_add(1).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "max_bytes overflow"))?;
    let mut buf = Zeroizing::new(vec![0u8; cap]);
    let Some(len) = read_exact_bounded(reader, &mut buf)? else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{label} exceeds maximum size of {max_bytes} bytes"),
        ));
    };
    buf.truncate(len);
    Ok(buf)
}

pub fn read_bounded_secret(path: &Path, max_bytes: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let file = File::open(path)?;
    read_bounded_secret_from(file, max_bytes, &path.display().to_string())
}

#[cfg(unix)]
pub fn clean_tool_command(bin: impl AsRef<OsStr>) -> Command {
    let mut cmd = Command::new(bin);
    let path = std::env::var_os("PATH")
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| OsString::from("/usr/sbin:/usr/bin:/sbin:/bin"));
    cmd.env_clear().env("PATH", path).env("LC_ALL", "C").env("TZ", "UTC").current_dir("/").stdin(Stdio::null());
    cmd
}

#[cfg(unix)]
fn sync_parent_dir(parent: &Path) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    let dir = rustix::fs::open(parent, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())
        .map_err(io::Error::from)?;
    rustix::fs::fsync(&dir).map_err(io::Error::from)
}

#[cfg(not(windows))]
fn replace_file(src: &Path, dst: &Path) -> io::Result<()> {
    std::fs::rename(src, dst)
}

#[cfg(windows)]
fn replace_file(src: &Path, dst: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    // Win32 `MOVEFILE_REPLACE_EXISTING` (0x1) | `MOVEFILE_WRITE_THROUGH` (0x8).
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

    // SAFETY: `MoveFileExW` is a standard `kernel32.dll` export matching this exact Win32 ABI signature.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    }

    let mut src_w: Vec<u16> = src.as_os_str().encode_wide().collect();
    src_w.push(0);
    let mut dst_w: Vec<u16> = dst.as_os_str().encode_wide().collect();
    dst_w.push(0);

    // SAFETY: `src_w` and `dst_w` are NUL-terminated UTF-16 paths valid for the call duration.
    let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
pub fn lookup_user(name: &str) -> Option<(u32, u32)> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        (f.len() > 3 && f[0] == name).then(|| Some((f[2].parse().ok()?, f[3].parse().ok()?)))?
    })
}

#[cfg(target_os = "linux")]
pub fn parse_maj_min(text: &str) -> Option<(u32, u32)> {
    let (maj, min) = text.trim().split_once(':')?;
    Some((maj.parse().ok()?, min.parse().ok()?))
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub mount_id: u64,
    pub major: u32,
    pub minor: u32,
    pub root: String,
    pub mount_point: PathBuf,
    pub mount_options: String,
    pub fs_type: String,
    pub mount_source: String,
    pub super_options: String,
}

#[cfg(target_os = "linux")]
pub fn unescape_mountinfo(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && (b'0'..=b'3').contains(&b[i + 1])
            && (b'0'..=b'7').contains(&b[i + 2])
            && (b'0'..=b'7').contains(&b[i + 3])
        {
            let v = ((b[i + 1] - b'0') << 6) | ((b[i + 2] - b'0') << 3) | (b[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(target_os = "linux")]
pub fn parse_mountinfo(text: &str) -> Vec<MountEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.len() < 9 {
            continue;
        }
        let Ok(mount_id) = fields[0].parse::<u64>() else {
            continue;
        };
        let Some((major, minor)) = parse_maj_min(fields[2]) else {
            continue;
        };
        // Optional fields begin at index 6; scanning from index 6 avoids misinterpreting a
        // literal `-` in root/mountpoint/options fields as the separator.
        let Some(sep) = fields.iter().skip(6).position(|&f| f == "-").map(|p| p + 6) else {
            continue;
        };
        if sep + 2 >= fields.len() {
            continue;
        }
        entries.push(MountEntry {
            mount_id,
            major,
            minor,
            root: unescape_mountinfo(fields[3]),
            mount_point: PathBuf::from(unescape_mountinfo(fields[4])),
            mount_options: unescape_mountinfo(fields[5]),
            fs_type: unescape_mountinfo(fields[sep + 1]),
            mount_source: unescape_mountinfo(fields[sep + 2]),
            super_options: fields.get(sep + 3).map(|s| unescape_mountinfo(s)).unwrap_or_default(),
        });
    }
    entries
}

#[cfg(target_os = "linux")]
pub fn read_mountinfo() -> io::Result<Vec<MountEntry>> {
    let text = std::fs::read_to_string("/proc/self/mountinfo")?;
    Ok(parse_mountinfo(&text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_replaces_and_sets_mode() {
        let dir = std::env::temp_dir().join(format!("strata-proto-fs-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("item.txt");

        atomic_write_file(&target, b"first", 0o600).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"first");
        #[cfg(unix)]
        assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);

        atomic_write_file(&target, b"second", 0o644).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"second");
        #[cfg(unix)]
        assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o644);

        let entries: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
        assert_eq!(entries.len(), 1, "no temp files should remain");

        assert_eq!(&*read_bounded_secret(&target, 6).unwrap(), b"second");
        let err = read_bounded_secret(&target, 5).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn clean_tool_command_sanitizes_env_and_cwd() {
        let out = clean_tool_command("env").output().unwrap();
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout).unwrap();
        let vars: std::collections::BTreeMap<&str, &str> = text.lines().filter_map(|l| l.split_once('=')).collect();
        assert_eq!(vars.get("LC_ALL"), Some(&"C"));
        assert_eq!(vars.get("TZ"), Some(&"UTC"));
        assert!(vars.get("PATH").is_some_and(|p| !p.is_empty()));
        assert!(!vars.contains_key("HOME"));
    }

    #[test]
    fn atomic_copy_file_replaces_preserves_mode_and_leaves_no_temps() {
        let dir = std::env::temp_dir().join(format!("strata-proto-fs-copy-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src.bin");
        let dst = dir.join("dst.bin");

        atomic_write_file(&src, b"payload-v1", 0o755).unwrap();
        assert_eq!(atomic_copy_file(&src, &dst).unwrap(), 10);
        assert_eq!(std::fs::read(&dst).unwrap(), b"payload-v1");
        #[cfg(unix)]
        assert_eq!(std::fs::metadata(&dst).unwrap().permissions().mode() & 0o777, 0o755);

        atomic_write_file(&src, b"payload-v2-longer", 0o640).unwrap();
        assert_eq!(atomic_copy_file(&src, &dst).unwrap(), 17);
        assert_eq!(std::fs::read(&dst).unwrap(), b"payload-v2-longer");
        #[cfg(unix)]
        assert_eq!(std::fs::metadata(&dst).unwrap().permissions().mode() & 0o777, 0o640);

        let err = atomic_copy_file(&dir.join("missing"), &dst).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(std::fs::read(&dst).unwrap(), b"payload-v2-longer");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2, "no temp files should remain");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_mountinfo_unescapes_octal_and_scans_separator_from_field_6() {
        assert_eq!(parse_maj_min(" 259:1\n"), Some((259, 1)));
        assert_eq!(parse_maj_min("bad"), None);

        let sample = "\
36 1 0:44 /sub\\040dir /tank/my\\040vms\\011tab\\012nl\\134bs rw,noatime - zfs rpool/my\\040vms rw,xattr
42 1 259:1 / /mnt/a\\040-\\040b rw,relatime shared:1 master:2 - ext4 /dev/nvme0n1p1 rw
43 1 8:17 / - rw,relatime shared:3 - xfs /dev/sdb1 rw
";
        let entries = parse_mountinfo(sample);
        assert_eq!(entries.len(), 3);

        assert_eq!(entries[0].mount_id, 36);
        assert_eq!(entries[0].major, 0);
        assert_eq!(entries[0].minor, 44);
        assert_eq!(entries[0].root, "/sub dir");
        assert_eq!(entries[0].mount_point, PathBuf::from("/tank/my vms\ttab\nnl\\bs"));
        assert_eq!(entries[0].mount_options, "rw,noatime");
        assert_eq!(entries[0].fs_type, "zfs");
        assert_eq!(entries[0].mount_source, "rpool/my vms");
        assert_eq!(entries[0].super_options, "rw,xattr");

        assert_eq!(entries[1].mount_id, 42);
        assert_eq!(entries[1].mount_point, PathBuf::from("/mnt/a - b"));
        assert_eq!(entries[1].fs_type, "ext4");
        assert_eq!(entries[1].mount_source, "/dev/nvme0n1p1");

        // Literal `-` in field 4 must not confuse the optional-field separator at index >= 6.
        assert_eq!(entries[2].mount_id, 43);
        assert_eq!(entries[2].mount_point, PathBuf::from("-"));
        assert_eq!(entries[2].fs_type, "xfs");
        assert_eq!(entries[2].mount_source, "/dev/sdb1");

        // Octal escapes above 0377 stay literal rather than overflowing u8.
        assert_eq!(unescape_mountinfo(r"/a\040b\400c\777d"), r"/a b\400c\777d");
    }
}
