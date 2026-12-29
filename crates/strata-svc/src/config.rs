use std::collections::{BTreeMap, BTreeSet};
#[cfg(any(not(windows), test))]
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail, ensure};
use serde::{Deserialize, Serialize};
use strata_blockio::hash::{DEFAULT_BLOCK_SIZE, MAX_BLOCK_SIZE};
use strata_disk::plan::parse_drive_digits;
pub use strata_disk::plan::{
    WinRestoreTarget as RestoreTargetSpec, classify_win_restore_target as parse_restore_target,
    normalize_win_file_path as normalize_file_path, normalize_win_volume_root as normalize_volume,
    parse_physical_drive_path, reject_unsafe_win_file_prefix as reject_unsafe_file_prefix,
    win_volume_device_path as volume_device_path, win_volume_drive_letter as volume_drive_letter,
};
use strata_disk::{format_guid, parse_guid};
use strata_proto::crypto::Ed25519PublicKey;
use strata_proto::names::check_name;
use strata_proto::session::Compression;
use zeroize::Zeroizing;

use crate::schedule::{self, default_max_jitter_secs};

pub const DEFAULT_DATA_DIR: &str = r"C:\ProgramData\Strata";
pub const MAX_SERVER_LEN: usize = 255;
pub const MAX_KEY_FILE_BYTES: usize = 64 * 1024;
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const MAX_SERIAL_SELECTOR_LEN: usize = 96;

pub fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    if let Ok(win_dir) = strata_disk::win::raw_io::system_windows_directory() {
        let b = win_dir.as_bytes();
        if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
            return PathBuf::from(format!(r"{}:\ProgramData\Strata", char::from(b[0].to_ascii_uppercase())));
        }
    }
    PathBuf::from(DEFAULT_DATA_DIR)
}

fn data_dir_child(name: &str) -> PathBuf {
    let mut dir = default_data_dir().into_os_string();
    dir.push(r"\");
    dir.push(name);
    PathBuf::from(dir)
}

pub fn default_config_path() -> PathBuf {
    data_dir_child("config.json")
}

pub fn default_key_file() -> PathBuf {
    data_dir_child("client.key.dpapi")
}

pub fn default_state_dir() -> PathBuf {
    data_dir_child("state")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceTarget<'a> {
    Volume(&'a str),
    Disk(&'a str),
    File(&'a str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiskSelector {
    System,
    Guid([u8; 16]),
    Mbr(u32),
    Serial(String),
    Drive(u32),
}

impl DiskSelector {
    pub fn canonical(&self) -> String {
        match self {
            DiskSelector::System => "system".to_string(),
            DiskSelector::Guid(g) => format!("guid:{}", format_guid(g)),
            DiskSelector::Mbr(sig) => format!("mbr:{sig:08x}"),
            DiskSelector::Serial(s) => format!("serial:{s}"),
            DiskSelector::Drive(n) => format!("drive:{n}"),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SourceConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub interval: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_after: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_globs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_size: Option<u32>,
}

impl SourceConfig {
    pub fn target(&self) -> anyhow::Result<SourceTarget<'_>> {
        match (self.volume.as_deref(), self.disk.as_deref(), self.file.as_deref()) {
            (Some(v), None, None) => Ok(SourceTarget::Volume(v)),
            (None, Some(d), None) => Ok(SourceTarget::Disk(d)),
            (None, None, Some(f)) => Ok(SourceTarget::File(f)),
            (None, None, None) => bail!("source must specify one of 'volume', 'disk', or 'file'"),
            _ => bail!("source must specify only one of 'volume', 'disk', or 'file'"),
        }
    }

    pub fn resolved_block_size(&self) -> u32 {
        self.block_size.unwrap_or(DEFAULT_BLOCK_SIZE)
    }

    pub fn normalized_target_key(&self) -> anyhow::Result<String> {
        match self.target()? {
            SourceTarget::Volume(v) => Ok(format!("volume:{}", normalize_volume(v)?)),
            SourceTarget::Disk(d) => Ok(format!("disk:{}", normalize_disk_selector(d)?)),
            SourceTarget::File(f) => Ok(format!("file:{}", canonical_file_key(f)?)),
        }
    }

    pub fn status_target(&self) -> String {
        match self.target() {
            Ok(SourceTarget::Volume(v)) => normalize_volume(v).unwrap_or_else(|_| v.to_string()),
            Ok(SourceTarget::Disk(d)) => {
                format!("disk:{}", normalize_disk_selector(d).unwrap_or_else(|_| d.to_string()))
            }
            Ok(SourceTarget::File(f)) => format!("file:{f}"),
            Err(_) => "-".to_string(),
        }
    }

    pub fn interval_secs(&self) -> anyhow::Result<u64> {
        Ok(schedule::parse_interval_secs(&self.interval)?)
    }

    pub fn stale_after_secs(&self) -> anyhow::Result<Option<u64>> {
        match &self.stale_after {
            None => Ok(None),
            Some(s) => {
                let secs = schedule::parse_duration_secs(s)?;
                if secs == 0 {
                    bail!("staleAfter must be > 0");
                }
                Ok(Some(secs))
            }
        }
    }

    pub fn effective_interval_secs(&self) -> anyhow::Result<u64> {
        let interval = self.interval_secs()?;
        let jitter = default_max_jitter_secs(interval);
        let stale = self.stale_after_secs()?;
        Ok(schedule::effective_interval_secs(interval, jitter, stale))
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SvcConfig {
    pub server: String,
    pub server_pubkey: String,
    pub name: String,
    #[serde(default = "default_key_file")]
    pub key_file: PathBuf,
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    #[serde(default)]
    pub compression: Compression,
    #[serde(default)]
    pub sources: BTreeMap<String, SourceConfig>,
}

pub fn parse_disk_selector(raw: &str) -> anyhow::Result<DiskSelector> {
    if raw.is_empty() || raw.contains('\0') {
        bail!("disk selector must be non-empty and contain no NUL");
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("disk selector must be non-empty");
    }
    if trimmed.eq_ignore_ascii_case("system") {
        return Ok(DiskSelector::System);
    }
    if let Some(n) = parse_physical_drive_path(trimmed) {
        return Ok(DiskSelector::Drive(n));
    }
    if let Some((prefix, rest)) = trimmed.split_once(':') {
        if prefix.eq_ignore_ascii_case("guid") {
            let g = parse_guid(rest.trim())
                .with_context(|| format!("invalid disk GUID selector {raw:?}: expected guid:<uuid>"))?;
            ensure!(g != [0u8; 16], "disk GUID selector must not be all zeros");
            return Ok(DiskSelector::Guid(g));
        }
        if prefix.eq_ignore_ascii_case("mbr") {
            let hex_raw = rest.trim();
            let hex = hex_raw.strip_prefix("0x").or_else(|| hex_raw.strip_prefix("0X")).unwrap_or(hex_raw);
            ensure!(
                hex.len() == 8 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid MBR signature selector {raw:?}: expected mbr:<8-hex>"
            );
            let sig = u32::from_str_radix(hex, 16)
                .with_context(|| format!("invalid MBR signature selector {raw:?}: expected mbr:<8-hex>"))?;
            return Ok(DiskSelector::Mbr(sig));
        }
        if prefix.eq_ignore_ascii_case("serial") {
            let serial = rest.trim();
            ensure!(
                !serial.is_empty() && serial.len() <= MAX_SERIAL_SELECTOR_LEN && !serial.chars().any(char::is_control),
                "invalid disk serial selector {raw:?}: expected non-empty printable serial (<= {MAX_SERIAL_SELECTOR_LEN} bytes)"
            );
            return Ok(DiskSelector::Serial(serial.to_string()));
        }
        if prefix.eq_ignore_ascii_case("drive") {
            let n = parse_drive_digits(rest.trim())
                .ok_or_else(|| anyhow::anyhow!("invalid disk drive selector {raw:?}: expected drive:<N>"))?;
            return Ok(DiskSelector::Drive(n));
        }
    }
    bail!(
        "invalid disk selector {raw:?}: expected 'system', 'guid:<uuid>', 'mbr:<8-hex>', 'serial:<id>', 'drive:<N>', or '\\\\.\\PhysicalDrive<N>'"
    )
}

pub fn normalize_disk_selector(raw: &str) -> anyhow::Result<String> {
    parse_disk_selector(raw).map(|s| s.canonical())
}

pub fn canonical_file_key(raw: &str) -> anyhow::Result<String> {
    let norm = normalize_file_path(raw)?;
    let stripped = norm.strip_prefix(r"\\?\").filter(|r| {
        let b = r.as_bytes();
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
    });
    Ok(stripped.unwrap_or(&norm).to_ascii_lowercase())
}

fn validate_path(label: &str, p: &Path) -> anyhow::Result<()> {
    let raw = p.as_os_str().as_encoded_bytes();
    if raw.is_empty() || raw.contains(&0) {
        bail!("{label} must be non-empty and contain no NUL");
    }
    Ok(())
}

#[cfg(not(windows))]
fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    strata_proto::fs::atomic_write_file(path, bytes, 0o600).with_context(|| format!("writing {}", path.display()))
}

pub(crate) fn write_protected_file_in_dir(dir: &Path, leaf: &str, bytes: &[u8]) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        let pinned = crate::win::dpapi::ensure_protected_dir_pinned(dir)?;
        crate::win::atomic_write_file_in_dir(&pinned, leaf, bytes)
            .with_context(|| format!("writing {}", dir.join(leaf).display()))
    }
    #[cfg(not(windows))]
    {
        atomic_write_bytes(&dir.join(leaf), bytes)
    }
}

pub(crate) fn read_protected_file_optional(path: &Path, max_bytes: usize) -> anyhow::Result<Option<Vec<u8>>> {
    #[cfg(windows)]
    {
        crate::win::dpapi::read_protected_file_optional(path, max_bytes)
    }
    #[cfg(not(windows))]
    {
        match read_bounded_bytes(path, max_bytes) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }
}

pub(crate) fn delete_protected_file_in_dir(dir: &Path, leaf: &str, label: &str) {
    let path = dir.join(leaf);
    #[cfg(windows)]
    {
        let pinned = match crate::win::dpapi::open_protected_dir_optional(dir) {
            Ok(Some(d)) => d,
            Ok(None) => return,
            Err(e) => {
                log::warn!("failed to verify protected directory for stale {label} {}: {e:#}", path.display());
                return;
            }
        };
        if let Err(e) = crate::win::delete_regular_file_in_dir(&pinned, leaf)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            log::warn!("failed to remove stale {label} {}: {e}", path.display());
        }
    }
    #[cfg(not(windows))]
    {
        if let Err(e) = std::fs::remove_file(&path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            log::warn!("failed to remove stale {label} {}: {e}", path.display());
        }
    }
}

// Shared little-endian binary sidecar envelope:
// `[magic(8) | version(4) | snap_len(4) | continuity_id(16) | meta(META) | head_snapshot(snap_len) | entries(count*ENTRY) | canonical_hash(16)]`
pub(crate) const SIDECAR_PREFIX_LEN: usize = 32;
pub(crate) const SIDECAR_CHECKSUM_LEN: usize = 16;

pub(crate) struct SidecarSpec<const META: usize, const ENTRY: usize> {
    pub label: &'static str,
    pub magic: [u8; 8],
    pub version: u32,
    pub max_entries: usize,
}

pub(crate) struct DecodedSidecar<'a, M, const ENTRY: usize> {
    pub head_snapshot: String,
    pub continuity_id: [u8; 16],
    pub meta: M,
    pub chunks: &'a [[u8; ENTRY]],
}

impl<const META: usize, const ENTRY: usize> SidecarSpec<META, ENTRY> {
    pub(crate) const fn max_bytes(&self) -> usize {
        SIDECAR_PREFIX_LEN + META + crate::ipc::SNAP_MAX + self.max_entries * ENTRY + SIDECAR_CHECKSUM_LEN
    }

    pub(crate) fn encode(
        &self,
        head_snapshot: &str,
        continuity_id: &[u8; 16],
        meta: &[u8; META],
        count: usize,
        write_entries: impl FnOnce(&mut Vec<u8>) -> anyhow::Result<()>,
    ) -> anyhow::Result<Vec<u8>> {
        let label = self.label;
        let snap = head_snapshot.as_bytes();
        ensure!(
            !snap.is_empty() && snap.len() <= crate::ipc::SNAP_MAX && !snap.contains(&0),
            "invalid {label} head_snapshot length {}",
            snap.len()
        );
        ensure!(*continuity_id != [0u8; 16], "{label} continuity_id must be non-zero");
        ensure!(count <= self.max_entries, "{label} entry count {count} exceeds maximum {}", self.max_entries);

        let entries_bytes = count.checked_mul(ENTRY).with_context(|| format!("{label} byte length overflow"))?;
        let total = (SIDECAR_PREFIX_LEN + META)
            .checked_add(snap.len())
            .and_then(|n| n.checked_add(entries_bytes))
            .and_then(|n| n.checked_add(SIDECAR_CHECKSUM_LEN))
            .with_context(|| format!("{label} byte length overflow"))?;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&self.magic);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&(snap.len() as u32).to_le_bytes());
        out.extend_from_slice(continuity_id);
        out.extend_from_slice(meta);
        out.extend_from_slice(snap);

        let before = out.len();
        write_entries(&mut out)?;
        ensure!(out.len() - before == entries_bytes, "{label} encoded entry payload length mismatch");
        out.extend_from_slice(&strata_blockio::hash::canonical_hash(&out));
        Ok(out)
    }

    pub(crate) fn decode<'a, M>(
        &self,
        raw: &'a [u8],
        parse_meta: impl FnOnce(&'a [u8; META]) -> anyhow::Result<(M, usize)>,
    ) -> anyhow::Result<DecodedSidecar<'a, M, ENTRY>> {
        let label = self.label;
        let header_len = SIDECAR_PREFIX_LEN + META;
        ensure!(raw.len() >= header_len + 1 + SIDECAR_CHECKSUM_LEN, "{label} truncated ({} bytes)", raw.len());
        ensure!(&raw[0..8] == self.magic.as_slice(), "invalid {label} magic");

        let stored_ver = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        ensure!(stored_ver == self.version, "unsupported {label} version {stored_ver}");

        let body_len = raw.len() - SIDECAR_CHECKSUM_LEN;
        let stored_sum: [u8; 16] = raw[body_len..].try_into().unwrap();
        ensure!(strata_blockio::hash::canonical_hash(&raw[..body_len]) == stored_sum, "{label} checksum mismatch");

        let snap_len = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
        ensure!(snap_len > 0 && snap_len <= crate::ipc::SNAP_MAX, "invalid {label} head_snapshot length {snap_len}");

        let continuity_id: [u8; 16] = raw[16..32].try_into().unwrap();
        ensure!(continuity_id != [0u8; 16], "{label} continuity_id is all zeros");

        let entries_start = header_len + snap_len;
        ensure!(entries_start <= body_len, "{label} truncated inside head_snapshot");
        let snap = &raw[header_len..entries_start];
        ensure!(!snap.contains(&0), "{label} head_snapshot contains NUL");
        let head_snapshot =
            std::str::from_utf8(snap).with_context(|| format!("{label} head_snapshot is not UTF-8"))?.to_string();

        let (meta, count) = parse_meta(raw[32..header_len].try_into().unwrap())?;
        ensure!(count <= self.max_entries, "{label} entry count {count} exceeds maximum {}", self.max_entries);
        let expected = count.checked_mul(ENTRY).with_context(|| format!("{label} body overflow"))?;
        let entries = &raw[entries_start..body_len];
        ensure!(entries.len() == expected, "{label} length mismatch: got {}, expected {expected}", entries.len());
        let (chunks, rem) = entries.as_chunks::<ENTRY>();
        debug_assert!(rem.is_empty());
        Ok(DecodedSidecar { head_snapshot, continuity_id, meta, chunks })
    }

    pub(crate) fn load_optional<T>(
        &self,
        path: &Path,
        decode: impl FnOnce(&[u8]) -> anyhow::Result<T>,
    ) -> anyhow::Result<Option<T>> {
        let Some(raw) = read_protected_file_optional(path, self.max_bytes())? else {
            return Ok(None);
        };
        decode(&raw).with_context(|| format!("decoding {}", path.display())).map(Some)
    }
}

pub fn read_bounded_key_file(path: &Path, max_bytes: usize) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let raw = strata_proto::fs::read_bounded_secret(path, max_bytes)
        .with_context(|| format!("reading key file {}", path.display()))?;
    if raw.is_empty() {
        bail!("key file {} is empty", path.display());
    }
    Ok(raw)
}

#[cfg(any(not(windows), test))]
pub(crate) fn read_bounded_bytes(path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} exceeds maximum size of {max_bytes} bytes", path.display()),
        ));
    }
    Ok(buf)
}

fn parse_config_bytes(path: &Path, bytes: Vec<u8>) -> anyhow::Result<SvcConfig> {
    let text = String::from_utf8(bytes).with_context(|| format!("decoding UTF-8 in {}", path.display()))?;
    let cfg: SvcConfig = serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    cfg.validate()?;
    Ok(cfg)
}

impl SvcConfig {
    #[cfg(any(not(windows), test))]
    fn load(path: &Path) -> anyhow::Result<Self> {
        let bytes =
            read_bounded_bytes(path, MAX_CONFIG_BYTES).with_context(|| format!("reading {}", path.display()))?;
        parse_config_bytes(path, bytes)
    }

    #[cfg(test)]
    fn load_optional(path: &Path) -> anyhow::Result<Option<Self>> {
        match read_bounded_bytes(path, MAX_CONFIG_BYTES) {
            Ok(bytes) => Ok(Some(parse_config_bytes(path, bytes)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub fn load_protected(path: &Path) -> anyhow::Result<Self> {
        #[cfg(windows)]
        {
            let bytes = crate::win::dpapi::read_protected_file(path, MAX_CONFIG_BYTES)?;
            parse_config_bytes(path, bytes)
        }
        #[cfg(not(windows))]
        {
            Self::load(path)
        }
    }

    pub fn load_protected_optional(path: &Path) -> anyhow::Result<Option<Self>> {
        read_protected_file_optional(path, MAX_CONFIG_BYTES)?.map(|bytes| parse_config_bytes(path, bytes)).transpose()
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        check_name("client", &self.name).map_err(anyhow::Error::msg)?;
        if self.server.trim().is_empty()
            || self.server.len() > MAX_SERVER_LEN
            || self.server.contains('\0')
            || self.server.chars().any(char::is_whitespace)
        {
            bail!("invalid server address {:?}", self.server);
        }
        Ed25519PublicKey::parse(&self.server_pubkey).map_err(|e| anyhow::anyhow!("bad serverPubkey: {e}"))?;
        validate_path("keyFile", &self.key_file)?;
        validate_path("stateDir", &self.state_dir)?;

        let mut seen_targets = BTreeSet::new();
        for (name, src) in &self.sources {
            check_name("source", name).map_err(anyhow::Error::msg)?;
            let target = src.target().with_context(|| format!("source {name}"))?;
            let norm_key = src.normalized_target_key().with_context(|| format!("source {name}"))?;
            if !seen_targets.insert(norm_key.clone()) {
                bail!("duplicate source target {norm_key:?} in source {name}");
            }
            src.interval_secs().with_context(|| format!("source {name}: invalid interval"))?;
            src.stale_after_secs().with_context(|| format!("source {name}: invalid staleAfter"))?;
            if let Some(bs) = src.block_size
                && bs != DEFAULT_BLOCK_SIZE
                && bs != MAX_BLOCK_SIZE
            {
                bail!("source {name}: blockSize must be {DEFAULT_BLOCK_SIZE} or {MAX_BLOCK_SIZE}, got {bs}");
            }
            if matches!(target, SourceTarget::File(_)) && !src.exclude_globs.is_empty() {
                bail!("source {name}: excludeGlobs is not supported on file sources");
            }
            for glob in &src.exclude_globs {
                if glob.trim().is_empty() || glob.contains('\0') {
                    bail!("source {name}: invalid excludeGlob {glob:?}");
                }
            }
        }
        Ok(())
    }

    pub fn server_pubkey(&self) -> anyhow::Result<Ed25519PublicKey> {
        Ed25519PublicKey::parse(&self.server_pubkey).map_err(anyhow::Error::msg)
    }

    pub fn source(&self, name: &str) -> anyhow::Result<&SourceConfig> {
        self.sources.get(name).with_context(|| format!("no source {name:?} in service config"))
    }

    pub fn save_atomic(&self, path: &Path) -> anyhow::Result<()> {
        self.validate()?;
        let mut bytes = serde_json::to_vec_pretty(self).context("serializing service config")?;
        bytes.push(b'\n');
        #[cfg(windows)]
        {
            crate::win::dpapi::atomic_write_protected_file(path, &bytes)
        }
        #[cfg(not(windows))]
        {
            atomic_write_bytes(path, &bytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use strata_proto::crypto::Ed25519Seed;

    #[test]
    fn volume_disk_selector_and_restore_target_validation() {
        assert_eq!(normalize_volume("c:").unwrap(), r"C:\");
        assert_eq!(normalize_volume(r"C:\").unwrap(), r"C:\");
        assert_eq!(normalize_volume("d:/").unwrap(), r"D:\");
        assert_eq!(volume_device_path("c:").unwrap(), r"\\.\C:");
        assert_eq!(volume_drive_letter(r"C:\"), Some('C'));

        let guid = r"\\?\Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}";
        let norm = normalize_volume(guid).unwrap();
        assert_eq!(norm, r"\\?\Volume{1234abcd-5678-90ab-cdef-1234567890ab}\");
        assert_eq!(volume_device_path(&norm).unwrap(), r"\\?\Volume{1234abcd-5678-90ab-cdef-1234567890ab}");
        assert_eq!(volume_drive_letter(&norm), None);

        assert!(normalize_volume(r"C:\Windows").is_err());
        assert!(normalize_volume(r"\\server\share").is_err());
        assert!(normalize_volume(r"\\?\Volume{not-a-guid}\").is_err());
        assert!(normalize_volume("").is_err());

        // Disk selectors.
        assert_eq!(normalize_disk_selector("SYSTEM").unwrap(), "system");
        assert_eq!(
            normalize_disk_selector("GUID:{1234ABCD-5678-90AB-CDEF-1234567890AB}").unwrap(),
            "guid:1234abcd-5678-90ab-cdef-1234567890ab"
        );
        assert_eq!(normalize_disk_selector("MBR:0xDEADBEEF").unwrap(), "mbr:deadbeef");
        assert_eq!(normalize_disk_selector("mbr:01234567").unwrap(), "mbr:01234567");
        assert_eq!(normalize_disk_selector("serial:  S5GXNF0N123456  ").unwrap(), "serial:S5GXNF0N123456");
        assert_eq!(normalize_disk_selector("drive:0").unwrap(), "drive:0");
        assert_eq!(normalize_disk_selector(r"\\.\PhysicalDrive2").unwrap(), "drive:2");
        assert!(normalize_disk_selector("").is_err());
        assert!(normalize_disk_selector("guid:00000000-0000-0000-0000-000000000000").is_err());
        assert!(normalize_disk_selector("mbr:1234").is_err());
        assert!(normalize_disk_selector("serial:   ").is_err());
        assert!(normalize_disk_selector("drive:01").is_err());
        assert!(normalize_disk_selector("drive:-1").is_err());
        assert!(normalize_disk_selector(r"//./PhysicalDrive0").is_err());

        // File source paths: local drive and Volume{uuid} accepted; UNC, device, relative, and bare roots rejected.
        assert_eq!(normalize_file_path(r"d:/VMs//win11.vhdx").unwrap(), r"D:\VMs\win11.vhdx");
        assert_eq!(canonical_file_key(r"\\?\D:\VMs\Win11.VHDX").unwrap(), r"d:\vms\win11.vhdx");
        assert_eq!(
            canonical_file_key(r"\\?\Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}\VMs\disk.vhdx").unwrap(),
            r"\\?\volume{1234abcd-5678-90ab-cdef-1234567890ab}\vms\disk.vhdx"
        );
        assert!(normalize_file_path(r"\\server\share\disk.vhdx").is_err());
        assert!(normalize_file_path(r"//server/share/disk.vhdx").is_err());
        assert!(normalize_file_path(r"\\?\UNC\server\share\disk.vhdx").is_err());
        assert!(normalize_file_path(r"\\.\PhysicalDrive0").is_err());
        assert!(normalize_file_path(r"\\?\Pipe\strata-svc").is_err());
        assert!(reject_unsafe_file_prefix(r"\\?\abcé").is_ok());
        assert!(reject_unsafe_file_prefix(r"\\?\abcdé").is_ok());
        assert!(normalize_file_path(r"\\?\abcé\disk.vhdx").is_err());
        assert!(normalize_file_path(r"\??\C:\disk.vhdx").is_err());
        assert!(normalize_file_path(r"D:\").is_err());
        assert!(normalize_file_path(r"relative\disk.vhdx").is_err());
        assert!(normalize_file_path(r"D:\VMs\disk.vhdx:secret").is_err());
        assert!(normalize_file_path(r"\\?\D:\VMs\disk.vhdx:$DATA").is_err());
        assert!(normalize_file_path(r"\\?\Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}\VMs\disk.vhdx:ads").is_err());

        // Restore targets: explicit `\\.\PhysicalDrive<N>` -> Disk(N), valid `\\?\Volume{uuid}\...`
        // and `\\?\D:\...` file paths -> File, all other NT/Win32 device paths rejected.
        assert_eq!(parse_restore_target(r"E:\").unwrap(), RestoreTargetSpec::Volume(r"E:\".into()));
        assert_eq!(parse_restore_target(r"\\.\e:").unwrap(), RestoreTargetSpec::Volume(r"E:\".into()));
        assert_eq!(parse_restore_target(guid).unwrap(), RestoreTargetSpec::Volume(norm));
        assert_eq!(parse_restore_target(r"\\.\PhysicalDrive0").unwrap(), RestoreTargetSpec::Disk(0));
        assert_eq!(parse_restore_target(r"\\.\physicaldrive12").unwrap(), RestoreTargetSpec::Disk(12));
        assert_eq!(
            parse_restore_target(r"C:\restore\disk.img").unwrap(),
            RestoreTargetSpec::File(PathBuf::from(r"C:\restore\disk.img"))
        );
        assert_eq!(
            parse_restore_target(r"\\?\Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}\VMs\disk.vhdx").unwrap(),
            RestoreTargetSpec::File(PathBuf::from(r"\\?\Volume{1234abcd-5678-90ab-cdef-1234567890ab}\VMs\disk.vhdx"))
        );
        assert_eq!(
            parse_restore_target(r"\\?\d:\VMs\disk.vhdx").unwrap(),
            RestoreTargetSpec::File(PathBuf::from(r"\\?\D:\VMs\disk.vhdx"))
        );
        assert!(parse_restore_target(r"//./PhysicalDrive0").is_err());
        assert!(parse_restore_target(r"\\.\PhysicalDrive0\").is_err());
        assert!(parse_restore_target(r"\\.\PhysicalDrive00").is_err());
        assert!(parse_restore_target(r"\\?\PhysicalDrive0").is_err());
        assert!(parse_restore_target(r"\\?\UNC\server\share\disk.vhdx").is_err());
        assert!(parse_restore_target(r"\\?\Pipe\strata-svc").is_err());
        assert!(parse_restore_target(r"\\?\GLOBALROOT\Device\Harddisk0\DR0").is_err());
        assert!(parse_restore_target(r"\\?\Volume{not-a-guid}\").is_err());
        assert!(parse_restore_target(r"\\?\D:\").is_err());
        assert!(parse_restore_target(r"\\?\D:\VMs\disk.vhdx:ads").is_err());
        assert!(parse_restore_target(r"\??\PhysicalDrive0").is_err());
        assert!(parse_restore_target(r"/??/PhysicalDrive0").is_err());
    }

    #[test]
    fn config_defaults_disk_file_sources_and_rejections() {
        let spk = Ed25519Seed::generate().public_key().encode();
        let cfg: SvcConfig = serde_json::from_value(serde_json::json!({
            "server": "backup.lan:7420",
            "serverPubkey": spk,
            "name": "win11-box",
            "sources": {
                "sysdisk": { "disk": "SYSTEM", "interval": "1h" },
                "scratch": { "disk": r"\\.\PhysicalDrive2", "interval": "daily" },
                "vmfile": { "file": r"D:\VMs\win11.vhdx", "interval": "15m" },
                "data": {
                    "volume": r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\",
                    "interval": "daily",
                    "staleAfter": "36h",
                    "blockSize": 131072,
                    "excludeGlobs": [r"Temp\*"]
                }
            }
        }))
        .unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.key_file, default_key_file());
        assert_eq!(cfg.state_dir, default_state_dir());
        assert!(default_config_path().to_string_lossy().ends_with(r"\ProgramData\Strata\config.json"));
        assert!(default_key_file().to_string_lossy().ends_with(r"\ProgramData\Strata\client.key.dpapi"));
        assert!(default_state_dir().to_string_lossy().ends_with(r"\ProgramData\Strata\state"));
        assert_eq!(cfg.compression, Compression::Fast);
        assert_eq!(cfg.sources["sysdisk"].target().unwrap(), SourceTarget::Disk("SYSTEM"));
        assert_eq!(cfg.sources["sysdisk"].status_target(), "disk:system");
        assert_eq!(cfg.sources["scratch"].status_target(), "disk:drive:2");
        assert_eq!(cfg.sources["vmfile"].target().unwrap(), SourceTarget::File(r"D:\VMs\win11.vhdx"));
        assert_eq!(cfg.sources["vmfile"].normalized_target_key().unwrap(), r"file:d:\vms\win11.vhdx");
        assert_eq!(cfg.sources["vmfile"].status_target(), r"file:D:\VMs\win11.vhdx");
        assert_eq!(cfg.sources["data"].resolved_block_size(), 131_072);

        // Duplicate normalized disk target rejected (`drive:2` == `\\.\PhysicalDrive2`).
        let mut dup_disk = cfg.clone();
        dup_disk.sources.insert(
            "scratch2".into(),
            SourceConfig {
                volume: None,
                disk: Some("drive:2".into()),
                file: None,
                interval: "1h".into(),
                stale_after: None,
                exclude_globs: vec![],
                block_size: None,
            },
        );
        assert!(dup_disk.validate().is_err());

        // Duplicate canonical file target rejected (`d:/vms/win11.vhdx` == `D:\VMs\win11.vhdx`).
        let mut dup_file = cfg.clone();
        dup_file.sources.insert(
            "vmfile2".into(),
            SourceConfig {
                volume: None,
                disk: None,
                file: Some(r"d:/vms/WIN11.VHDX".into()),
                interval: "1h".into(),
                stale_after: None,
                exclude_globs: vec![],
                block_size: None,
            },
        );
        assert!(dup_file.validate().is_err());

        // Non-empty excludeGlobs rejected on file source.
        let mut file_excl = cfg.clone();
        file_excl.sources.get_mut("vmfile").unwrap().exclude_globs = vec![r"*.tmp".into()];
        assert!(file_excl.validate().is_err());

        // Mutually exclusive volume / disk / file rejected (multiple present or all absent).
        let mut both = cfg.clone();
        both.sources.insert(
            "both".into(),
            SourceConfig {
                volume: Some(r"E:\".into()),
                disk: Some("drive:3".into()),
                file: None,
                interval: "1h".into(),
                stale_after: None,
                exclude_globs: vec![],
                block_size: None,
            },
        );
        assert!(both.validate().is_err());

        let mut vol_file = cfg.clone();
        vol_file.sources.insert(
            "vf".into(),
            SourceConfig {
                volume: Some(r"E:\".into()),
                disk: None,
                file: Some(r"E:\a.vhdx".into()),
                interval: "1h".into(),
                stale_after: None,
                exclude_globs: vec![],
                block_size: None,
            },
        );
        assert!(vol_file.validate().is_err());

        let mut neither = cfg.clone();
        neither.sources.insert(
            "neither".into(),
            SourceConfig {
                volume: None,
                disk: None,
                file: None,
                interval: "1h".into(),
                stale_after: None,
                exclude_globs: vec![],
                block_size: None,
            },
        );
        assert!(neither.validate().is_err());

        // Short interval (<60s), bad block size, empty server, bad pubkey, bad source name rejected.
        let mut bad = cfg.clone();
        bad.sources.get_mut("sysdisk").unwrap().interval = "30s".into();
        assert!(bad.validate().is_err());

        let mut bad = cfg.clone();
        bad.sources.get_mut("sysdisk").unwrap().block_size = Some(4096);
        assert!(bad.validate().is_err());

        let mut bad = cfg.clone();
        bad.server = "".into();
        assert!(bad.validate().is_err());

        let mut bad = cfg.clone();
        bad.server_pubkey = "ed25519:deadbeef".into();
        assert!(bad.validate().is_err());

        let mut bad = cfg.clone();
        bad.sources.insert(
            "_bad".into(),
            SourceConfig {
                volume: Some(r"E:\".into()),
                disk: None,
                file: None,
                interval: "1h".into(),
                stale_after: None,
                exclude_globs: vec![],
                block_size: None,
            },
        );
        assert!(bad.validate().is_err());
    }

    #[test]
    fn protected_config_loader_enforces_size_bound_and_optional_missing() {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let dir = std::env::temp_dir().join(format!("strata-cfg-bound-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).unwrap();

        let missing = dir.join("missing.json");
        assert_eq!(SvcConfig::load_optional(&missing).unwrap(), None);

        let spk = Ed25519Seed::generate().public_key().encode();
        let cfg: SvcConfig = serde_json::from_value(serde_json::json!({
            "server": "backup.lan:7420",
            "serverPubkey": spk,
            "name": "win11-box"
        }))
        .unwrap();
        let ok_path = dir.join("config.json");
        cfg.save_atomic(&ok_path).unwrap();
        assert_eq!(SvcConfig::load(&ok_path).unwrap(), cfg);
        assert_eq!(SvcConfig::load_optional(&ok_path).unwrap(), Some(cfg.clone()));

        let big_path = dir.join("oversized.json");
        std::fs::write(&big_path, vec![b' '; MAX_CONFIG_BYTES + 1]).unwrap();
        let err = SvcConfig::load(&big_path).unwrap_err();
        assert!(format!("{err:#}").contains("exceeds maximum size"));

        #[cfg(not(windows))]
        {
            assert_eq!(SvcConfig::load_protected_optional(&missing).unwrap(), None);
            assert_eq!(SvcConfig::load_protected(&ok_path).unwrap(), cfg);
            assert_eq!(SvcConfig::load_protected_optional(&ok_path).unwrap(), Some(cfg));
            let err = SvcConfig::load_protected(&big_path).unwrap_err();
            assert!(format!("{err:#}").contains("exceeds maximum size"));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
