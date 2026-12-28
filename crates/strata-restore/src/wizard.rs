// SPDX-License-Identifier: CC0-1.0

//! Plain-text numbered-menu bare-metal restore wizard and shared disk/layout formatting
//! designed for WinRE `cmd.exe`, Hyper-V consoles, and NixOS live ISO serial terminals.

use std::fmt::Write as _;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, bail, ensure};
#[cfg(any(target_os = "linux", test))]
use strata_disk::layout::PartitionRole;
use strata_disk::layout::{DiskLayout, PartitionStyle, format_guid};
use strata_disk::plan::{DiskRestoreMode, DiskRestoreStats};
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed, RestoreToken};
use strata_proto::msg::{SnapshotInfo, SourceInfo, SourceKind, sanitize_terminal_str};
use strata_proto::names::{check_name, utc_readable};
use strata_proto::session::Compression;
use zeroize::Zeroizing;

use crate::net::DirectClient;
use crate::{execute_raw_disk_restore, execute_volume_restore, read_seed_from_key_file};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalDisk {
    pub device_display: String,
    pub confirm_token: String,
    pub model: String,
    pub serial: String,
    pub size_bytes: u64,
    pub logical_sector_size: u32,
    pub style: String,
    pub is_boot_medium: bool,
}

pub struct WizardDefaults {
    pub server: Option<String>,
    pub server_pubkey: Option<String>,
    pub client: Option<String>,
    pub seed: Option<Ed25519Seed>,
    pub compression: Compression,
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn enumerate_local_disks() -> anyhow::Result<Vec<LocalDisk>> {
    #[cfg(windows)]
    {
        let raw = strata_disk::win::enumerate_physical_disks().context("enumerating Windows physical disks")?;
        Ok(raw
            .into_iter()
            .map(|d| {
                let model = if !d.vendor.is_empty() && !d.model.is_empty() {
                    format!("{} {}", d.vendor, d.model)
                } else if !d.model.is_empty() {
                    d.model
                } else {
                    d.vendor
                };
                let style = match (d.style, d.is_dynamic) {
                    (Some(PartitionStyle::Gpt), true) => "GPT (Dynamic)".to_string(),
                    (Some(PartitionStyle::Mbr), true) => "MBR (Dynamic)".to_string(),
                    (Some(PartitionStyle::Gpt), false) => "GPT".to_string(),
                    (Some(PartitionStyle::Mbr), false) => "MBR".to_string(),
                    (None, _) => "RAW".to_string(),
                };
                LocalDisk {
                    confirm_token: format!("RESTORE PhysicalDrive{}", d.disk_number),
                    device_display: d.device_path,
                    model,
                    serial: d.serial,
                    size_bytes: d.size_bytes,
                    logical_sector_size: d.logical_sector_size,
                    style,
                    is_boot_medium: d.is_boot_medium,
                }
            })
            .collect())
    }
    #[cfg(target_os = "linux")]
    {
        let raw = strata_disk::linux::enumerate_physical_disks().context("enumerating Linux block devices")?;
        Ok(raw
            .into_iter()
            .map(|d| {
                let dev_str = d.device_path.to_string_lossy().into_owned();
                let style = if d.removable { "removable".to_string() } else { "disk".to_string() };
                LocalDisk {
                    confirm_token: format!("RESTORE {dev_str}"),
                    device_display: dev_str,
                    model: d.model,
                    serial: d.serial,
                    size_bytes: d.size_bytes,
                    logical_sector_size: d.logical_sector_size,
                    style,
                    is_boot_medium: d.is_boot_medium,
                }
            })
            .collect())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        bail!("physical disk enumeration is only supported on Windows and Linux")
    }
}

pub fn disk_refusal_tags(disk: &LocalDisk, layout: Option<&DiskLayout>) -> Vec<&'static str> {
    let mut tags = Vec::new();
    if disk.is_boot_medium {
        tags.push("[BOOT MEDIUM - REFUSED]");
    }
    if let Some(l) = layout {
        if let Ok(min_bytes) = l.required_min_disk_bytes()
            && disk.size_bytes < min_bytes
        {
            tags.push("[TOO SMALL]");
        }
        if disk.logical_sector_size != l.logical_sector_size {
            tags.push("[SECTOR MISMATCH]");
        }
    }
    tags
}

pub fn format_local_disks_table(disks: &[LocalDisk], layout: Option<&DiskLayout>, numbered: bool) -> String {
    let mut out = String::new();
    if numbered {
        let _ = writeln!(
            out,
            "{:<4} {:<20} {:>11} {:>6} {:<13} {:<22} {:<16} STATUS",
            "#", "DEVICE", "SIZE", "SECTOR", "STYLE", "MODEL", "SERIAL"
        );
    } else {
        let _ = writeln!(
            out,
            "{:<20} {:>11} {:>6} {:<13} {:<22} {:<16} STATUS",
            "DEVICE", "SIZE", "SECTOR", "STYLE", "MODEL", "SERIAL"
        );
    }
    for (idx, d) in disks.iter().enumerate() {
        let device = sanitize_terminal_str(&d.device_display);
        let style = sanitize_terminal_str(&d.style);
        let model = sanitize_terminal_str(if d.model.is_empty() { "-" } else { d.model.as_str() });
        let serial = sanitize_terminal_str(if d.serial.is_empty() { "-" } else { d.serial.as_str() });
        let tags = disk_refusal_tags(d, layout);
        let status = if tags.is_empty() { "OK".to_string() } else { tags.join(" ") };
        if numbered {
            let _ = writeln!(
                out,
                "{:<4} {:<20} {:>11} {:>5}B {:<13} {:<22} {:<16} {status}",
                format!("[{}]", idx + 1),
                device,
                format_bytes(d.size_bytes),
                d.logical_sector_size,
                style,
                model,
                serial,
            );
        } else {
            let _ = writeln!(
                out,
                "{:<20} {:>11} {:>5}B {:<13} {:<22} {:<16} {status}",
                device,
                format_bytes(d.size_bytes),
                d.logical_sector_size,
                style,
                model,
                serial,
            );
        }
    }
    out
}

pub fn format_layout_summary(layout: &DiskLayout) -> String {
    let mut out = String::new();
    let style = match layout.style {
        PartitionStyle::Gpt => "GPT",
        PartitionStyle::Mbr => "MBR",
    };
    let min_bytes = layout.required_min_disk_bytes().unwrap_or(layout.disk_size_bytes);
    let _ = writeln!(
        out,
        "Layout: {style}, source size {} ({} bytes), min target {}, sector {}B{}",
        format_bytes(layout.disk_size_bytes),
        layout.disk_size_bytes,
        format_bytes(min_bytes),
        layout.logical_sector_size,
        if layout.was_dynamic_system_disk { " [synthesized from Dynamic system disk -> plain GPT]" } else { "" },
    );
    let _ =
        writeln!(out, "  {:<3} {:<16} {:<10} {:>12} {:>12} {:<8} NAME", "#", "PART", "ROLE", "OFFSET", "SIZE", "FS");
    for p in &layout.partitions {
        let fs = sanitize_terminal_str(p.filesystem.as_deref().unwrap_or("-"));
        let name = sanitize_terminal_str(if p.gpt_name.is_empty() { "-" } else { p.gpt_name.as_str() });
        let _ = writeln!(
            out,
            "  {:<3} {:<16} {:<10} {:>12} {:>12} {:<8} {name}",
            p.partition_number,
            sanitize_terminal_str(&p.part_name),
            format!("{:?}", p.role),
            format_bytes(p.start_offset),
            format_bytes(p.length_bytes),
            fs,
        );
    }
    out
}

pub fn format_disk_restore_result(stats: &DiskRestoreStats) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Restored {} partition(s): {} total ({} blocks written, {} discarded, {} unchanged)",
        stats.partitions_restored,
        format_bytes(stats.total_restore.size_bytes),
        stats.total_restore.blocks_written,
        stats.total_restore.blocks_discarded,
        stats.total_restore.blocks_unchanged,
    );
    if let Some(v) = &stats.total_verify {
        let _ = writeln!(
            out,
            "Verified: {} ({} blocks across {} L1 groups) matched manifest hashes.",
            format_bytes(v.bytes_checked),
            v.blocks_checked,
            v.l1_groups_checked,
        );
    }
    if let Some(g) = stats.applied_layout.disk_guid {
        let _ = writeln!(out, "Applied GPT Disk GUID: {}", format_guid(&g));
    } else if let Some(sig) = stats.applied_layout.mbr_signature {
        let _ = writeln!(out, "Applied MBR Disk Signature: 0x{sig:08x}");
    }
    out
}

#[cfg(target_os = "linux")]
pub fn print_linux_post_restore_hint(layout: &DiskLayout, target: &Path) {
    let has_win_os = layout.partitions.iter().any(|p| p.role == PartitionRole::WindowsOs);
    if !has_win_os && !layout.was_dynamic_system_disk {
        return;
    }
    let fw = match layout.style {
        PartitionStyle::Gpt => "UEFI",
        PartitionStyle::Mbr => "BIOS",
    };
    println!();
    println!(
        "Post-restore Windows boot step (required after Linux raw-disk restore of {}):",
        sanitize_terminal_str(&target.display().to_string())
    );
    println!("  1. Detach any untouched original Windows disk (or keep fresh GPT GUIDs from above).");
    println!("  2. Boot an unmodified Windows 11 Setup USB / WinRE -> Shift+F10 (Command Prompt).");
    println!("  3. Assign temporary drive letters (e.g. diskpart -> select vol -> assign letter=W / S)");
    println!("     and rebuild BCD + clear MountedDevices if the original disk remains attached:");
    println!("       reg load HKLM\\OffSys W:\\Windows\\System32\\config\\SYSTEM");
    println!("       reg delete HKLM\\OffSys\\MountedDevices /va /f");
    println!("       reg unload HKLM\\OffSys");
    println!("       bcdboot W:\\Windows /s S: /f {fw}");
}

const MAX_PROMPT_LINE_BYTES: usize = 4096;
const MAX_SECRET_LINE_BYTES: usize = 256;

fn check_cancel(cancel: &AtomicBool) -> anyhow::Result<()> {
    if cancel.load(Ordering::Acquire) {
        bail!("cancelled by user");
    }
    Ok(())
}

fn read_bounded_line<R: BufRead>(
    input: &mut R,
    buf: &mut [u8],
    max_len: usize,
    cancel: &AtomicBool,
    label: &str,
) -> anyhow::Result<usize> {
    debug_assert!(buf.len() > max_len);
    let mut len = 0usize;
    let mut saw_any = false;
    loop {
        check_cancel(cancel)?;
        let avail = match input.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                check_cancel(cancel)?;
                continue;
            }
            Err(e) => return Err(e).with_context(|| format!("reading {label}")),
        };
        if avail.is_empty() {
            if !saw_any {
                bail!("end of input (aborted)");
            }
            break;
        }
        saw_any = true;
        let (chunk, done) = match avail.iter().position(|&b| b == b'\n') {
            Some(nl) => (&avail[..nl], true),
            None => (avail, false),
        };
        let consume = if done { chunk.len() + 1 } else { chunk.len() };
        let payload = if done { chunk.strip_suffix(b"\r").unwrap_or(chunk) } else { chunk };
        let space = buf.len() - len;
        let take = payload.len().min(space);
        buf[len..len + take].copy_from_slice(&payload[..take]);
        len += take;
        let overflowed = payload.len() > space;
        input.consume(consume);
        if overflowed || (!done && len > max_len && !(len == max_len + 1 && buf[max_len] == b'\r')) {
            bail!("{label} exceeds {max_len} bytes");
        }
        if done {
            break;
        }
    }
    if len > 0 && buf[len - 1] == b'\r' {
        len -= 1;
    }
    ensure!(len <= max_len, "{label} exceeds {max_len} bytes");
    Ok(len)
}

fn read_line_trimmed<R: BufRead, W: Write>(
    input: &mut R,
    out: &mut W,
    prompt: &str,
    cancel: &AtomicBool,
) -> anyhow::Result<String> {
    check_cancel(cancel)?;
    write!(out, "{prompt}")?;
    out.flush()?;
    let mut buf = [0u8; MAX_PROMPT_LINE_BYTES + 1];
    let n = read_bounded_line(input, &mut buf, MAX_PROMPT_LINE_BYTES, cancel, "console input")?;
    let text = std::str::from_utf8(&buf[..n]).context("console input must be valid UTF-8")?;
    Ok(text.trim().to_string())
}

fn read_secret_line_into<R: BufRead, W: Write>(
    input: &mut R,
    out: &mut W,
    prompt: &str,
    buf: &mut [u8; MAX_SECRET_LINE_BYTES + 1],
    cancel: &AtomicBool,
) -> anyhow::Result<usize> {
    check_cancel(cancel)?;
    write!(out, "{prompt}")?;
    out.flush()?;
    read_bounded_line(input, buf, MAX_SECRET_LINE_BYTES, cancel, "secret console input")
}

fn prompt_with_default<R: BufRead, W: Write>(
    input: &mut R,
    out: &mut W,
    label: &str,
    default: Option<&str>,
    cancel: &AtomicBool,
) -> anyhow::Result<String> {
    loop {
        let prompt = match default {
            Some(d) if !d.is_empty() => format!("{label} [{}]: ", sanitize_terminal_str(d)),
            _ => format!("{label}: "),
        };
        let ans = read_line_trimmed(input, out, &prompt, cancel)?;
        if ans.is_empty() {
            if let Some(d) = default
                && !d.is_empty()
            {
                return Ok(d.to_string());
            }
            writeln!(out, "  Value is required.")?;
            continue;
        }
        return Ok(ans);
    }
}

fn prompt_number<R: BufRead, W: Write>(
    input: &mut R,
    out: &mut W,
    label: &str,
    min: usize,
    max: usize,
    default: Option<usize>,
    cancel: &AtomicBool,
) -> anyhow::Result<usize> {
    loop {
        let prompt = match default {
            Some(d) => format!("{label} ({min}-{max}) [{d}]: "),
            None => format!("{label} ({min}-{max}): "),
        };
        let ans = read_line_trimmed(input, out, &prompt, cancel)?;
        if ans.is_empty()
            && let Some(d) = default
        {
            return Ok(d);
        }
        match ans.parse::<usize>() {
            Ok(v) if (min..=max).contains(&v) => return Ok(v),
            _ => writeln!(out, "  Enter a number between {min} and {max}.")?,
        }
    }
}

fn prompt_yes_no<R: BufRead, W: Write>(
    input: &mut R,
    out: &mut W,
    label: &str,
    default_yes: bool,
    cancel: &AtomicBool,
) -> anyhow::Result<bool> {
    let hint = if default_yes { "[Y/n]" } else { "[y/N]" };
    loop {
        let ans = read_line_trimmed(input, out, &format!("{label} {hint}: "), cancel)?;
        if ans.is_empty() {
            return Ok(default_yes);
        }
        match ans.to_ascii_lowercase().as_str() {
            "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => writeln!(out, "  Enter 'y' or 'n'.")?,
        }
    }
}

fn format_sources_menu(sources: &[SourceInfo]) -> String {
    let mut out = String::new();
    for (i, s) in sources.iter().enumerate() {
        let newest = s
            .newest
            .as_ref()
            .map(|n| format!("{} ({})", sanitize_terminal_str(&n.name), utc_readable(n.unix_time)))
            .unwrap_or_else(|| "-".into());
        let _ = writeln!(
            out,
            "  {:>2}) {:<16} [{:<7}] {:>3} snap(s)  newest: {newest}",
            i + 1,
            sanitize_terminal_str(&s.name),
            s.kind,
            s.snapshots,
        );
    }
    out
}

fn format_snapshots_menu(source: &SourceInfo, snaps: &[SnapshotInfo]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Snapshots for {} ({}):", sanitize_terminal_str(&source.name), source.kind);
    for (i, s) in snaps.iter().enumerate() {
        let _ = writeln!(
            out,
            "  {:>2}) {:<34} gen={:<4} {}  used={}",
            i + 1,
            sanitize_terminal_str(&s.name),
            s.generation,
            utc_readable(s.unix_time),
            format_bytes(s.used_bytes),
        );
    }
    out
}

fn format_block_restore_summary(
    source: &SourceInfo,
    snap: &SnapshotInfo,
    target_spec: &str,
    delta: bool,
    verify: bool,
) -> String {
    let target = sanitize_terminal_str(target_spec);
    let mut out = String::new();
    let _ = writeln!(out, "=== DESTRUCTIVE RESTORE SUMMARY ===");
    let _ = writeln!(out, "  Source:   {} (Block)", sanitize_terminal_str(&source.name));
    let _ = writeln!(out, "  Snapshot: {} (gen {})", sanitize_terminal_str(&snap.name), snap.generation);
    let _ = writeln!(out, "  Target:   {target}");
    let _ = writeln!(out, "  Mode:     {}", if delta { "Delta" } else { "Full" });
    let _ = writeln!(out, "  Verify:   {}", if verify { "yes" } else { "no" });
    let _ = writeln!(out, "WARNING: ALL DATA ON {target} WILL BE PERMANENTLY OVERWRITTEN.");
    out
}

fn format_disk_restore_summary(
    source: &SourceInfo,
    snap: &SnapshotInfo,
    layout: &DiskLayout,
    chosen_disk: &LocalDisk,
    mode: DiskRestoreMode,
    verify: bool,
) -> String {
    let device = sanitize_terminal_str(&chosen_disk.device_display);
    let model = sanitize_terminal_str(if chosen_disk.model.is_empty() { "-" } else { &chosen_disk.model });
    let serial = sanitize_terminal_str(if chosen_disk.serial.is_empty() { "-" } else { &chosen_disk.serial });
    let mut out = String::new();
    let _ = writeln!(out, "=== DESTRUCTIVE RESTORE SUMMARY ===");
    let _ = writeln!(
        out,
        "  Source:     {} (Disk, {} partition(s))",
        sanitize_terminal_str(&source.name),
        layout.partitions.len(),
    );
    let _ = writeln!(out, "  Snapshot:   {} (gen {})", sanitize_terminal_str(&snap.name), snap.generation);
    let _ = writeln!(
        out,
        "  Target:     {device} ({model} / {serial}, {}, {}B sectors)",
        format_bytes(chosen_disk.size_bytes),
        chosen_disk.logical_sector_size,
    );
    let _ = writeln!(out, "  Mode:       {mode:?}");
    let _ = writeln!(out, "  Verify:     {}", if verify { "yes" } else { "no" });
    if mode == DiskRestoreMode::Full {
        let _ = writeln!(out, "  Disk GUIDs: fresh CSPRNG GUIDs (untouched original disks are never modified)");
    }
    #[cfg(windows)]
    let _ = writeln!(out, "  Boot repair: clear offline MountedDevices + run bcdboot");
    #[cfg(not(windows))]
    let _ = writeln!(out, "  Boot repair: manual WinRE bcdboot instructions printed on completion");
    let _ = writeln!(out);
    let _ = writeln!(out, "WARNING: ALL EXISTING DATA ON {device} WILL BE PERMANENTLY DESTROYED.");
    out
}

pub fn run_wizard(defaults: WizardDefaults, cancel: Arc<AtomicBool>) -> anyhow::Result<()> {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    writeln!(out, "=== MesaStrata Bare-Metal Restore Wizard ===")?;
    writeln!(out, "All traffic uses TLS 1.3 Server-RPK + Ed25519 (Role::RestoreOnly).")?;
    writeln!(out)?;

    writeln!(out, "[Step 1/4] Server & Authentication")?;
    let server = prompt_with_default(&mut input, &mut out, "Server (host:port)", defaults.server.as_deref(), &cancel)?;
    let server_pk = loop {
        let raw = prompt_with_default(
            &mut input,
            &mut out,
            "Pinned server pubkey (ed25519:...)",
            defaults.server_pubkey.as_deref(),
            &cancel,
        )?;
        match Ed25519PublicKey::parse(&raw) {
            Ok(pk) => break pk,
            Err(e) => writeln!(out, "  Invalid server public key: {e}")?,
        }
    };
    let client_name = loop {
        let raw = prompt_with_default(&mut input, &mut out, "Client name", defaults.client.as_deref(), &cancel)?;
        match check_name("client", &raw) {
            Ok(()) => break raw,
            Err(e) => writeln!(out, "  Invalid client name: {e}")?,
        }
    };

    let seed = match defaults.seed {
        Some(s) => {
            writeln!(out, "Using credentials supplied via CLI flags.")?;
            s
        }
        None => {
            writeln!(out, "Authentication method:")?;
            writeln!(out, "  1) Ephemeral restore token (strata-server restore-token {client_name})")?;
            writeln!(out, "  2) Offline recovery private key file (ed25519-priv:...)")?;
            let method = prompt_number(&mut input, &mut out, "Select auth method", 1, 2, Some(1), &cancel)?;
            match method {
                1 => loop {
                    let mut raw = Zeroizing::new([0u8; MAX_SECRET_LINE_BYTES + 1]);
                    let n = read_secret_line_into(&mut input, &mut out, "Restore token: ", &mut raw, &cancel)?;
                    match std::str::from_utf8(&raw[..n]) {
                        Ok(text) => match RestoreToken::parse(text) {
                            Ok(tok) => break tok.derive_seed(),
                            Err(e) => writeln!(out, "  Invalid restore token: {e}")?,
                        },
                        Err(_) => writeln!(out, "  Invalid restore token: input must be valid UTF-8")?,
                    }
                },
                2 => loop {
                    let path_s = read_line_trimmed(&mut input, &mut out, "Key file path: ", &cancel)?;
                    if path_s.is_empty() {
                        writeln!(out, "  Path is required.")?;
                        continue;
                    }
                    match read_seed_from_key_file(Path::new(&path_s)) {
                        Ok(s) => break s,
                        Err(e) => writeln!(out, "  Failed to read key file: {e:#}")?,
                    }
                },
                _ => unreachable!(),
            }
        }
    };

    writeln!(out, "Connecting to {} as {client_name}...", sanitize_terminal_str(&server))?;
    let mut client =
        DirectClient::connect(&server, server_pk, &client_name, &seed, defaults.compression, Arc::clone(&cancel))?;
    drop(seed);
    writeln!(out, "Authenticated (role: {:?}).", client.role())?;
    writeln!(out)?;

    writeln!(out, "[Step 2/4] Select Backup Source & Snapshot")?;
    let sources = client.list_sources()?;
    ensure!(!sources.is_empty(), "server holds no backup sources for client {client_name:?}");
    write!(out, "{}", format_sources_menu(&sources))?;
    let src_idx = prompt_number(&mut input, &mut out, "Select source", 1, sources.len(), Some(1), &cancel)? - 1;
    let source = &sources[src_idx];
    if matches!(source.kind, SourceKind::Dataset | SourceKind::Zvol) {
        client.close();
        bail!(
            "source {:?} is a ZFS {:?} source; restore ZFS sources with the Linux `strata restore` CLI",
            sanitize_terminal_str(&source.name),
            source.kind
        );
    }

    let snaps = client.list_snapshots(&source.name)?;
    ensure!(!snaps.is_empty(), "source {:?} has no snapshots on the server", sanitize_terminal_str(&source.name));
    write!(out, "{}", format_snapshots_menu(source, &snaps))?;
    let snap_idx =
        prompt_number(&mut input, &mut out, "Select snapshot", 1, snaps.len(), Some(snaps.len()), &cancel)? - 1;
    let snap = &snaps[snap_idx];

    if source.kind == SourceKind::Block {
        writeln!(out)?;
        writeln!(out, "[Step 3/4] Volume Target")?;
        let target_spec = prompt_with_default(&mut input, &mut out, "Target volume or file path", None, &cancel)?;
        writeln!(out)?;
        writeln!(out, "[Step 4/4] Mode & Confirmation")?;
        writeln!(out, "  1) Full  (overwrite entire volume/file)")?;
        writeln!(out, "  2) Delta (write only differing 64 KiB blocks)")?;
        let mode_choice = prompt_number(&mut input, &mut out, "Select mode", 1, 2, Some(1), &cancel)?;
        let delta = mode_choice == 2;
        let verify =
            prompt_yes_no(&mut input, &mut out, "Verify written blocks against server hashes?", false, &cancel)?;
        let confirm_expected = format!("RESTORE {target_spec}");
        writeln!(out)?;
        write!(out, "{}", format_block_restore_summary(source, snap, &target_spec, delta, verify))?;
        let typed = read_line_trimmed(
            &mut input,
            &mut out,
            &format!("Type \"{}\" to proceed: ", sanitize_terminal_str(&confirm_expected)),
            &cancel,
        )?;
        if typed != confirm_expected {
            client.close();
            bail!("confirmation did not match; restore aborted");
        }
        writeln!(out, "Starting restore...")?;
        out.flush()?;
        drop(out);
        drop(input);

        let res =
            execute_volume_restore(&mut client, &source.name, &snap.name, None, &target_spec, delta, verify, cancel);
        if res.is_ok() {
            client.close();
        }
        return res;
    }

    let layout = client.get_disk_layout(&source.name, &snap.name)?;
    writeln!(out)?;
    write!(out, "{}", format_layout_summary(&layout))?;
    writeln!(out)?;

    writeln!(out, "[Step 3/4] Select Target Physical Disk")?;
    let disks = enumerate_local_disks()?;
    ensure!(!disks.is_empty(), "no local physical disks detected (load storage drivers with drvload if in WinRE)");
    write!(out, "{}", format_local_disks_table(&disks, Some(&layout), true))?;
    ensure!(
        disks.iter().any(|d| disk_refusal_tags(d, Some(&layout)).is_empty()),
        "no eligible target disk found (load storage drivers with drvload in WinRE or attach a compatible disk)"
    );

    let chosen_disk = loop {
        let idx = prompt_number(&mut input, &mut out, "Select target disk", 1, disks.len(), None, &cancel)? - 1;
        let d = &disks[idx];
        let tags = disk_refusal_tags(d, Some(&layout));
        if !tags.is_empty() {
            writeln!(out, "  Cannot select {}: {}", sanitize_terminal_str(&d.device_display), tags.join(" "))?;
            continue;
        }
        break d;
    };
    writeln!(out)?;

    writeln!(out, "[Step 4/4] Mode & Confirmation")?;
    writeln!(out, "  1) Full  (wipes target GPT/MBR, restores all partitions, fresh GUIDs, runs bcdboot on Windows)")?;
    writeln!(out, "  2) Delta (rolls back differing 64 KiB blocks in-place on matching partitions; keeps GUIDs)")?;
    let mode_choice = prompt_number(&mut input, &mut out, "Select restore mode", 1, 2, Some(1), &cancel)?;
    let mode = if mode_choice == 2 { DiskRestoreMode::Delta } else { DiskRestoreMode::Full };
    let verify = prompt_yes_no(&mut input, &mut out, "Run read-back hash verification (--verify)?", false, &cancel)?;

    writeln!(out)?;
    write!(out, "{}", format_disk_restore_summary(source, snap, &layout, chosen_disk, mode, verify))?;
    let typed = read_line_trimmed(
        &mut input,
        &mut out,
        &format!("Type \"{}\" to proceed: ", sanitize_terminal_str(&chosen_disk.confirm_token)),
        &cancel,
    )?;
    if typed != chosen_disk.confirm_token {
        client.close();
        bail!("confirmation did not match {:?}; restore aborted", sanitize_terminal_str(&chosen_disk.confirm_token));
    }

    writeln!(out, "Starting restore...")?;
    out.flush()?;
    drop(out);
    drop(input);

    let res = execute_raw_disk_restore(
        &mut client,
        &source.name,
        &snap.name,
        &layout,
        &chosen_disk.device_display,
        mode,
        verify,
        false,
        false,
        false,
        cancel,
    );
    if res.is_ok() {
        client.close();
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use strata_disk::layout::{DISK_LAYOUT_VERSION, GPT_TYPE_BASIC_DATA, ONE_MIB, PartitionRecord};

    fn sample_layout() -> DiskLayout {
        DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Gpt,
            disk_size_bytes: 16 * ONE_MIB,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            disk_guid: Some([0x11; 16]),
            mbr_signature: None,
            mbr_boot_code_hex: None,
            was_dynamic_system_disk: false,
            partitions: vec![PartitionRecord {
                part_name: "p1_os".into(),
                partition_number: 1,
                role: PartitionRole::WindowsOs,
                start_offset: ONE_MIB,
                length_bytes: 8 * ONE_MIB,
                filesystem: Some("NTFS".into()),
                gpt_type_guid: Some(GPT_TYPE_BASIC_DATA),
                gpt_part_guid: Some([0x22; 16]),
                gpt_attributes: 0,
                gpt_name: "Windows".into(),
                mbr_type: None,
                mbr_bootable: false,
                backup_volume_guid: None,
            }],
        }
    }

    #[test]
    fn disk_refusal_tags_flag_boot_small_and_sector_mismatch() {
        let layout = sample_layout();
        let make_disk = |size_bytes, sector, is_boot_medium| LocalDisk {
            device_display: "/dev/sdb".into(),
            confirm_token: "RESTORE /dev/sdb".into(),
            model: "Test".into(),
            serial: "S1".into(),
            size_bytes,
            logical_sector_size: sector,
            style: "GPT".into(),
            is_boot_medium,
        };

        assert!(disk_refusal_tags(&make_disk(32 * ONE_MIB, 512, false), Some(&layout)).is_empty());
        assert_eq!(
            disk_refusal_tags(&make_disk(32 * ONE_MIB, 512, true), Some(&layout)),
            vec!["[BOOT MEDIUM - REFUSED]"]
        );
        assert_eq!(disk_refusal_tags(&make_disk(4 * ONE_MIB, 512, false), Some(&layout)), vec!["[TOO SMALL]"]);
        assert_eq!(disk_refusal_tags(&make_disk(32 * ONE_MIB, 4096, false), Some(&layout)), vec!["[SECTOR MISMATCH]"]);
        assert_eq!(
            disk_refusal_tags(&make_disk(4 * ONE_MIB, 4096, true), Some(&layout)),
            vec!["[BOOT MEDIUM - REFUSED]", "[TOO SMALL]", "[SECTOR MISMATCH]"]
        );
    }

    #[test]
    fn bounded_secret_line_respects_limit_and_interrupt_cancel() {
        struct InterruptingReader<'a>(&'a AtomicBool);
        impl io::Read for InterruptingReader<'_> {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                self.0.store(true, Ordering::Release);
                Err(io::Error::new(io::ErrorKind::Interrupted, "SIGINT"))
            }
        }
        impl BufRead for InterruptingReader<'_> {
            fn fill_buf(&mut self) -> io::Result<&[u8]> {
                self.0.store(true, Ordering::Release);
                Err(io::Error::new(io::ErrorKind::Interrupted, "SIGINT"))
            }
            fn consume(&mut self, _amt: usize) {}
        }

        let cancel = AtomicBool::new(false);
        let mut out = Vec::new();
        let mut buf = Zeroizing::new([0u8; MAX_SECRET_LINE_BYTES + 1]);

        // Exact 256-byte secret with CRLF succeeds cleanly.
        let mut ok_in = io::Cursor::new(format!("{}\r\n", "A".repeat(MAX_SECRET_LINE_BYTES)));
        let n = read_secret_line_into(&mut ok_in, &mut out, "", &mut buf, &cancel).unwrap();
        assert_eq!(n, MAX_SECRET_LINE_BYTES);

        // 257-byte secret is rejected without allocating or overflowing.
        let mut too_big = io::Cursor::new(format!("{}\n", "B".repeat(MAX_SECRET_LINE_BYTES + 1)));
        let err = read_secret_line_into(&mut too_big, &mut out, "", &mut buf, &cancel).unwrap_err();
        assert!(format!("{err:#}").contains("exceeds"), "{err:#}");

        // EINTR after signal sets cancel returns cancellation error immediately.
        let mut intr = InterruptingReader(&cancel);
        let err = read_secret_line_into(&mut intr, &mut out, "", &mut buf, &cancel).unwrap_err();
        assert!(format!("{err:#}").contains("cancelled"), "{err:#}");
    }

    #[test]
    fn formatters_neutralize_terminal_escapes_and_preserve_clean_utf8() {
        const FORBIDDEN: &[char] = &['\x1b', '\r', '\x07', '\u{009B}', '\u{009D}', '\u{202E}', '\u{2028}', '\u{2029}'];
        let hostile = "bad\x1b[31m\x1b]0;pwn\x07\r\n\u{009B}2J\u{009D}0\u{202E}\u{2028}\u{2029}end";

        let mut layout = sample_layout();
        layout.partitions[0].part_name = format!("p1_{hostile}");
        layout.partitions[0].filesystem = Some(format!("NTFS{hostile}"));
        layout.partitions[0].gpt_name = format!("Win{hostile}");
        layout.partitions.push(PartitionRecord {
            part_name: "p2_data".into(),
            partition_number: 2,
            role: PartitionRole::Data,
            start_offset: 9 * ONE_MIB,
            length_bytes: 4 * ONE_MIB,
            filesystem: Some("NTFS".into()),
            gpt_type_guid: Some(GPT_TYPE_BASIC_DATA),
            gpt_part_guid: Some([0x33; 16]),
            gpt_attributes: 0,
            gpt_name: "Daten Ümlaut".into(),
            mbr_type: None,
            mbr_bootable: false,
            backup_volume_guid: None,
        });

        let layout_out = format_layout_summary(&layout);
        assert_eq!(layout_out.lines().count(), 4, "{layout_out}");
        assert!(layout_out.contains("Daten Ümlaut"), "{layout_out}");
        assert!(layout_out.contains("NTFS"), "{layout_out}");

        let hostile_disk = LocalDisk {
            device_display: format!("/dev/{hostile}"),
            confirm_token: format!("RESTORE /dev/{hostile}"),
            model: format!("NVMe{hostile}"),
            serial: format!("SN{hostile}"),
            size_bytes: 32 * ONE_MIB,
            logical_sector_size: 512,
            style: format!("GPT{hostile}"),
            is_boot_medium: false,
        };
        let clean_disk = LocalDisk {
            device_display: "/dev/sdb".into(),
            confirm_token: "RESTORE /dev/sdb".into(),
            model: "Samsung SSD 990".into(),
            serial: "S12345".into(),
            size_bytes: 32 * ONE_MIB,
            logical_sector_size: 512,
            style: "GPT".into(),
            is_boot_medium: false,
        };

        let disks_num = format_local_disks_table(&[hostile_disk.clone(), clean_disk.clone()], Some(&layout), true);
        let disks_plain = format_local_disks_table(&[hostile_disk.clone(), clean_disk], None, false);
        assert_eq!(disks_num.lines().count(), 3, "{disks_num}");
        assert!(disks_num.contains("Samsung SSD 990"), "{disks_num}");

        let snap = SnapshotInfo {
            name: format!("snap-{hostile}"),
            guid: 1,
            generation: 7,
            unix_time: 1_700_000_000,
            used_bytes: 4 * ONE_MIB,
        };
        let src = SourceInfo {
            name: format!("src-{hostile}"),
            kind: SourceKind::Disk,
            snapshots: 1,
            newest: Some(snap.clone()),
        };

        let cancel = AtomicBool::new(false);
        let mut prompt_in = io::Cursor::new("\n");
        let mut prompt_out = Vec::new();
        let _ = prompt_with_default(&mut prompt_in, &mut prompt_out, "Server", Some(hostile), &cancel).unwrap();
        let prompt_str = String::from_utf8(prompt_out).unwrap();
        assert!(!prompt_str.contains('\n'), "{prompt_str}");

        let rendered = [
            layout_out,
            disks_num,
            disks_plain,
            format_sources_menu(std::slice::from_ref(&src)),
            format_snapshots_menu(&src, std::slice::from_ref(&snap)),
            format_block_restore_summary(&src, &snap, hostile, false, true),
            format_disk_restore_summary(&src, &snap, &layout, &hostile_disk, DiskRestoreMode::Full, true),
            prompt_str,
        ];
        for text in &rendered {
            for &ch in FORBIDDEN {
                assert!(!text.contains(ch), "unsanitized {ch:?} leaked into:\n{text}");
            }
            assert!(text.contains("bad?[31m?]0;pwn????2J?0???end"), "expected sanitized marker in:\n{text}");
        }
    }
}
