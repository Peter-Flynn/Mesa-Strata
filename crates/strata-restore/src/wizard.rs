// SPDX-License-Identifier: CC0-1.0

//! Plain-text numbered-menu bare-metal restore wizard and shared disk/layout formatting
//! designed for WinRE `cmd.exe`, Hyper-V consoles, and NixOS live ISO serial terminals.

use std::fmt::Write as _;
use std::io::{self, BufRead, Write};
use std::path::Path;
#[cfg(not(windows))]
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, bail, ensure};
use strata_blockio::restore::{restore_delta, restore_full, verify_target};
#[cfg(any(target_os = "linux", test))]
use strata_disk::layout::PartitionRole;
use strata_disk::layout::{DiskLayout, PartitionStyle, format_guid};
use strata_disk::plan::{DiskRestoreEngine, DiskRestoreMode, DiskRestoreOptions, DiskRestoreStats};
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed, RestoreToken};
use strata_proto::msg::SourceKind;
use strata_proto::names::{check_name, utc_readable};
use strata_proto::session::Compression;
use zeroize::Zeroizing;

use crate::net::DirectClient;
use crate::{open_volume_target, read_seed_from_key_file};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalDisk {
    pub device_display: String,
    pub confirm_token: String,
    #[cfg(windows)]
    pub disk_number: u32,
    #[cfg(not(windows))]
    pub device_path: PathBuf,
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
                    disk_number: d.disk_number,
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
                    device_path: d.device_path,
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
        let model = if d.model.is_empty() { "-" } else { d.model.as_str() };
        let serial = if d.serial.is_empty() { "-" } else { d.serial.as_str() };
        let tags = disk_refusal_tags(d, layout);
        let status = if tags.is_empty() { "OK".to_string() } else { tags.join(" ") };
        if numbered {
            let _ = writeln!(
                out,
                "{:<4} {:<20} {:>11} {:>5}B {:<13} {:<22} {:<16} {status}",
                format!("[{}]", idx + 1),
                d.device_display,
                format_bytes(d.size_bytes),
                d.logical_sector_size,
                d.style,
                model,
                serial,
            );
        } else {
            let _ = writeln!(
                out,
                "{:<20} {:>11} {:>5}B {:<13} {:<22} {:<16} {status}",
                d.device_display,
                format_bytes(d.size_bytes),
                d.logical_sector_size,
                d.style,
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
        let fs = p.filesystem.as_deref().unwrap_or("-");
        let name = if p.gpt_name.is_empty() { "-" } else { p.gpt_name.as_str() };
        let _ = writeln!(
            out,
            "  {:<3} {:<16} {:<10} {:>12} {:>12} {:<8} {name}",
            p.partition_number,
            p.part_name,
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
    println!("Post-restore Windows boot step (required after Linux raw-disk restore of {}):", target.display());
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
            Some(d) if !d.is_empty() => format!("{label} [{d}]: "),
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

    writeln!(out, "Connecting to {server} as {client_name}...")?;
    let mut client =
        DirectClient::connect(&server, server_pk, &client_name, &seed, defaults.compression, Arc::clone(&cancel))?;
    drop(seed);
    writeln!(out, "Authenticated (role: {:?}).", client.role())?;
    writeln!(out)?;

    writeln!(out, "[Step 2/4] Select Backup Source & Snapshot")?;
    let sources = client.list_sources()?;
    ensure!(!sources.is_empty(), "server holds no backup sources for client {client_name:?}");
    for (i, s) in sources.iter().enumerate() {
        let newest = s
            .newest
            .as_ref()
            .map(|n| format!("{} ({})", n.name, utc_readable(n.unix_time)))
            .unwrap_or_else(|| "-".into());
        writeln!(out, "  {:>2}) {:<16} [{:<7}] {:>3} snap(s)  newest: {newest}", i + 1, s.name, s.kind, s.snapshots)?;
    }
    let src_idx = prompt_number(&mut input, &mut out, "Select source", 1, sources.len(), Some(1), &cancel)? - 1;
    let source = &sources[src_idx];
    if matches!(source.kind, SourceKind::Dataset | SourceKind::Zvol) {
        client.close();
        bail!(
            "source {:?} is a ZFS {:?} source; restore ZFS sources with the Linux `strata restore` CLI",
            source.name,
            source.kind
        );
    }

    let snaps = client.list_snapshots(&source.name)?;
    ensure!(!snaps.is_empty(), "source {:?} has no snapshots on the server", source.name);
    writeln!(out, "Snapshots for {} ({}):", source.name, source.kind)?;
    for (i, s) in snaps.iter().enumerate() {
        writeln!(
            out,
            "  {:>2}) {:<34} gen={:<4} {}  used={}",
            i + 1,
            s.name,
            s.generation,
            utc_readable(s.unix_time),
            format_bytes(s.used_bytes),
        )?;
    }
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
        writeln!(out, "=== DESTRUCTIVE RESTORE SUMMARY ===")?;
        writeln!(out, "  Source:   {} (Block)", source.name)?;
        writeln!(out, "  Snapshot: {} (gen {})", snap.name, snap.generation)?;
        writeln!(out, "  Target:   {target_spec}")?;
        writeln!(out, "  Mode:     {}", if delta { "Delta" } else { "Full" })?;
        writeln!(out, "  Verify:   {}", if verify { "yes" } else { "no" })?;
        writeln!(out, "WARNING: ALL DATA ON {target_spec} WILL BE PERMANENTLY OVERWRITTEN.")?;
        let typed =
            read_line_trimmed(&mut input, &mut out, &format!("Type \"{confirm_expected}\" to proceed: "), &cancel)?;
        if typed != confirm_expected {
            client.close();
            bail!("confirmation did not match; restore aborted");
        }
        writeln!(out, "Starting restore...")?;
        out.flush()?;
        drop(out);
        drop(input);

        let mut target = open_volume_target(&target_spec, Arc::clone(&cancel))?;
        let mut transport = client.block_transport(&source.name, &snap.name, None);
        let st = if delta {
            restore_delta(&mut transport, target.as_mut())?
        } else {
            restore_full(&mut transport, target.as_mut())?
        };
        let vst = if verify {
            Some(verify_target(&mut transport, target.as_mut(), st.size_bytes, st.block_size, &cancel)?)
        } else {
            None
        };
        drop(target);
        client.close();
        println!(
            "Restored {} ({} blocks written, {} discarded, {} unchanged).",
            format_bytes(st.size_bytes),
            st.blocks_written,
            st.blocks_discarded,
            st.blocks_unchanged,
        );
        if let Some(v) = vst {
            println!("Verified {} ({} blocks).", format_bytes(v.bytes_checked), v.blocks_checked);
        }
        return Ok(());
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
            writeln!(out, "  Cannot select {}: {}", d.device_display, tags.join(" "))?;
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
    writeln!(out, "=== DESTRUCTIVE RESTORE SUMMARY ===")?;
    writeln!(out, "  Source:     {} (Disk, {} partition(s))", source.name, layout.partitions.len())?;
    writeln!(out, "  Snapshot:   {} (gen {})", snap.name, snap.generation)?;
    writeln!(
        out,
        "  Target:     {} ({} / {}, {}, {}B sectors)",
        chosen_disk.device_display,
        if chosen_disk.model.is_empty() { "-" } else { &chosen_disk.model },
        if chosen_disk.serial.is_empty() { "-" } else { &chosen_disk.serial },
        format_bytes(chosen_disk.size_bytes),
        chosen_disk.logical_sector_size,
    )?;
    writeln!(out, "  Mode:       {mode:?}")?;
    writeln!(out, "  Verify:     {}", if verify { "yes" } else { "no" })?;
    if mode == DiskRestoreMode::Full {
        writeln!(out, "  Disk GUIDs: fresh CSPRNG GUIDs (untouched original disks are never modified)")?;
        #[cfg(windows)]
        writeln!(out, "  Boot repair: clear offline MountedDevices + run bcdboot")?;
        #[cfg(not(windows))]
        writeln!(out, "  Boot repair: manual WinRE bcdboot instructions printed on completion")?;
    }
    writeln!(out)?;
    writeln!(out, "WARNING: ALL EXISTING DATA ON {} WILL BE PERMANENTLY DESTROYED.", chosen_disk.device_display)?;
    let typed = read_line_trimmed(
        &mut input,
        &mut out,
        &format!("Type \"{}\" to proceed: ", chosen_disk.confirm_token),
        &cancel,
    )?;
    if typed != chosen_disk.confirm_token {
        client.close();
        bail!("confirmation did not match {:?}; restore aborted", chosen_disk.confirm_token);
    }

    writeln!(out, "Starting restore...")?;
    out.flush()?;
    drop(out);
    drop(input);

    let opts = DiskRestoreOptions {
        mode,
        verify,
        keep_guids: false,
        run_post_restore: cfg!(windows) && mode == DiskRestoreMode::Full,
    };

    let stats = {
        let mut transport = client.disk_transport(&source.name, &snap.name);
        #[cfg(windows)]
        {
            let mut backend = strata_disk::win::WinRawDiskBackend::open(chosen_disk.disk_number, Arc::clone(&cancel))?;
            DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &opts, &cancel)?
        }
        #[cfg(target_os = "linux")]
        {
            let mut backend =
                strata_disk::linux::LinuxRawDiskBackend::open(&chosen_disk.device_path, Arc::clone(&cancel))?;
            DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &opts, &cancel)?
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = (&mut transport, &opts);
            bail!("raw disk restore is only supported on Windows and Linux")
        }
    };

    client.close();
    print!("{}", format_disk_restore_result(&stats));
    #[cfg(target_os = "linux")]
    if mode == DiskRestoreMode::Full {
        print_linux_post_restore_hint(&layout, &chosen_disk.device_path);
    }
    Ok(())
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
            #[cfg(windows)]
            disk_number: 1,
            #[cfg(not(windows))]
            device_path: PathBuf::from("/dev/sdb"),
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
}
