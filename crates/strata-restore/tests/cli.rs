// SPDX-License-Identifier: CC0-1.0

use std::process::Command;

#[test]
fn binary_help_and_disks_smoke() {
    let bin = env!("CARGO_BIN_EXE_strata-restore");
    let help = Command::new(bin).arg("--help").output().expect("spawn strata-restore --help");
    assert!(help.status.success(), "stderr: {}", String::from_utf8_lossy(&help.stderr));
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(stdout.contains("disk") && stdout.contains("volume") && stdout.contains("wizard"), "{stdout}");

    // Nix Linux build sandboxes mount no sysfs; skip `/sys/block` enumeration there.
    if !cfg!(target_os = "linux") || std::path::Path::new("/sys/block").is_dir() {
        let disks = Command::new(bin).arg("disks").output().expect("spawn strata-restore disks");
        assert!(disks.status.success(), "stderr: {}", String::from_utf8_lossy(&disks.stderr));
        let disks_out = String::from_utf8_lossy(&disks.stdout);
        assert!(
            disks_out.contains("DEVICE") || disks_out.contains("No physical disks found."),
            "unexpected `disks` output: {disks_out}"
        );
    }
}
