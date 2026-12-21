// SPDX-License-Identifier: CC0-1.0

use std::process::Command;

#[test]
fn binary_help_and_disks_smoke() {
    let bin = env!("CARGO_BIN_EXE_strata-restore");
    let help = Command::new(bin).arg("--help").output().expect("spawn strata-restore --help");
    assert!(help.status.success(), "stderr: {}", String::from_utf8_lossy(&help.stderr));
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(stdout.contains("disk") && stdout.contains("volume") && stdout.contains("wizard"), "{stdout}");
}
