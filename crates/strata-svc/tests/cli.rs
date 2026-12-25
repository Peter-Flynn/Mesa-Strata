// SPDX-License-Identifier: CC0-1.0

use std::process::Command;

#[test]
fn strata_cli_binary_smoke() {
    let bin = env!("CARGO_BIN_EXE_strata-cli");

    let help = Command::new(bin).arg("--help").output().expect("spawn strata-cli --help");
    assert!(help.status.success(), "strata-cli --help failed: {:?}", help.status);
    assert!(String::from_utf8_lossy(&help.stdout).contains("strata-cli"));

    let bad = Command::new(bin).arg("--definitely-not-a-flag").output().expect("spawn strata-cli bad flag");
    assert!(!bad.status.success(), "strata-cli must reject unknown flags");
}
