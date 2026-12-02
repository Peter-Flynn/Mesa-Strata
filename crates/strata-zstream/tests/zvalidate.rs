use std::io::Write;
use std::process::{Command, Stdio};

use strata_zstream::writer::{Begin, StreamWriter};

fn run_zvalidate(args: &[&str], input: &[u8]) -> (Option<i32>, Vec<u8>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_strata-zvalidate"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn strata-zvalidate");
    let mut stdin = child.stdin.take().unwrap();
    let data = input.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&data);
    });
    let out = child.wait_with_output().expect("wait strata-zvalidate");
    writer.join().unwrap();
    (out.status.code(), out.stdout, String::from_utf8_lossy(&out.stderr).into_owned())
}

fn valid_stream(fromguid: u64, toguid: u64) -> Vec<u8> {
    let mut w = StreamWriter::begin(Vec::new(), &Begin::new(toguid, fromguid, "pool/fs@s")).unwrap();
    w.object(1, 131072, &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    w.write(1, 0, &vec![0x5a; 131072]).unwrap();
    w.end().unwrap()
}

#[test]
fn exit_codes_under_seccomp() {
    let s = valid_stream(0, 77);

    let (code, stdout, stderr) = run_zvalidate(&["--fromguid", "0", "--toguid", "77"], &s);
    assert_eq!(code, Some(0), "stderr: {stderr}");
    assert_eq!(stdout, s);

    let (code, _, _) = run_zvalidate(&["--fromguid", "0"], &s[..s.len() / 2]);
    assert_eq!(code, Some(2));

    let mut bad = s.clone();
    bad[400] ^= 0xff;
    let (code, _, stderr) = run_zvalidate(&["--fromguid", "0"], &bad);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("strata-zvalidate:"), "stderr: {stderr}");

    let mut trailing = s;
    trailing.extend_from_slice(&[0; 8]);
    let (code, _, _) = run_zvalidate(&["--fromguid", "0"], &trailing);
    assert_eq!(code, Some(1));
}
