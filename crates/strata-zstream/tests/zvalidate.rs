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

    let (code, stdout, stderr) = run_zvalidate(&["--fromguid", "0", "--toguid", "77", "--objset-type", "zfs"], &s);
    assert_eq!(code, Some(0), "stderr: {stderr}");
    assert_eq!(stdout, s);

    let (code, stdout, stderr) = run_zvalidate(&["--fromguid", "0", "--toguid", "77", "--objset-type", "zvol"], &s);
    assert_eq!(code, Some(1), "stderr: {stderr}");
    assert!(stdout.is_empty());
    assert!(stderr.contains("objset type"), "stderr: {stderr}");

    let (code, _, stderr) = run_zvalidate(&["--fromguid", "0", "--objset-type", "bogus"], &s);
    assert_eq!(code, Some(1), "stderr: {stderr}");
    assert!(stderr.contains("invalid --objset-type"), "stderr: {stderr}");

    let (code, stdout, stderr) = run_zvalidate(&["--fromguid", "0", "--toguid", "77", "--require-raw"], &s);
    assert_eq!(code, Some(1), "stderr: {stderr}");
    assert!(stdout.is_empty());
    assert!(stderr.contains("raw encrypted stream"), "stderr: {stderr}");

    let (code, _, _) = run_zvalidate(&["--fromguid", "0"], &s[..s.len() / 2]);
    assert_eq!(code, Some(2));

    let mut bad = s.clone();
    bad[400] ^= 0xff;
    let (code, _, stderr) = run_zvalidate(&["--fromguid", "0"], &bad);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("strata-zvalidate:"), "stderr: {stderr}");

    let mut trailing = s.clone();
    trailing.extend_from_slice(&[0; 8]);
    let (code, _, _) = run_zvalidate(&["--fromguid", "0"], &trailing);
    assert_eq!(code, Some(1));

    let (code, stdout, stderr) = run_zvalidate(&["--fromguid", "0"], b"not-a-zfs-stream");
    assert_eq!(code, Some(1), "stderr: {stderr}");
    assert!(stdout.is_empty());

    let mut swapped = [0u8; 16];
    swapped[8..16].copy_from_slice(&strata_zstream::record::DMU_BACKUP_MAGIC.swap_bytes().to_le_bytes());
    let (code, stdout, stderr) = run_zvalidate(&["--fromguid", "0"], &swapped);
    assert_eq!(code, Some(1), "stderr: {stderr}");
    assert!(stderr.contains("byte-swapped"), "stderr: {stderr}");
    assert!(stdout.is_empty());

    let (code, _, _) = run_zvalidate(&["--fromguid", "0"], &s[..16]);
    assert_eq!(code, Some(2));

    // Exercise DRR_SPILL under seccomp to prove spill tracking never invokes getrandom().
    let make_spill_stream = |objs: &[u64]| {
        use strata_zstream::record::{DRR_SPILL, HEADER, put_u32, put_u64};
        let mut w = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "pool/fs@s")).unwrap();
        let mut last_obj = None;
        for &obj in objs {
            if last_obj != Some(obj) {
                w.object(obj, 4096, &[1; 8]).unwrap();
                last_obj = Some(obj);
            }
            let mut h = [0u8; HEADER];
            put_u32(&mut h, 0, DRR_SPILL);
            put_u64(&mut h, 8, obj);
            put_u64(&mut h, 16, 512);
            put_u64(&mut h, 24, 77);
            w.raw_record(h, &[0x33u8; 512]).unwrap();
        }
        w.end().unwrap()
    };
    let spill_ok = make_spill_stream(&[1, 2]);
    let (code, stdout, stderr) = run_zvalidate(&["--fromguid", "0", "--toguid", "77"], &spill_ok);
    assert_eq!(code, Some(0), "stderr: {stderr}");
    assert_eq!(stdout, spill_ok);

    let spill_dup = make_spill_stream(&[2, 2]);
    let (code, _, stderr) = run_zvalidate(&["--fromguid", "0", "--toguid", "77"], &spill_dup);
    assert_eq!(code, Some(1), "stderr: {stderr}");
    assert!(stderr.contains("DRR_SPILL"), "stderr: {stderr}");
}
