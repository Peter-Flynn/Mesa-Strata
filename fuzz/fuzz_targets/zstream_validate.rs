// SPDX-License-Identifier: CC0-1.0

#![no_main]
use libfuzzer_sys::fuzz_target;
use strata_zstream::record::{DMU_OST_ZFS, DMU_OST_ZVOL};
use strata_zstream::{Expect, Validator};

// The first two bytes pick a split point across the body (reaching past HEADER = 312);
// the third picks expected fromguid, raw mode, resumed-stream toguid, and objset type.
fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }
    let body = &data[3..];
    let split = (u16::from_le_bytes([data[0], data[1]]) as usize) % (body.len() + 1);
    let flags = data[2];
    let fromguid = if flags & 1 == 0 { 0 } else { u64::from_le_bytes([flags, 0, 0, 0, 0, 0, 0, 0]) };
    let toguid = (flags & 4 != 0).then(|| u64::from_le_bytes([flags ^ 0x80, 0, 0, 0, 0, 0, 0, 0]));
    let expected_objset_type = match (flags >> 4) & 3 {
        1 => Some(DMU_OST_ZFS),
        2 => Some(DMU_OST_ZVOL),
        _ => None,
    };
    let mut v = Validator::new(Expect {
        fromguid,
        toguid,
        allow_raw: flags & 2 != 0,
        require_raw: flags & 8 != 0,
        expected_objset_type,
    });
    let mut out = Vec::new();
    let (a, b) = body.split_at(split);
    if v.push(a, &mut out).is_ok() && v.push(b, &mut out).is_ok() {
        assert!(out.len() <= body.len());
        assert_eq!(&body[..out.len()], &out[..]);
    }
    let _ = v.finish();
});
