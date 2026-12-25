// SPDX-License-Identifier: CC0-1.0

#![no_main]
use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use strata_blockio::hash::{HEADER_LEN, MAGIC_L0, MAGIC_L1, ManifestHeader};
use strata_blockio::pipe::{ReadOp, WriteOp};

fuzz_target!(|data: &[u8]| {
    let mut cur = Cursor::new(data);
    if let Ok(Some(op)) = WriteOp::read_from(&mut cur) {
        let mut out = Vec::new();
        op.write_to(&mut out).unwrap();
        assert_eq!(out, data[..cur.position() as usize]);
    }
    let mut cur = Cursor::new(data);
    if let Ok(Some(op)) = ReadOp::read_from(&mut cur) {
        let mut out = Vec::new();
        op.write_to(&mut out).unwrap();
        assert_eq!(out, data[..cur.position() as usize]);
    }
    if let Some(raw) = data.first_chunk::<HEADER_LEN>()
        && let Ok(hdr) = ManifestHeader::decode(raw)
    {
        assert_eq!(&hdr.encode(), raw);
        let _ = hdr.validate(MAGIC_L0);
        let _ = hdr.validate(MAGIC_L1);
        let _ = hdr.expected_file_len();
    }
});
