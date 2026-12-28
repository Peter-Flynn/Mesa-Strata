// SPDX-License-Identifier: CC0-1.0

#![no_main]
use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use strata_blockio::hash::{HEADER_LEN, MAGIC_L0, MAGIC_L1, MAX_BLOCK_SIZE_BYTES, MAX_DISCARD_BYTES, ManifestHeader};
use strata_blockio::pipe::{ReadOp, WriteOp};

fuzz_target!(|data: &[u8]| {
    let mut cur = Cursor::new(data);
    if let Ok(Some(op)) = WriteOp::read_from(&mut cur) {
        if let WriteOp::Discard { len, .. } = op {
            assert!((1..=MAX_DISCARD_BYTES).contains(&len));
        }
        let mut out = Vec::new();
        op.write_to(&mut out).unwrap();
        assert_eq!(out, data[..cur.position() as usize]);
    }
    let mut cur = Cursor::new(data);
    if let Ok(Some(op)) = ReadOp::read_from(&mut cur) {
        if let ReadOp::Discard { len, .. } = op {
            assert!((1..=MAX_BLOCK_SIZE_BYTES).contains(&len));
        }
        let mut out = Vec::new();
        op.write_to(&mut out).unwrap();
        assert_eq!(out, data[..cur.position() as usize]);
    }
    if let Some(raw) = data.first_chunk::<HEADER_LEN>()
        && let Ok(hdr) = ManifestHeader::decode(raw)
    {
        assert_eq!(&hdr.encode(), raw);
        if hdr.validate(MAGIC_L0).is_ok() || hdr.validate(MAGIC_L1).is_ok() {
            assert!(hdr.expected_file_len().is_ok());
        }
    }
});
