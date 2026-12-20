#![no_main]
use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use strata_blockio::pipe::{ReadOp, WriteOp};

fuzz_target!(|data: &[u8]| {
    if let Ok(op) = WriteOp::decode_body(data) {
        let mut out = Vec::new();
        op.write_to(&mut out).unwrap();
        assert_eq!(&out[4..], data);
    }
    if let Ok(op) = ReadOp::decode_body(data) {
        let mut out = Vec::new();
        op.write_to(&mut out).unwrap();
        assert_eq!(&out[4..], data);
    }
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
});
