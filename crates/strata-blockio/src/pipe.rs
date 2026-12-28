//! Binary length-prefixed framing for the 1 MiB `strata-netd --worker` <-> `strata-zfsd`
//! block data pipe.
//!
//! Frame layout (all integers little-endian):
//! - `frame_len: u32` (byte length of `tag || body`, bounded by `MAX_PIPE_FRAME`)
//! - `tag: u8`
//! - Extent (`WriteOp::Extent` = 1, `ReadOp::Extent` = 1):
//!   `offset: u64 || hash_count: u16 || data_len: u32 || hashes: [u8; 16] * hash_count || data`
//! - Discard (`WriteOp::Discard` = 2, `ReadOp::Discard` = 2):
//!   `offset: u64 || len: u64`
//! - Checkpoint (`WriteOp::Checkpoint` = 3): `seq: u64`
//! - Finish (`WriteOp::Finish` = 4) / Done (`ReadOp::Done` = 3): empty body

use std::io::{ErrorKind, Read, Write};

use crate::hash::{HASH_LEN, MAX_BLOCK_SIZE_BYTES, MAX_DISCARD_BYTES, MAX_EXTENT_BYTES, MIN_BLOCK_SIZE};
use crate::{Error, Result};

pub const MAX_EXTENT_HASHES: usize = MAX_EXTENT_BYTES / MIN_BLOCK_SIZE as usize + 1;
const EXTENT_BODY_FIXED: usize = 8 + 2 + 4;
const DISCARD_BODY_LEN: usize = 16;
const CHECKPOINT_BODY_LEN: usize = 8;
pub const MAX_PIPE_FRAME: usize = 1 + EXTENT_BODY_FIXED + MAX_EXTENT_HASHES * HASH_LEN + MAX_EXTENT_BYTES;

const TAG_WRITE_EXTENT: u8 = 1;
const TAG_WRITE_DISCARD: u8 = 2;
const TAG_WRITE_CHECKPOINT: u8 = 3;
const TAG_WRITE_FINISH: u8 = 4;

const TAG_READ_EXTENT: u8 = 1;
const TAG_READ_DISCARD: u8 = 2;
const TAG_READ_DONE: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteOp {
    Extent { offset: u64, hashes: Vec<[u8; 16]>, data: Vec<u8> },
    Discard { offset: u64, len: u64 },
    Checkpoint { seq: u64 },
    Finish,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadOp {
    Extent { offset: u64, hashes: Vec<[u8; 16]>, data: Vec<u8> },
    Discard { offset: u64, len: u64 },
    Done,
}

fn check_extent_bounds(hashes_len: usize, data_len: usize) -> Result<()> {
    if data_len == 0 || hashes_len == 0 {
        return Err(Error::Pipe(format!("zero-length extent (data_len={data_len}, hash_count={hashes_len})")));
    }
    if data_len > MAX_EXTENT_BYTES {
        return Err(Error::Pipe(format!("extent data length {data_len} exceeds {MAX_EXTENT_BYTES}")));
    }
    if hashes_len > MAX_EXTENT_HASHES {
        return Err(Error::Pipe(format!("extent hash count {hashes_len} exceeds {MAX_EXTENT_HASHES}")));
    }
    Ok(())
}

const EXTENT_HDR_MAX: usize = 4 + 1 + EXTENT_BODY_FIXED + MAX_EXTENT_HASHES * HASH_LEN;

fn write_extent_frame(tag: u8, offset: u64, hashes: &[[u8; 16]], data: &[u8], w: &mut impl Write) -> Result<()> {
    check_extent_bounds(hashes.len(), data.len())?;
    let hashes_bytes = hashes.as_flattened();
    let frame_len = 1 + EXTENT_BODY_FIXED + hashes_bytes.len() + data.len();
    let mut hdr = [0u8; EXTENT_HDR_MAX];
    hdr[0..4].copy_from_slice(&(frame_len as u32).to_le_bytes());
    hdr[4] = tag;
    hdr[5..13].copy_from_slice(&offset.to_le_bytes());
    hdr[13..15].copy_from_slice(&(hashes.len() as u16).to_le_bytes());
    hdr[15..19].copy_from_slice(&(data.len() as u32).to_le_bytes());
    let hdr_end = 19 + hashes_bytes.len();
    hdr[19..hdr_end].copy_from_slice(hashes_bytes);
    w.write_all(&hdr[..hdr_end])?;
    w.write_all(data)?;
    Ok(())
}

fn write_discard_frame(tag: u8, offset: u64, len: u64, max_len: u64, w: &mut impl Write) -> Result<()> {
    if len == 0 {
        return Err(Error::Pipe("zero-length discard".into()));
    }
    if len > max_len {
        return Err(Error::Pipe(format!("discard length {len} exceeds {max_len}")));
    }
    let mut hdr = [0u8; 4 + 1 + DISCARD_BODY_LEN];
    hdr[0..4].copy_from_slice(&((1 + DISCARD_BODY_LEN) as u32).to_le_bytes());
    hdr[4] = tag;
    hdr[5..13].copy_from_slice(&offset.to_le_bytes());
    hdr[13..21].copy_from_slice(&len.to_le_bytes());
    w.write_all(&hdr)?;
    Ok(())
}

fn write_empty_frame(tag: u8, w: &mut impl Write) -> Result<()> {
    let mut hdr = [0u8; 5];
    hdr[0..4].copy_from_slice(&1u32.to_le_bytes());
    hdr[4] = tag;
    w.write_all(&hdr)?;
    Ok(())
}

fn read_exact_body(r: &mut impl Read, buf: &mut [u8]) -> Result<()> {
    r.read_exact(buf).map_err(|e| match e.kind() {
        ErrorKind::UnexpectedEof => Error::Pipe("truncated pipe frame body".into()),
        _ => Error::Io(e),
    })
}

fn read_frame_header(r: &mut impl Read) -> Result<Option<(u8, usize)>> {
    let mut hdr = [0u8; 5];
    let mut read = 0usize;
    while read < hdr.len() {
        match r.read(&mut hdr[read..]) {
            Ok(0) => {
                if read == 0 {
                    return Ok(None);
                }
                return Err(Error::Pipe("truncated pipe frame header".into()));
            }
            Ok(n) => read += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let frame_len = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
    if frame_len == 0 || frame_len > MAX_PIPE_FRAME {
        return Err(Error::Pipe(format!("invalid pipe frame length {frame_len}")));
    }
    Ok(Some((hdr[4], frame_len - 1)))
}

fn parse_extent_header(hdr: &[u8; EXTENT_BODY_FIXED], body_len: usize) -> Result<(u64, usize, usize)> {
    let offset = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
    let hash_count = u16::from_le_bytes(hdr[8..10].try_into().unwrap()) as usize;
    let data_len = u32::from_le_bytes(hdr[10..14].try_into().unwrap()) as usize;
    check_extent_bounds(hash_count, data_len)?;
    let expected = EXTENT_BODY_FIXED + hash_count * HASH_LEN + data_len;
    if body_len != expected {
        return Err(Error::Pipe(format!("extent body length {body_len} != expected {expected}")));
    }
    Ok((offset, hash_count, data_len))
}

fn read_extent_body(r: &mut impl Read, body_len: usize) -> Result<(u64, Vec<[u8; 16]>, Vec<u8>)> {
    if body_len < EXTENT_BODY_FIXED {
        return Err(Error::Pipe("truncated extent header".into()));
    }
    let mut hdr = [0u8; EXTENT_BODY_FIXED];
    read_exact_body(r, &mut hdr)?;
    let (offset, hash_count, data_len) = parse_extent_header(&hdr, body_len)?;
    let mut hashes = vec![[0u8; HASH_LEN]; hash_count];
    read_exact_body(r, hashes.as_flattened_mut())?;
    let mut data = vec![0u8; data_len];
    read_exact_body(r, &mut data)?;
    Ok((offset, hashes, data))
}

fn parse_discard_body(buf: &[u8; DISCARD_BODY_LEN], max_len: u64) -> Result<(u64, u64)> {
    let offset = u64::from_le_bytes(buf[0..8].try_into().unwrap());
    let len = u64::from_le_bytes(buf[8..16].try_into().unwrap());
    if len == 0 {
        return Err(Error::Pipe("zero-length discard".into()));
    }
    if len > max_len {
        return Err(Error::Pipe(format!("discard length {len} exceeds {max_len}")));
    }
    Ok((offset, len))
}

fn read_discard_body(r: &mut impl Read, body_len: usize, max_len: u64) -> Result<(u64, u64)> {
    if body_len != DISCARD_BODY_LEN {
        return Err(Error::Pipe("invalid discard body length".into()));
    }
    let mut buf = [0u8; DISCARD_BODY_LEN];
    read_exact_body(r, &mut buf)?;
    parse_discard_body(&buf, max_len)
}

impl WriteOp {
    pub fn write_extent_to(offset: u64, hashes: &[[u8; 16]], data: &[u8], w: &mut impl Write) -> Result<()> {
        write_extent_frame(TAG_WRITE_EXTENT, offset, hashes, data, w)
    }

    pub fn write_to(&self, w: &mut impl Write) -> Result<()> {
        match self {
            WriteOp::Extent { offset, hashes, data } => Self::write_extent_to(*offset, hashes, data, w),
            WriteOp::Discard { offset, len } => {
                write_discard_frame(TAG_WRITE_DISCARD, *offset, *len, MAX_DISCARD_BYTES, w)
            }
            WriteOp::Checkpoint { seq } => {
                let mut hdr = [0u8; 4 + 1 + CHECKPOINT_BODY_LEN];
                hdr[0..4].copy_from_slice(&((1 + CHECKPOINT_BODY_LEN) as u32).to_le_bytes());
                hdr[4] = TAG_WRITE_CHECKPOINT;
                hdr[5..13].copy_from_slice(&seq.to_le_bytes());
                w.write_all(&hdr)?;
                Ok(())
            }
            WriteOp::Finish => write_empty_frame(TAG_WRITE_FINISH, w),
        }
    }

    pub fn read_from(r: &mut impl Read) -> Result<Option<Self>> {
        let Some((tag, body_len)) = read_frame_header(r)? else {
            return Ok(None);
        };
        let op = match tag {
            TAG_WRITE_EXTENT => {
                let (offset, hashes, data) = read_extent_body(r, body_len)?;
                WriteOp::Extent { offset, hashes, data }
            }
            TAG_WRITE_DISCARD => {
                let (offset, len) = read_discard_body(r, body_len, MAX_DISCARD_BYTES)?;
                WriteOp::Discard { offset, len }
            }
            TAG_WRITE_CHECKPOINT => {
                if body_len != CHECKPOINT_BODY_LEN {
                    return Err(Error::Pipe("invalid checkpoint body length".into()));
                }
                let mut buf = [0u8; CHECKPOINT_BODY_LEN];
                read_exact_body(r, &mut buf)?;
                WriteOp::Checkpoint { seq: u64::from_le_bytes(buf) }
            }
            TAG_WRITE_FINISH => {
                if body_len != 0 {
                    return Err(Error::Pipe("trailing bytes in Finish frame".into()));
                }
                WriteOp::Finish
            }
            other => return Err(Error::Pipe(format!("unknown WriteOp tag {other}"))),
        };
        Ok(Some(op))
    }
}

impl ReadOp {
    pub fn write_extent_to(offset: u64, hashes: &[[u8; 16]], data: &[u8], w: &mut impl Write) -> Result<()> {
        write_extent_frame(TAG_READ_EXTENT, offset, hashes, data, w)
    }

    pub fn write_to(&self, w: &mut impl Write) -> Result<()> {
        match self {
            ReadOp::Extent { offset, hashes, data } => Self::write_extent_to(*offset, hashes, data, w),
            ReadOp::Discard { offset, len } => {
                write_discard_frame(TAG_READ_DISCARD, *offset, *len, MAX_BLOCK_SIZE_BYTES, w)
            }
            ReadOp::Done => write_empty_frame(TAG_READ_DONE, w),
        }
    }

    pub fn read_from(r: &mut impl Read) -> Result<Option<Self>> {
        let Some((tag, body_len)) = read_frame_header(r)? else {
            return Ok(None);
        };
        let op = match tag {
            TAG_READ_EXTENT => {
                let (offset, hashes, data) = read_extent_body(r, body_len)?;
                ReadOp::Extent { offset, hashes, data }
            }
            TAG_READ_DISCARD => {
                let (offset, len) = read_discard_body(r, body_len, MAX_BLOCK_SIZE_BYTES)?;
                ReadOp::Discard { offset, len }
            }
            TAG_READ_DONE => {
                if body_len != 0 {
                    return Err(Error::Pipe("trailing bytes in Done frame".into()));
                }
                ReadOp::Done
            }
            other => return Err(Error::Pipe(format!("unknown ReadOp tag {other}"))),
        };
        Ok(Some(op))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn write_and_read_op_roundtrip() {
        let wops = vec![
            WriteOp::Extent { offset: 65_536, hashes: vec![[3; 16], [4; 16]], data: vec![0xAB; 128] },
            WriteOp::Discard { offset: 131_072, len: 65_536 },
            WriteOp::Checkpoint { seq: 9 },
            WriteOp::Finish,
        ];
        let mut buf = Vec::new();
        for op in &wops {
            op.write_to(&mut buf).unwrap();
        }
        // Borrowed write helper produces byte-identical framing.
        let mut borrowed_buf = Vec::new();
        WriteOp::write_extent_to(65_536, &[[3; 16], [4; 16]], &[0xAB; 128], &mut borrowed_buf).unwrap();
        let mut owned_buf = Vec::new();
        wops[0].write_to(&mut owned_buf).unwrap();
        assert_eq!(borrowed_buf, owned_buf);

        let mut cur = Cursor::new(&buf);
        for op in &wops {
            assert_eq!(WriteOp::read_from(&mut cur).unwrap().as_ref(), Some(op));
        }
        assert_eq!(WriteOp::read_from(&mut cur).unwrap(), None);

        let rops = vec![
            ReadOp::Extent { offset: 0, hashes: vec![[7; 16]], data: vec![1, 2, 3, 4] },
            ReadOp::Discard { offset: 65_536, len: 65_536 },
            ReadOp::Done,
        ];
        buf.clear();
        for op in &rops {
            op.write_to(&mut buf).unwrap();
        }
        let mut borrowed_r = Vec::new();
        ReadOp::write_extent_to(0, &[[7; 16]], &[1, 2, 3, 4], &mut borrowed_r).unwrap();
        assert_eq!(&buf[..borrowed_r.len()], &borrowed_r[..]);

        let mut cur = Cursor::new(&buf);
        for op in &rops {
            assert_eq!(ReadOp::read_from(&mut cur).unwrap().as_ref(), Some(op));
        }
        assert_eq!(ReadOp::read_from(&mut cur).unwrap(), None);
    }

    #[test]
    fn rejects_oversized_and_malformed_frames() {
        let mut out = Vec::new();
        let big_data = WriteOp::Extent { offset: 0, hashes: vec![[1; 16]], data: vec![0; MAX_EXTENT_BYTES + 1] };
        assert!(matches!(big_data.write_to(&mut out), Err(Error::Pipe(ref m)) if m.contains("exceeds")));

        let big_hashes = WriteOp::Extent { offset: 0, hashes: vec![[1; 16]; MAX_EXTENT_HASHES + 1], data: vec![1; 4] };
        assert!(matches!(big_hashes.write_to(&mut out), Err(Error::Pipe(ref m)) if m.contains("exceeds")));

        let big_discard = WriteOp::Discard { offset: 0, len: MAX_DISCARD_BYTES + 1 };
        assert!(matches!(big_discard.write_to(&mut out), Err(Error::Pipe(ref m)) if m.contains("exceeds")));

        let mut bad_disc = Vec::new();
        bad_disc.extend_from_slice(&((1 + DISCARD_BODY_LEN) as u32).to_le_bytes());
        bad_disc.push(TAG_WRITE_DISCARD);
        bad_disc.extend_from_slice(&0u64.to_le_bytes());
        bad_disc.extend_from_slice(&(MAX_DISCARD_BYTES + 1).to_le_bytes());
        assert!(
            matches!(WriteOp::read_from(&mut Cursor::new(&bad_disc)), Err(Error::Pipe(ref m)) if m.contains("exceeds"))
        );

        let huge_read_disc = ReadOp::Discard { offset: 0, len: MAX_BLOCK_SIZE_BYTES };
        let mut huge_buf = Vec::new();
        huge_read_disc.write_to(&mut huge_buf).unwrap();
        assert_eq!(ReadOp::read_from(&mut Cursor::new(&huge_buf)).unwrap(), Some(huge_read_disc));

        let over_read_disc = ReadOp::Discard { offset: 0, len: MAX_BLOCK_SIZE_BYTES + 1 };
        assert!(matches!(over_read_disc.write_to(&mut out), Err(Error::Pipe(ref m)) if m.contains("exceeds")));

        let mut bad_read_disc = Vec::new();
        bad_read_disc.extend_from_slice(&((1 + DISCARD_BODY_LEN) as u32).to_le_bytes());
        bad_read_disc.push(TAG_READ_DISCARD);
        bad_read_disc.extend_from_slice(&0u64.to_le_bytes());
        bad_read_disc.extend_from_slice(&(MAX_BLOCK_SIZE_BYTES + 1).to_le_bytes());
        assert!(
            matches!(ReadOp::read_from(&mut Cursor::new(&bad_read_disc)), Err(Error::Pipe(ref m)) if m.contains("exceeds"))
        );

        // Craft raw frame claiming excessive hash_count.
        let mut bad = vec![TAG_WRITE_EXTENT];
        bad.extend_from_slice(&0u64.to_le_bytes());
        bad.extend_from_slice(&((MAX_EXTENT_HASHES + 1) as u16).to_le_bytes());
        bad.extend_from_slice(&4u32.to_le_bytes());
        let mut bad_framed = (bad.len() as u32).to_le_bytes().to_vec();
        bad_framed.extend_from_slice(&bad);
        assert!(
            matches!(WriteOp::read_from(&mut Cursor::new(&bad_framed)), Err(Error::Pipe(ref m)) if m.contains("exceeds"))
        );

        // Frame length mismatching declared extent payload fails before reading body.
        let mut mismatch = Vec::new();
        mismatch.extend_from_slice(&((1 + EXTENT_BODY_FIXED + 4) as u32).to_le_bytes());
        mismatch.push(TAG_READ_EXTENT);
        mismatch.extend_from_slice(&0u64.to_le_bytes());
        mismatch.extend_from_slice(&1u16.to_le_bytes());
        mismatch.extend_from_slice(&8u32.to_le_bytes());
        assert!(matches!(ReadOp::read_from(&mut Cursor::new(&mismatch)), Err(Error::Pipe(_))));

        let mut bad_frame_len = Vec::new();
        bad_frame_len.extend_from_slice(&((MAX_PIPE_FRAME + 1) as u32).to_le_bytes());
        bad_frame_len.push(TAG_WRITE_FINISH);
        assert!(matches!(WriteOp::read_from(&mut Cursor::new(&bad_frame_len)), Err(Error::Pipe(_))));

        // Truncated frame header and truncated extent body fail instead of returning EOF.
        assert!(matches!(WriteOp::read_from(&mut Cursor::new(&[1u8, 2])), Err(Error::Pipe(_))));
        assert!(matches!(WriteOp::read_from(&mut Cursor::new(&[1u8, 0, 0, 0])), Err(Error::Pipe(_))));
        let mut trunc_body = Vec::new();
        WriteOp::write_extent_to(0, &[[9; 16]], &[1, 2, 3, 4], &mut trunc_body).unwrap();
        trunc_body.truncate(trunc_body.len() - 2);
        assert!(matches!(WriteOp::read_from(&mut Cursor::new(&trunc_body)), Err(Error::Pipe(_))));
    }

    #[test]
    fn rejects_zero_length_extent_and_discard() {
        let mut out = Vec::new();
        for bad in [
            WriteOp::Extent { offset: 0, hashes: vec![], data: vec![] },
            WriteOp::Extent { offset: 0, hashes: vec![[1; 16]], data: vec![] },
            WriteOp::Extent { offset: 0, hashes: vec![], data: vec![0xAA; 4] },
            WriteOp::Discard { offset: 0, len: 0 },
        ] {
            let err = bad.write_to(&mut out).unwrap_err();
            assert!(matches!(err, Error::Pipe(ref m) if m.contains("zero-length")), "WriteOp::write_to: {err:?}");
        }
        for bad in [
            ReadOp::Extent { offset: 0, hashes: vec![], data: vec![] },
            ReadOp::Extent { offset: 0, hashes: vec![[1; 16]], data: vec![] },
            ReadOp::Extent { offset: 0, hashes: vec![], data: vec![0xAA; 4] },
            ReadOp::Discard { offset: 0, len: 0 },
        ] {
            let err = bad.write_to(&mut out).unwrap_err();
            assert!(matches!(err, Error::Pipe(ref m) if m.contains("zero-length")), "ReadOp::write_to: {err:?}");
        }

        let raw_extent = |tag: u8, hash_count: u16, data_len: u32| {
            let body_len = EXTENT_BODY_FIXED + usize::from(hash_count) * HASH_LEN + data_len as usize;
            let mut raw = Vec::with_capacity(5 + body_len);
            raw.extend_from_slice(&((1 + body_len) as u32).to_le_bytes());
            raw.push(tag);
            raw.extend_from_slice(&0u64.to_le_bytes());
            raw.extend_from_slice(&hash_count.to_le_bytes());
            raw.extend_from_slice(&data_len.to_le_bytes());
            raw.resize(5 + body_len, 0xAA);
            raw
        };
        let raw_discard = |tag: u8| {
            let mut raw = Vec::with_capacity(5 + DISCARD_BODY_LEN);
            raw.extend_from_slice(&((1 + DISCARD_BODY_LEN) as u32).to_le_bytes());
            raw.push(tag);
            raw.extend_from_slice(&0u64.to_le_bytes());
            raw.extend_from_slice(&0u64.to_le_bytes());
            raw
        };

        for (w_raw, r_raw) in [
            (raw_extent(TAG_WRITE_EXTENT, 0, 0), raw_extent(TAG_READ_EXTENT, 0, 0)),
            (raw_extent(TAG_WRITE_EXTENT, 1, 0), raw_extent(TAG_READ_EXTENT, 1, 0)),
            (raw_extent(TAG_WRITE_EXTENT, 0, 4), raw_extent(TAG_READ_EXTENT, 0, 4)),
            (raw_discard(TAG_WRITE_DISCARD), raw_discard(TAG_READ_DISCARD)),
        ] {
            let w_err = WriteOp::read_from(&mut Cursor::new(&w_raw)).unwrap_err();
            assert!(matches!(w_err, Error::Pipe(ref m) if m.contains("zero-length")), "WriteOp::read_from: {w_err:?}");
            let r_err = ReadOp::read_from(&mut Cursor::new(&r_raw)).unwrap_err();
            assert!(matches!(r_err, Error::Pipe(ref m) if m.contains("zero-length")), "ReadOp::read_from: {r_err:?}");
        }
    }
}
