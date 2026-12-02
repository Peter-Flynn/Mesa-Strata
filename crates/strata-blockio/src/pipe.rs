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

use crate::hash::{HASH_LEN, MAX_DISCARD_BYTES, MAX_EXTENT_BYTES, MIN_BLOCK_SIZE};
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
    if data_len > MAX_EXTENT_BYTES {
        return Err(Error::Pipe(format!("extent data length {data_len} exceeds {MAX_EXTENT_BYTES}")));
    }
    if hashes_len > MAX_EXTENT_HASHES {
        return Err(Error::Pipe(format!("extent hash count {hashes_len} exceeds {MAX_EXTENT_HASHES}")));
    }
    Ok(())
}

fn write_extent_frame(tag: u8, offset: u64, hashes: &[[u8; 16]], data: &[u8], w: &mut impl Write) -> Result<()> {
    check_extent_bounds(hashes.len(), data.len())?;
    let frame_len = 1 + EXTENT_BODY_FIXED + hashes.len() * HASH_LEN + data.len();
    let mut hdr = [0u8; 4 + 1 + EXTENT_BODY_FIXED];
    hdr[0..4].copy_from_slice(&(frame_len as u32).to_le_bytes());
    hdr[4] = tag;
    hdr[5..13].copy_from_slice(&offset.to_le_bytes());
    hdr[13..15].copy_from_slice(&(hashes.len() as u16).to_le_bytes());
    hdr[15..19].copy_from_slice(&(data.len() as u32).to_le_bytes());
    w.write_all(&hdr)?;
    if !hashes.is_empty() {
        w.write_all(hashes.as_flattened())?;
    }
    if !data.is_empty() {
        w.write_all(data)?;
    }
    Ok(())
}

fn write_discard_frame(tag: u8, offset: u64, len: u64, w: &mut impl Write) -> Result<()> {
    if len > MAX_DISCARD_BYTES {
        return Err(Error::Pipe(format!("discard length {len} exceeds {MAX_DISCARD_BYTES}")));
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

fn read_frame_bytes(r: &mut impl Read) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    let mut read = 0usize;
    while read < 4 {
        match r.read(&mut len_buf[read..]) {
            Ok(0) => {
                if read == 0 {
                    return Ok(None);
                }
                return Err(Error::Pipe("truncated pipe frame length".into()));
            }
            Ok(n) => read += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let frame_len = u32::from_le_bytes(len_buf) as usize;
    if frame_len == 0 || frame_len > MAX_PIPE_FRAME {
        return Err(Error::Pipe(format!("invalid pipe frame length {frame_len}")));
    }
    let mut body = vec![0u8; frame_len];
    r.read_exact(&mut body).map_err(|e| match e.kind() {
        ErrorKind::UnexpectedEof => Error::Pipe("truncated pipe frame body".into()),
        _ => Error::Io(e),
    })?;
    Ok(Some(body))
}

fn decode_extent_body(body: &[u8]) -> Result<(u64, Vec<[u8; 16]>, Vec<u8>)> {
    if body.len() < EXTENT_BODY_FIXED {
        return Err(Error::Pipe("truncated extent header".into()));
    }
    let offset = u64::from_le_bytes(body[0..8].try_into().unwrap());
    let hash_count = u16::from_le_bytes(body[8..10].try_into().unwrap()) as usize;
    let data_len = u32::from_le_bytes(body[10..14].try_into().unwrap()) as usize;
    check_extent_bounds(hash_count, data_len)?;
    let hashes_bytes = hash_count * HASH_LEN;
    let expected = EXTENT_BODY_FIXED + hashes_bytes + data_len;
    if body.len() != expected {
        return Err(Error::Pipe(format!("extent body length {} != expected {expected}", body.len())));
    }
    let hashes = body[EXTENT_BODY_FIXED..EXTENT_BODY_FIXED + hashes_bytes].as_chunks::<HASH_LEN>().0.to_vec();
    let data = body[EXTENT_BODY_FIXED + hashes_bytes..].to_vec();
    Ok((offset, hashes, data))
}

fn decode_discard_body(body: &[u8]) -> Result<(u64, u64)> {
    if body.len() != DISCARD_BODY_LEN {
        return Err(Error::Pipe("invalid discard body length".into()));
    }
    let offset = u64::from_le_bytes(body[0..8].try_into().unwrap());
    let len = u64::from_le_bytes(body[8..16].try_into().unwrap());
    if len > MAX_DISCARD_BYTES {
        return Err(Error::Pipe(format!("discard length {len} exceeds {MAX_DISCARD_BYTES}")));
    }
    Ok((offset, len))
}

impl WriteOp {
    pub fn write_to(&self, w: &mut impl Write) -> Result<()> {
        match self {
            WriteOp::Extent { offset, hashes, data } => write_extent_frame(TAG_WRITE_EXTENT, *offset, hashes, data, w),
            WriteOp::Discard { offset, len } => write_discard_frame(TAG_WRITE_DISCARD, *offset, *len, w),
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

    pub fn decode_body(frame: &[u8]) -> Result<Self> {
        let (&tag, body) = frame.split_first().ok_or_else(|| Error::Pipe("empty pipe frame".into()))?;
        match tag {
            TAG_WRITE_EXTENT => {
                let (offset, hashes, data) = decode_extent_body(body)?;
                Ok(WriteOp::Extent { offset, hashes, data })
            }
            TAG_WRITE_DISCARD => {
                let (offset, len) = decode_discard_body(body)?;
                Ok(WriteOp::Discard { offset, len })
            }
            TAG_WRITE_CHECKPOINT => {
                if body.len() != CHECKPOINT_BODY_LEN {
                    return Err(Error::Pipe("invalid checkpoint body length".into()));
                }
                Ok(WriteOp::Checkpoint { seq: u64::from_le_bytes(body.try_into().unwrap()) })
            }
            TAG_WRITE_FINISH => {
                if !body.is_empty() {
                    return Err(Error::Pipe("trailing bytes in Finish frame".into()));
                }
                Ok(WriteOp::Finish)
            }
            other => Err(Error::Pipe(format!("unknown WriteOp tag {other}"))),
        }
    }

    pub fn read_from(r: &mut impl Read) -> Result<Option<Self>> {
        match read_frame_bytes(r)? {
            Some(frame) => Ok(Some(Self::decode_body(&frame)?)),
            None => Ok(None),
        }
    }
}

impl ReadOp {
    pub fn write_to(&self, w: &mut impl Write) -> Result<()> {
        match self {
            ReadOp::Extent { offset, hashes, data } => write_extent_frame(TAG_READ_EXTENT, *offset, hashes, data, w),
            ReadOp::Discard { offset, len } => write_discard_frame(TAG_READ_DISCARD, *offset, *len, w),
            ReadOp::Done => write_empty_frame(TAG_READ_DONE, w),
        }
    }

    pub fn decode_body(frame: &[u8]) -> Result<Self> {
        let (&tag, body) = frame.split_first().ok_or_else(|| Error::Pipe("empty pipe frame".into()))?;
        match tag {
            TAG_READ_EXTENT => {
                let (offset, hashes, data) = decode_extent_body(body)?;
                Ok(ReadOp::Extent { offset, hashes, data })
            }
            TAG_READ_DISCARD => {
                let (offset, len) = decode_discard_body(body)?;
                Ok(ReadOp::Discard { offset, len })
            }
            TAG_READ_DONE => {
                if !body.is_empty() {
                    return Err(Error::Pipe("trailing bytes in Done frame".into()));
                }
                Ok(ReadOp::Done)
            }
            other => Err(Error::Pipe(format!("unknown ReadOp tag {other}"))),
        }
    }

    pub fn read_from(r: &mut impl Read) -> Result<Option<Self>> {
        match read_frame_bytes(r)? {
            Some(frame) => Ok(Some(Self::decode_body(&frame)?)),
            None => Ok(None),
        }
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
        let mut cur = Cursor::new(&buf);
        for op in &rops {
            assert_eq!(ReadOp::read_from(&mut cur).unwrap().as_ref(), Some(op));
        }
        assert_eq!(ReadOp::read_from(&mut cur).unwrap(), None);
    }

    #[test]
    fn rejects_oversized_and_malformed_frames() {
        let mut out = Vec::new();
        let big_data = WriteOp::Extent { offset: 0, hashes: vec![], data: vec![0; MAX_EXTENT_BYTES + 1] };
        assert!(matches!(big_data.write_to(&mut out), Err(Error::Pipe(_))));

        let big_hashes = WriteOp::Extent { offset: 0, hashes: vec![[1; 16]; MAX_EXTENT_HASHES + 1], data: vec![] };
        assert!(matches!(big_hashes.write_to(&mut out), Err(Error::Pipe(_))));

        let big_discard = WriteOp::Discard { offset: 0, len: MAX_DISCARD_BYTES + 1 };
        assert!(matches!(big_discard.write_to(&mut out), Err(Error::Pipe(_))));

        let mut bad_disc = vec![TAG_WRITE_DISCARD];
        bad_disc.extend_from_slice(&0u64.to_le_bytes());
        bad_disc.extend_from_slice(&(MAX_DISCARD_BYTES + 1).to_le_bytes());
        assert!(matches!(WriteOp::decode_body(&bad_disc), Err(Error::Pipe(_))));

        // Craft raw frame claiming excessive data_len and hash_count on decode.
        let mut bad = vec![TAG_WRITE_EXTENT];
        bad.extend_from_slice(&0u64.to_le_bytes());
        bad.extend_from_slice(&((MAX_EXTENT_HASHES + 1) as u16).to_le_bytes());
        bad.extend_from_slice(&0u32.to_le_bytes());
        assert!(matches!(WriteOp::decode_body(&bad), Err(Error::Pipe(_))));

        let mut bad_frame_len = Vec::new();
        bad_frame_len.extend_from_slice(&((MAX_PIPE_FRAME + 1) as u32).to_le_bytes());
        assert!(matches!(WriteOp::read_from(&mut Cursor::new(&bad_frame_len)), Err(Error::Pipe(_))));

        // Truncated frame length prefix fails instead of returning EOF.
        assert!(matches!(WriteOp::read_from(&mut Cursor::new(&[1u8, 2])), Err(Error::Pipe(_))));
    }
}
