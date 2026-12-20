//! TCG Storage Architecture Core Level 0 Discovery parser (section 3.3.6).
//!
//! Layout:
//! - `0..4`:   `total_len` (`u32` BE), number of parameter-data bytes following byte 3
//! - `4..48`:  major/minor version, reserved, and vendor-specific header fields
//! - `48..`:   concatenated feature descriptors:
//!   `feature_code: u16 BE || version_reserved: u8 || length: u8 || data[length]`
//!
//! Feature `0x0002` (`FC_LOCKING`) carries locking flags in `data[0]`:
//! `0x01` supported, `0x02` enabled, `0x04` locked, `0x08` media encryption.

use thiserror::Error;

pub const LEVEL0_HEADER_LEN: usize = 48;
pub const FC_LOCKING: u16 = 0x0002;
pub const LOCKING_SUPPORTED: u8 = 0x01;
pub const LOCKING_ENABLED: u8 = 0x02;
pub const LOCKED: u8 = 0x04;
pub const MEDIA_ENCRYPTION: u8 = 0x08;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OpalParseError {
    #[error("TCG Level 0 Discovery buffer shorter than 48-byte header ({len} bytes)")]
    TruncatedHeader { len: usize },
    #[error("TCG Level 0 Discovery parameter length {total_len} smaller than 44-byte header body")]
    InvalidLength { total_len: u32 },
    #[error("TCG Level 0 Discovery feature descriptor truncated at offset {offset}")]
    TruncatedDescriptor { offset: usize },
    #[error("TCG Level 0 Discovery payload truncated ({available} < {declared} bytes) before FC_LOCKING")]
    TruncatedPayload { available: usize, declared: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpalLockingState {
    pub supported: bool,
    pub enabled: bool,
    pub locked: bool,
    pub media_encryption: bool,
}

impl OpalLockingState {
    pub fn should_refuse(&self) -> bool {
        self.enabled || self.locked
    }
}

pub fn parse_level0_discovery(buf: &[u8]) -> Result<Option<OpalLockingState>, OpalParseError> {
    if buf.len() < LEVEL0_HEADER_LEN {
        return Err(OpalParseError::TruncatedHeader { len: buf.len() });
    }
    let total_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if total_len < (LEVEL0_HEADER_LEN - 4) as u32 {
        return Err(OpalParseError::InvalidLength { total_len });
    }
    let declared_end = 4usize.saturating_add(total_len as usize);
    let end = buf.len().min(declared_end);

    let mut offset = LEVEL0_HEADER_LEN;
    while offset < end {
        if end - offset < 4 {
            return Err(OpalParseError::TruncatedDescriptor { offset });
        }
        let feature_code = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let feat_len = usize::from(buf[offset + 3]);
        let data_start = offset + 4;
        let data_end = data_start.checked_add(feat_len).ok_or(OpalParseError::TruncatedDescriptor { offset })?;
        if data_end > end {
            return Err(OpalParseError::TruncatedDescriptor { offset });
        }
        if feature_code == FC_LOCKING {
            if feat_len < 1 {
                return Err(OpalParseError::TruncatedDescriptor { offset });
            }
            let flags = buf[data_start];
            return Ok(Some(OpalLockingState {
                supported: (flags & LOCKING_SUPPORTED) != 0,
                enabled: (flags & LOCKING_ENABLED) != 0,
                locked: (flags & LOCKED) != 0,
                media_encryption: (flags & MEDIA_ENCRYPTION) != 0,
            }));
        }
        offset = data_end;
    }

    if declared_end > buf.len() {
        return Err(OpalParseError::TruncatedPayload { available: buf.len(), declared: declared_end });
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_level0(features: &[(u16, &[u8])], pad_to: usize) -> Vec<u8> {
        let mut body = Vec::new();
        for &(code, data) in features {
            body.extend_from_slice(&code.to_be_bytes());
            body.push(0x10); // version 1
            body.push(data.len() as u8);
            body.extend_from_slice(data);
        }
        let total_len = (44 + body.len()) as u32;
        let mut buf = vec![0u8; LEVEL0_HEADER_LEN];
        buf[0..4].copy_from_slice(&total_len.to_be_bytes());
        buf[6..8].copy_from_slice(&1u16.to_be_bytes()); // minor version 1
        buf.extend_from_slice(&body);
        if buf.len() < pad_to {
            buf.resize(pad_to, 0);
        }
        buf
    }

    #[test]
    fn parses_locking_states_and_refusal_policy() {
        let tper = [0x3fu8; 12];

        // Supported + media encryption, locking disabled -> PASS.
        let mut lock_off = [0u8; 12];
        lock_off[0] = LOCKING_SUPPORTED | MEDIA_ENCRYPTION;
        let raw = build_level0(&[(0x0001, &tper), (FC_LOCKING, &lock_off)], 512);
        let state = parse_level0_discovery(&raw).unwrap().unwrap();
        assert_eq!(state, OpalLockingState { supported: true, enabled: false, locked: false, media_encryption: true });
        assert!(!state.should_refuse());

        // Locking enabled -> REFUSE.
        let mut lock_on = [0u8; 12];
        lock_on[0] = LOCKING_SUPPORTED | LOCKING_ENABLED | MEDIA_ENCRYPTION;
        let raw = build_level0(&[(0x0001, &tper), (FC_LOCKING, &lock_on)], 512);
        let state = parse_level0_discovery(&raw).unwrap().unwrap();
        assert!(state.enabled && !state.locked && state.should_refuse());

        // Locked -> REFUSE even if enabled bit is cleared.
        let mut locked = [0u8; 12];
        locked[0] = LOCKING_SUPPORTED | LOCKED;
        let raw = build_level0(&[(FC_LOCKING, &locked)], 512);
        let state = parse_level0_discovery(&raw).unwrap().unwrap();
        assert!(state.locked && state.should_refuse());

        // Valid discovery without FC_LOCKING -> Ok(None) (PASS).
        let no_lock = build_level0(&[(0x0001, &tper)], 512);
        assert_eq!(parse_level0_discovery(&no_lock).unwrap(), None);
    }

    #[test]
    fn rejects_truncated_or_malformed_discovery_buffers() {
        assert_eq!(parse_level0_discovery(&[0u8; 47]), Err(OpalParseError::TruncatedHeader { len: 47 }));

        let mut bad_len = vec![0u8; 64];
        bad_len[0..4].copy_from_slice(&43u32.to_be_bytes());
        assert_eq!(parse_level0_discovery(&bad_len), Err(OpalParseError::InvalidLength { total_len: 43 }));

        // Truncated inside a descriptor header.
        let mut trunc_hdr = build_level0(&[(0x0001, &[0u8; 12])], 0);
        trunc_hdr.truncate(LEVEL0_HEADER_LEN + 2);
        assert_eq!(
            parse_level0_discovery(&trunc_hdr),
            Err(OpalParseError::TruncatedDescriptor { offset: LEVEL0_HEADER_LEN })
        );

        // Truncated inside descriptor body.
        let mut trunc_body = build_level0(&[(FC_LOCKING, &[LOCKING_ENABLED; 12])], 0);
        trunc_body.truncate(LEVEL0_HEADER_LEN + 8);
        assert_eq!(
            parse_level0_discovery(&trunc_body),
            Err(OpalParseError::TruncatedDescriptor { offset: LEVEL0_HEADER_LEN })
        );

        // Buffer cut off on a descriptor boundary before declared_end without seeing FC_LOCKING.
        let mut trunc_payload = build_level0(&[(0x0001, &[0u8; 12]), (FC_LOCKING, &[LOCKING_ENABLED; 12])], 0);
        let declared = trunc_payload.len();
        trunc_payload.truncate(LEVEL0_HEADER_LEN + 16);
        assert_eq!(
            parse_level0_discovery(&trunc_payload),
            Err(OpalParseError::TruncatedPayload { available: LEVEL0_HEADER_LEN + 16, declared })
        );
    }
}
