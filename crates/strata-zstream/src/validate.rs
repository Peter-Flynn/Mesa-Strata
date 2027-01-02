//! Incremental send-stream validator.
//!
//! Bytes go in through `push_with` in chunks of any size; only bytes that have fully passed
//! validation are emitted. A record is released once the next record's header passes both its
//! running Fletcher-4 checksum (which covers the previous record's payload) and all OpenZFS
//! PR #18725 / #18861 record invariants. END is released as soon as it checks out, and
//! `is_done` becomes true only once END has been verified (any trailing bytes after END fail).
//!
//! Two reusable `Vec<u8>` buffers (`cur` and `prev`) swap on each completed record so
//! forwarding writes directly from `prev` without per-record allocation or extra copying.

use crate::fletcher::Fletcher4;
use crate::nvlist::{NvList, Value, decode_packed};
use crate::record::*;
use crate::{StreamError, invalid};

#[derive(Clone, Debug)]
pub struct Expect {
    pub fromguid: u64,
    pub toguid: Option<u64>,
    pub allow_raw: bool,
    pub require_raw: bool,
    pub expected_objset_type: Option<u32>,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub toguid: u64,
    pub fromguid: u64,
    pub toname: String,
    pub features: u64,
    pub objset_type: u32,
    pub resume: Option<(u64, u64)>,
}

#[derive(Clone, Copy, Debug)]
struct BeginMeta {
    toguid: u64,
    features: u64,
}

#[derive(Debug)]
pub enum PushError<E> {
    Stream(StreamError),
    Sink(E),
}

impl<E> From<StreamError> for PushError<E> {
    fn from(e: StreamError) -> Self {
        PushError::Stream(e)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Header,
    Payload(usize),
    Done,
}

#[derive(Clone, Copy, Debug)]
struct ActiveObject {
    id: u64,
    drr_type: u32,
    blksz: u64,
    maxblkid: u64,
    has_spill: bool,
    can_hold_spill: bool,
    next_write_offset: u64,
}

#[derive(Clone, Copy, Debug)]
struct SaCheck {
    logical_len: usize,
    what: &'static str,
}

pub struct Validator {
    expect: Expect,
    state: State,
    cur: Vec<u8>,
    prev: Vec<u8>,
    ck: Fletcher4,
    begin: Option<BeginMeta>,
    #[cfg(any(test, feature = "test-support"))]
    summary: Option<Summary>,
    spill_flag: bool,
    object_range: Option<(u64, u64)>,
    next_min_object: u64,
    active_object: Option<ActiveObject>,
    last_spill_object: Option<u64>,
    pending_sa: Option<SaCheck>,
    offset: u64,
}

fn check_object_id(object: u64, what: &str) -> Result<(), StreamError> {
    if object == 0 || object >= DN_MAX_OBJECT {
        return invalid(format!("{what} object {object} outside valid range"));
    }
    Ok(())
}

// Mirrors OpenZFS zpl_get_file_info() (module/zfs/zfs_quota.c): reads sa_hdr_phys_t (8 B)
// and, when sa_magic matches SA_MAGIC (native or byteswapped), dereferences hdrsize + 16..56
// and (when ZFS_PROJID is set) hdrsize + 128..136 without checking bonus/spill buffer length.
fn check_sa_payload(prefix: &[u8], logical_len: usize, what: &str) -> Result<(), StreamError> {
    if logical_len < SA_HDR_MIN_SIZE || prefix.len() < SA_HDR_MIN_SIZE {
        return invalid(format!("{what} SA payload shorter than sa_hdr_phys_t"));
    }
    let magic = u32_at(prefix, 0);
    let swap = if magic == SA_MAGIC {
        false
    } else if magic == SA_MAGIC.swap_bytes() {
        true
    } else {
        return Ok(());
    };
    let mut layout_info = u16::from_le_bytes(prefix[4..6].try_into().unwrap());
    if swap {
        layout_info = layout_info.swap_bytes();
    }
    let hdrsize = usize::from(layout_info >> 10) * 8;
    if hdrsize < SA_HDR_MIN_SIZE {
        return invalid(format!("{what} SA hdrsize {hdrsize} < {SA_HDR_MIN_SIZE}"));
    }
    let flags_end = hdrsize + SA_FLAGS_OFFSET + 8;
    if flags_end > logical_len || flags_end > prefix.len() {
        return invalid(format!("{what} SA payload truncated before flags (len {logical_len} < {flags_end})"));
    }
    let mut flags = u64_at(prefix, hdrsize + SA_FLAGS_OFFSET);
    if swap {
        flags = flags.swap_bytes();
    }
    if flags & ZFS_PROJID != 0 {
        let proj_end = hdrsize + SA_PROJID_OFFSET + 8;
        if proj_end > logical_len {
            return invalid(format!("{what} SA payload truncated before projid (len {logical_len} < {proj_end})"));
        }
    }
    Ok(())
}

fn check_compress_feature(comp: u8, feat: u64, what: &str) -> Result<(), StreamError> {
    if comp == ZIO_COMPRESS_ZSTD && feat & FEATURE_ZSTD == 0 {
        return invalid(format!("{what} uses ZSTD without FEATURE_ZSTD"));
    }
    if comp >= ZIO_COMPRESS_LZ4 && comp != ZIO_COMPRESS_ZSTD && feat & FEATURE_LZ4 == 0 {
        return invalid(format!("{what} compression {comp} requires FEATURE_LZ4"));
    }
    Ok(())
}

fn check_payload_compress(
    comp: u8,
    off_ok: bool,
    lsize: u64,
    psize: u64,
    feat: u64,
    what: &str,
) -> Result<(), StreamError> {
    if comp >= ZIO_COMPRESS_FUNCTIONS
        || matches!(comp, ZIO_COMPRESS_INHERIT | ZIO_COMPRESS_ON | ZIO_COMPRESS_EMPTY)
        || (comp == ZIO_COMPRESS_OFF && !off_ok)
    {
        return invalid(format!("{what} invalid compressiontype {comp}"));
    }
    check_compress_feature(comp, feat, what)?;
    if comp == ZIO_COMPRESS_OFF {
        if psize != lsize {
            return invalid(format!("uncompressed {what} psize != lsize"));
        }
    } else if psize > lsize {
        return invalid(format!("{what} lsize < psize"));
    }
    Ok(())
}

fn check_raw_dnode_geometry(
    blksz: u64,
    nlevels: u8,
    indblkshift: u8,
    nblkptr: u8,
    maxblkid: u64,
    what: &str,
) -> Result<(), StreamError> {
    if !(1..=DN_MAX_LEVELS).contains(&nlevels) {
        return invalid(format!("{what} invalid nlevels {nlevels}"));
    }
    if (nlevels > 1 || indblkshift != 0) && !(DN_MIN_INDBLKSHIFT..=DN_MAX_INDBLKSHIFT).contains(&indblkshift) {
        return invalid(format!("{what} invalid indblkshift {indblkshift}"));
    }
    if !(1..=DN_MAX_NBLKPTR).contains(&nblkptr) {
        return invalid(format!("{what} invalid nblkptr {nblkptr}"));
    }
    // OpenZFS dnode_reallocate() and dnode_set_blksz() never decrease dn_nlevels, so a
    // single-block (maxblkid == 0) non-power-of-two object may legitimately have nlevels > 1.
    if maxblkid > 0 && !blksz.is_power_of_two() {
        return invalid(format!("{what} non-power-of-two blksz {blksz} with maxblkid {maxblkid}"));
    }
    if maxblkid.checked_add(1).and_then(|n| n.checked_mul(blksz)).is_none() {
        return invalid(format!("{what} maxblkid * blksz overflows"));
    }
    let cap = if nlevels == 1 {
        Some(u64::from(nblkptr))
    } else {
        // OpenZFS dbuf_findbp() asserts ((nlevels - 1) * epbs) + highbit64(nblkptr) <= 64 and
        // dnode_sync_free_range_impl() shifts by (nlevels - 1) * epbs (UB/OOB bp access if >= 64).
        let shift = u32::from(nlevels - 1) * u32::from(indblkshift - 7);
        1u64.checked_shl(shift).and_then(|p| p.checked_mul(u64::from(nblkptr)))
    };
    let Some(cap) = cap else {
        return invalid(format!("{what} tree geometry overflows 64-bit block address space"));
    };
    if maxblkid >= cap {
        return invalid(format!("{what} maxblkid {maxblkid} exceeds tree capacity"));
    }
    Ok(())
}

fn validate_crypt_keydata(keys: &NvList) -> Result<(), StreamError> {
    // Exact key set emitted by OpenZFS dsl_crypto_populate_key_nvlist() (module/zfs/dsl_crypt.c):
    // MASTER_KEY_MAX_LEN=32, SHA512_HMAC_KEYLEN=64, WRAPPING_IV_LEN=12,
    // WRAPPING_MAC_LEN=16, ZIO_OBJSET_MAC_LEN=32.
    for (name, v) in &keys.0 {
        let ok = match (name.as_str(), v) {
            (
                "DSL_CRYPTO_SUITE" | "DSL_CRYPTO_GUID" | "DSL_CRYPTO_VERSION" | "keyformat" | "pbkdf2iters"
                | "pbkdf2salt" | "mdn_checksum" | "mdn_compress" | "mdn_nlevels" | "mdn_blksz" | "mdn_indblkshift"
                | "mdn_nblkptr" | "mdn_maxblkid" | "to_ivset_guid" | "from_ivset_guid",
                Value::U64(_),
            ) => true,
            ("DSL_CRYPTO_MASTER_KEY_1", Value::U8Array(a)) => a.len() == 32,
            ("DSL_CRYPTO_HMAC_KEY_1", Value::U8Array(a)) => a.len() == 64,
            ("DSL_CRYPTO_IV", Value::U8Array(a)) => a.len() == 12,
            ("DSL_CRYPTO_MAC", Value::U8Array(a)) => a.len() == 16,
            ("portable_mac", Value::U8Array(a)) => a.len() == 32,
            _ => false,
        };
        if !ok {
            return invalid(format!("unexpected crypt_keydata entry {name:?}"));
        }
    }
    let req_u64 =
        |name: &str| keys.u64(name).ok_or_else(|| StreamError::Invalid(format!("crypt_keydata missing {name}")));
    let mdn_checksum = req_u64("mdn_checksum")?;
    let mdn_compress = req_u64("mdn_compress")?;
    let mdn_nlevels = req_u64("mdn_nlevels")?;
    let mdn_blksz = req_u64("mdn_blksz")?;
    let mdn_indblkshift = req_u64("mdn_indblkshift")?;
    let mdn_nblkptr = req_u64("mdn_nblkptr")?;
    let mdn_maxblkid = req_u64("mdn_maxblkid")?;

    if !u8::try_from(mdn_checksum).is_ok_and(dnode_checksum_is_valid) {
        return invalid(format!("crypt_keydata invalid mdn_checksum {mdn_checksum}"));
    }
    if !u8::try_from(mdn_compress).is_ok_and(dnode_compress_is_valid) {
        return invalid(format!("crypt_keydata invalid mdn_compress {mdn_compress}"));
    }
    // OpenZFS meta-dnode blocks are always DNODE_BLOCK_SIZE (16 KiB); smaller values
    // cause dnode_hold_impl() to allocate fewer dnc_children than DNODES_PER_BLOCK.
    if mdn_blksz != DNODE_BLOCK_SIZE {
        return invalid(format!("crypt_keydata invalid mdn_blksz {mdn_blksz}"));
    }
    let Ok(indblkshift) = u8::try_from(mdn_indblkshift) else {
        return invalid(format!("crypt_keydata invalid mdn_indblkshift {mdn_indblkshift}"));
    };
    if !(DN_MIN_INDBLKSHIFT..=DN_MAX_INDBLKSHIFT).contains(&indblkshift) {
        return invalid(format!("crypt_keydata invalid mdn_indblkshift {indblkshift}"));
    }
    if mdn_nblkptr != u64::from(DN_MAX_NBLKPTR) {
        return invalid(format!("crypt_keydata invalid mdn_nblkptr {mdn_nblkptr}"));
    }
    let Ok(nlevels) = u8::try_from(mdn_nlevels) else {
        return invalid(format!("crypt_keydata invalid mdn_nlevels {mdn_nlevels}"));
    };
    check_raw_dnode_geometry(mdn_blksz, nlevels, indblkshift, DN_MAX_NBLKPTR, mdn_maxblkid, "crypt_keydata")
}

fn toguid_offset(t: u32) -> Option<usize> {
    match t {
        DRR_OBJECT | DRR_WRITE | DRR_END => Some(40),
        DRR_FREEOBJECTS | DRR_SPILL | DRR_OBJECT_RANGE => Some(24),
        DRR_FREE | DRR_WRITE_EMBEDDED => Some(32),
        _ => None,
    }
}

impl Validator {
    pub fn new(expect: Expect) -> Validator {
        Validator {
            expect,
            state: State::Header,
            cur: Vec::with_capacity(HEADER),
            prev: Vec::new(),
            ck: Fletcher4::default(),
            begin: None,
            #[cfg(any(test, feature = "test-support"))]
            summary: None,
            spill_flag: false,
            object_range: None,
            next_min_object: 1,
            active_object: None,
            last_spill_object: None,
            pending_sa: None,
            offset: 0,
        }
    }

    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    fn check_begin_prefix(&self) -> Result<(), StreamError> {
        if self.cur.len() >= 4 && u32_at(&self.cur, 0) != DRR_BEGIN {
            return invalid("stream does not start with BEGIN");
        }
        if self.cur.len() >= 16 {
            let magic = u64_at(&self.cur, 8);
            if magic == DMU_BACKUP_MAGIC.swap_bytes() {
                return invalid("byte-swapped (big-endian) streams are not supported");
            }
            if magic != DMU_BACKUP_MAGIC {
                return invalid("not a ZFS send stream (bad magic)");
            }
        }
        Ok(())
    }

    fn check_begin(&mut self, h: &[u8]) -> Result<usize, StreamError> {
        let vi = u64_at(h, 16);
        if vi >> 58 != 0 {
            return invalid(format!("stream has reserved versioninfo bits {:#x}", vi >> 58));
        }
        if hdrtype(vi) != DMU_SUBSTREAM {
            return invalid("replication (-R) and other compound streams are refused");
        }
        let feat = features(vi);
        if feat & !ALLOWED_FEATURES != 0 {
            return invalid(format!("stream uses refused features {:#x}", feat & !ALLOWED_FEATURES));
        }
        let flags = u32_at(h, 36);
        if flags & !ALLOWED_BEGIN_FLAGS != 0 {
            return invalid("stream has unknown BEGIN flags");
        }
        let raw = feat & FEATURE_RAW != 0;
        if self.expect.require_raw && !raw {
            return invalid("raw encrypted stream is required here");
        }
        if raw {
            if !self.expect.allow_raw && !self.expect.require_raw {
                return invalid("raw streams are not allowed here");
            }
            if feat & FEATURE_EMBED_DATA != 0 {
                return invalid("FEATURE_RAW and FEATURE_EMBED_DATA are mutually exclusive");
            }
            if flags & DRR_FLAG_SPILL_BLOCK == 0 {
                return invalid("raw stream missing DRR_FLAG_SPILL_BLOCK");
            }
        }
        let objset_type = u32_at(h, 32);
        if objset_type != DMU_OST_ZFS && objset_type != DMU_OST_ZVOL {
            return invalid("stream is neither a filesystem nor a volume");
        }
        if let Some(want) = self.expect.expected_objset_type
            && objset_type != want
        {
            return invalid(format!("stream objset type {objset_type} does not match expected {want}"));
        }
        let toguid = u64_at(h, 40);
        let fromguid = u64_at(h, 48);
        if toguid == 0 {
            return invalid("stream has no toguid");
        }
        if fromguid != self.expect.fromguid {
            return invalid(format!("stream is based on guid {fromguid:#x}, expected {:#x}", self.expect.fromguid));
        }
        if let Some(t) = self.expect.toguid
            && t != toguid
        {
            return invalid(format!("stream is of guid {toguid:#x}, expected {t:#x}"));
        }
        let name = &h[56..56 + MAXNAMELEN];
        let end = name.iter().position(|&c| c == 0).ok_or(StreamError::Invalid("unterminated toname".into()))?;
        let toname = std::str::from_utf8(&name[..end])
            .ok()
            .filter(|s| s.bytes().all(|c| c.is_ascii_graphic() || c == b' '))
            .ok_or(StreamError::Invalid("toname is not printable ASCII".into()))?;
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = toname;
        let plen = u32_at(h, 4);
        if plen > MAX_BEGIN_PAYLOAD || !plen.is_multiple_of(4) {
            return invalid("BEGIN payload length out of range or unaligned");
        }
        if plen != 0 && feat & (FEATURE_RESUMING | FEATURE_RAW) == 0 {
            return invalid("BEGIN payload without a feature that uses one");
        }
        if feat & (FEATURE_RESUMING | FEATURE_RAW) != 0 && plen == 0 {
            return invalid("BEGIN missing required payload");
        }
        self.spill_flag = flags & DRR_FLAG_SPILL_BLOCK != 0;
        self.begin = Some(BeginMeta { toguid, features: feat });
        #[cfg(any(test, feature = "test-support"))]
        {
            self.summary = Some(Summary {
                toguid,
                fromguid,
                toname: toname.to_string(),
                features: feat,
                objset_type,
                resume: None,
            });
        }
        Ok(plen as usize)
    }

    fn begin_payload(&mut self) -> Result<(), StreamError> {
        let nv = decode_packed(&self.cur[HEADER..])?;
        let feat = self.begin.unwrap().features;
        let resuming = feat & FEATURE_RESUMING != 0;
        let raw = feat & FEATURE_RAW != 0;
        let mut saw_crypt = false;
        for (name, v) in &nv.0 {
            match (name.as_str(), v) {
                ("resume_object" | "resume_offset", Value::U64(_)) if resuming => {}
                ("crypt_keydata", Value::List(keys)) if raw => {
                    validate_crypt_keydata(keys)?;
                    saw_crypt = true;
                }
                _ => return invalid(format!("BEGIN payload field {name:?} is refused")),
            }
        }
        if resuming {
            match (nv.u64("resume_object"), nv.u64("resume_offset")) {
                (Some(o), Some(f)) => {
                    #[cfg(any(test, feature = "test-support"))]
                    {
                        self.summary.as_mut().unwrap().resume = Some((o, f));
                    }
                    #[cfg(not(any(test, feature = "test-support")))]
                    let _ = (o, f);
                }
                _ => return invalid("resuming stream lacks resume_object/resume_offset"),
            }
        }
        if raw && !saw_crypt {
            return invalid("raw stream lacks crypt_keydata");
        }
        Ok(())
    }

    fn check_record(&mut self, t: u32, feat: u64) -> Result<usize, StreamError> {
        let h = &self.cur[..HEADER];
        let raw = feat & FEATURE_RAW != 0;
        let len: u64 = match t {
            DRR_OBJECT => {
                let object = u64_at(h, 8);
                let drr_type = u32_at(h, 16);
                let bonustype = u32_at(h, 20);
                let blksz = u32_at(h, 24);
                let bonuslen = u32_at(h, 28);
                let checksumtype = h[32];
                let compress = h[33];
                let dn_slots = if h[34] != 0 { h[34] } else { DN_MIN_SLOTS };
                let flags = h[35];
                let raw_bonuslen = u32_at(h, 36);
                let indblkshift = h[48];
                let nlevels = h[49];
                let nblkptr = h[50];
                let maxblkid = u64_at(h, 56);

                check_object_id(object, "DRR_OBJECT")?;
                if drr_type == DMU_OT_NONE || !dmu_ot_is_valid(drr_type) || dmu_ot_is_internal(drr_type) {
                    return invalid(format!("DRR_OBJECT invalid type {drr_type}"));
                }
                if !dmu_ot_is_valid(bonustype) || dmu_ot_is_internal(bonustype) {
                    return invalid(format!("DRR_OBJECT invalid bonustype {bonustype}"));
                }
                // Matches dnode_reallocate(): omits MOS-only (DMU_OTN_UINT64_METADATA, 0).
                let bonus_ok = (bonustype == DMU_OT_NONE && bonuslen == 0)
                    || (bonustype == DMU_OT_SA && bonuslen == 0)
                    || (bonustype != DMU_OT_NONE && bonuslen != 0);
                if !bonus_ok {
                    return invalid(format!("DRR_OBJECT bonustype {bonustype} incompatible with bonuslen {bonuslen}"));
                }
                // Enforce unconditionally on all non-raw streams (not gated on untrusted
                // DRR_BEGIN.drr_type): real ZVOL streams only contain DMU_OT_ZVOL/DMU_OT_ZVOL_PROP,
                // whereas OpenZFS incremental receive ignores drr_type against an existing ZFS objset.
                if !raw && bonustype == DMU_OT_ZNODE && bonuslen < ZFS_OLD_ZNODE_PHYS_SIZE {
                    return invalid(format!("DRR_OBJECT DMU_OT_ZNODE bonuslen {bonuslen} < {ZFS_OLD_ZNODE_PHYS_SIZE}"));
                }
                if dn_slots > DN_MIN_SLOTS && feat & FEATURE_LARGE_DNODE == 0 {
                    return invalid("DRR_OBJECT multi-slot dnode requires FEATURE_LARGE_DNODE");
                }
                if dn_slots > DN_MAX_SLOTS {
                    return invalid("DRR_OBJECT dn_slots exceeds maximum");
                }
                if object.checked_add(dn_slots as u64).is_none_or(|end| end > DN_MAX_OBJECT) {
                    return invalid("DRR_OBJECT object + dn_slots exceeds DN_MAX_OBJECT");
                }
                let blksz_u64 = blksz as u64;
                if !(SPA_MINBLOCKSIZE..=MAX_BLOCK).contains(&blksz_u64) || !blksz_u64.is_multiple_of(SPA_MINBLOCKSIZE) {
                    return invalid(format!("DRR_OBJECT invalid block size {blksz}"));
                }
                if blksz_u64 > SPA_OLD_MAXBLOCKSIZE && feat & FEATURE_LARGE_BLOCKS == 0 {
                    return invalid("DRR_OBJECT block size > 128 KiB requires FEATURE_LARGE_BLOCKS");
                }
                if !dnode_checksum_is_valid(checksumtype) {
                    return invalid(format!("DRR_OBJECT invalid checksum type {checksumtype}"));
                }
                if !dnode_compress_is_valid(compress) {
                    return invalid(format!("DRR_OBJECT invalid compression type {compress}"));
                }
                if bonuslen > DN_MAX_BONUSLEN {
                    return invalid("DRR_OBJECT bonuslen exceeds maximum");
                }
                let slots_bonus = (dn_slots as u32) * 512 - DN_CORE_PLUS_BP;
                let expected_bp = deduce_nblkptr(bonustype, bonuslen, dn_slots);
                let allowed_flags = if raw { DRR_OBJECT_SPILL | DRR_RAW_BYTESWAP } else { DRR_OBJECT_SPILL };
                if flags & !allowed_flags != 0 {
                    return invalid(format!("DRR_OBJECT invalid flags {flags:#x}"));
                }
                let has_spill = flags & DRR_OBJECT_SPILL != 0;
                if has_spill && !self.spill_flag {
                    return invalid("DRR_OBJECT spill flag without BEGIN DRR_FLAG_SPILL_BLOCK");
                }
                // Only DMU_OT_SA objects hold spill blocks in ZFS/ZVOL datasets (MOS redaction lists
                // are never sent). dmu_write_policy() uses dn_bonustype as the spill BP type, so a
                // non-SA unencrypted bonustype with a compressed raw DRR_SPILL trips arc_write_ready().
                if has_spill && bonustype != DMU_OT_SA {
                    return invalid(format!("DRR_OBJECT spill requires DMU_OT_SA bonustype (got {bonustype})"));
                }
                if raw {
                    if raw_bonuslen < bonuslen {
                        return invalid("DRR_OBJECT raw_bonuslen < bonuslen");
                    }
                    if !raw_bonuslen.is_multiple_of(8) {
                        return invalid(format!("DRR_OBJECT raw_bonuslen {raw_bonuslen} not a multiple of 8"));
                    }
                    check_raw_dnode_geometry(blksz_u64, nlevels, indblkshift, nblkptr, maxblkid, "DRR_OBJECT")?;
                    if nblkptr != expected_bp {
                        return invalid(format!("DRR_OBJECT nblkptr {nblkptr} != deduced {expected_bp}"));
                    }
                    let Some((first, num)) = self.object_range else {
                        return invalid("raw DRR_OBJECT without preceding DRR_OBJECT_RANGE");
                    };
                    if object < first || object + dn_slots as u64 > first + num {
                        return invalid("raw DRR_OBJECT outside preceding DRR_OBJECT_RANGE");
                    }
                } else {
                    if raw_bonuslen != 0 || nblkptr != 0 || indblkshift != 0 || nlevels != 0 || maxblkid != 0 {
                        return invalid("non-raw DRR_OBJECT carries raw-only fields");
                    }
                    if dn_slots > 1 && (object % DNODES_PER_BLOCK) + dn_slots as u64 > DNODES_PER_BLOCK {
                        return invalid("DRR_OBJECT multi-slot dnode crosses dnode block boundary");
                    }
                }
                let base_max_bonus = slots_bonus
                    .checked_sub((expected_bp - 1) as u32 * BLKPTR_SIZE)
                    .ok_or_else(|| StreamError::Invalid("DRR_OBJECT nblkptr overflows bonus capacity".into()))?;
                let max_bonus = if has_spill {
                    base_max_bonus
                        .checked_sub(BLKPTR_SIZE)
                        .ok_or_else(|| StreamError::Invalid("DRR_OBJECT spill incompatible with nblkptr".into()))?
                } else {
                    base_max_bonus
                };
                let bonus_used = if raw { raw_bonuslen } else { bonuslen };
                if bonus_used > max_bonus {
                    return invalid("DRR_OBJECT bonuslen exceeds dnode bonus capacity");
                }
                if object < self.next_min_object {
                    return invalid(format!(
                        "DRR_OBJECT {object} out of order or overlaps previous dnode (expected >= {})",
                        self.next_min_object
                    ));
                }
                let can_hold_spill = bonustype == DMU_OT_SA
                    && base_max_bonus.checked_sub(BLKPTR_SIZE).is_some_and(|cap| bonus_used <= cap);
                self.next_min_object = object + dn_slots as u64;
                self.active_object = Some(ActiveObject {
                    id: object,
                    drr_type,
                    blksz: blksz_u64,
                    maxblkid,
                    has_spill,
                    can_hold_spill,
                    next_write_offset: 0,
                });
                if !raw && bonustype == DMU_OT_SA && bonuslen > 0 {
                    self.pending_sa = Some(SaCheck { logical_len: bonuslen as usize, what: "DRR_OBJECT" });
                }
                if raw_bonuslen != 0 { raw_bonuslen as u64 } else { (bonuslen as u64).div_ceil(8) * 8 }
            }
            DRR_WRITE => {
                let object = u64_at(h, 8);
                let drr_type = u32_at(h, 16);
                let offset = u64_at(h, 24);
                let logical_size = u64_at(h, 32);
                let checksumtype = h[48];
                let comp = h[50];
                let compressed_size = u64_at(h, 96);

                check_object_id(object, "DRR_WRITE")?;
                let max_write = if feat & FEATURE_LARGE_BLOCKS != 0 { MAX_BLOCK } else { SPA_OLD_MAXBLOCKSIZE };
                if !(SPA_MINBLOCKSIZE..=MAX_BLOCK).contains(&logical_size)
                    || !logical_size.is_multiple_of(SPA_MINBLOCKSIZE)
                {
                    return invalid(format!("DRR_WRITE logical_size {logical_size} out of range or unaligned"));
                }
                if logical_size > SPA_OLD_MAXBLOCKSIZE && feat & FEATURE_LARGE_BLOCKS == 0 {
                    return invalid("DRR_WRITE > 128 KiB requires FEATURE_LARGE_BLOCKS");
                }
                if raw {
                    if !(SPA_MINBLOCKSIZE..=max_write).contains(&compressed_size)
                        || !compressed_size.is_multiple_of(SPA_MINBLOCKSIZE)
                    {
                        return invalid("raw DRR_WRITE invalid compressed_size");
                    }
                    check_payload_compress(comp, true, logical_size, compressed_size, feat, "raw DRR_WRITE")?;
                } else if comp != 0 {
                    if feat & FEATURE_COMPRESSED == 0 {
                        return invalid("compressed DRR_WRITE without FEATURE_COMPRESSED");
                    }
                    if !(SPA_MINBLOCKSIZE..=max_write).contains(&compressed_size)
                        || !compressed_size.is_multiple_of(SPA_MINBLOCKSIZE)
                    {
                        return invalid("compressed DRR_WRITE invalid compressed_size");
                    }
                    check_payload_compress(comp, false, logical_size, compressed_size, feat, "compressed DRR_WRITE")?;
                } else if compressed_size != 0 {
                    return invalid("uncompressed DRR_WRITE has nonzero compressed_size");
                }
                let Some(end) = offset.checked_add(logical_size) else {
                    return invalid("DRR_WRITE offset + logical_size overflows");
                };
                if drr_type == DMU_OT_NONE || !dmu_ot_is_valid(drr_type) || dmu_ot_is_internal(drr_type) {
                    return invalid(format!("DRR_WRITE invalid type {drr_type}"));
                }
                if !bp_checksum_is_valid(checksumtype) {
                    return invalid(format!("DRR_WRITE invalid checksumtype {checksumtype}"));
                }
                // OpenZFS traverse_dnode() + dump_dnode() emit DRR_OBJECT before data blocks on
                // full, incremental, raw, and resumed sends in strictly increasing offset order.
                // Non-power-of-two objects are single-block (dn_datablkshift == 0), where nonzero
                // offset or mismatched size trips dbuf_whichblock() ASSERT or
                // dmu_buf_hold_array_by_dnode() -> VERIFY0 panic. Non-(-L) split writes clamp
                // drr_blksz to 128 KiB (power of two) and emit uncompressed trailing chunks <= blksz.
                let Some(active) = self.active_object.as_mut().filter(|a| a.id == object) else {
                    return invalid(format!("DRR_WRITE for object {object} without preceding DRR_OBJECT"));
                };
                if drr_type != active.drr_type {
                    return invalid(format!("DRR_WRITE type {drr_type} != active object type {}", active.drr_type));
                }
                if !active.blksz.is_power_of_two() {
                    if offset != 0 || logical_size != active.blksz {
                        return invalid(format!(
                            "DRR_WRITE offset {offset} / logical_size {logical_size} invalid for non-power-of-two blksz {}",
                            active.blksz
                        ));
                    }
                } else {
                    if !offset.is_multiple_of(active.blksz) {
                        return invalid(format!(
                            "DRR_WRITE offset {offset} not aligned to active object blksz {}",
                            active.blksz
                        ));
                    }
                    if raw || comp != 0 {
                        if logical_size != active.blksz {
                            return invalid(format!(
                                "DRR_WRITE logical_size {logical_size} != active object blksz {}",
                                active.blksz
                            ));
                        }
                    } else if logical_size > active.blksz {
                        return invalid(format!(
                            "DRR_WRITE logical_size {logical_size} exceeds active object blksz {}",
                            active.blksz
                        ));
                    }
                }
                if offset < active.next_write_offset {
                    return invalid(format!(
                        "DRR_WRITE offset {offset} out of order or overlaps previous write (expected >= {})",
                        active.next_write_offset
                    ));
                }
                if raw {
                    let blkid = offset / active.blksz;
                    if blkid > active.maxblkid {
                        return invalid(format!(
                            "raw DRR_WRITE blkid {blkid} exceeds active object maxblkid {}",
                            active.maxblkid
                        ));
                    }
                }
                active.next_write_offset = end;
                if comp != 0 { compressed_size } else { logical_size }
            }
            DRR_WRITE_EMBEDDED => {
                if raw {
                    return invalid("DRR_WRITE_EMBEDDED forbidden on raw stream");
                }
                if feat & FEATURE_EMBED_DATA == 0 {
                    return invalid("DRR_WRITE_EMBEDDED requires FEATURE_EMBED_DATA");
                }
                let object = u64_at(h, 8);
                let offset = u64_at(h, 16);
                let length = u64_at(h, 24);
                let comp = h[40];
                let etype = h[41];
                let lsize = u32_at(h, 48);
                let psize = u32_at(h, 52);

                check_object_id(object, "DRR_WRITE_EMBEDDED")?;
                if !(SPA_MINBLOCKSIZE..=MAX_BLOCK).contains(&length) || !length.is_multiple_of(SPA_MINBLOCKSIZE) {
                    return invalid(format!("DRR_WRITE_EMBEDDED length {length} out of range or unaligned"));
                }
                if length > SPA_OLD_MAXBLOCKSIZE && feat & FEATURE_LARGE_BLOCKS == 0 {
                    return invalid("DRR_WRITE_EMBEDDED > 128 KiB requires FEATURE_LARGE_BLOCKS");
                }
                if u64::from(lsize) != length {
                    return invalid(format!("DRR_WRITE_EMBEDDED lsize {lsize} != length {length}"));
                }
                if psize == 0 || psize > MAX_EMBEDDED_PSIZE {
                    return invalid(format!("DRR_WRITE_EMBEDDED psize {psize} out of range"));
                }
                check_payload_compress(comp, false, u64::from(lsize), u64::from(psize), feat, "DRR_WRITE_EMBEDDED")?;
                if !offset.is_multiple_of(length) {
                    return invalid(format!("DRR_WRITE_EMBEDDED offset {offset} not aligned to length {length}"));
                }
                let Some(end) = offset.checked_add(length) else {
                    return invalid("DRR_WRITE_EMBEDDED offset + length overflows");
                };
                if etype != 0 {
                    return invalid(format!("DRR_WRITE_EMBEDDED unsupported etype {etype}"));
                }
                // OpenZFS 2.4.4 dmu_write_embedded() calls VERIFY0(dmu_buf_hold_noread()), panicking
                // if the object does not exist; send_do_embed() never splits blocks so length == blksz.
                let Some(active) = self.active_object.as_mut().filter(|a| a.id == object) else {
                    return invalid(format!("DRR_WRITE_EMBEDDED for object {object} without preceding DRR_OBJECT"));
                };
                if length != active.blksz {
                    return invalid(format!(
                        "DRR_WRITE_EMBEDDED length {length} != active object blksz {}",
                        active.blksz
                    ));
                }
                if !active.blksz.is_power_of_two() && offset != 0 {
                    return invalid(format!(
                        "DRR_WRITE_EMBEDDED nonzero offset {offset} for non-power-of-two blksz {}",
                        active.blksz
                    ));
                }
                if offset < active.next_write_offset {
                    return invalid(format!(
                        "DRR_WRITE_EMBEDDED offset {offset} out of order or overlaps previous write (expected >= {})",
                        active.next_write_offset
                    ));
                }
                active.next_write_offset = end;
                (psize as u64).div_ceil(8) * 8
            }
            DRR_SPILL => {
                let object = u64_at(h, 8);
                let length = u64_at(h, 16);
                let flags = h[32];
                let comp = h[33];
                let compressed_size = u64_at(h, 40);
                let drr_type = u32_at(h, 84);

                check_object_id(object, "DRR_SPILL")?;
                let allowed_flags = if raw { DRR_SPILL_UNMODIFIED | DRR_RAW_BYTESWAP } else { DRR_SPILL_UNMODIFIED };
                if flags & !allowed_flags != 0 {
                    return invalid(format!("DRR_SPILL invalid flags {flags:#x}"));
                }
                // OpenZFS dump_spill() leaves drr_type == 0 (DMU_OT_NONE) while spill BPs are always
                // DMU_OT_SA; receive_spill() passes DMU_OT_IS_METADATA(drr_type) to arc_loan_[raw_]buf()
                // and dbuf_assign_arcbuf() asserts dbuf_is_metadata(db_spill) == arc_is_metadata(buf).
                if drr_type != DMU_OT_NONE && drr_type != DMU_OT_SA {
                    return invalid(format!("DRR_SPILL invalid type {drr_type}"));
                }
                let max_spill = if feat & FEATURE_LARGE_BLOCKS != 0 { MAX_BLOCK } else { SPA_OLD_MAXBLOCKSIZE };
                if !(SPA_MINBLOCKSIZE..=max_spill).contains(&length) || !length.is_multiple_of(SPA_MINBLOCKSIZE) {
                    return invalid(format!("DRR_SPILL length {length} out of range or unaligned"));
                }
                if raw {
                    if compressed_size == 0 {
                        return invalid("raw DRR_SPILL requires nonzero compressed_size");
                    }
                    if !(SPA_MINBLOCKSIZE..=max_spill).contains(&compressed_size)
                        || !compressed_size.is_multiple_of(SPA_MINBLOCKSIZE)
                    {
                        return invalid("raw DRR_SPILL invalid compressed_size");
                    }
                    check_payload_compress(comp, true, length, compressed_size, feat, "raw DRR_SPILL")?;
                } else {
                    if compressed_size != 0 {
                        return invalid("non-raw DRR_SPILL must have compressed_size == 0");
                    }
                    if comp != 0 {
                        return invalid("uncompressed DRR_SPILL has nonzero compressiontype");
                    }
                }
                // OpenZFS emits DRR_SPILL only for the active DRR_OBJECT (immediately after via
                // piggyback_unmodified_spill() or at the end of traverse_dnode()); keep active_object
                // intact so piggybacked unmodified spills can precede DRR_WRITE records for that object.
                let Some(active) = self.active_object.filter(|a| a.id == object) else {
                    return invalid(format!("DRR_SPILL for object {object} without preceding DRR_OBJECT"));
                };
                if self.spill_flag && !active.has_spill {
                    return invalid(format!("DRR_SPILL for object {object} whose DRR_OBJECT lacks DRR_OBJECT_SPILL"));
                }
                if !active.can_hold_spill {
                    return invalid(format!("DRR_SPILL for object {object} whose dnode cannot hold a spill block"));
                }
                // OpenZFS emits spill records in strictly increasing object order; rejecting
                // non-increasing object IDs closes the single-stream PR #18861 duplicate-spill
                // vector in O(1) memory without HashSet's lazy getrandom() syscall under seccomp.
                if self.last_spill_object.is_some_and(|prev| object <= prev) {
                    return invalid(format!("duplicate or out-of-order DRR_SPILL for object {object}"));
                }
                self.last_spill_object = Some(object);
                if !raw {
                    self.pending_sa = Some(SaCheck { logical_len: length as usize, what: "DRR_SPILL" });
                }
                if raw { compressed_size } else { length }
            }
            DRR_FREE => {
                let object = u64_at(h, 8);
                let offset = u64_at(h, 16);
                let length = u64_at(h, 24);
                check_object_id(object, "DRR_FREE")?;
                if length == 0 {
                    return invalid("DRR_FREE length is zero");
                }
                let end = if length == u64::MAX {
                    None
                } else {
                    let Some(e) = offset.checked_add(length) else {
                        return invalid("DRR_FREE offset + length overflows");
                    };
                    Some(e)
                };
                // OpenZFS always emits DRR_OBJECT before any DRR_FREE for that object (dump_dnode()
                // tail truncate with length == DMU_OBJECT_END, or do_dump(HOLE) in increasing offset
                // order). Rejecting partial-block frees prevents dnode_partial_zero() ->
                // dmu_buf_will_dirty() from reading encrypted blocks without DMU_READ_NO_DECRYPT.
                let Some(active) = self.active_object.as_mut().filter(|a| a.id == object) else {
                    return invalid(format!("DRR_FREE for object {object} without preceding DRR_OBJECT"));
                };
                let len_ok = |align: u64| length == u64::MAX || length.is_multiple_of(align) || end == Some(u64::MAX);
                let aligned = if !active.blksz.is_power_of_two() {
                    (offset == 0 && length >= active.blksz && len_ok(SPA_MINBLOCKSIZE))
                        || (offset >= active.blksz
                            && offset.is_multiple_of(SPA_MINBLOCKSIZE)
                            && len_ok(SPA_MINBLOCKSIZE))
                } else {
                    let blk_aligned = offset.is_multiple_of(active.blksz) && len_ok(active.blksz);
                    // Non-(-L) sends clamp drr_blksz to 128 KiB while dump_dnode()/do_dump(HOLE)
                    // still compute offsets from the source's true >128 KiB non-pow2 single-block size.
                    let split_single = !raw && feat & FEATURE_LARGE_BLOCKS == 0 && active.blksz == SPA_OLD_MAXBLOCKSIZE;
                    let split_ok = split_single
                        && ((offset == 0 && length > SPA_OLD_MAXBLOCKSIZE) || offset > SPA_OLD_MAXBLOCKSIZE)
                        && offset.is_multiple_of(SPA_MINBLOCKSIZE)
                        && len_ok(SPA_MINBLOCKSIZE);
                    blk_aligned || split_ok
                };
                if !aligned {
                    return invalid(format!(
                        "DRR_FREE offset {offset} / length {length} unaligned for active object blksz {}",
                        active.blksz
                    ));
                }
                if offset < active.next_write_offset {
                    return invalid(format!(
                        "DRR_FREE offset {offset} out of order or overlaps previous record (expected >= {})",
                        active.next_write_offset
                    ));
                }
                // Tail truncates (length == DMU_OBJECT_END) precede data blocks in dump_dnode(), so
                // only finite hole ranges advance next_write_offset.
                if let Some(end) = end {
                    active.next_write_offset = end;
                }
                0
            }
            DRR_FREEOBJECTS => {
                let firstobj = u64_at(h, 8);
                let numobjs = u64_at(h, 16);
                if firstobj.checked_add(numobjs).is_none() {
                    return invalid("DRR_FREEOBJECTS firstobj + numobjs overflows");
                }
                self.active_object = None;
                0
            }
            DRR_OBJECT_RANGE => {
                if !raw {
                    return invalid("OBJECT_RANGE in a non-raw stream");
                }
                let firstobj = u64_at(h, 8);
                let numslots = u64_at(h, 16);
                if numslots != DNODES_PER_BLOCK {
                    return invalid(format!("DRR_OBJECT_RANGE numslots {numslots} != {DNODES_PER_BLOCK}"));
                }
                if !firstobj.is_multiple_of(DNODES_PER_BLOCK) {
                    return invalid("DRR_OBJECT_RANGE firstobj not aligned to 32");
                }
                if firstobj.checked_add(DNODES_PER_BLOCK).is_none_or(|end| end > DN_MAX_OBJECT) {
                    return invalid("DRR_OBJECT_RANGE exceeds DN_MAX_OBJECT");
                }
                if self.object_range.is_some_and(|(prev_first, prev_num)| firstobj < prev_first + prev_num) {
                    return invalid(format!("DRR_OBJECT_RANGE firstobj {firstobj} out of order or duplicate"));
                }
                self.object_range = Some((firstobj, numslots));
                self.active_object = None;
                0
            }
            _ => 0,
        };
        if len > MAX_BLOCK || !len.is_multiple_of(4) {
            return invalid("payload length out of range or not a multiple of 4");
        }
        Ok(len as usize)
    }

    fn header<E>(&mut self, emit: &mut impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), PushError<E>> {
        let t = u32_at(&self.cur, 0);
        let len = if let Some(begin) = self.begin {
            let (toguid, feat) = (begin.toguid, begin.features);
            match t {
                DRR_OBJECT | DRR_FREEOBJECTS | DRR_WRITE | DRR_FREE | DRR_END | DRR_SPILL | DRR_WRITE_EMBEDDED
                | DRR_OBJECT_RANGE => {}
                _ => return Err(StreamError::Invalid(format!("record type {} ({t}) is refused", type_name(t))).into()),
            }
            if u32_at(&self.cur, 4) != 0 {
                return Err(StreamError::Invalid("payloadlen set on a non-BEGIN record".into()).into());
            }
            let before = self.ck;
            self.ck.update(&self.cur[..CKSUM_OFF]);
            if self.cur[CKSUM_OFF..HEADER] != self.ck.to_bytes() {
                return Err(StreamError::Checksum(self.offset).into());
            }
            self.ck.update(&self.cur[CKSUM_OFF..HEADER]);
            if let Some(off) = toguid_offset(t)
                && u64_at(&self.cur, off) != toguid
            {
                return Err(StreamError::Invalid(format!("{} record for a different snapshot", type_name(t))).into());
            }
            if t == DRR_END && self.cur[8..40] != before.to_bytes() {
                return Err(StreamError::Checksum(self.offset).into());
            }
            let len = if t == DRR_END { 0 } else { self.check_record(t, feat)? };
            if !self.prev.is_empty() {
                emit(&self.prev).map_err(PushError::Sink)?;
                self.prev.clear();
            }
            len
        } else {
            let h: [u8; HEADER] = self.cur[..HEADER].try_into().unwrap();
            let len = self.check_begin(&h)?;
            self.ck.update(&h);
            len
        };
        self.offset += HEADER as u64;
        if t == DRR_END {
            emit(&self.cur[..HEADER]).map_err(PushError::Sink)?;
            self.cur.clear();
            self.state = State::Done;
            return Ok(());
        }
        if len == 0 {
            self.complete();
        } else {
            self.cur.reserve(len);
            self.state = State::Payload(len);
        }
        Ok(())
    }

    fn complete(&mut self) {
        std::mem::swap(&mut self.cur, &mut self.prev);
        self.cur.clear();
        self.state = State::Header;
    }

    pub fn push_with<E>(
        &mut self,
        mut input: &[u8],
        mut emit: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), PushError<E>> {
        while !input.is_empty() {
            match self.state {
                State::Done => return Err(StreamError::Invalid("data after END".into()).into()),
                State::Header => {
                    let n = (HEADER - self.cur.len()).min(input.len());
                    self.cur.extend_from_slice(&input[..n]);
                    input = &input[n..];
                    if self.begin.is_none() {
                        self.check_begin_prefix()?;
                    }
                    if self.cur.len() == HEADER {
                        self.header(&mut emit)?;
                    }
                }
                State::Payload(rem) => {
                    let n = rem.min(input.len());
                    self.cur.extend_from_slice(&input[..n]);
                    input = &input[n..];
                    if n == rem {
                        let payload = &self.cur[HEADER..];
                        self.ck.update(payload);
                        self.offset += payload.len() as u64;
                        if u32_at(&self.cur, 0) == DRR_BEGIN {
                            self.begin_payload()?;
                        }
                        if let Some(sa) = self.pending_sa.take() {
                            let prefix_len = (self.cur.len() - HEADER).min(SA_MAX_PREFIX);
                            check_sa_payload(&self.cur[HEADER..HEADER + prefix_len], sa.logical_len, sa.what)?;
                        }
                        self.complete();
                    } else {
                        self.state = State::Payload(rem - n);
                    }
                }
            }
        }
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn push(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<(), StreamError> {
        self.push_with(input, |chunk| {
            out.extend_from_slice(chunk);
            Ok::<(), std::convert::Infallible>(())
        })
        .map_err(|e| match e {
            PushError::Stream(s) => s,
            PushError::Sink(x) => match x {},
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn finish(&self) -> Result<Summary, StreamError> {
        if self.state != State::Done {
            return invalid("stream ended before its END record");
        }
        Ok(self.summary.clone().unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer::{Begin, StreamWriter};

    fn stream(fromguid: u64, toguid: u64) -> Vec<u8> {
        let mut w = StreamWriter::begin(Vec::new(), &Begin::new(toguid, fromguid, "pool/fs@s")).unwrap();
        w.object(1, 131072, &[1; 8]).unwrap();
        w.write(1, 0, &vec![0xab; 131072]).unwrap();
        w.write(1, 131072, &[5; 512]).unwrap();
        w.free(1, 262144, u64::MAX).unwrap();
        w.freeobjects(2, 10).unwrap();
        w.end().unwrap()
    }

    fn crypt_keydata() -> NvList {
        let mut k = NvList::default();
        k.push("DSL_CRYPTO_SUITE", Value::U64(8))
            .push("DSL_CRYPTO_GUID", Value::U64(0xdead))
            .push("DSL_CRYPTO_VERSION", Value::U64(1))
            .push("DSL_CRYPTO_MASTER_KEY_1", Value::U8Array(vec![0x11; 32]))
            .push("DSL_CRYPTO_HMAC_KEY_1", Value::U8Array(vec![0x22; 64]))
            .push("DSL_CRYPTO_IV", Value::U8Array(vec![0x33; 12]))
            .push("DSL_CRYPTO_MAC", Value::U8Array(vec![0x44; 16]))
            .push("portable_mac", Value::U8Array(vec![0x55; 32]))
            .push("keyformat", Value::U64(3))
            .push("pbkdf2iters", Value::U64(350_000))
            .push("pbkdf2salt", Value::U64(99))
            .push("mdn_checksum", Value::U64(7))
            .push("mdn_compress", Value::U64(u64::from(ZIO_COMPRESS_OFF)))
            .push("mdn_nlevels", Value::U64(2))
            .push("mdn_blksz", Value::U64(DNODE_BLOCK_SIZE))
            .push("mdn_indblkshift", Value::U64(17))
            .push("mdn_nblkptr", Value::U64(3))
            .push("mdn_maxblkid", Value::U64(10))
            .push("to_ivset_guid", Value::U64(77))
            .push("from_ivset_guid", Value::U64(0));
        k
    }

    fn raw_begin(native: bool) -> Begin {
        let mut nv = NvList::default();
        nv.push("crypt_keydata", Value::List(crypt_keydata()));
        let mut b = Begin::new(77, 0, "p/enc@s");
        b.features = FEATURE_LARGE_BLOCKS | FEATURE_COMPRESSED | FEATURE_RAW | FEATURE_LZ4;
        b.flags = DRR_FLAG_FREERECORDS | DRR_FLAG_SPILL_BLOCK;
        b.payload = Some(nv);
        b.native_payload = native;
        b
    }

    fn write_object_range(w: &mut StreamWriter<Vec<u8>>, firstobj: u64) {
        let mut r = [0u8; HEADER];
        put_u32(&mut r, 0, DRR_OBJECT_RANGE);
        put_u64(&mut r, 8, firstobj);
        put_u64(&mut r, 16, DNODES_PER_BLOCK);
        put_u64(&mut r, 24, 77);
        w.raw_record(r, &[]).unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    fn write_raw_object(
        w: &mut StreamWriter<Vec<u8>>,
        object: u64,
        bonustype: u32,
        bonuslen: u32,
        blksz: u32,
        dn_slots: u8,
        flags: u8,
        nblkptr: u8,
        maxblkid: u64,
    ) {
        let raw_bonuslen = bonuslen.div_ceil(8) * 8;
        let mut o = [0u8; HEADER];
        put_u32(&mut o, 0, DRR_OBJECT);
        put_u64(&mut o, 8, object);
        put_u32(&mut o, 16, DMU_OT_PLAIN_FILE_CONTENTS);
        put_u32(&mut o, 20, bonustype);
        put_u32(&mut o, 24, blksz);
        put_u32(&mut o, 28, bonuslen);
        o[34] = dn_slots;
        o[35] = flags;
        put_u32(&mut o, 36, raw_bonuslen);
        put_u64(&mut o, 40, 77);
        o[48] = DN_MAX_INDBLKSHIFT;
        o[49] = if maxblkid < u64::from(nblkptr) { 1 } else { 2 };
        o[50] = nblkptr;
        put_u64(&mut o, 56, maxblkid);
        w.raw_record(o, &vec![0u8; raw_bonuslen as usize]).unwrap();
    }

    fn run(bytes: &[u8], expect: Expect, chunk: usize) -> Result<(Vec<u8>, Summary), StreamError> {
        let mut v = Validator::new(expect);
        let mut out = Vec::new();
        for c in bytes.chunks(chunk) {
            v.push(c, &mut out)?;
        }
        let s = v.finish()?;
        Ok((out, s))
    }

    fn ex(fromguid: u64) -> Expect {
        Expect { fromguid, toguid: None, allow_raw: false, require_raw: false, expected_objset_type: None }
    }

    #[test]
    fn accepts_valid_streams_in_any_chunking() {
        let s = stream(0, 77);
        for chunk in [1, 7, 312, 4096, s.len()] {
            let (out, sum) = run(&s, ex(0), chunk).unwrap();
            assert_eq!(out, s);
            assert_eq!(sum.toguid, 77);
            assert_eq!(sum.toname, "pool/fs@s");
        }
        run(&stream(5, 77), ex(5), 100).unwrap();
    }

    #[test]
    fn output_trails_validation() {
        let s = stream(0, 77);
        let mut v = Validator::new(ex(0));
        let mut out = Vec::new();
        v.push(&s[..HEADER + 10], &mut out).unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn rejects_wrong_base_and_guid() {
        let s = stream(5, 77);
        assert!(run(&s, ex(6), 64).is_err());
        assert!(
            run(
                &s,
                Expect {
                    fromguid: 5,
                    toguid: Some(78),
                    allow_raw: false,
                    require_raw: false,
                    expected_objset_type: None
                },
                64
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_payload_corruption_and_truncation() {
        let s = stream(0, 77);
        let mut bad = s.clone();
        bad[HEADER * 3 + 100] ^= 1;
        assert!(matches!(run(&bad, ex(0), 4096), Err(StreamError::Checksum(_))));
        assert!(run(&s[..s.len() - 1], ex(0), 4096).is_err());
        let mut extra = s.clone();
        extra.extend_from_slice(&[0; 8]);
        assert!(run(&extra, ex(0), 4096).is_err());
    }

    #[test]
    fn native_and_xdr_raw_begin_with_crypt_keydata_and_resume() {
        for native in [true, false] {
            let mut b = raw_begin(native);
            b.features |= FEATURE_RESUMING;
            b.payload.as_mut().unwrap().push("resume_object", Value::U64(9)).push("resume_offset", Value::U64(4096));
            let s = StreamWriter::begin(Vec::new(), &b).unwrap().end().unwrap();
            assert!(run(&s, ex(0), 64).is_err());
            let (_, sum) = run(
                &s,
                Expect {
                    fromguid: 0,
                    toguid: Some(77),
                    allow_raw: true,
                    require_raw: false,
                    expected_objset_type: None,
                },
                64,
            )
            .unwrap();
            assert_eq!(sum.resume, Some((9, 4096)));
            let (_, sum) = run(
                &s,
                Expect {
                    fromguid: 0,
                    toguid: Some(77),
                    allow_raw: false,
                    require_raw: true,
                    expected_objset_type: None,
                },
                64,
            )
            .unwrap();
            assert_eq!(sum.resume, Some((9, 4096)));
        }
        // `require_raw` must reject plaintext streams regardless of `allow_raw`.
        let plain = stream(0, 77);
        for allow_raw in [false, true] {
            let err = run(
                &plain,
                Expect { fromguid: 0, toguid: Some(77), allow_raw, require_raw: true, expected_objset_type: None },
                64,
            )
            .unwrap_err();
            assert!(matches!(err, StreamError::Invalid(ref m) if m.contains("raw encrypted stream")), "{err:?}");
        }

        let mut b = raw_begin(true);
        b.features |= FEATURE_EMBED_DATA;
        let s = StreamWriter::begin(Vec::new(), &b).unwrap().end().unwrap();
        assert!(
            run(
                &s,
                Expect { fromguid: 0, toguid: None, allow_raw: true, require_raw: false, expected_objset_type: None },
                64
            )
            .is_err()
        );

        let mut b = raw_begin(true);
        b.flags &= !DRR_FLAG_SPILL_BLOCK;
        let s = StreamWriter::begin(Vec::new(), &b).unwrap().end().unwrap();
        assert!(
            run(
                &s,
                Expect { fromguid: 0, toguid: None, allow_raw: true, require_raw: false, expected_objset_type: None },
                64
            )
            .is_err()
        );

        let mut b = raw_begin(true);
        if let Some(Value::List(k)) =
            b.payload.as_mut().unwrap().0.iter_mut().find(|(n, _)| n == "crypt_keydata").map(|(_, v)| v)
        {
            k.push("evil_key", Value::U64(1));
        }
        let s = StreamWriter::begin(Vec::new(), &b).unwrap().end().unwrap();
        assert!(
            run(
                &s,
                Expect { fromguid: 0, toguid: None, allow_raw: true, require_raw: false, expected_objset_type: None },
                64
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_non_raw_spill_overflow_and_duplicate_spill() {
        let mut w = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "p/f@s")).unwrap();
        w.object(1, 4096, &[1; 8]).unwrap();
        let mut h = [0u8; HEADER];
        put_u32(&mut h, 0, DRR_SPILL);
        put_u64(&mut h, 8, 1);
        put_u64(&mut h, 16, 512);
        put_u64(&mut h, 24, 77);
        h[33] = ZIO_COMPRESS_OFF;
        put_u64(&mut h, 40, 512);
        w.raw_record(h, &[0u8; 512]).unwrap();
        assert!(run(&w.end().unwrap(), ex(0), 256).is_err());

        let make_spills = |objs: &[u64]| {
            let mut w = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "p/f@s")).unwrap();
            let mut last = None;
            for &obj in objs {
                if last.is_none_or(|p| obj > p) {
                    w.object(obj, 4096, &[1; 8]).unwrap();
                    last = Some(obj);
                }
                let mut h = [0u8; HEADER];
                put_u32(&mut h, 0, DRR_SPILL);
                put_u64(&mut h, 8, obj);
                put_u64(&mut h, 16, 512);
                put_u64(&mut h, 24, 77);
                w.raw_record(h, &[0u8; 512]).unwrap();
            }
            w.end().unwrap()
        };
        run(&make_spills(&[5, 6]), ex(0), 256).unwrap();
        assert!(run(&make_spills(&[5, 5]), ex(0), 256).is_err());
        assert!(run(&make_spills(&[6, 5]), ex(0), 256).is_err());

        // Raw DRR_SPILL rejects ZIO_COMPRESS_INHERIT, ZIO_COMPRESS_ON, ZIO_COMPRESS_EMPTY, mismatched and unaligned sizes.
        let allow =
            Expect { fromguid: 0, toguid: None, allow_raw: true, require_raw: false, expected_objset_type: None };
        for (len, comp, csize, ok) in [
            (512, ZIO_COMPRESS_INHERIT, 512, false),
            (512, ZIO_COMPRESS_INHERIT, 256, false),
            (512, ZIO_COMPRESS_OFF, 512, true),
            (512, ZIO_COMPRESS_OFF, 256, false),
            (512, ZIO_COMPRESS_ON, 512, false),
            (512, ZIO_COMPRESS_EMPTY, 512, false),
            (1024, ZIO_COMPRESS_LZ4, 512, true),
            (1024, ZIO_COMPRESS_LZ4, 256, false),
            (1024, ZIO_COMPRESS_LZ4, 516, false),
            (516, ZIO_COMPRESS_OFF, 516, false),
        ] {
            let mut w = StreamWriter::begin(Vec::new(), &raw_begin(true)).unwrap();
            write_object_range(&mut w, 0);
            write_raw_object(&mut w, 1, DMU_OT_SA, 8, 4096, 1, DRR_OBJECT_SPILL, 1, 0);
            let mut h = [0u8; HEADER];
            put_u32(&mut h, 0, DRR_SPILL);
            put_u64(&mut h, 8, 1);
            put_u64(&mut h, 16, len);
            put_u64(&mut h, 24, 77);
            h[33] = comp;
            put_u64(&mut h, 40, csize);
            w.raw_record(h, &vec![0u8; csize as usize]).unwrap();
            assert_eq!(run(&w.end().unwrap(), allow.clone(), 256).is_ok(), ok, "len={len} comp={comp} csize={csize}");
        }
        let mut w = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "p/f@s")).unwrap();
        w.object(1, 4096, &[1; 8]).unwrap();
        let mut h = [0u8; HEADER];
        put_u32(&mut h, 0, DRR_SPILL);
        put_u64(&mut h, 8, 1);
        put_u64(&mut h, 16, 516);
        put_u64(&mut h, 24, 77);
        w.raw_record(h, &[0u8; 516]).unwrap();
        assert!(run(&w.end().unwrap(), ex(0), 256).is_err());
    }

    #[test]
    fn raw_object_nblkptr_bonus_and_range_checks() {
        let make_raw = |object: u64,
                        dn_slots: u8,
                        nblkptr: u8,
                        flags: u8,
                        raw_bonuslen: u32,
                        with_range: bool,
                        indblkshift: u8,
                        nlevels: u8| {
            let mut b = raw_begin(true);
            b.features |= FEATURE_LARGE_DNODE;
            let mut w = StreamWriter::begin(Vec::new(), &b).unwrap();
            if with_range {
                write_object_range(&mut w, 0);
            }
            let mut o = [0u8; HEADER];
            put_u32(&mut o, 0, DRR_OBJECT);
            put_u64(&mut o, 8, object);
            put_u32(&mut o, 16, DMU_OT_PLAIN_FILE_CONTENTS);
            put_u32(&mut o, 20, DMU_OT_NONE);
            put_u32(&mut o, 24, 4096);
            put_u32(&mut o, 28, 0);
            o[34] = dn_slots;
            o[35] = flags;
            put_u32(&mut o, 36, raw_bonuslen);
            put_u64(&mut o, 40, 77);
            o[48] = indblkshift;
            o[49] = nlevels;
            o[50] = nblkptr;
            w.raw_record(o, &vec![0u8; raw_bonuslen as usize]).unwrap();
            w.end().unwrap()
        };
        let make = |o, s, nb, fl, rb, wr| make_raw(o, s, nb, fl, rb, wr, 17, 1);
        let allow =
            Expect { fromguid: 0, toguid: None, allow_raw: true, require_raw: false, expected_objset_type: None };
        // bonustype=NONE, bonuslen=0, 1 slot -> deduced nblkptr=3, max_raw_bonus=64.
        run(&make(1, 1, 3, 0, 64, true), allow.clone(), 128).unwrap();
        assert!(run(&make(1, 1, 3, 0, 64, false), allow.clone(), 128).is_err());
        assert!(run(&make(1, 1, 2, 0, 64, true), allow.clone(), 128).is_err());
        assert!(run(&make(1, 1, 3, DRR_OBJECT_SPILL, 0, true), allow.clone(), 128).is_err());
        assert!(run(&make(1, 1, 3, 0, 72, true), allow.clone(), 128).is_err());
        assert!(run(&make(1, 1, 3, 0, 4, true), allow.clone(), 128).is_err());
        run(&make_raw(1, 1, 3, 0, 0, true, 0, 1), allow.clone(), 128).unwrap();
        assert!(run(&make_raw(1, 1, 3, 0, 0, true, 0, 2), allow.clone(), 128).is_err());
        run(&make_raw(1, 1, 3, 0, 0, true, 17, 2), allow.clone(), 128).unwrap();
        assert!(run(&make_raw(1, 1, 3, 0, 0, true, 11, 1), allow.clone(), 128).is_err());
        // Multi-slot dnode crossing DRR_OBJECT_RANGE end (31 + 2 > 32) is rejected; 30 + 2 <= 32 passes.
        run(&make(30, 2, 3, 0, 0, true), allow.clone(), 128).unwrap();
        assert!(run(&make(31, 2, 3, 0, 0, true), allow, 128).is_err());

        // Non-raw multi-slot dnode crossing DNODES_PER_BLOCK boundary or carrying maxblkid is rejected.
        let make_non_raw_multi = |object: u64, dn_slots: u8, maxblkid: u64| {
            let mut b = Begin::new(77, 0, "p/f@s");
            b.features |= FEATURE_LARGE_DNODE;
            let mut w = StreamWriter::begin(Vec::new(), &b).unwrap();
            let mut o = [0u8; HEADER];
            put_u32(&mut o, 0, DRR_OBJECT);
            put_u64(&mut o, 8, object);
            put_u32(&mut o, 16, DMU_OT_PLAIN_FILE_CONTENTS);
            put_u32(&mut o, 20, DMU_OT_NONE);
            put_u32(&mut o, 24, 4096);
            o[34] = dn_slots;
            put_u64(&mut o, 40, 77);
            put_u64(&mut o, 56, maxblkid);
            w.raw_record(o, &[]).unwrap();
            w.end().unwrap()
        };
        run(&make_non_raw_multi(30, 2, 0), ex(0), 128).unwrap();
        assert!(run(&make_non_raw_multi(31, 2, 0), ex(0), 128).is_err());
        assert!(run(&make_non_raw_multi(1, 1, 1), ex(0), 128).is_err());

        // Non-raw DRR_OBJECT_SPILL deducts BLKPTR_SIZE alongside deduced nblkptr.
        let make_non_raw_spill = |bonustype: u32, bonuslen: u32| {
            let mut b = Begin::new(77, 0, "p/f@s");
            b.flags |= DRR_FLAG_SPILL_BLOCK;
            let mut w = StreamWriter::begin(Vec::new(), &b).unwrap();
            let mut o = [0u8; HEADER];
            put_u32(&mut o, 0, DRR_OBJECT);
            put_u64(&mut o, 8, 1);
            put_u32(&mut o, 16, DMU_OT_PLAIN_FILE_CONTENTS);
            put_u32(&mut o, 20, bonustype);
            put_u32(&mut o, 24, 4096);
            put_u32(&mut o, 28, bonuslen);
            o[34] = 1;
            o[35] = DRR_OBJECT_SPILL;
            put_u64(&mut o, 40, 77);
            w.raw_record(o, &vec![0u8; (bonuslen as usize).div_ceil(8) * 8]).unwrap();
            w.end().unwrap()
        };
        // bonustype=SA -> deduced nblkptr=1, max_bonus = 320 - 128 = 192.
        run(&make_non_raw_spill(DMU_OT_SA, 192), ex(0), 128).unwrap();
        assert!(run(&make_non_raw_spill(DMU_OT_SA, 200), ex(0), 128).is_err());
        // Non-SA bonustype is refused for DRR_OBJECT_SPILL.
        assert!(run(&make_non_raw_spill(DMU_OT_NONE, 0), ex(0), 128).is_err());
    }

    #[test]
    fn rejects_write_zero_compressed_and_bad_embedded() {
        let write_rec_at = |raw_mode: bool, offset: u64, lsize: u64, comp: u8, csize: u64| {
            let mut b = if raw_mode { raw_begin(true) } else { Begin::new(77, 0, "p/f@s") };
            b.features |= FEATURE_LZ4;
            let mut w = StreamWriter::begin(Vec::new(), &b).unwrap();
            if raw_mode {
                write_object_range(&mut w, 0);
                write_raw_object(&mut w, 1, DMU_OT_NONE, 0, 4096, 1, 0, 3, 1);
            } else {
                w.object(1, 4096, &[]).unwrap();
            }
            let mut h = [0u8; HEADER];
            put_u32(&mut h, 0, DRR_WRITE);
            put_u64(&mut h, 8, 1);
            put_u32(&mut h, 16, DMU_OT_PLAIN_FILE_CONTENTS);
            put_u64(&mut h, 24, offset);
            put_u64(&mut h, 32, lsize);
            put_u64(&mut h, 40, 77);
            h[50] = comp;
            put_u64(&mut h, 96, csize);
            let payload_len = if comp != 0 { csize } else { lsize } as usize;
            w.raw_record(h, &vec![0u8; payload_len]).unwrap();
            w.end().unwrap()
        };
        let write_rec = |raw_mode, lsize, comp, csize| write_rec_at(raw_mode, 0, lsize, comp, csize);
        let allow =
            Expect { fromguid: 0, toguid: None, allow_raw: true, require_raw: false, expected_objset_type: None };
        assert!(run(&write_rec(false, 4096, ZIO_COMPRESS_OFF, 0), ex(0), 256).is_err());
        assert!(run(&write_rec(false, 4096, ZIO_COMPRESS_OFF, 2048), ex(0), 256).is_err());
        assert!(run(&write_rec(false, 4096, ZIO_COMPRESS_ON, 4096), ex(0), 256).is_err());
        assert!(run(&write_rec(false, 4096, ZIO_COMPRESS_EMPTY, 512), ex(0), 256).is_err());
        assert!(run(&write_rec(false, 516, ZIO_COMPRESS_INHERIT, 0), ex(0), 256).is_err());
        assert!(run(&write_rec(false, 4096, ZIO_COMPRESS_LZ4, 256), ex(0), 256).is_err());
        assert!(run(&write_rec(false, 4096, ZIO_COMPRESS_LZ4, 516), ex(0), 256).is_err());
        run(&write_rec(false, 4096, ZIO_COMPRESS_LZ4, 512), ex(0), 256).unwrap();
        assert!(run(&write_rec(false, 4096, ZIO_COMPRESS_OFF, 4096), ex(0), 256).is_err());
        assert!(run(&write_rec(true, 4096, ZIO_COMPRESS_INHERIT, 4096), allow.clone(), 256).is_err());
        assert!(run(&write_rec(true, 4096, ZIO_COMPRESS_ON, 4096), allow.clone(), 256).is_err());
        assert!(run(&write_rec(true, 4096, ZIO_COMPRESS_EMPTY, 512), allow.clone(), 256).is_err());
        assert!(run(&write_rec(true, 4096, ZIO_COMPRESS_OFF, 2048), allow.clone(), 256).is_err());
        assert!(run(&write_rec(true, 4096, ZIO_COMPRESS_LZ4, 256), allow.clone(), 256).is_err());
        assert!(run(&write_rec(true, 4096, ZIO_COMPRESS_LZ4, 516), allow.clone(), 256).is_err());
        run(&write_rec(true, 4096, ZIO_COMPRESS_LZ4, 512), allow.clone(), 256).unwrap();
        run(&write_rec(true, 4096, ZIO_COMPRESS_OFF, 4096), allow.clone(), 256).unwrap();
        // Both non-raw and raw DRR_WRITE require offset % active.blksz == 0.
        run(&write_rec_at(false, 4096, 4096, ZIO_COMPRESS_INHERIT, 0), ex(0), 256).unwrap();
        assert!(run(&write_rec_at(false, 512, 4096, ZIO_COMPRESS_INHERIT, 0), ex(0), 256).is_err());
        run(&write_rec_at(false, 4096, 4096, ZIO_COMPRESS_LZ4, 512), ex(0), 256).unwrap();
        assert!(run(&write_rec_at(false, 512, 4096, ZIO_COMPRESS_LZ4, 512), ex(0), 256).is_err());
        run(&write_rec_at(true, 4096, 4096, ZIO_COMPRESS_OFF, 4096), allow.clone(), 256).unwrap();
        assert!(run(&write_rec_at(true, 512, 4096, ZIO_COMPRESS_OFF, 4096), allow.clone(), 256).is_err());
        run(&write_rec_at(true, 4096, 4096, ZIO_COMPRESS_LZ4, 512), allow.clone(), 256).unwrap();
        assert!(run(&write_rec_at(true, 512, 4096, ZIO_COMPRESS_LZ4, 512), allow, 256).is_err());

        let obj_empty = {
            let mut w = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "p/f@s")).unwrap();
            let mut o = [0u8; HEADER];
            put_u32(&mut o, 0, DRR_OBJECT);
            put_u64(&mut o, 8, 1);
            put_u32(&mut o, 16, DMU_OT_PLAIN_FILE_CONTENTS);
            put_u32(&mut o, 20, DMU_OT_NONE);
            put_u32(&mut o, 24, 4096);
            o[33] = ZIO_COMPRESS_EMPTY;
            put_u64(&mut o, 40, 77);
            w.raw_record(o, &[]).unwrap();
            w.end().unwrap()
        };
        assert!(run(&obj_empty, ex(0), 256).is_err());

        let embedded_at = |offset: u64, length: u64, comp: u8, lsize: u32, psize: u32| {
            let mut b = Begin::new(77, 0, "p/f@s");
            b.features |= FEATURE_LZ4;
            let mut w = StreamWriter::begin(Vec::new(), &b).unwrap();
            if length >= SPA_MINBLOCKSIZE && length.is_multiple_of(SPA_MINBLOCKSIZE) {
                w.object(1, length as u32, &[1; 8]).unwrap();
            }
            let mut h = [0u8; HEADER];
            put_u32(&mut h, 0, DRR_WRITE_EMBEDDED);
            put_u64(&mut h, 8, 1);
            put_u64(&mut h, 16, offset);
            put_u64(&mut h, 24, length);
            put_u64(&mut h, 32, 77);
            h[40] = comp;
            put_u32(&mut h, 48, lsize);
            put_u32(&mut h, 52, psize);
            w.raw_record(h, &vec![0u8; (psize as usize).div_ceil(8) * 8]).unwrap();
            w.end().unwrap()
        };
        let embedded = |length, comp, lsize, psize| embedded_at(0, length, comp, lsize, psize);
        assert!(run(&embedded(512, ZIO_COMPRESS_INHERIT, 512, 8), ex(0), 256).is_err());
        assert!(run(&embedded(512, ZIO_COMPRESS_ON, 512, 8), ex(0), 256).is_err());
        assert!(run(&embedded(512, ZIO_COMPRESS_EMPTY, 512, 8), ex(0), 256).is_err());
        assert!(run(&embedded(512, ZIO_COMPRESS_OFF, 512, 13), ex(0), 256).is_err());
        assert!(run(&embedded(512, ZIO_COMPRESS_OFF, 13, 13), ex(0), 256).is_err());
        assert!(run(&embedded(13, ZIO_COMPRESS_OFF, 13, 13), ex(0), 256).is_err());
        assert!(run(&embedded(256, ZIO_COMPRESS_LZ4, 256, 13), ex(0), 256).is_err());
        assert!(run(&embedded(516, ZIO_COMPRESS_LZ4, 516, 13), ex(0), 256).is_err());
        assert!(run(&embedded(512, ZIO_COMPRESS_LZ4, 20, 13), ex(0), 256).is_err());
        run(&embedded(512, ZIO_COMPRESS_LZ4, 512, 13), ex(0), 256).unwrap();
        run(&embedded_at(1024, 512, ZIO_COMPRESS_LZ4, 512, 13), ex(0), 256).unwrap();
        assert!(run(&embedded_at(256, 512, ZIO_COMPRESS_LZ4, 512, 13), ex(0), 256).is_err());
        assert!(run(&embedded_at(512, 1024, ZIO_COMPRESS_LZ4, 1024, 13), ex(0), 256).is_err());
    }

    #[test]
    fn rejects_compound_and_refused_features() {
        for feat in [FEATURE_DEDUP, FEATURE_REDACTED, FEATURE_HOLDS, 1 << 40] {
            let mut b = Begin::new(77, 0, "p/f@s");
            b.features |= feat;
            let s = StreamWriter::begin(Vec::new(), &b).unwrap().end().unwrap();
            assert!(run(&s, ex(0), 64).is_err(), "feature {feat:#x}");
        }
        let mut b = Begin::new(77, 0, "p/f@s");
        b.hdrtype = 2;
        let s = StreamWriter::begin(Vec::new(), &b).unwrap().end().unwrap();
        assert!(run(&s, ex(0), 64).is_err());

        let mut reserved = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "p/f@s")).unwrap().end().unwrap();
        let vi = u64_at(&reserved, 16) | (1u64 << 58);
        put_u64(&mut reserved, 16, vi);
        assert!(
            matches!(run(&reserved, ex(0), 64), Err(StreamError::Invalid(m)) if m.contains("reserved versioninfo"))
        );
    }

    #[test]
    fn raw_object_geometry_and_capacity_checks() {
        let make_nb = |blksz: u32, nlevels: u8, indblkshift: u8, nblkptr: u8, maxblkid: u64| {
            let (bonustype, bonuslen) = match nblkptr {
                1 => (DMU_OT_SA, 0u32),
                2 => (DMU_OT_ZNODE, 128),
                _ => (DMU_OT_NONE, 0),
            };
            let mut w = StreamWriter::begin(Vec::new(), &raw_begin(true)).unwrap();
            write_object_range(&mut w, 0);
            let mut o = [0u8; HEADER];
            put_u32(&mut o, 0, DRR_OBJECT);
            put_u64(&mut o, 8, 1);
            put_u32(&mut o, 16, DMU_OT_PLAIN_FILE_CONTENTS);
            put_u32(&mut o, 20, bonustype);
            put_u32(&mut o, 24, blksz);
            put_u32(&mut o, 28, bonuslen);
            o[34] = 1;
            put_u32(&mut o, 36, bonuslen);
            put_u64(&mut o, 40, 77);
            o[48] = indblkshift;
            o[49] = nlevels;
            o[50] = nblkptr;
            put_u64(&mut o, 56, maxblkid);
            w.raw_record(o, &vec![0u8; bonuslen as usize]).unwrap();
            w.end().unwrap()
        };
        let make =
            |blksz, nlevels, indblkshift, maxblkid| make_nb(blksz, nlevels, indblkshift, DN_MAX_NBLKPTR, maxblkid);
        let allow =
            Expect { fromguid: 0, toguid: None, allow_raw: true, require_raw: false, expected_objset_type: None };

        // Level-1 capacity equals nblkptr (3 -> maxblkid in 0..=2); level-2 with shift 12 -> 3 * 32 = 96.
        run(&make(4096, 1, 0, 2), allow.clone(), 128).unwrap();
        assert!(run(&make(4096, 1, 0, 3), allow.clone(), 128).is_err());
        run(&make(4096, 2, 12, 95), allow.clone(), 128).unwrap();
        assert!(run(&make(4096, 2, 12, 96), allow.clone(), 128).is_err());

        // Non-power-of-two blksz is valid for single-block objects (maxblkid == 0), including nlevels > 1.
        run(&make(1536, 1, 0, 0), allow.clone(), 128).unwrap();
        run(&make(1536, 2, 17, 0), allow.clone(), 128).unwrap();
        assert!(run(&make(1536, 1, 0, 1), allow.clone(), 128).is_err());
        assert!(run(&make(1536, 2, 17, 1), allow.clone(), 128).is_err());

        // Valid deep trees pass while (maxblkid + 1) * blksz overflow is rejected.
        run(&make(16384, 7, 17, 1 << 40), allow.clone(), 128).unwrap();
        run(&make(16384, 7, 17, (u64::MAX / 16384) - 1), allow.clone(), 128).unwrap();
        run(&make(16384, 12, 12, 1 << 40), allow.clone(), 128).unwrap();
        run(&make_nb(16384, 8, 16, 1, 1 << 40), allow.clone(), 128).unwrap();
        assert!(run(&make(16384, 7, 17, u64::MAX / 16384), allow.clone(), 128).is_err());

        // Geometries overflowing ((nlevels - 1) * epbs) + highbit64(nblkptr) <= 64 are rejected.
        for (nlevels, indblkshift, nblkptr) in [(8, 17, 1), (8, 17, 2), (8, 17, 3), (8, 16, 2), (8, 16, 3)] {
            let s = make_nb(16384, nlevels, indblkshift, nblkptr, 0);
            assert!(
                matches!(run(&s, allow.clone(), 128), Err(StreamError::Invalid(m)) if m.contains("overflows 64-bit")),
                "nlevels={nlevels} indblkshift={indblkshift} nblkptr={nblkptr}"
            );
        }
        assert!(run(&make(16384, 8, 17, u64::MAX), allow, 128).is_err());
    }

    #[test]
    fn crypt_keydata_mdn_geometry_checks() {
        let with_mdn = |patch: &dyn Fn(&mut NvList)| {
            let mut k = crypt_keydata();
            patch(&mut k);
            let mut nv = NvList::default();
            nv.push("crypt_keydata", Value::List(k));
            let mut b = raw_begin(true);
            b.payload = Some(nv);
            StreamWriter::begin(Vec::new(), &b).unwrap().end().unwrap()
        };
        fn set_u64(k: &mut NvList, name: &str, val: u64) {
            let entry = k.0.iter_mut().find(|(n, _)| n == name).unwrap();
            entry.1 = Value::U64(val);
        }
        let allow =
            Expect { fromguid: 0, toguid: None, allow_raw: true, require_raw: false, expected_objset_type: None };

        // Valid baseline, deep trees (7/17 and 12/12), exact capacity boundary, and legacy algorithms pass.
        run(&with_mdn(&|_| {}), allow.clone(), 128).unwrap();
        run(
            &with_mdn(&|k| {
                set_u64(k, "mdn_nlevels", 7);
                set_u64(k, "mdn_maxblkid", 1 << 40);
            }),
            allow.clone(),
            128,
        )
        .unwrap();
        run(
            &with_mdn(&|k| {
                set_u64(k, "mdn_nlevels", 12);
                set_u64(k, "mdn_indblkshift", 12);
                set_u64(k, "mdn_maxblkid", 1 << 40);
            }),
            allow.clone(),
            128,
        )
        .unwrap();
        run(
            &with_mdn(&|k| {
                set_u64(k, "mdn_nlevels", 1);
                set_u64(k, "mdn_maxblkid", 2);
                set_u64(k, "mdn_checksum", 8);
                set_u64(k, "mdn_compress", 14);
            }),
            allow.clone(),
            128,
        )
        .unwrap();

        // Overflowing tree geometries are rejected on mdn_* as well.
        for (label, nlevels, indblkshift) in [("l8_s17", 8u64, 17u64), ("l8_s16", 8, 16)] {
            let s = with_mdn(&|k| {
                set_u64(k, "mdn_nlevels", nlevels);
                set_u64(k, "mdn_indblkshift", indblkshift);
                set_u64(k, "mdn_maxblkid", 1 << 40);
            });
            assert!(
                matches!(run(&s, allow.clone(), 128), Err(StreamError::Invalid(m)) if m.contains("overflows 64-bit")),
                "{label}"
            );
        }

        // Invalid mdn_* values (non-16K mdn_blksz, embedded/non-legacy algorithms, geometry) are rejected.
        type Patch = fn(&mut NvList);
        let bad_cases: [(&str, Patch); 20] = [
            ("mdn_nlevels=0", |k| set_u64(k, "mdn_nlevels", 0)),
            ("mdn_nlevels>max", |k| set_u64(k, "mdn_nlevels", u64::from(DN_MAX_LEVELS) + 1)),
            ("l1_cap_exceeded", |k| {
                set_u64(k, "mdn_nlevels", 1);
                set_u64(k, "mdn_maxblkid", 3);
            }),
            ("l2_cap_exceeded", |k| {
                set_u64(k, "mdn_nlevels", 2);
                set_u64(k, "mdn_indblkshift", 12);
                set_u64(k, "mdn_maxblkid", 96);
            }),
            ("l8_s16_nb2", |k| {
                set_u64(k, "mdn_nlevels", 8);
                set_u64(k, "mdn_indblkshift", 16);
                set_u64(k, "mdn_nblkptr", 2);
            }),
            ("mdn_blksz_512", |k| set_u64(k, "mdn_blksz", 512)),
            ("mdn_blksz_4096", |k| set_u64(k, "mdn_blksz", 4096)),
            ("mdn_blksz_32768", |k| set_u64(k, "mdn_blksz", 32768)),
            ("mdn_blksz_non_pow2", |k| set_u64(k, "mdn_blksz", 1536)),
            ("mdn_indblkshift_0", |k| set_u64(k, "mdn_indblkshift", 0)),
            ("mdn_nblkptr_2", |k| set_u64(k, "mdn_nblkptr", 2)),
            ("mdn_checksum_label", |k| set_u64(k, "mdn_checksum", u64::from(ZIO_CHECKSUM_LABEL))),
            ("mdn_checksum_gang", |k| set_u64(k, "mdn_checksum", u64::from(ZIO_CHECKSUM_GANG_HEADER))),
            ("mdn_checksum_zilog", |k| set_u64(k, "mdn_checksum", u64::from(ZIO_CHECKSUM_ZILOG))),
            ("mdn_checksum_zilog2", |k| set_u64(k, "mdn_checksum", u64::from(ZIO_CHECKSUM_ZILOG2))),
            ("mdn_checksum_blake3", |k| set_u64(k, "mdn_checksum", 14)),
            ("mdn_compress_empty", |k| set_u64(k, "mdn_compress", u64::from(ZIO_COMPRESS_EMPTY))),
            ("mdn_compress_lz4", |k| set_u64(k, "mdn_compress", u64::from(ZIO_COMPRESS_LZ4))),
            ("mdn_compress_zstd", |k| set_u64(k, "mdn_compress", u64::from(ZIO_COMPRESS_ZSTD))),
            ("mdn_missing", |k| k.0.retain(|(n, _)| n != "mdn_maxblkid")),
        ];
        for (label, patch) in bad_cases {
            assert!(run(&with_mdn(&patch), allow.clone(), 128).is_err(), "{label}");
        }
    }

    #[test]
    fn dnode_algorithm_and_object_ordering_checks() {
        let make_obj_alg = |cksum: u8, comp: u8| {
            let mut w = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "p/f@s")).unwrap();
            let mut o = [0u8; HEADER];
            put_u32(&mut o, 0, DRR_OBJECT);
            put_u64(&mut o, 8, 1);
            put_u32(&mut o, 16, DMU_OT_PLAIN_FILE_CONTENTS);
            put_u32(&mut o, 20, DMU_OT_NONE);
            put_u32(&mut o, 24, 4096);
            o[32] = cksum;
            o[33] = comp;
            o[34] = 1;
            put_u64(&mut o, 40, 77);
            w.raw_record(o, &[]).unwrap();
            w.end().unwrap()
        };
        for c in [0, 1, 2, 6, 7, 8] {
            run(&make_obj_alg(c, 0), ex(0), 128).unwrap();
        }
        for c in [ZIO_CHECKSUM_LABEL, ZIO_CHECKSUM_GANG_HEADER, ZIO_CHECKSUM_ZILOG, ZIO_CHECKSUM_ZILOG2, 10, 11, 14] {
            assert!(run(&make_obj_alg(c, 0), ex(0), 128).is_err(), "obj checksum {c}");
        }
        for c in [0, 1, 2, 3, 14] {
            run(&make_obj_alg(0, c), ex(0), 128).unwrap();
        }
        for c in [ZIO_COMPRESS_EMPTY, ZIO_COMPRESS_LZ4, ZIO_COMPRESS_ZSTD] {
            assert!(run(&make_obj_alg(0, c), ex(0), 128).is_err(), "obj compress {c}");
        }

        // DRR_WRITE still accepts non-legacy dataset checksums (e.g. BLAKE3=14) while rejecting embedded ones.
        let make_write_cksum = |cksum: u8| {
            let mut w = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "p/f@s")).unwrap();
            w.object(1, 4096, &[]).unwrap();
            let mut h = [0u8; HEADER];
            put_u32(&mut h, 0, DRR_WRITE);
            put_u64(&mut h, 8, 1);
            put_u32(&mut h, 16, DMU_OT_PLAIN_FILE_CONTENTS);
            put_u64(&mut h, 32, 4096);
            put_u64(&mut h, 40, 77);
            h[48] = cksum;
            w.raw_record(h, &[0u8; 4096]).unwrap();
            w.end().unwrap()
        };
        run(&make_write_cksum(14), ex(0), 256).unwrap();
        for c in [ZIO_CHECKSUM_LABEL, ZIO_CHECKSUM_GANG_HEADER, ZIO_CHECKSUM_ZILOG, ZIO_CHECKSUM_ZILOG2] {
            assert!(run(&make_write_cksum(c), ex(0), 256).is_err(), "write checksum {c}");
        }

        // Monotonic non-overlapping DRR_OBJECT ordering (including multi-slot spans).
        let make_objs = |pairs: &[(u64, u8)]| {
            let mut b = Begin::new(77, 0, "p/f@s");
            b.features |= FEATURE_LARGE_DNODE;
            let mut w = StreamWriter::begin(Vec::new(), &b).unwrap();
            for &(obj, slots) in pairs {
                let mut o = [0u8; HEADER];
                put_u32(&mut o, 0, DRR_OBJECT);
                put_u64(&mut o, 8, obj);
                put_u32(&mut o, 16, DMU_OT_PLAIN_FILE_CONTENTS);
                put_u32(&mut o, 20, DMU_OT_NONE);
                put_u32(&mut o, 24, 4096);
                o[34] = slots;
                put_u64(&mut o, 40, 77);
                w.raw_record(o, &[]).unwrap();
            }
            w.end().unwrap()
        };
        run(&make_objs(&[(4, 3), (7, 1)]), ex(0), 128).unwrap();
        assert!(run(&make_objs(&[(5, 1), (5, 1)]), ex(0), 128).is_err());
        assert!(run(&make_objs(&[(5, 1), (4, 1)]), ex(0), 128).is_err());
        assert!(run(&make_objs(&[(4, 3), (6, 1)]), ex(0), 128).is_err());

        // Monotonic non-duplicate DRR_OBJECT_RANGE ordering.
        let allow =
            Expect { fromguid: 0, toguid: None, allow_raw: true, require_raw: false, expected_objset_type: None };
        for ranges in [(&[0u64, 32][..], true), (&[0, 0][..], false), (&[32, 0][..], false)] {
            let mut w = StreamWriter::begin(Vec::new(), &raw_begin(true)).unwrap();
            for &first in ranges.0 {
                write_object_range(&mut w, first);
            }
            assert_eq!(run(&w.end().unwrap(), allow.clone(), 128).is_ok(), ranges.1, "ranges={:?}", ranges.0);
        }
    }

    #[test]
    fn spill_raw_write_and_embedded_object_binding() {
        let allow =
            Expect { fromguid: 0, toguid: None, allow_raw: true, require_raw: false, expected_objset_type: None };

        // Valid resumed raw stream with DRR_OBJECT re-emitted before piggybacked unmodified DRR_SPILL and DRR_WRITEs.
        {
            let mut b = raw_begin(true);
            b.features |= FEATURE_RESUMING;
            b.payload.as_mut().unwrap().push("resume_object", Value::U64(40)).push("resume_offset", Value::U64(4096));
            let mut w = StreamWriter::begin(Vec::new(), &b).unwrap();
            write_object_range(&mut w, 32);
            write_raw_object(&mut w, 40, DMU_OT_SA, 8, 4096, 1, DRR_OBJECT_SPILL, 1, 2);
            let mut sp = [0u8; HEADER];
            put_u32(&mut sp, 0, DRR_SPILL);
            put_u64(&mut sp, 8, 40);
            put_u64(&mut sp, 16, 512);
            put_u64(&mut sp, 24, 77);
            sp[32] = DRR_SPILL_UNMODIFIED;
            sp[33] = ZIO_COMPRESS_OFF;
            put_u64(&mut sp, 40, 512);
            w.raw_record(sp, &[0u8; 512]).unwrap();
            for off in [4096u64, 8192] {
                let mut wh = [0u8; HEADER];
                put_u32(&mut wh, 0, DRR_WRITE);
                put_u64(&mut wh, 8, 40);
                put_u32(&mut wh, 16, DMU_OT_PLAIN_FILE_CONTENTS);
                put_u64(&mut wh, 24, off);
                put_u64(&mut wh, 32, 4096);
                put_u64(&mut wh, 40, 77);
                wh[50] = ZIO_COMPRESS_OFF;
                put_u64(&mut wh, 96, 4096);
                w.raw_record(wh, &[0u8; 4096]).unwrap();
            }
            let (_, sum) = run(&w.end().unwrap(), allow.clone(), 256).unwrap();
            assert_eq!(sum.resume, Some((40, 4096)));
        }

        // DRR_SPILL without preceding DRR_OBJECT, after FREEOBJECTS, missing DRR_OBJECT_SPILL, or lacking capacity.
        let spill_hdr = |obj: u64, raw_mode: bool| {
            let mut h = [0u8; HEADER];
            put_u32(&mut h, 0, DRR_SPILL);
            put_u64(&mut h, 8, obj);
            put_u64(&mut h, 16, 512);
            put_u64(&mut h, 24, 77);
            if raw_mode {
                h[33] = ZIO_COMPRESS_OFF;
                put_u64(&mut h, 40, 512);
            }
            h
        };
        let mut w = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "p/f@s")).unwrap();
        w.raw_record(spill_hdr(1, false), &[0u8; 512]).unwrap();
        assert!(run(&w.end().unwrap(), ex(0), 256).is_err());

        let mut w = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "p/f@s")).unwrap();
        w.object(1, 4096, &[1; 8]).unwrap();
        w.freeobjects(1, 1).unwrap();
        w.raw_record(spill_hdr(1, false), &[0u8; 512]).unwrap();
        assert!(run(&w.end().unwrap(), ex(0), 256).is_err());

        // BEGIN has DRR_FLAG_SPILL_BLOCK, but DRR_OBJECT omits DRR_OBJECT_SPILL.
        let mut w = StreamWriter::begin(Vec::new(), &raw_begin(true)).unwrap();
        write_object_range(&mut w, 0);
        write_raw_object(&mut w, 1, DMU_OT_SA, 8, 4096, 1, 0, 1, 0);
        w.raw_record(spill_hdr(1, true), &[0u8; 512]).unwrap();
        assert!(run(&w.end().unwrap(), allow.clone(), 256).is_err());

        // BEGIN omits DRR_FLAG_SPILL_BLOCK, but dnode cannot hold a spill (non-SA or SA/200).
        for (bonustype, bonuslen) in [(DMU_OT_NONE, 0u32), (DMU_OT_SA, 200)] {
            let mut w = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "p/f@s")).unwrap();
            let mut o = [0u8; HEADER];
            put_u32(&mut o, 0, DRR_OBJECT);
            put_u64(&mut o, 8, 1);
            put_u32(&mut o, 16, DMU_OT_PLAIN_FILE_CONTENTS);
            put_u32(&mut o, 20, bonustype);
            put_u32(&mut o, 24, 4096);
            put_u32(&mut o, 28, bonuslen);
            o[34] = 1;
            put_u64(&mut o, 40, 77);
            w.raw_record(o, &vec![0u8; (bonuslen as usize).div_ceil(8) * 8]).unwrap();
            w.raw_record(spill_hdr(1, false), &[0u8; 512]).unwrap();
            assert!(run(&w.end().unwrap(), ex(0), 256).is_err(), "bt={bonustype} bl={bonuslen}");
        }

        // Raw DRR_WRITE rejects missing DRR_OBJECT, mismatched logical_size, and blkid > maxblkid.
        let make_raw_write = |with_obj: bool, obj_blksz: u32, maxblkid: u64, off: u64, lsize: u64| {
            let mut w = StreamWriter::begin(Vec::new(), &raw_begin(true)).unwrap();
            if with_obj {
                write_object_range(&mut w, 0);
                write_raw_object(&mut w, 1, DMU_OT_NONE, 0, obj_blksz, 1, 0, 3, maxblkid);
            }
            let mut wh = [0u8; HEADER];
            put_u32(&mut wh, 0, DRR_WRITE);
            put_u64(&mut wh, 8, 1);
            put_u32(&mut wh, 16, DMU_OT_PLAIN_FILE_CONTENTS);
            put_u64(&mut wh, 24, off);
            put_u64(&mut wh, 32, lsize);
            put_u64(&mut wh, 40, 77);
            wh[50] = ZIO_COMPRESS_OFF;
            put_u64(&mut wh, 96, lsize);
            w.raw_record(wh, &vec![0u8; lsize as usize]).unwrap();
            w.end().unwrap()
        };
        assert!(run(&make_raw_write(false, 4096, 1, 0, 4096), allow.clone(), 256).is_err());
        assert!(run(&make_raw_write(true, 16384, 1, 0, 4096), allow.clone(), 256).is_err());
        assert!(run(&make_raw_write(true, 4096, 1, 8192, 4096), allow.clone(), 256).is_err());
        run(&make_raw_write(true, 4096, 1, 4096, 4096), allow, 256).unwrap();

        // DRR_WRITE_EMBEDDED rejects missing DRR_OBJECT and length != active.blksz.
        for (with_obj, obj_blksz, ok) in [(false, 512, false), (true, 4096, false), (true, 512, true)] {
            let mut b = Begin::new(77, 0, "p/f@s");
            b.features |= FEATURE_LZ4;
            let mut w = StreamWriter::begin(Vec::new(), &b).unwrap();
            if with_obj {
                w.object(1, obj_blksz, &[1; 8]).unwrap();
            }
            let mut h = [0u8; HEADER];
            put_u32(&mut h, 0, DRR_WRITE_EMBEDDED);
            put_u64(&mut h, 8, 1);
            put_u64(&mut h, 24, 512);
            put_u64(&mut h, 32, 77);
            h[40] = ZIO_COMPRESS_LZ4;
            put_u32(&mut h, 48, 512);
            put_u32(&mut h, 52, 13);
            w.raw_record(h, &[0u8; 16]).unwrap();
            assert_eq!(run(&w.end().unwrap(), ex(0), 256).is_ok(), ok, "with_obj={with_obj} blksz={obj_blksz}");
        }
    }

    #[test]
    fn rejects_internal_and_none_object_types() {
        let internal_ots = [
            DMU_OT_INTENT_LOG,
            DMU_OT_DNODE,
            DMU_OT_OBJSET,
            DMU_OT_DEDUP,
            0x80 | DMU_BSWAP_DNODE,
            0x80 | DMU_BSWAP_OBJSET,
            0xe0 | DMU_BSWAP_DNODE,
            0xe0 | DMU_BSWAP_OBJSET,
        ];

        let make_obj = |drr_type: u32, bonustype: u32, bonuslen: u32| {
            let mut w = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "p/f@s")).unwrap();
            let mut o = [0u8; HEADER];
            put_u32(&mut o, 0, DRR_OBJECT);
            put_u64(&mut o, 8, 1);
            put_u32(&mut o, 16, drr_type);
            put_u32(&mut o, 20, bonustype);
            put_u32(&mut o, 24, 4096);
            put_u32(&mut o, 28, bonuslen);
            o[34] = 1;
            put_u64(&mut o, 40, 77);
            w.raw_record(o, &vec![0u8; (bonuslen as usize).div_ceil(8) * 8]).unwrap();
            w.end().unwrap()
        };

        let make_write = |drr_type: u32| {
            let mut w = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "p/f@s")).unwrap();
            w.object(1, 4096, &[]).unwrap();
            let mut h = [0u8; HEADER];
            put_u32(&mut h, 0, DRR_WRITE);
            put_u64(&mut h, 8, 1);
            put_u32(&mut h, 16, drr_type);
            put_u64(&mut h, 32, 4096);
            put_u64(&mut h, 40, 77);
            w.raw_record(h, &[0u8; 4096]).unwrap();
            w.end().unwrap()
        };

        let make_spill = |raw_mode: bool, drr_type: u32| {
            let mut w = if raw_mode {
                let mut w = StreamWriter::begin(Vec::new(), &raw_begin(true)).unwrap();
                write_object_range(&mut w, 0);
                write_raw_object(&mut w, 1, DMU_OT_SA, 8, 4096, 1, DRR_OBJECT_SPILL, 1, 0);
                w
            } else {
                let mut w = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "p/f@s")).unwrap();
                w.object(1, 4096, &[1; 8]).unwrap();
                w
            };
            let mut h = [0u8; HEADER];
            put_u32(&mut h, 0, DRR_SPILL);
            put_u64(&mut h, 8, 1);
            put_u64(&mut h, 16, 512);
            put_u64(&mut h, 24, 77);
            if raw_mode {
                h[33] = ZIO_COMPRESS_OFF;
                put_u64(&mut h, 40, 512);
            }
            put_u32(&mut h, 84, drr_type);
            w.raw_record(h, &[0u8; 512]).unwrap();
            w.end().unwrap()
        };

        let allow =
            Expect { fromguid: 0, toguid: None, allow_raw: true, require_raw: false, expected_objset_type: None };
        for ot in internal_ots {
            assert!(run(&make_obj(ot, DMU_OT_NONE, 0), ex(0), 256).is_err(), "obj type {ot:#x}");
            assert!(run(&make_obj(DMU_OT_PLAIN_FILE_CONTENTS, ot, 8), ex(0), 256).is_err(), "obj bonustype {ot:#x}");
            assert!(run(&make_write(ot), ex(0), 256).is_err(), "write type {ot:#x}");
            assert!(run(&make_spill(false, ot), ex(0), 256).is_err(), "spill type {ot:#x}");
            assert!(run(&make_spill(true, ot), allow.clone(), 256).is_err(), "raw spill type {ot:#x}");
        }

        // DMU_OT_NONE is refused on DRR_OBJECT.drr_type and DRR_WRITE.drr_type, but allowed on
        // DRR_OBJECT.bonustype (with bonuslen == 0) and DRR_SPILL.drr_type (dump_spill leaves it 0).
        // DRR_SPILL accepts only DMU_OT_NONE or DMU_OT_SA; non-metadata types trip dbuf_assign_arcbuf().
        assert!(run(&make_obj(DMU_OT_NONE, DMU_OT_NONE, 0), ex(0), 256).is_err());
        assert!(run(&make_write(DMU_OT_NONE), ex(0), 256).is_err());
        run(&make_obj(DMU_OT_PLAIN_FILE_CONTENTS, DMU_OT_NONE, 0), ex(0), 256).unwrap();
        for ot in [DMU_OT_NONE, DMU_OT_SA] {
            run(&make_spill(false, ot), ex(0), 256).unwrap();
            run(&make_spill(true, ot), allow.clone(), 256).unwrap();
        }
        for ot in [DMU_OT_PLAIN_FILE_CONTENTS, 0x80] {
            assert!(run(&make_spill(false, ot), ex(0), 256).is_err(), "spill type {ot:#x}");
            assert!(run(&make_spill(true, ot), allow.clone(), 256).is_err(), "raw spill type {ot:#x}");
        }
    }

    #[test]
    fn non_raw_write_and_embedded_object_alignment_and_monotonicity() {
        let embed_hdr = |obj: u64, off: u64, len: u64| {
            let mut h = [0u8; HEADER];
            put_u32(&mut h, 0, DRR_WRITE_EMBEDDED);
            put_u64(&mut h, 8, obj);
            put_u64(&mut h, 16, off);
            put_u64(&mut h, 24, len);
            put_u64(&mut h, 32, 77);
            h[40] = ZIO_COMPRESS_LZ4;
            put_u32(&mut h, 48, len as u32);
            put_u32(&mut h, 52, 13);
            h
        };
        let mut base = Begin::new(77, 0, "p/f@s");
        base.features |= FEATURE_LZ4;

        // Non-raw DRR_WRITE without preceding DRR_OBJECT (or after DRR_FREEOBJECTS) is rejected.
        let mut w = StreamWriter::begin(Vec::new(), &base).unwrap();
        w.write(1, 0, &[0u8; 4096]).unwrap();
        assert!(run(&w.end().unwrap(), ex(0), 256).is_err());

        let mut w = StreamWriter::begin(Vec::new(), &base).unwrap();
        w.object(1, 4096, &[]).unwrap();
        w.freeobjects(1, 1).unwrap();
        w.write(1, 0, &[0u8; 4096]).unwrap();
        assert!(run(&w.end().unwrap(), ex(0), 256).is_err());

        // Non-power-of-two blksz: only offset == 0 with exact blksz is valid, once.
        for (off, lsize, ok) in [(0, 1536, true), (1536, 1536, false), (0, 512, false), (0, 4096, false)] {
            let mut w = StreamWriter::begin(Vec::new(), &base).unwrap();
            w.object(1, 1536, &[]).unwrap();
            w.write(1, off, &vec![0u8; lsize]).unwrap();
            assert_eq!(run(&w.end().unwrap(), ex(0), 256).is_ok(), ok, "non-pow2 write off={off} lsize={lsize}");
        }
        let mut w = StreamWriter::begin(Vec::new(), &base).unwrap();
        w.object(1, 1536, &[]).unwrap();
        w.write(1, 0, &[0u8; 1536]).unwrap();
        w.write(1, 0, &[0u8; 1536]).unwrap();
        assert!(run(&w.end().unwrap(), ex(0), 256).is_err());

        for (off, ok) in [(0, true), (1536, false)] {
            let mut w = StreamWriter::begin(Vec::new(), &base).unwrap();
            w.object(1, 1536, &[]).unwrap();
            w.raw_record(embed_hdr(1, off, 1536), &[0u8; 16]).unwrap();
            assert_eq!(run(&w.end().unwrap(), ex(0), 256).is_ok(), ok, "non-pow2 embed off={off}");
        }

        // Power-of-two blksz: valid split-tail uncompressed write (including lsize not dividing offset),
        // while unaligned offset, lsize > blksz, and compressed lsize != blksz are rejected.
        for tail in [512usize, 1536] {
            let mut w = StreamWriter::begin(Vec::new(), &base).unwrap();
            w.object(1, 131072, &[]).unwrap();
            w.write(1, 0, &vec![0u8; 131072]).unwrap();
            w.write(1, 131072, &vec![0u8; tail]).unwrap();
            run(&w.end().unwrap(), ex(0), 256).unwrap();
        }
        let mut w = StreamWriter::begin(Vec::new(), &base).unwrap();
        w.object(1, 131072, &[]).unwrap();
        w.write(1, 512, &[0u8; 512]).unwrap();
        assert!(run(&w.end().unwrap(), ex(0), 256).is_err());

        let mut w = StreamWriter::begin(Vec::new(), &base).unwrap();
        w.object(1, 4096, &[]).unwrap();
        w.write(1, 0, &[0u8; 8192]).unwrap();
        assert!(run(&w.end().unwrap(), ex(0), 256).is_err());

        let mut w = StreamWriter::begin(Vec::new(), &base).unwrap();
        w.object(1, 131072, &[]).unwrap();
        let mut ch = [0u8; HEADER];
        put_u32(&mut ch, 0, DRR_WRITE);
        put_u64(&mut ch, 8, 1);
        put_u32(&mut ch, 16, DMU_OT_PLAIN_FILE_CONTENTS);
        put_u64(&mut ch, 32, 4096);
        put_u64(&mut ch, 40, 77);
        ch[50] = ZIO_COMPRESS_LZ4;
        put_u64(&mut ch, 96, 512);
        w.raw_record(ch, &[0u8; 512]).unwrap();
        assert!(run(&w.end().unwrap(), ex(0), 256).is_err());

        // Overlapping / out-of-order writes rejected across DRR_WRITE and DRR_WRITE_EMBEDDED;
        // strictly increasing interleaved DRR_WRITE_EMBEDDED / DRR_FREE / DRR_WRITE passes.
        for (offs, ok) in
            [(&[0u64, 4096][..], true), (&[0, 0][..], false), (&[4096, 0][..], false), (&[4096, 4096][..], false)]
        {
            let mut w = StreamWriter::begin(Vec::new(), &base).unwrap();
            w.object(1, 4096, &[]).unwrap();
            for &off in offs {
                w.write(1, off, &[0u8; 4096]).unwrap();
            }
            assert_eq!(run(&w.end().unwrap(), ex(0), 256).is_ok(), ok, "write offs={offs:?}");

            let mut w = StreamWriter::begin(Vec::new(), &base).unwrap();
            w.object(1, 4096, &[]).unwrap();
            for &off in offs {
                w.raw_record(embed_hdr(1, off, 4096), &[0u8; 16]).unwrap();
            }
            assert_eq!(run(&w.end().unwrap(), ex(0), 256).is_ok(), ok, "embed offs={offs:?}");
        }

        // Mixed DRR_WRITE_EMBEDDED + DRR_WRITE overlap rejected; strictly increasing with DRR_FREE passes.
        let mut w = StreamWriter::begin(Vec::new(), &base).unwrap();
        w.object(1, 4096, &[]).unwrap();
        w.raw_record(embed_hdr(1, 0, 4096), &[0u8; 16]).unwrap();
        w.write(1, 0, &[0u8; 4096]).unwrap();
        assert!(run(&w.end().unwrap(), ex(0), 256).is_err());

        let mut w = StreamWriter::begin(Vec::new(), &base).unwrap();
        w.object(1, 4096, &[]).unwrap();
        w.write(1, 0, &[0u8; 4096]).unwrap();
        w.raw_record(embed_hdr(1, 0, 4096), &[0u8; 16]).unwrap();
        assert!(run(&w.end().unwrap(), ex(0), 256).is_err());

        let mut w = StreamWriter::begin(Vec::new(), &base).unwrap();
        w.object(1, 4096, &[]).unwrap();
        w.free(1, 16384, u64::MAX).unwrap();
        w.raw_record(embed_hdr(1, 0, 4096), &[0u8; 16]).unwrap();
        w.free(1, 4096, 4096).unwrap();
        w.write(1, 8192, &[0u8; 4096]).unwrap();
        w.raw_record(embed_hdr(1, 12288, 4096), &[0u8; 16]).unwrap();
        run(&w.end().unwrap(), ex(0), 256).unwrap();

        // Raw DRR_WRITE monotonicity / non-overlap.
        let allow =
            Expect { fromguid: 0, toguid: None, allow_raw: true, require_raw: false, expected_objset_type: None };
        for (offs, ok) in [(&[0u64, 4096][..], true), (&[0, 0][..], false), (&[4096, 0][..], false)] {
            let mut w = StreamWriter::begin(Vec::new(), &raw_begin(true)).unwrap();
            write_object_range(&mut w, 0);
            write_raw_object(&mut w, 1, DMU_OT_NONE, 0, 4096, 1, 0, 3, 2);
            for &off in offs {
                let mut wh = [0u8; HEADER];
                put_u32(&mut wh, 0, DRR_WRITE);
                put_u64(&mut wh, 8, 1);
                put_u32(&mut wh, 16, DMU_OT_PLAIN_FILE_CONTENTS);
                put_u64(&mut wh, 24, off);
                put_u64(&mut wh, 32, 4096);
                put_u64(&mut wh, 40, 77);
                wh[50] = ZIO_COMPRESS_OFF;
                put_u64(&mut wh, 96, 4096);
                w.raw_record(wh, &[0u8; 4096]).unwrap();
            }
            assert_eq!(run(&w.end().unwrap(), allow.clone(), 256).is_ok(), ok, "raw offs={offs:?}");
        }
    }

    #[test]
    fn free_binding_alignment_and_ordering() {
        let allow =
            Expect { fromguid: 0, toguid: None, allow_raw: true, require_raw: false, expected_objset_type: None };

        // Unbound DRR_FREE (no preceding DRR_OBJECT, wrong object, or after DRR_FREEOBJECTS) rejected.
        let mut w = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "p/f@s")).unwrap();
        w.free(1, 0, u64::MAX).unwrap();
        assert!(run(&w.end().unwrap(), ex(0), 256).is_err());

        let mut w = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "p/f@s")).unwrap();
        w.object(1, 4096, &[]).unwrap();
        w.free(2, 0, u64::MAX).unwrap();
        assert!(run(&w.end().unwrap(), ex(0), 256).is_err());

        let mut w = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "p/f@s")).unwrap();
        w.object(1, 4096, &[]).unwrap();
        w.freeobjects(1, 1).unwrap();
        w.free(1, 0, u64::MAX).unwrap();
        assert!(run(&w.end().unwrap(), ex(0), 256).is_err());

        // Zero-length and unaligned DRR_FREE rejected on both non-raw and raw streams.
        let make_free = |raw_mode: bool, large: bool, blksz: u32, off: u64, len: u64| {
            let mut b = if raw_mode { raw_begin(true) } else { Begin::new(77, 0, "p/f@s") };
            if !large {
                b.features &= !FEATURE_LARGE_BLOCKS;
            }
            let mut w = StreamWriter::begin(Vec::new(), &b).unwrap();
            if raw_mode {
                write_object_range(&mut w, 0);
                write_raw_object(&mut w, 1, DMU_OT_NONE, 0, blksz, 1, 0, 3, 0);
            } else {
                w.object(1, blksz, &[]).unwrap();
            }
            w.free(1, off, len).unwrap();
            w.end().unwrap()
        };
        for (off, len, ok) in [
            (0, 0, false),
            (512, 4096, false),
            (0, 512, false),
            (4096, 512, false),
            (4096, u64::MAX, true),
            (0, 4096, true),
            (4096, 8192, true),
        ] {
            assert_eq!(run(&make_free(false, true, 4096, off, len), ex(0), 256).is_ok(), ok, "non-raw {off}/{len}");
            assert_eq!(run(&make_free(true, true, 4096, off, len), allow.clone(), 256).is_ok(), ok, "raw {off}/{len}");
        }

        // Non-pow2 single-block object: partial frees rejected; whole-object and 512-aligned past-EOF accepted.
        for (off, len, ok) in [
            (0, 512, false),
            (512, 1024, false),
            (512, u64::MAX, false),
            (1536, 513, false),
            (2000, u64::MAX, false),
            (0, 1536, true),
            (0, u64::MAX, true),
            (1536, u64::MAX, true),
            (2048, 512, true),
        ] {
            assert_eq!(run(&make_free(false, true, 1536, off, len), ex(0), 256).is_ok(), ok, "np2 non-raw {off}/{len}");
            assert_eq!(
                run(&make_free(true, true, 1536, off, len), allow.clone(), 256).is_ok(),
                ok,
                "np2 raw {off}/{len}"
            );
        }

        // Non-(-L) split-single-block exception (blksz == 128 KiB, !raw, !FEATURE_LARGE_BLOCKS).
        for (off, len, ok) in
            [(196_608, u64::MAX, true), (0, 196_608, true), (512, 512, false), (0, 512, false), (131_072, 512, false)]
        {
            assert_eq!(
                run(&make_free(false, false, SPA_OLD_MAXBLOCKSIZE as u32, off, len), ex(0), 256).is_ok(),
                ok,
                "split non-L {off}/{len}"
            );
        }
        assert!(run(&make_free(false, true, SPA_OLD_MAXBLOCKSIZE as u32, 196_608, u64::MAX), ex(0), 256).is_err());
        assert!(
            run(&make_free(true, false, SPA_OLD_MAXBLOCKSIZE as u32, 196_608, u64::MAX), allow.clone(), 256).is_err()
        );
        assert!(run(&make_free(true, false, SPA_OLD_MAXBLOCKSIZE as u32, 0, 196_608), allow, 256).is_err());

        // dump_dnode() tail truncate (u64::MAX) does not advance next_write_offset, while finite holes do.
        let mut w = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "p/f@s")).unwrap();
        w.object(1, 4096, &[]).unwrap();
        w.free(1, 8192, u64::MAX).unwrap();
        w.write(1, 0, &[0u8; 4096]).unwrap();
        w.free(1, 4096, 4096).unwrap();
        w.write(1, 8192, &[0u8; 4096]).unwrap();
        run(&w.end().unwrap(), ex(0), 256).unwrap();

        let mut w = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "p/f@s")).unwrap();
        w.object(1, 4096, &[]).unwrap();
        w.free(1, 4096, 4096).unwrap();
        w.write(1, 4096, &[0u8; 4096]).unwrap();
        assert!(run(&w.end().unwrap(), ex(0), 256).is_err());

        let mut w = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "p/f@s")).unwrap();
        w.object(1, 4096, &[]).unwrap();
        w.write(1, 0, &[0u8; 4096]).unwrap();
        w.free(1, 0, u64::MAX).unwrap();
        assert!(run(&w.end().unwrap(), ex(0), 256).is_err());
    }

    #[test]
    fn znode_and_sa_payload_bounds() {
        let allow =
            Expect { fromguid: 0, toguid: None, allow_raw: true, require_raw: false, expected_objset_type: None };

        let make_sa_buf = |len: usize, hdrsize: usize, flags: u64, swap: bool| {
            let mut buf = vec![0u8; len];
            let magic = if swap { SA_MAGIC.swap_bytes() } else { SA_MAGIC };
            put_u32(&mut buf, 0, magic);
            let mut info = ((hdrsize / 8) as u16) << 10;
            if swap {
                info = info.swap_bytes();
            }
            buf[4..6].copy_from_slice(&info.to_le_bytes());
            if hdrsize >= SA_HDR_MIN_SIZE && hdrsize + SA_FLAGS_OFFSET + 8 <= len {
                let f = if swap { flags.swap_bytes() } else { flags };
                put_u64(&mut buf, hdrsize + SA_FLAGS_OFFSET, f);
            }
            buf
        };

        let make_znode_obj = |raw_mode: bool, ost: u32, bonuslen: u32| {
            let mut b = if raw_mode { raw_begin(true) } else { Begin::new(77, 0, "p/f@s") };
            b.objset_type = ost;
            let mut w = StreamWriter::begin(Vec::new(), &b).unwrap();
            if raw_mode {
                write_object_range(&mut w, 0);
                let nb = deduce_nblkptr(DMU_OT_ZNODE, bonuslen, 1);
                write_raw_object(&mut w, 1, DMU_OT_ZNODE, bonuslen, 4096, 1, 0, nb, 0);
            } else {
                let mut o = [0u8; HEADER];
                put_u32(&mut o, 0, DRR_OBJECT);
                put_u64(&mut o, 8, 1);
                put_u32(&mut o, 16, DMU_OT_PLAIN_FILE_CONTENTS);
                put_u32(&mut o, 20, DMU_OT_ZNODE);
                put_u32(&mut o, 24, 4096);
                put_u32(&mut o, 28, bonuslen);
                o[34] = 1;
                put_u64(&mut o, 40, 77);
                w.raw_record(o, &vec![0u8; (bonuslen as usize).div_ceil(8) * 8]).unwrap();
            }
            w.end().unwrap()
        };

        // DMU_OT_ZNODE requires bonuslen >= 264 on all non-raw streams (including DMU_OST_ZVOL),
        // while raw encrypted streams are unaffected.
        for ost in [DMU_OST_ZFS, DMU_OST_ZVOL] {
            assert!(run(&make_znode_obj(false, ost, 8), ex(0), 64).is_err(), "ost={ost}");
            assert!(run(&make_znode_obj(false, ost, ZFS_OLD_ZNODE_PHYS_SIZE - 8), ex(0), 64).is_err(), "ost={ost}");
            run(&make_znode_obj(false, ost, ZFS_OLD_ZNODE_PHYS_SIZE), ex(0), 64).unwrap();
        }
        run(&make_znode_obj(true, DMU_OST_ZFS, 8), allow.clone(), 64).unwrap();

        let make_sa_obj = |ost: u32, bonuslen: usize, payload: &[u8]| {
            let mut b = Begin::new(77, 0, "p/f@s");
            b.objset_type = ost;
            b.features |= FEATURE_LARGE_DNODE;
            let mut w = StreamWriter::begin(Vec::new(), &b).unwrap();
            let slots = if bonuslen <= 320 { 1 } else { 2 };
            let mut o = [0u8; HEADER];
            put_u32(&mut o, 0, DRR_OBJECT);
            put_u64(&mut o, 8, 1);
            put_u32(&mut o, 16, DMU_OT_PLAIN_FILE_CONTENTS);
            put_u32(&mut o, 20, DMU_OT_SA);
            put_u32(&mut o, 24, 4096);
            put_u32(&mut o, 28, bonuslen as u32);
            o[34] = slots;
            put_u64(&mut o, 40, 77);
            let mut wire = payload.to_vec();
            wire.resize(bonuslen.div_ceil(8) * 8, 0);
            w.raw_record(o, &wire).unwrap();
            w.end().unwrap()
        };

        let make_sa_spill = |ost: u32, payload: &[u8]| {
            let mut b = Begin::new(77, 0, "p/f@s");
            b.objset_type = ost;
            let mut w = StreamWriter::begin(Vec::new(), &b).unwrap();
            let mut o = [0u8; HEADER];
            put_u32(&mut o, 0, DRR_OBJECT);
            put_u64(&mut o, 8, 1);
            put_u32(&mut o, 16, DMU_OT_PLAIN_FILE_CONTENTS);
            put_u32(&mut o, 20, DMU_OT_SA);
            put_u32(&mut o, 24, 4096);
            o[34] = 1;
            put_u64(&mut o, 40, 77);
            w.raw_record(o, &[]).unwrap();
            let mut h = [0u8; HEADER];
            put_u32(&mut h, 0, DRR_SPILL);
            put_u64(&mut h, 8, 1);
            put_u64(&mut h, 16, payload.len() as u64);
            put_u64(&mut h, 24, 77);
            put_u32(&mut h, 84, DMU_OT_SA);
            w.raw_record(h, payload).unwrap();
            w.end().unwrap()
        };

        // DMU_OT_SA bonus payloads: native & byteswapped magic, hdrsize < 8, hdrsize + 56, and ZFS_PROJID + 136,
        // exercised 1 byte at a time so no bytes of an invalid record can leak before validation.
        for swap in [false, true] {
            for (bonuslen, hdrsize, flags, ok) in [
                (64usize, 0, 0, false),
                (60, 8, 0, false),
                (64, 16, 0, false),
                (64, 8, 0, true),
                (64, 8, ZFS_PROJID, false),
                (136, 8, ZFS_PROJID, false),
                (144, 8, ZFS_PROJID, true),
                (632, 504, ZFS_PROJID, false),
                (640, 504, ZFS_PROJID, true),
            ] {
                let buf = make_sa_buf(bonuslen.div_ceil(8) * 8, hdrsize, flags, swap);
                let s = make_sa_obj(DMU_OST_ZFS, bonuslen, &buf);
                let mut v = Validator::new(ex(0));
                let mut out = Vec::new();
                let res = s.chunks(1).try_for_each(|c| v.push(c, &mut out)).and_then(|()| v.finish());
                assert_eq!(res.is_ok(), ok, "obj swap={swap} len={bonuslen} hdr={hdrsize} flags={flags:#x}");
                if !ok {
                    // Only DRR_BEGIN (HEADER bytes) was emitted when DRR_OBJECT header passed;
                    // DRR_OBJECT itself must never reach stdout.
                    assert_eq!(out.len(), HEADER);
                }
            }

            // DMU_OT_SA spill payloads (512 B and 1024 B): truncated hdrsize + 56 and ZFS_PROJID + 136 rejected
            // 1 byte at a time before complete() releases the spill record.
            for (len, hdrsize, flags, ok) in [
                (512, 0, 0, false),
                (512, 504, 0, false),
                (512, 456, 0, true),
                (512, 456, ZFS_PROJID, false),
                (512, 376, ZFS_PROJID, true),
                (1024, 504, ZFS_PROJID, true),
            ] {
                let buf = make_sa_buf(len, hdrsize, flags, swap);
                let s = make_sa_spill(DMU_OST_ZFS, &buf);
                let mut v = Validator::new(ex(0));
                let mut out = Vec::new();
                let res = s.chunks(1).try_for_each(|c| v.push(c, &mut out)).and_then(|()| v.finish());
                assert_eq!(res.is_ok(), ok, "spill swap={swap} len={len} hdr={hdrsize} flags={flags:#x}");
                if !ok {
                    // DRR_BEGIN + DRR_OBJECT (2 * HEADER) emitted; invalid DRR_SPILL never emitted.
                    assert_eq!(out.len(), HEADER * 2);
                }
            }
        }

        // Non-empty DMU_OT_SA bonuses shorter than sa_hdr_phys_t (1..=7 B) are rejected on all
        // non-raw streams even though wire payloads pad to 8 B; bonuslen 0 and >= 8 still pass.
        run(&make_sa_obj(DMU_OST_ZFS, 0, &[]), ex(0), 64).unwrap();
        run(&make_sa_obj(DMU_OST_ZFS, 8, &[1; 8]), ex(0), 64).unwrap();
        for bonuslen in 1..SA_HDR_MIN_SIZE {
            for payload in [&[1u8; 8][..bonuslen], &SA_MAGIC.to_le_bytes()[..bonuslen.min(4)]] {
                let s = make_sa_obj(DMU_OST_ZFS, bonuslen, payload);
                let mut v = Validator::new(ex(0));
                let mut out = Vec::new();
                let err = s.chunks(1).try_for_each(|c| v.push(c, &mut out)).and_then(|()| v.finish()).unwrap_err();
                assert!(
                    matches!(err, StreamError::Invalid(ref m) if m.contains("shorter than sa_hdr_phys_t")),
                    "bonuslen={bonuslen} err={err:?}"
                );
                assert_eq!(out.len(), HEADER);
            }
        }

        // Claiming DRR_BEGIN.drr_type = DMU_OST_ZVOL must not bypass DMU_OT_SA / DRR_SPILL checks.
        let bad_sa = make_sa_buf(64, 504, ZFS_PROJID, false);
        assert!(run(&make_sa_obj(DMU_OST_ZVOL, 64, &bad_sa), ex(0), 64).is_err());
        assert!(run(&make_sa_obj(DMU_OST_ZVOL, 3, &[1, 2, 3]), ex(0), 64).is_err());
        assert!(run(&make_sa_spill(DMU_OST_ZVOL, &make_sa_buf(512, 504, 0, false)), ex(0), 64).is_err());
        assert!(run(&make_sa_spill(DMU_OST_ZVOL, &make_sa_buf(512, 456, ZFS_PROJID, false)), ex(0), 64).is_err());

        // Raw encrypted streams carry ciphertext and do not invoke zpl_get_file_info().
        let mut w = StreamWriter::begin(Vec::new(), &raw_begin(true)).unwrap();
        write_object_range(&mut w, 0);
        let mut o = [0u8; HEADER];
        put_u32(&mut o, 0, DRR_OBJECT);
        put_u64(&mut o, 8, 1);
        put_u32(&mut o, 16, DMU_OT_PLAIN_FILE_CONTENTS);
        put_u32(&mut o, 20, DMU_OT_SA);
        put_u32(&mut o, 24, 4096);
        put_u32(&mut o, 28, 64);
        o[34] = 1;
        o[35] = DRR_OBJECT_SPILL;
        put_u32(&mut o, 36, 64);
        put_u64(&mut o, 40, 77);
        o[48] = DN_MAX_INDBLKSHIFT;
        o[49] = 1;
        o[50] = 1;
        w.raw_record(o, &bad_sa).unwrap();
        let mut sp = [0u8; HEADER];
        put_u32(&mut sp, 0, DRR_SPILL);
        put_u64(&mut sp, 8, 1);
        put_u64(&mut sp, 16, 512);
        put_u64(&mut sp, 24, 77);
        sp[33] = ZIO_COMPRESS_OFF;
        put_u64(&mut sp, 40, 512);
        put_u32(&mut sp, 84, DMU_OT_SA);
        w.raw_record(sp, &make_sa_buf(512, 504, ZFS_PROJID, false)).unwrap();
        write_raw_object(&mut w, 2, DMU_OT_SA, 3, 4096, 1, 0, 1, 0);
        run(&w.end().unwrap(), allow, 64).unwrap();
    }

    #[test]
    fn expected_objset_type_pins_zfs_and_zvol_streams() {
        const DMU_OT_ZVOL: u32 = 23;
        const DMU_OT_ZVOL_PROP: u32 = 24;

        let fs_stream = stream(0, 77);
        let mut zb = Begin::new(77, 0, "pool/zv@s");
        zb.objset_type = DMU_OST_ZVOL;
        let mut w = StreamWriter::begin(Vec::new(), &zb).unwrap();
        let mut o1 = [0u8; HEADER];
        put_u32(&mut o1, 0, DRR_OBJECT);
        put_u64(&mut o1, 8, 1);
        put_u32(&mut o1, 16, DMU_OT_ZVOL);
        put_u32(&mut o1, 20, DMU_OT_NONE);
        put_u32(&mut o1, 24, 8192);
        o1[34] = 1;
        put_u64(&mut o1, 40, 77);
        w.raw_record(o1, &[]).unwrap();
        let mut wh = [0u8; HEADER];
        put_u32(&mut wh, 0, DRR_WRITE);
        put_u64(&mut wh, 8, 1);
        put_u32(&mut wh, 16, DMU_OT_ZVOL);
        put_u64(&mut wh, 32, 8192);
        put_u64(&mut wh, 40, 77);
        w.raw_record(wh, &[0x5au8; 8192]).unwrap();
        let mut o2 = [0u8; HEADER];
        put_u32(&mut o2, 0, DRR_OBJECT);
        put_u64(&mut o2, 8, 2);
        put_u32(&mut o2, 16, DMU_OT_ZVOL_PROP);
        put_u32(&mut o2, 20, DMU_OT_NONE);
        put_u32(&mut o2, 24, 512);
        o2[34] = 1;
        put_u64(&mut o2, 40, 77);
        w.raw_record(o2, &[]).unwrap();
        let zvol_stream = w.end().unwrap();

        let expect_zfs = Expect { expected_objset_type: Some(DMU_OST_ZFS), ..ex(0) };
        let expect_zvol = Expect { expected_objset_type: Some(DMU_OST_ZVOL), ..ex(0) };

        // Legitimate ZVOL stream passes with None or Some(DMU_OST_ZVOL) and fails with Some(DMU_OST_ZFS).
        run(&zvol_stream, ex(0), 128).unwrap();
        run(&zvol_stream, expect_zvol.clone(), 128).unwrap();
        assert!(matches!(
            run(&zvol_stream, expect_zfs.clone(), 128),
            Err(StreamError::Invalid(m)) if m.contains("objset type")
        ));

        // Filesystem stream passes with None or Some(DMU_OST_ZFS) and fails with Some(DMU_OST_ZVOL).
        run(&fs_stream, expect_zfs, 128).unwrap();
        assert!(matches!(
            run(&fs_stream, expect_zvol, 128),
            Err(StreamError::Invalid(m)) if m.contains("objset type")
        ));
    }

    #[test]
    fn rejects_non_sa_spill_and_mos_uint64_metadata_zero_bonus() {
        const DMU_OTN_UINT64_METADATA: u32 = 0xc3;
        let allow =
            Expect { fromguid: 0, toguid: None, allow_raw: true, require_raw: false, expected_objset_type: None };

        let make_non_raw = |ost: u32,
                            begin_spill: bool,
                            bonustype: u32,
                            bonuslen: u32,
                            dn_slots: u8,
                            obj_flags: u8,
                            with_spill: bool| {
            let mut b = Begin::new(77, 0, "p/f@s");
            b.objset_type = ost;
            b.features |= FEATURE_LARGE_DNODE;
            if begin_spill {
                b.flags |= DRR_FLAG_SPILL_BLOCK;
            }
            let mut w = StreamWriter::begin(Vec::new(), &b).unwrap();
            let mut o = [0u8; HEADER];
            put_u32(&mut o, 0, DRR_OBJECT);
            put_u64(&mut o, 8, 1);
            put_u32(&mut o, 16, DMU_OT_PLAIN_FILE_CONTENTS);
            put_u32(&mut o, 20, bonustype);
            put_u32(&mut o, 24, 4096);
            put_u32(&mut o, 28, bonuslen);
            o[34] = dn_slots;
            o[35] = obj_flags;
            put_u64(&mut o, 40, 77);
            w.raw_record(o, &vec![0u8; (bonuslen as usize).div_ceil(8) * 8]).unwrap();
            if with_spill {
                let mut sp = [0u8; HEADER];
                put_u32(&mut sp, 0, DRR_SPILL);
                put_u64(&mut sp, 8, 1);
                put_u64(&mut sp, 16, 512);
                put_u64(&mut sp, 24, 77);
                put_u32(&mut sp, 84, DMU_OT_SA);
                w.raw_record(sp, &[0u8; 512]).unwrap();
            }
            w.end().unwrap()
        };

        // Non-SA DRR_OBJECT_SPILL rejected even with 2-slot dnodes (ample bonus room).
        for (ost, bt, bl) in [
            (DMU_OST_ZFS, DMU_OT_NONE, 0u32),
            (DMU_OST_ZVOL, DMU_OT_ZNODE, ZFS_OLD_ZNODE_PHYS_SIZE),
            (DMU_OST_ZFS, DMU_OT_ZNODE, ZFS_OLD_ZNODE_PHYS_SIZE),
        ] {
            let s = make_non_raw(ost, true, bt, bl, 2, DRR_OBJECT_SPILL, false);
            assert!(
                matches!(run(&s, ex(0), 128), Err(StreamError::Invalid(m)) if m.contains("DMU_OT_SA")),
                "DRR_OBJECT_SPILL ost={ost} bt={bt} bl={bl}"
            );
        }
        run(&make_non_raw(DMU_OST_ZFS, true, DMU_OT_SA, 192, 2, DRR_OBJECT_SPILL, false), ex(0), 128).unwrap();

        // Non-SA DRR_SPILL without BEGIN DRR_FLAG_SPILL_BLOCK rejected even with 2-slot dnodes.
        for (ost, bt, bl) in [
            (DMU_OST_ZFS, DMU_OT_NONE, 0u32),
            (DMU_OST_ZVOL, DMU_OT_ZNODE, ZFS_OLD_ZNODE_PHYS_SIZE),
            (DMU_OST_ZFS, DMU_OT_ZNODE, ZFS_OLD_ZNODE_PHYS_SIZE),
        ] {
            run(&make_non_raw(ost, false, bt, bl, 2, 0, false), ex(0), 128).unwrap();
            let s = make_non_raw(ost, false, bt, bl, 2, 0, true);
            assert!(
                matches!(run(&s, ex(0), 128), Err(StreamError::Invalid(m)) if m.contains("cannot hold a spill block")),
                "DRR_SPILL without flag ost={ost} bt={bt} bl={bl}"
            );
        }
        run(&make_non_raw(DMU_OST_ZFS, false, DMU_OT_SA, 192, 2, 0, true), ex(0), 128).unwrap();

        // Compressed raw DRR_SPILL on non-SA bonustype rejected (with or without DRR_OBJECT_SPILL).
        let make_raw_comp_spill = |bonustype: u32, bonuslen: u32, obj_flags: u8| {
            let mut b = raw_begin(true);
            b.features |= FEATURE_LARGE_DNODE;
            let mut w = StreamWriter::begin(Vec::new(), &b).unwrap();
            write_object_range(&mut w, 0);
            let nb = deduce_nblkptr(bonustype, bonuslen, 2);
            write_raw_object(&mut w, 1, bonustype, bonuslen, 4096, 2, obj_flags, nb, 0);
            let mut sp = [0u8; HEADER];
            put_u32(&mut sp, 0, DRR_SPILL);
            put_u64(&mut sp, 8, 1);
            put_u64(&mut sp, 16, 1024);
            put_u64(&mut sp, 24, 77);
            sp[33] = ZIO_COMPRESS_LZ4;
            put_u64(&mut sp, 40, 512);
            put_u32(&mut sp, 84, DMU_OT_SA);
            w.raw_record(sp, &[0u8; 512]).unwrap();
            w.end().unwrap()
        };
        for (bt, bl) in [(DMU_OT_NONE, 0u32), (DMU_OT_ZNODE, 192)] {
            assert!(
                matches!(
                    run(&make_raw_comp_spill(bt, bl, DRR_OBJECT_SPILL), allow.clone(), 128),
                    Err(StreamError::Invalid(m)) if m.contains("DMU_OT_SA")
                ),
                "raw spill flag bt={bt} bl={bl}"
            );
            assert!(run(&make_raw_comp_spill(bt, bl, 0), allow.clone(), 128).is_err(), "raw spill bt={bt} bl={bl}");
        }
        run(&make_raw_comp_spill(DMU_OT_SA, 8, DRR_OBJECT_SPILL), allow.clone(), 128).unwrap();

        // MOS-only (DMU_OTN_UINT64_METADATA, 0) rejected on both non-raw and raw streams.
        assert!(matches!(
            run(&make_non_raw(DMU_OST_ZFS, false, DMU_OTN_UINT64_METADATA, 0, 1, 0, false), ex(0), 128),
            Err(StreamError::Invalid(m)) if m.contains("incompatible with bonuslen")
        ));
        run(&make_non_raw(DMU_OST_ZFS, false, DMU_OT_SA, 0, 1, 0, false), ex(0), 128).unwrap();
        run(&make_non_raw(DMU_OST_ZFS, false, DMU_OTN_UINT64_METADATA, 8, 1, 0, false), ex(0), 128).unwrap();

        let make_raw_bonus = |bonustype: u32, bonuslen: u32| {
            let mut w = StreamWriter::begin(Vec::new(), &raw_begin(true)).unwrap();
            write_object_range(&mut w, 0);
            let nb = deduce_nblkptr(bonustype, bonuslen, 1);
            write_raw_object(&mut w, 1, bonustype, bonuslen, 4096, 1, 0, nb, 0);
            w.end().unwrap()
        };
        assert!(matches!(
            run(&make_raw_bonus(DMU_OTN_UINT64_METADATA, 0), allow.clone(), 128),
            Err(StreamError::Invalid(m)) if m.contains("incompatible with bonuslen")
        ));
        run(&make_raw_bonus(DMU_OT_SA, 0), allow.clone(), 128).unwrap();
        run(&make_raw_bonus(DMU_OTN_UINT64_METADATA, 8), allow, 128).unwrap();
    }

    #[test]
    fn write_type_must_match_active_object_type() {
        const DMU_OT_DIRECTORY_CONTENTS: u32 = 20;
        const DMU_OT_ZVOL: u32 = 23;
        const DMU_OTN_UINT8_METADATA: u32 = 0xc0;

        let make = |raw_mode: bool, obj_type: u32, write_type: u32| {
            let b = if raw_mode { raw_begin(true) } else { Begin::new(77, 0, "p/f@s") };
            let mut w = StreamWriter::begin(Vec::new(), &b).unwrap();
            if raw_mode {
                write_object_range(&mut w, 0);
            }
            let mut o = [0u8; HEADER];
            put_u32(&mut o, 0, DRR_OBJECT);
            put_u64(&mut o, 8, 1);
            put_u32(&mut o, 16, obj_type);
            put_u32(&mut o, 20, DMU_OT_NONE);
            put_u32(&mut o, 24, 4096);
            o[34] = 1;
            put_u64(&mut o, 40, 77);
            if raw_mode {
                o[48] = DN_MAX_INDBLKSHIFT;
                o[49] = 1;
                o[50] = 3;
            }
            w.raw_record(o, &[]).unwrap();

            let mut wh = [0u8; HEADER];
            put_u32(&mut wh, 0, DRR_WRITE);
            put_u64(&mut wh, 8, 1);
            put_u32(&mut wh, 16, write_type);
            put_u64(&mut wh, 32, 4096);
            put_u64(&mut wh, 40, 77);
            if raw_mode {
                wh[50] = ZIO_COMPRESS_OFF;
                put_u64(&mut wh, 96, 4096);
            }
            w.raw_record(wh, &[0u8; 4096]).unwrap();
            w.end().unwrap()
        };

        let allow =
            Expect { fromguid: 0, toguid: None, allow_raw: true, require_raw: false, expected_objset_type: None };
        for raw_mode in [false, true] {
            let expect = if raw_mode { allow.clone() } else { ex(0) };
            for ot in [DMU_OT_PLAIN_FILE_CONTENTS, DMU_OT_DIRECTORY_CONTENTS, DMU_OT_ZVOL] {
                run(&make(raw_mode, ot, ot), expect.clone(), 256).unwrap();
            }
            for (obj_ot, write_ot) in [
                (DMU_OT_PLAIN_FILE_CONTENTS, DMU_OT_DIRECTORY_CONTENTS),
                (DMU_OT_DIRECTORY_CONTENTS, DMU_OT_PLAIN_FILE_CONTENTS),
                (DMU_OT_PLAIN_FILE_CONTENTS, DMU_OT_ZVOL),
                (DMU_OT_PLAIN_FILE_CONTENTS, DMU_OTN_UINT8_METADATA),
            ] {
                assert!(
                    matches!(
                        run(&make(raw_mode, obj_ot, write_ot), expect.clone(), 256),
                        Err(StreamError::Invalid(m)) if m.contains("active object type")
                    ),
                    "raw={raw_mode} obj={obj_ot} write={write_ot}"
                );
            }
        }
    }
}
