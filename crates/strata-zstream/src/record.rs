//! `dmu_replay_record_t` layout (OpenZFS include/sys/zfs_ioctl.h), little-endian.
//!
//! Every record header is 312 bytes: `drr_type u32 @0`, `drr_payloadlen u32 @4`, then a
//! 304-byte union. For every type but BEGIN, the last 32 bytes (@280) hold the fletcher-4
//! of the stream up to that point. Field offsets below are absolute within the header.
//!
//! ```text
//! BEGIN         magic u64@8 versioninfo u64@16 creation u64@24 type u32@32 flags u32@36
//!               toguid u64@40 fromguid u64@48 toname [256]@56
//! END           checksum [32]@8 toguid u64@40
//! OBJECT        object@8 type u32@16 bonustype u32@20 blksz u32@24 bonuslen u32@28
//!               checksumtype u8@32 compress u8@33 dn_slots u8@34 flags u8@35
//!               raw_bonuslen u32@36 toguid@40 indblkshift u8@48 nlevels u8@49 nblkptr u8@50
//!               maxblkid@56
//! FREEOBJECTS   firstobj@8 numobjs@16 toguid@24
//! WRITE         object@8 type u32@16 offset@24 logical_size@32 toguid@40
//!               checksumtype u8@48 flags u8@49 compressiontype u8@50 key [40]@56
//!               compressed_size@96 salt [8]@104 iv [12]@112 mac [16]@124
//! FREE          object@8 offset@16 length@24 toguid@32
//! SPILL         object@8 length@16 toguid@24 flags u8@32 compressiontype u8@33
//!               compressed_size@40 salt@48 iv@56 mac@68 type u32@84
//! WRITE_EMBEDDED object@8 offset@16 length@24 toguid@32 compression u8@40 etype u8@41
//!               lsize u32@48 psize u32@52
//! OBJECT_RANGE  firstobj@8 numslots@16 toguid@24 salt@32 iv@40 mac@52 flags u8@68
//! ```
//!
//! Payload lengths: BEGIN `drr_payloadlen`; OBJECT `raw_bonuslen` or `bonuslen` rounded up
//! to 8; WRITE `compressed_size` when `compressiontype != 0`, else `logical_size`; SPILL
//! `compressed_size` when nonzero, else `length`; WRITE_EMBEDDED `psize` rounded up to 8.

pub const HEADER: usize = 312;
pub const CKSUM_OFF: usize = 280;

pub const DRR_BEGIN: u32 = 0;
pub const DRR_OBJECT: u32 = 1;
pub const DRR_FREEOBJECTS: u32 = 2;
pub const DRR_WRITE: u32 = 3;
pub const DRR_FREE: u32 = 4;
pub const DRR_END: u32 = 5;
pub const DRR_WRITE_BYREF: u32 = 6;
pub const DRR_SPILL: u32 = 7;
pub const DRR_WRITE_EMBEDDED: u32 = 8;
pub const DRR_OBJECT_RANGE: u32 = 9;
pub const DRR_REDACT: u32 = 10;

pub const DMU_BACKUP_MAGIC: u64 = 0x2F5B_ACBAC;
pub const DMU_SUBSTREAM: u64 = 1;

#[cfg(any(test, feature = "test-support"))]
pub const FEATURE_DEDUP: u64 = 1 << 0;
pub const FEATURE_SA_SPILL: u64 = 1 << 2;
pub const FEATURE_EMBED_DATA: u64 = 1 << 16;
pub const FEATURE_LZ4: u64 = 1 << 17;
pub const FEATURE_LARGE_BLOCKS: u64 = 1 << 19;
pub const FEATURE_RESUMING: u64 = 1 << 20;
#[cfg(any(test, feature = "test-support"))]
pub const FEATURE_REDACTED: u64 = 1 << 21;
pub const FEATURE_COMPRESSED: u64 = 1 << 22;
pub const FEATURE_LARGE_DNODE: u64 = 1 << 23;
pub const FEATURE_RAW: u64 = 1 << 24;
pub const FEATURE_ZSTD: u64 = 1 << 25;
#[cfg(any(test, feature = "test-support"))]
pub const FEATURE_HOLDS: u64 = 1 << 26;
pub const FEATURE_SWITCH_TO_LARGE_BLOCKS: u64 = 1 << 27;
pub const FEATURE_LONGNAME: u64 = 1 << 28;
pub const FEATURE_LARGE_MICROZAP: u64 = 1 << 29;

/// Features a single-dataset `zfs send [-L] [-e] [-c] [-w] [-t]` stream can carry.
/// Dedup streams, redacted streams and `-h` hold records are refused.
pub const ALLOWED_FEATURES: u64 = FEATURE_SA_SPILL
    | FEATURE_EMBED_DATA
    | FEATURE_LZ4
    | FEATURE_LARGE_BLOCKS
    | FEATURE_RESUMING
    | FEATURE_COMPRESSED
    | FEATURE_LARGE_DNODE
    | FEATURE_RAW
    | FEATURE_ZSTD
    | FEATURE_SWITCH_TO_LARGE_BLOCKS
    | FEATURE_LONGNAME
    | FEATURE_LARGE_MICROZAP;

pub const DRR_FLAG_CLONE: u32 = 1 << 0;
pub const DRR_FLAG_CI_DATA: u32 = 1 << 1;
pub const DRR_FLAG_FREERECORDS: u32 = 1 << 2;
pub const DRR_FLAG_SPILL_BLOCK: u32 = 1 << 3;
pub const ALLOWED_BEGIN_FLAGS: u32 = DRR_FLAG_CLONE | DRR_FLAG_CI_DATA | DRR_FLAG_FREERECORDS | DRR_FLAG_SPILL_BLOCK;

pub const DMU_OT_NONE: u32 = 0;
pub const DMU_OT_INTENT_LOG: u32 = 9;
pub const DMU_OT_DNODE: u32 = 10;
pub const DMU_OT_OBJSET: u32 = 11;
pub const DMU_OT_ZNODE: u32 = 17;
#[cfg(any(test, feature = "test-support"))]
pub const DMU_OT_PLAIN_FILE_CONTENTS: u32 = 19;
pub const DMU_OT_SA: u32 = 44;
pub const DMU_OT_DEDUP: u32 = 49;
pub const DMU_OT_NUMTYPES: u32 = 54;
pub const DMU_BSWAP_DNODE: u32 = 5;
pub const DMU_BSWAP_OBJSET: u32 = 6;
pub const DMU_BSWAP_NUMFUNCS: u32 = 10;

// OpenZFS include/sys/zfs_sa.h, zfs_znode.h, sa_impl.h: zpl_get_file_info() reads
// znode_phys_t (264 B) for DMU_OT_ZNODE and sa_hdr_phys_t (8 B, SA_MAGIC, hdrsize <= 504 B)
// plus fixed ZPL offsets (+16..56, and +128..136 when ZFS_PROJID is set) for DMU_OT_SA.
pub const ZFS_OLD_ZNODE_PHYS_SIZE: u32 = 264;
pub const SA_MAGIC: u32 = 0x002f_505a;
pub const SA_HDR_MIN_SIZE: usize = 8;
pub const SA_FLAGS_OFFSET: usize = 48;
pub const SA_PROJID_OFFSET: usize = 128;
pub const ZFS_PROJID: u64 = 1 << 47;
pub const SA_MAX_PREFIX: usize = 63 * 8 + SA_PROJID_OFFSET + 8;

pub const DMU_OST_ZFS: u32 = 2;
pub const DMU_OST_ZVOL: u32 = 3;

pub const DRR_RAW_BYTESWAP: u8 = 1 << 1;
pub const DRR_OBJECT_SPILL: u8 = 1 << 2;
pub const DRR_SPILL_UNMODIFIED: u8 = 1 << 2;

pub const ZIO_CHECKSUM_LABEL: u8 = 3;
pub const ZIO_CHECKSUM_GANG_HEADER: u8 = 4;
pub const ZIO_CHECKSUM_ZILOG: u8 = 5;
pub const ZIO_CHECKSUM_ZILOG2: u8 = 9;
// OpenZFS include/sys/zio.h: per-dnode algorithms are bounded by ZIO_CHECKSUM_LEGACY_FUNCTIONS
// (ZIO_CHECKSUM_ZILOG2 = 9) and ZIO_COMPRESS_LEGACY_FUNCTIONS (ZIO_COMPRESS_LZ4 = 15).
pub const ZIO_CHECKSUM_LEGACY_FUNCTIONS: u8 = ZIO_CHECKSUM_ZILOG2;
pub const ZIO_CHECKSUM_FUNCTIONS: u8 = 15;
pub const ZIO_COMPRESS_INHERIT: u8 = 0;
pub const ZIO_COMPRESS_ON: u8 = 1;
pub const ZIO_COMPRESS_OFF: u8 = 2;
pub const ZIO_COMPRESS_EMPTY: u8 = 4;
pub const ZIO_COMPRESS_LZ4: u8 = 15;
pub const ZIO_COMPRESS_LEGACY_FUNCTIONS: u8 = ZIO_COMPRESS_LZ4;
pub const ZIO_COMPRESS_ZSTD: u8 = 16;
pub const ZIO_COMPRESS_FUNCTIONS: u8 = 17;

pub const MAXNAMELEN: usize = 256;
// OpenZFS limits: SPA_MINBLOCKSIZE, SPA_OLD_MAXBLOCKSIZE, SPA_MAXBLOCKSIZE.
pub const SPA_MINBLOCKSIZE: u64 = 512;
pub const SPA_OLD_MAXBLOCKSIZE: u64 = 128 << 10;
pub const MAX_BLOCK: u64 = 16 << 20;
// OpenZFS dnode geometry (include/sys/dnode.h): 16 KiB dnode block = 32 x 512 B slots,
// 64 B core + 128 B blkptr leaves 16192 B max bonus; object IDs are 48-bit.
pub const DNODE_BLOCK_SIZE: u64 = 16 << 10;
pub const DN_MAX_OBJECT: u64 = 1 << 48;
pub const DN_MIN_SLOTS: u8 = 1;
pub const DN_MAX_SLOTS: u8 = 32;
pub const DNODES_PER_BLOCK: u64 = 32;
pub const DN_MIN_INDBLKSHIFT: u8 = 12;
pub const DN_MAX_INDBLKSHIFT: u8 = 17;
pub const DN_MAX_LEVELS: u8 = 12;
pub const DN_MAX_NBLKPTR: u8 = 3;
pub const DN_CORE_PLUS_BP: u32 = 192;
pub const BLKPTR_SIZE: u32 = 128;
pub const DN_MAX_BONUSLEN: u32 = 16192;
// BPE_PAYLOAD_SIZE: 14 x 8-byte words in an embedded blkptr_t.
pub const MAX_EMBEDDED_PSIZE: u32 = 112;
pub const MAX_BEGIN_PAYLOAD: u32 = 64 << 10;

pub fn dmu_ot_is_valid(ot: u32) -> bool {
    if ot > 0xff {
        return false;
    }
    if ot & 0x80 != 0 { (ot & 0x1f) < DMU_BSWAP_NUMFUNCS } else { ot < DMU_OT_NUMTYPES }
}

// Object types reserved for internal SPA/ZIL/DMU structures (never valid in ZFS/ZVOL
// DRR_OBJECT/DRR_WRITE/DRR_SPILL records): dbuf_write_ready(), zio_encrypt(),
// zio_crypt_init_uios(), and dnode_byteswap() cast their buffers to dnode_phys_t /
// objset_phys_t / zil_chain_t, causing OOB access or panics on untrusted payloads.
pub fn dmu_ot_is_internal(ot: u32) -> bool {
    if ot & 0x80 != 0 {
        matches!(ot & 0x1f, DMU_BSWAP_DNODE | DMU_BSWAP_OBJSET)
    } else {
        matches!(ot, DMU_OT_INTENT_LOG | DMU_OT_DNODE | DMU_OT_OBJSET | DMU_OT_DEDUP)
    }
}

// Excludes ZCHECKSUM_FLAG_EMBEDDED types (LABEL/GANG_HEADER/ZILOG) which corrupt data tails
// or trip ASSERT(BP_IS_GANG) in zio_checksum_compute(), and >= LEGACY which trips ASSERTs in
// dmu_object_set_checksum() and EINVAL in dsl_crypto_recv_raw_objset_check().
pub fn dnode_checksum_is_valid(c: u8) -> bool {
    c < ZIO_CHECKSUM_LEGACY_FUNCTIONS
        && !matches!(c, ZIO_CHECKSUM_LABEL | ZIO_CHECKSUM_GANG_HEADER | ZIO_CHECKSUM_ZILOG)
}

pub fn dnode_compress_is_valid(c: u8) -> bool {
    c < ZIO_COMPRESS_LEGACY_FUNCTIONS && c != ZIO_COMPRESS_EMPTY
}

pub fn bp_checksum_is_valid(c: u8) -> bool {
    c < ZIO_CHECKSUM_FUNCTIONS
        && !matches!(c, ZIO_CHECKSUM_LABEL | ZIO_CHECKSUM_GANG_HEADER | ZIO_CHECKSUM_ZILOG | ZIO_CHECKSUM_ZILOG2)
}

/// Mirrors `deduce_nblkptr()` in OpenZFS `dmu_recv.c`: derives the blkptr count
/// `dnode_allocate()` chooses for a given bonus type, bonus length, and dnode slot count.
pub fn deduce_nblkptr(bonustype: u32, bonuslen: u32, dn_slots: u8) -> u8 {
    if bonustype == DMU_OT_SA {
        1
    } else {
        let slots = dn_slots.max(DN_MIN_SLOTS) as u32;
        let slots_bonus = slots * 512 - DN_CORE_PLUS_BP;
        let extra = (slots_bonus - slots_bonus.min(bonuslen)) >> 7;
        (1 + extra).min(DN_MAX_NBLKPTR as u32) as u8
    }
}

pub fn u32_at(h: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(h[off..off + 4].try_into().unwrap())
}
pub fn u64_at(h: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(h[off..off + 8].try_into().unwrap())
}
#[cfg(any(test, feature = "test-support"))]
pub fn put_u32(h: &mut [u8], off: usize, v: u32) {
    h[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
#[cfg(any(test, feature = "test-support"))]
pub fn put_u64(h: &mut [u8], off: usize, v: u64) {
    h[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

pub fn hdrtype(versioninfo: u64) -> u64 {
    versioninfo & 0x3
}
pub fn features(versioninfo: u64) -> u64 {
    (versioninfo >> 2) & ((1u64 << 56) - 1)
}
#[cfg(any(test, feature = "test-support"))]
pub fn versioninfo(hdrtype: u64, features: u64) -> u64 {
    hdrtype | (features << 2)
}

pub fn type_name(t: u32) -> &'static str {
    match t {
        DRR_BEGIN => "BEGIN",
        DRR_OBJECT => "OBJECT",
        DRR_FREEOBJECTS => "FREEOBJECTS",
        DRR_WRITE => "WRITE",
        DRR_FREE => "FREE",
        DRR_END => "END",
        DRR_WRITE_BYREF => "WRITE_BYREF",
        DRR_SPILL => "SPILL",
        DRR_WRITE_EMBEDDED => "WRITE_EMBEDDED",
        DRR_OBJECT_RANGE => "OBJECT_RANGE",
        DRR_REDACT => "REDACT",
        _ => "unknown",
    }
}
