/* SPDX-License-Identifier: CC0-1.0 */

#ifndef STRATA_CBT_STORE_H
#define STRATA_CBT_STORE_H

/*
 * Portable C11/WDK Model 1B on-disk format and SHA-256 codec for the dedicated
 * raw 16..64 MiB GPT CBT persistence partition.
 *
 * Partition layout (4 KiB-aligned A/B slots):
 * - SlotBytes = align_down(PartitionBytes / 2, 4096), PartitionBytes in [16 MiB, 64 MiB].
 * - Slot 0 starts at byte offset 0; Slot 1 starts at byte offset SlotBytes.
 * - Each slot contains:
 *     [0 .. 4096)                          STRATA_STORE_SLOT_HEADER
 *     [4096 .. 4096 + DirectoryBytes)      VolumeCount * STRATA_STORE_VOL_ENTRY (0-padded)
 *     [4096 + DirectoryBytes .. +Payload)  Packed 8B-aligned LE bitmaps (0-padded to 4 KiB)
 * - PayloadSha256 covers Directory[0..DirectoryBytes] || Payload[0..PayloadBytes].
 * - HeaderSha256 covers the 4096-byte header with HeaderSha256[0..32] zeroed.
 */

#include "cbt_core.h"

#ifdef __cplusplus
extern "C" {
#endif

#define STRATA_STORE_PAGE_SIZE 4096u
#define STRATA_STORE_MIN_BYTES (16ULL * 1024ULL * 1024ULL)
#define STRATA_STORE_MAX_BYTES (64ULL * 1024ULL * 1024ULL)
#define STRATA_STORE_MAX_VOLUMES 64u
#define STRATA_STORE_VERSION 1u
#define STRATA_STORE_MAGIC_LEN 8u
#define STRATA_STORE_SHA256_LEN 32u

#define STRATA_STORE_STATE_EMPTY 0u
#define STRATA_STORE_STATE_VALID_SHUTDOWN 1u
#define STRATA_STORE_STATE_CONSUMED 2u

#define STRATA_STORE_SLOT_MASK_A (1u << 0)
#define STRATA_STORE_SLOT_MASK_B (1u << 1)

#define STRATA_STORE_VOL_ALL_ZERO (1u << 0)

typedef struct _STRATA_SHA256_CTX {
    STRATA_U32 State[8];
    STRATA_U64 ByteCount;
    STRATA_U8 Block[64];
    STRATA_U32 BlockLen;
} STRATA_SHA256_CTX;

typedef struct _STRATA_STORE_SLOT_HEADER {
    STRATA_U8 Magic[STRATA_STORE_MAGIC_LEN];
    STRATA_U32 Version;
    STRATA_U32 HeaderSize;
    STRATA_U32 SlotState;
    STRATA_U32 VolumeCount;
    STRATA_U64 SlotSeq;
    STRATA_U8 StorePartitionGuid[16];
    STRATA_U64 DirectoryBytes;
    STRATA_U64 PayloadBytes;
    STRATA_U8 PayloadSha256[STRATA_STORE_SHA256_LEN];
    STRATA_U8 HeaderSha256[STRATA_STORE_SHA256_LEN];
    STRATA_U8 Reserved[STRATA_STORE_PAGE_SIZE - 128u];
} STRATA_STORE_SLOT_HEADER;

typedef struct _STRATA_STORE_VOL_ENTRY {
    STRATA_U8 GptPartitionGuid[16];
    STRATA_U8 ContinuityId[16];
    STRATA_U64 VolumeSizeBytes;
    STRATA_U64 BlockCount;
    STRATA_U64 CurrentEpochId;
    STRATA_U32 Flags;
    STRATA_U32 Reserved0;
    STRATA_U64 BitmapOffset;
    STRATA_U64 BitmapBytes;
} STRATA_STORE_VOL_ENTRY;

/* 64 * 80 = 5120 bytes rounded up to 4 KiB page boundary. */
#define STRATA_STORE_MAX_DIR_BYTES 8192u

STRATA_STATIC_ASSERT(sizeof(STRATA_STORE_SLOT_HEADER) == STRATA_STORE_PAGE_SIZE,
                     "STRATA_STORE_SLOT_HEADER must be 4096 bytes");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_SLOT_HEADER, Version) == 8,
                     "STRATA_STORE_SLOT_HEADER.Version offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_SLOT_HEADER, HeaderSize) == 12,
                     "STRATA_STORE_SLOT_HEADER.HeaderSize offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_SLOT_HEADER, SlotState) == 16,
                     "STRATA_STORE_SLOT_HEADER.SlotState offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_SLOT_HEADER, VolumeCount) == 20,
                     "STRATA_STORE_SLOT_HEADER.VolumeCount offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_SLOT_HEADER, SlotSeq) == 24,
                     "STRATA_STORE_SLOT_HEADER.SlotSeq offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_SLOT_HEADER, StorePartitionGuid) == 32,
                     "STRATA_STORE_SLOT_HEADER.StorePartitionGuid offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_SLOT_HEADER, DirectoryBytes) == 48,
                     "STRATA_STORE_SLOT_HEADER.DirectoryBytes offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_SLOT_HEADER, PayloadBytes) == 56,
                     "STRATA_STORE_SLOT_HEADER.PayloadBytes offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_SLOT_HEADER, PayloadSha256) == 64,
                     "STRATA_STORE_SLOT_HEADER.PayloadSha256 offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_SLOT_HEADER, HeaderSha256) == 96,
                     "STRATA_STORE_SLOT_HEADER.HeaderSha256 offset");

STRATA_STATIC_ASSERT(sizeof(STRATA_STORE_VOL_ENTRY) == 80,
                     "STRATA_STORE_VOL_ENTRY must be 80 bytes");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_VOL_ENTRY, ContinuityId) == 16,
                     "STRATA_STORE_VOL_ENTRY.ContinuityId offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_VOL_ENTRY, VolumeSizeBytes) == 32,
                     "STRATA_STORE_VOL_ENTRY.VolumeSizeBytes offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_VOL_ENTRY, BlockCount) == 40,
                     "STRATA_STORE_VOL_ENTRY.BlockCount offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_VOL_ENTRY, CurrentEpochId) == 48,
                     "STRATA_STORE_VOL_ENTRY.CurrentEpochId offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_VOL_ENTRY, Flags) == 56,
                     "STRATA_STORE_VOL_ENTRY.Flags offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_VOL_ENTRY, Reserved0) == 60,
                     "STRATA_STORE_VOL_ENTRY.Reserved0 offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_VOL_ENTRY, BitmapOffset) == 64,
                     "STRATA_STORE_VOL_ENTRY.BitmapOffset offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_VOL_ENTRY, BitmapBytes) == 72,
                     "STRATA_STORE_VOL_ENTRY.BitmapBytes offset");
STRATA_STATIC_ASSERT((STRATA_STORE_MAX_VOLUMES * sizeof(STRATA_STORE_VOL_ENTRY)) <=
                         STRATA_STORE_MAX_DIR_BYTES,
                     "STRATA_STORE_MAX_DIR_BYTES must fit STRATA_STORE_MAX_VOLUMES entries");

_IRQL_requires_max_(DISPATCH_LEVEL) void StrataSha256Init(_Out_ STRATA_SHA256_CTX *Ctx);

_IRQL_requires_max_(DISPATCH_LEVEL) void StrataSha256Update(_Inout_ STRATA_SHA256_CTX *Ctx,
                                                            _In_reads_bytes_opt_(Len)
                                                            const void *Data,
                                                            _In_ STRATA_U64 Len);

_IRQL_requires_max_(DISPATCH_LEVEL) void StrataSha256Final(
    _Inout_ STRATA_SHA256_CTX *Ctx,
    _Out_writes_bytes_all_(STRATA_STORE_SHA256_LEN) STRATA_U8 OutDigest[STRATA_STORE_SHA256_LEN]);

_IRQL_requires_max_(DISPATCH_LEVEL) void StrataSha256OneShot(
    _In_reads_bytes_opt_(Len) const void *Data, _In_ STRATA_U64 Len,
    _Out_writes_bytes_all_(STRATA_STORE_SHA256_LEN) STRATA_U8 OutDigest[STRATA_STORE_SHA256_LEN]);

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_BOOL StrataStoreGuidIsZero(_In_reads_bytes_(16)
                                                                      const STRATA_U8 Guid[16]);

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_BOOL StrataStoreGuidEquals(_In_reads_bytes_(16)
                                                                      const STRATA_U8 A[16],
                                                                      _In_reads_bytes_(16)
                                                                      const STRATA_U8 B[16]);

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_BOOL StrataStoreDigestEquals(
    _In_reads_bytes_(STRATA_STORE_SHA256_LEN) const STRATA_U8 A[STRATA_STORE_SHA256_LEN],
    _In_reads_bytes_(STRATA_STORE_SHA256_LEN) const STRATA_U8 B[STRATA_STORE_SHA256_LEN]);

_Must_inspect_result_ _IRQL_requires_max_(DISPATCH_LEVEL) STRATA_BOOL
StrataStoreComputeGeometry(_In_ STRATA_U64 PartitionBytes, _Out_ STRATA_U64 *OutSlotBytes);

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_U64
StrataStoreDirBytesForCount(_In_ STRATA_U32 VolumeCount);

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_U64 StrataStoreAlignUpPage(_In_ STRATA_U64 Value);

_Must_inspect_result_ _IRQL_requires_max_(DISPATCH_LEVEL) STRATA_BOOL StrataStoreCanFitEntry(
    _In_ STRATA_U64 SlotBytes, _In_ STRATA_U32 CurrentCount, _In_ STRATA_U64 CurrentPayloadUsed,
    _In_ STRATA_U64 EntryBitmapBytes, _In_ STRATA_BOOL AllZero);

_IRQL_requires_max_(DISPATCH_LEVEL) void StrataStoreBuildHeader(
    _Out_ STRATA_STORE_SLOT_HEADER *OutHeader, _In_ STRATA_U32 SlotState, _In_ STRATA_U64 SlotSeq,
    _In_reads_bytes_(16) const STRATA_U8 StorePartitionGuid[16], _In_ STRATA_U32 VolumeCount,
    _In_ STRATA_U64 DirectoryBytes, _In_ STRATA_U64 PayloadBytes,
    _In_reads_bytes_(STRATA_STORE_SHA256_LEN)
    const STRATA_U8 PayloadSha256[STRATA_STORE_SHA256_LEN]);

_IRQL_requires_max_(DISPATCH_LEVEL) void
StrataStoreBuildConsumedHeader(_Out_ STRATA_STORE_SLOT_HEADER *OutHeader, _In_ STRATA_U64 SlotSeq,
                               _In_reads_bytes_(16) const STRATA_U8 StorePartitionGuid[16]);

_Must_inspect_result_ _IRQL_requires_max_(DISPATCH_LEVEL) STRATA_BOOL StrataStoreValidateHeader(
    _In_ const STRATA_STORE_SLOT_HEADER *Header,
    _In_reads_bytes_(16) const STRATA_U8 ExpectedStoreGuid[16], _In_ STRATA_U64 SlotBytes);

/*
 * Deterministically selects the newest valid A/B slot:
 * - OutLoadSlot receives 0 or 1 ONLY when that slot is VALID_SHUTDOWN with strictly highest
 *   SlotSeq > 0 across all valid headers (otherwise -1, failing closed to Model 1A).
 * - OutLastSlot receives the slot index (0 or 1) holding OutMaxSeq (or -1 if none / tied at 0).
 * - OutMaxSeq receives the highest valid SlotSeq across VALID_SHUTDOWN and CONSUMED slots.
 */
_IRQL_requires_max_(DISPATCH_LEVEL) void StrataStoreSelectSlot(
    _In_ const STRATA_STORE_SLOT_HEADER *SlotA, _In_ const STRATA_STORE_SLOT_HEADER *SlotB,
    _In_reads_bytes_(16) const STRATA_U8 ExpectedStoreGuid[16], _In_ STRATA_U64 SlotBytes,
    _Out_ STRATA_I32 *OutLoadSlot, _Out_ STRATA_I32 *OutLastSlot, _Out_ STRATA_U64 *OutMaxSeq);

/*
 * Plans ordered CONSUMED invalidation masks for A/B slot headers:
 * - Both reads valid: invalidates only VALID_SHUTDOWN slots (zero extra I/O when the alternate
 *   slot is already CONSUMED/empty/invalid). When both hold VALID_SHUTDOWN, orders the lower-
 *   SlotSeq slot in OutFirstMask strictly before the higher-SlotSeq slot in OutSecondMask with
 *   OutSeq = max(seqA, seqB) so equal-SlotSeq tie-breaking in StrataStoreSelectSlot fails closed
 *   across any intermediate power cut.
 * - Exactly one read failed: orders the failed slot in OutFirstMask strictly before the readable
 *   slot in OutSecondMask using the readable slot's valid SlotSeq (or 0 if invalid).
 * - Both reads failed (or invalid geometry/GUID): returns (0, 0, 0) so the caller detaches and
 *   persists StoreInvalidatedByPassthrough without downgrading unreadable slots.
 */
_IRQL_requires_max_(DISPATCH_LEVEL) void StrataStorePlanConsumedMasks(
    _In_opt_ const STRATA_STORE_SLOT_HEADER *SlotA, _In_ STRATA_BOOL SlotAReadOk,
    _In_opt_ const STRATA_STORE_SLOT_HEADER *SlotB, _In_ STRATA_BOOL SlotBReadOk,
    _In_reads_bytes_(16) const STRATA_U8 ExpectedStoreGuid[16], _In_ STRATA_U64 SlotBytes,
    _Out_ STRATA_U32 *OutFirstMask, _Out_ STRATA_U32 *OutSecondMask, _Out_ STRATA_U64 *OutSeq);

_Success_(return != STRATA_FALSE) _Must_inspect_result_
_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_BOOL
StrataStoreValidateDirectory(_In_reads_bytes_opt_(DirectoryBytes) const STRATA_U8 *DirBuf,
                             _In_ STRATA_U64 DirectoryBytes, _In_ STRATA_U32 VolumeCount,
                             _In_ STRATA_U64 PayloadBytes,
                             _Out_writes_all_opt_(VolumeCount) STRATA_STORE_VOL_ENTRY *OutEntries);

_Must_inspect_result_ _IRQL_requires_max_(DISPATCH_LEVEL) STRATA_BOOL StrataStoreVerifyBodySha256(
    _In_reads_bytes_opt_(DirectoryBytes) const STRATA_U8 *DirBuf, _In_ STRATA_U64 DirectoryBytes,
    _In_reads_bytes_opt_(PayloadBytes) const STRATA_U8 *PayloadBuf, _In_ STRATA_U64 PayloadBytes,
    _In_reads_bytes_(STRATA_STORE_SHA256_LEN)
    const STRATA_U8 ExpectedSha256[STRATA_STORE_SHA256_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* STRATA_CBT_STORE_H */
