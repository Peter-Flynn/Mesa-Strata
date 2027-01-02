/* SPDX-License-Identifier: CC0-1.0 */

#include "cbt_store.h"

#if !defined(_KERNEL_MODE)
#include <string.h>
#endif

static const STRATA_U8 kStoreMagic[STRATA_STORE_MAGIC_LEN] = {'S', 'T', 'R', 'A',
                                                              'T', 'A', 'C', 'B'};

static const STRATA_U32 kSha256K[64] = {
    0x428A2F98u, 0x71374491u, 0xB5C0FBCFu, 0xE9B5DBA5u, 0x3956C25Bu, 0x59F111F1u, 0x923F82A4u,
    0xAB1C5ED5u, 0xD807AA98u, 0x12835B01u, 0x243185BEu, 0x550C7DC3u, 0x72BE5D74u, 0x80DEB1FEu,
    0x9BDC06A7u, 0xC19BF174u, 0xE49B69C1u, 0xEFBE4786u, 0x0FC19DC6u, 0x240CA1CCu, 0x2DE92C6Fu,
    0x4A7484AAu, 0x5CB0A9DCu, 0x76F988DAu, 0x983E5152u, 0xA831C66Du, 0xB00327C8u, 0xBF597FC7u,
    0xC6E00BF3u, 0xD5A79147u, 0x06CA6351u, 0x14292967u, 0x27B70A85u, 0x2E1B2138u, 0x4D2C6DFCu,
    0x53380D13u, 0x650A7354u, 0x766A0ABBu, 0x81C2C92Eu, 0x92722C85u, 0xA2BFE8A1u, 0xA81A664Bu,
    0xC24B8B70u, 0xC76C51A3u, 0xD192E819u, 0xD6990624u, 0xF40E3585u, 0x106AA070u, 0x19A4C116u,
    0x1E376C08u, 0x2748774Cu, 0x34B0BCB5u, 0x391C0CB3u, 0x4ED8AA4Au, 0x5B9CCA4Fu, 0x682E6FF3u,
    0x748F82EEu, 0x78A5636Fu, 0x84C87814u, 0x8CC70208u, 0x90BEFFFAu, 0xA4506CEBu, 0xBEF9A3F7u,
    0xC67178F2u};

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_INLINE void
StrataMemZero(_Out_writes_bytes_all_(Len) void *Dst, _In_ STRATA_U64 Len)
{
#if defined(_KERNEL_MODE)
    RtlZeroMemory(Dst, (SIZE_T)Len);
#else
    if (Len > 0ULL) {
        memset(Dst, 0, (size_t)Len);
    }
#endif
}

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_INLINE void
StrataMemCopy(_Out_writes_bytes_all_(Len) void *Dst, _In_reads_bytes_(Len) const void *Src,
              _In_ STRATA_U64 Len)
{
#if defined(_KERNEL_MODE)
    RtlCopyMemory(Dst, Src, (SIZE_T)Len);
#else
    if (Len > 0ULL) {
        memcpy(Dst, Src, (size_t)Len);
    }
#endif
}

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_INLINE STRATA_BOOL StrataBytesEqual(_In_reads_bytes_(Len)
                                                                               const STRATA_U8 *A,
                                                                               _In_reads_bytes_(Len)
                                                                               const STRATA_U8 *B,
                                                                               _In_ STRATA_U32 Len)
{
    STRATA_U8 diff = 0u;
    for (STRATA_U32 i = 0u; i < Len; i++) {
        diff |= (STRATA_U8)(A[i] ^ B[i]);
    }
    return (diff == 0u) ? STRATA_TRUE : STRATA_FALSE;
}

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_INLINE STRATA_U32 StrataRotr32(_In_ STRATA_U32 X,
                                                                          _In_ STRATA_U32 N)
{
    return (X >> N) | (X << (32u - N));
}

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_INLINE STRATA_U32 StrataLoadBe32(_In_reads_bytes_(4)
                                                                            const STRATA_U8 *P)
{
    return ((STRATA_U32)P[0] << 24u) | ((STRATA_U32)P[1] << 16u) | ((STRATA_U32)P[2] << 8u) |
           (STRATA_U32)P[3];
}

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_INLINE void
StrataStoreBe32(_Out_writes_bytes_all_(4) STRATA_U8 *P, _In_ STRATA_U32 V)
{
    P[0] = (STRATA_U8)((V >> 24u) & 0xFFu);
    P[1] = (STRATA_U8)((V >> 16u) & 0xFFu);
    P[2] = (STRATA_U8)((V >> 8u) & 0xFFu);
    P[3] = (STRATA_U8)(V & 0xFFu);
}

_IRQL_requires_max_(DISPATCH_LEVEL) static void
StrataSha256Transform(_Inout_updates_(8) STRATA_U32 State[8],
                      _In_reads_bytes_(64) const STRATA_U8 Block[64])
{
    STRATA_U32 w[64];
    for (STRATA_U32 i = 0u; i < 16u; i++) {
        w[i] = StrataLoadBe32(Block + ((STRATA_U64)i * 4ULL));
    }
    for (STRATA_U32 i = 16u; i < 64u; i++) {
        STRATA_U32 s0 =
            StrataRotr32(w[i - 15u], 7u) ^ StrataRotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
        STRATA_U32 s1 =
            StrataRotr32(w[i - 2u], 17u) ^ StrataRotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    STRATA_U32 a = State[0];
    STRATA_U32 b = State[1];
    STRATA_U32 c = State[2];
    STRATA_U32 d = State[3];
    STRATA_U32 e = State[4];
    STRATA_U32 f = State[5];
    STRATA_U32 g = State[6];
    STRATA_U32 h = State[7];

    for (STRATA_U32 i = 0u; i < 64u; i++) {
        STRATA_U32 s1 = StrataRotr32(e, 6u) ^ StrataRotr32(e, 11u) ^ StrataRotr32(e, 25u);
        STRATA_U32 ch = (e & f) ^ ((~e) & g);
        STRATA_U32 temp1 = h + s1 + ch + kSha256K[i] + w[i];
        STRATA_U32 s0 = StrataRotr32(a, 2u) ^ StrataRotr32(a, 13u) ^ StrataRotr32(a, 22u);
        STRATA_U32 maj = (a & b) ^ (a & c) ^ (b & c);
        STRATA_U32 temp2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    State[0] += a;
    State[1] += b;
    State[2] += c;
    State[3] += d;
    State[4] += e;
    State[5] += f;
    State[6] += g;
    State[7] += h;
}

_Use_decl_annotations_ void StrataSha256Init(STRATA_SHA256_CTX *Ctx)
{
    Ctx->State[0] = 0x6A09E667u;
    Ctx->State[1] = 0xBB67AE85u;
    Ctx->State[2] = 0x3C6EF372u;
    Ctx->State[3] = 0xA54FF53Au;
    Ctx->State[4] = 0x510E527Fu;
    Ctx->State[5] = 0x9B05688Cu;
    Ctx->State[6] = 0x1F83D9ABu;
    Ctx->State[7] = 0x5BE0CD19u;
    Ctx->ByteCount = 0ULL;
    Ctx->BlockLen = 0u;
    StrataMemZero(Ctx->Block, sizeof(Ctx->Block));
}

_Use_decl_annotations_ void StrataSha256Update(STRATA_SHA256_CTX *Ctx, const void *Data,
                                               STRATA_U64 Len)
{
    if (Ctx->BlockLen >= 64u) {
        Ctx->BlockLen = 0u;
    }
    if (Len == 0ULL || Data == NULL) {
        return;
    }

    const STRATA_U8 *src = (const STRATA_U8 *)Data;
    STRATA_U64 remaining = Len;
    Ctx->ByteCount += Len;

    if (Ctx->BlockLen > 0u) {
        STRATA_U64 need = 64ULL - (STRATA_U64)Ctx->BlockLen;
        STRATA_U64 take = (remaining < need) ? remaining : need;
        StrataMemCopy(Ctx->Block + Ctx->BlockLen, src, take);
        Ctx->BlockLen += (STRATA_U32)take;
        src += take;
        remaining -= take;
        if (Ctx->BlockLen == 64u) {
            StrataSha256Transform(Ctx->State, Ctx->Block);
            Ctx->BlockLen = 0u;
        }
    }

    while (remaining >= 64ULL) {
        StrataSha256Transform(Ctx->State, src);
        src += 64u;
        remaining -= 64ULL;
    }

    if (remaining > 0ULL) {
        StrataMemCopy(Ctx->Block, src, remaining);
        Ctx->BlockLen = (STRATA_U32)remaining;
    }
}

_Use_decl_annotations_ void StrataSha256Final(STRATA_SHA256_CTX *Ctx,
                                              STRATA_U8 OutDigest[STRATA_STORE_SHA256_LEN])
{
    if (Ctx->BlockLen >= 64u) {
        Ctx->BlockLen = 0u;
    }

    STRATA_U64 bitLen = Ctx->ByteCount << 3u;

    Ctx->Block[Ctx->BlockLen++] = 0x80u;
    if (Ctx->BlockLen > 56u) {
        StrataMemZero(Ctx->Block + Ctx->BlockLen, 64ULL - (STRATA_U64)Ctx->BlockLen);
        StrataSha256Transform(Ctx->State, Ctx->Block);
        Ctx->BlockLen = 0u;
    }

    StrataMemZero(Ctx->Block + Ctx->BlockLen, 56ULL - (STRATA_U64)Ctx->BlockLen);
    StrataStoreBe32(Ctx->Block + 56u, (STRATA_U32)(bitLen >> 32u));
    StrataStoreBe32(Ctx->Block + 60u, (STRATA_U32)(bitLen & 0xFFFFFFFFu));
    StrataSha256Transform(Ctx->State, Ctx->Block);

    for (STRATA_U32 i = 0u; i < 8u; i++) {
        STRATA_U32 v = Ctx->State[i];
        STRATA_U32 base = i * 4u;
        OutDigest[base + 0u] = (STRATA_U8)((v >> 24u) & 0xFFu);
        OutDigest[base + 1u] = (STRATA_U8)((v >> 16u) & 0xFFu);
        OutDigest[base + 2u] = (STRATA_U8)((v >> 8u) & 0xFFu);
        OutDigest[base + 3u] = (STRATA_U8)(v & 0xFFu);
    }

    Ctx->BlockLen = 0u;
}

_Use_decl_annotations_ void StrataSha256OneShot(const void *Data, STRATA_U64 Len,
                                                STRATA_U8 OutDigest[STRATA_STORE_SHA256_LEN])
{
    STRATA_SHA256_CTX ctx;
    StrataSha256Init(&ctx);
    StrataSha256Update(&ctx, Data, Len);
    StrataSha256Final(&ctx, OutDigest);
}

_Use_decl_annotations_ STRATA_BOOL StrataStoreGuidIsZero(const STRATA_U8 Guid[16])
{
    STRATA_U8 acc = 0u;
    for (STRATA_U32 i = 0u; i < 16u; i++) {
        acc |= Guid[i];
    }
    return (acc == 0u) ? STRATA_TRUE : STRATA_FALSE;
}

_Use_decl_annotations_ STRATA_BOOL StrataStoreGuidEquals(const STRATA_U8 A[16],
                                                         const STRATA_U8 B[16])
{
    return StrataBytesEqual(A, B, 16u);
}

_Use_decl_annotations_ STRATA_BOOL StrataStoreDigestEquals(
    const STRATA_U8 A[STRATA_STORE_SHA256_LEN], const STRATA_U8 B[STRATA_STORE_SHA256_LEN])
{
    return StrataBytesEqual(A, B, STRATA_STORE_SHA256_LEN);
}

_Use_decl_annotations_ STRATA_BOOL StrataStoreComputeGeometry(STRATA_U64 PartitionBytes,
                                                              STRATA_U64 *OutSlotBytes)
{
    *OutSlotBytes = 0ULL;
    if (PartitionBytes < STRATA_STORE_MIN_BYTES || PartitionBytes > STRATA_STORE_MAX_BYTES) {
        return STRATA_FALSE;
    }

    STRATA_U64 half = PartitionBytes >> 1u;
    STRATA_U64 slotBytes = half & ~((STRATA_U64)STRATA_STORE_PAGE_SIZE - 1ULL);
    if (slotBytes < (2ULL * (STRATA_U64)STRATA_STORE_PAGE_SIZE)) {
        return STRATA_FALSE;
    }

    *OutSlotBytes = slotBytes;
    return STRATA_TRUE;
}

_Use_decl_annotations_ STRATA_U64 StrataStoreAlignUpPage(STRATA_U64 Value)
{
    STRATA_U64 mask = (STRATA_U64)STRATA_STORE_PAGE_SIZE - 1ULL;
    if (Value > STRATA_U64_MAX - mask) {
        return 0ULL;
    }
    return (Value + mask) & ~mask;
}

_Use_decl_annotations_ STRATA_U64 StrataStoreDirBytesForCount(STRATA_U32 VolumeCount)
{
    if (VolumeCount == 0u) {
        return 0ULL;
    }
    STRATA_U64 rawBytes = (STRATA_U64)VolumeCount * (STRATA_U64)sizeof(STRATA_STORE_VOL_ENTRY);
    return StrataStoreAlignUpPage(rawBytes);
}

_Use_decl_annotations_ STRATA_BOOL StrataStoreCanFitEntry(STRATA_U64 SlotBytes,
                                                          STRATA_U32 CurrentCount,
                                                          STRATA_U64 CurrentPayloadUsed,
                                                          STRATA_U64 EntryBitmapBytes,
                                                          STRATA_BOOL AllZero)
{
    if (CurrentCount >= STRATA_STORE_MAX_VOLUMES ||
        SlotBytes < (STRATA_U64)STRATA_STORE_PAGE_SIZE) {
        return STRATA_FALSE;
    }

    STRATA_U64 avail = SlotBytes - (STRATA_U64)STRATA_STORE_PAGE_SIZE;
    STRATA_U64 nextDir = StrataStoreDirBytesForCount(CurrentCount + 1u);
    if (nextDir > avail) {
        return STRATA_FALSE;
    }

    STRATA_U64 addBytes = AllZero ? 0ULL : EntryBitmapBytes;
    if (addBytes > STRATA_U64_MAX - CurrentPayloadUsed) {
        return STRATA_FALSE;
    }
    STRATA_U64 nextRawPayload = CurrentPayloadUsed + addBytes;
    STRATA_U64 nextAlignedPayload = StrataStoreAlignUpPage(nextRawPayload);
    if (nextRawPayload > 0ULL && nextAlignedPayload == 0ULL) {
        return STRATA_FALSE;
    }

    return (nextAlignedPayload <= (avail - nextDir)) ? STRATA_TRUE : STRATA_FALSE;
}

_IRQL_requires_max_(DISPATCH_LEVEL) static void StrataStoreComputeHeaderHash(
    _In_ const STRATA_STORE_SLOT_HEADER *Header,
    _Out_writes_bytes_all_(STRATA_STORE_SHA256_LEN) STRATA_U8 OutHash[STRATA_STORE_SHA256_LEN])
{
    static const STRATA_U8 zeroHash[STRATA_STORE_SHA256_LEN] = {0};
    const STRATA_U8 *raw = (const STRATA_U8 *)Header;
    STRATA_U64 hashOff = (STRATA_U64)STRATA_OFFSETOF(STRATA_STORE_SLOT_HEADER, HeaderSha256);
    STRATA_U64 afterOff = hashOff + (STRATA_U64)STRATA_STORE_SHA256_LEN;

    STRATA_SHA256_CTX ctx;
    StrataSha256Init(&ctx);
    StrataSha256Update(&ctx, raw, hashOff);
    StrataSha256Update(&ctx, zeroHash, sizeof(zeroHash));
    StrataSha256Update(&ctx, raw + afterOff, (STRATA_U64)sizeof(*Header) - afterOff);
    StrataSha256Final(&ctx, OutHash);
}

_Use_decl_annotations_ void
StrataStoreBuildHeader(STRATA_STORE_SLOT_HEADER *OutHeader, STRATA_U32 SlotState,
                       STRATA_U64 SlotSeq, const STRATA_U8 StorePartitionGuid[16],
                       STRATA_U32 VolumeCount, STRATA_U64 DirectoryBytes, STRATA_U64 PayloadBytes,
                       const STRATA_U8 PayloadSha256[STRATA_STORE_SHA256_LEN])
{
    StrataMemZero(OutHeader, sizeof(*OutHeader));
    StrataMemCopy(OutHeader->Magic, kStoreMagic, sizeof(OutHeader->Magic));
    OutHeader->Version = STRATA_STORE_VERSION;
    OutHeader->HeaderSize = STRATA_STORE_PAGE_SIZE;
    OutHeader->SlotState = SlotState;
    OutHeader->VolumeCount = VolumeCount;
    OutHeader->SlotSeq = SlotSeq;
    StrataMemCopy(OutHeader->StorePartitionGuid, StorePartitionGuid,
                  sizeof(OutHeader->StorePartitionGuid));
    OutHeader->DirectoryBytes = DirectoryBytes;
    OutHeader->PayloadBytes = PayloadBytes;
    StrataMemCopy(OutHeader->PayloadSha256, PayloadSha256, sizeof(OutHeader->PayloadSha256));
    StrataStoreComputeHeaderHash(OutHeader, OutHeader->HeaderSha256);
}

_Use_decl_annotations_ void StrataStoreBuildConsumedHeader(STRATA_STORE_SLOT_HEADER *OutHeader,
                                                           STRATA_U64 SlotSeq,
                                                           const STRATA_U8 StorePartitionGuid[16])
{
    STRATA_U8 emptySha[STRATA_STORE_SHA256_LEN];
    StrataSha256OneShot(NULL, 0ULL, emptySha);
    StrataStoreBuildHeader(OutHeader, STRATA_STORE_STATE_CONSUMED, SlotSeq, StorePartitionGuid, 0u,
                           0ULL, 0ULL, emptySha);
}

_Use_decl_annotations_ STRATA_BOOL StrataStoreValidateHeader(const STRATA_STORE_SLOT_HEADER *Header,
                                                             const STRATA_U8 ExpectedStoreGuid[16],
                                                             STRATA_U64 SlotBytes)
{
    if (SlotBytes < (2ULL * (STRATA_U64)STRATA_STORE_PAGE_SIZE) ||
        StrataStoreGuidIsZero(ExpectedStoreGuid)) {
        return STRATA_FALSE;
    }

    if (!StrataBytesEqual(Header->Magic, kStoreMagic, STRATA_STORE_MAGIC_LEN)) {
        return STRATA_FALSE;
    }
    if (Header->Version != STRATA_STORE_VERSION || Header->HeaderSize != STRATA_STORE_PAGE_SIZE) {
        return STRATA_FALSE;
    }
    if (Header->SlotState != STRATA_STORE_STATE_VALID_SHUTDOWN &&
        Header->SlotState != STRATA_STORE_STATE_CONSUMED) {
        return STRATA_FALSE;
    }
    if (!StrataStoreGuidEquals(Header->StorePartitionGuid, ExpectedStoreGuid)) {
        return STRATA_FALSE;
    }

    for (STRATA_U32 i = 0u; i < (STRATA_U32)sizeof(Header->Reserved); i++) {
        if (Header->Reserved[i] != 0u) {
            return STRATA_FALSE;
        }
    }

    STRATA_U8 calcHash[STRATA_STORE_SHA256_LEN];
    StrataStoreComputeHeaderHash(Header, calcHash);
    if (!StrataStoreDigestEquals(calcHash, Header->HeaderSha256)) {
        return STRATA_FALSE;
    }

    if (Header->SlotSeq == STRATA_U64_MAX) {
        return STRATA_FALSE;
    }

    if (Header->SlotState == STRATA_STORE_STATE_CONSUMED) {
        return (Header->VolumeCount == 0u && Header->DirectoryBytes == 0ULL &&
                Header->PayloadBytes == 0ULL)
                   ? STRATA_TRUE
                   : STRATA_FALSE;
    }

    if (Header->SlotSeq == 0ULL || Header->VolumeCount > STRATA_STORE_MAX_VOLUMES ||
        (Header->VolumeCount == 0u && Header->PayloadBytes != 0ULL)) {
        return STRATA_FALSE;
    }
    if (Header->DirectoryBytes != StrataStoreDirBytesForCount(Header->VolumeCount)) {
        return STRATA_FALSE;
    }
    if ((Header->PayloadBytes & ((STRATA_U64)STRATA_STORE_PAGE_SIZE - 1ULL)) != 0ULL) {
        return STRATA_FALSE;
    }

    STRATA_U64 avail = SlotBytes - (STRATA_U64)STRATA_STORE_PAGE_SIZE;
    if (Header->DirectoryBytes > avail || Header->PayloadBytes > (avail - Header->DirectoryBytes)) {
        return STRATA_FALSE;
    }

    return STRATA_TRUE;
}

_Use_decl_annotations_ void StrataStoreSelectSlot(const STRATA_STORE_SLOT_HEADER *SlotA,
                                                  const STRATA_STORE_SLOT_HEADER *SlotB,
                                                  const STRATA_U8 ExpectedStoreGuid[16],
                                                  STRATA_U64 SlotBytes, STRATA_I32 *OutLoadSlot,
                                                  STRATA_I32 *OutLastSlot, STRATA_U64 *OutMaxSeq)
{
    *OutLoadSlot = -1;
    *OutLastSlot = -1;
    *OutMaxSeq = 0ULL;

    STRATA_BOOL okA = StrataStoreValidateHeader(SlotA, ExpectedStoreGuid, SlotBytes);
    STRATA_BOOL okB = StrataStoreValidateHeader(SlotB, ExpectedStoreGuid, SlotBytes);
    if (!okA && !okB) {
        return;
    }

    STRATA_I32 winnerIdx = -1;
    if (okA && !okB) {
        winnerIdx = 0;
    } else if (!okA && okB) {
        winnerIdx = 1;
    } else if (SlotA->SlotSeq > SlotB->SlotSeq) {
        winnerIdx = 0;
    } else if (SlotB->SlotSeq > SlotA->SlotSeq) {
        winnerIdx = 1;
    } else {
        /* Equal sequence numbers across both slots: fail closed (never guess a winner). */
        *OutMaxSeq = SlotA->SlotSeq;
        *OutLastSlot = (SlotA->SlotSeq == 0ULL) ? -1 : 1;
        return;
    }

    const STRATA_STORE_SLOT_HEADER *winner = (winnerIdx == 0) ? SlotA : SlotB;
    *OutMaxSeq = winner->SlotSeq;
    *OutLastSlot = winnerIdx;
    if (winner->SlotState == STRATA_STORE_STATE_VALID_SHUTDOWN && winner->SlotSeq > 0ULL) {
        *OutLoadSlot = winnerIdx;
    }
}

_Use_decl_annotations_ void
StrataStorePlanConsumedMasks(const STRATA_STORE_SLOT_HEADER *SlotA, STRATA_BOOL SlotAReadOk,
                             const STRATA_STORE_SLOT_HEADER *SlotB, STRATA_BOOL SlotBReadOk,
                             const STRATA_U8 ExpectedStoreGuid[16], STRATA_U64 SlotBytes,
                             STRATA_U32 *OutFirstMask, STRATA_U32 *OutSecondMask,
                             STRATA_U64 *OutSeq)
{
    *OutFirstMask = 0u;
    *OutSecondMask = 0u;
    *OutSeq = 0ULL;

    STRATA_BOOL hasA = (SlotAReadOk && SlotA != NULL) ? STRATA_TRUE : STRATA_FALSE;
    STRATA_BOOL hasB = (SlotBReadOk && SlotB != NULL) ? STRATA_TRUE : STRATA_FALSE;
    if ((!hasA && !hasB) || SlotBytes < (2ULL * (STRATA_U64)STRATA_STORE_PAGE_SIZE) ||
        StrataStoreGuidIsZero(ExpectedStoreGuid)) {
        return;
    }

    STRATA_BOOL validShutdownA = STRATA_FALSE;
    STRATA_U64 seqA = 0ULL;
    if (SlotAReadOk && SlotA != NULL &&
        StrataStoreValidateHeader(SlotA, ExpectedStoreGuid, SlotBytes)) {
        seqA = SlotA->SlotSeq;
        if (SlotA->SlotState == STRATA_STORE_STATE_VALID_SHUTDOWN) {
            validShutdownA = STRATA_TRUE;
        }
    }

    STRATA_BOOL validShutdownB = STRATA_FALSE;
    STRATA_U64 seqB = 0ULL;
    if (SlotBReadOk && SlotB != NULL &&
        StrataStoreValidateHeader(SlotB, ExpectedStoreGuid, SlotBytes)) {
        seqB = SlotB->SlotSeq;
        if (SlotB->SlotState == STRATA_STORE_STATE_VALID_SHUTDOWN) {
            validShutdownB = STRATA_TRUE;
        }
    }

    if (hasA && !hasB) {
        *OutFirstMask = STRATA_STORE_SLOT_MASK_B;
        *OutSecondMask = STRATA_STORE_SLOT_MASK_A;
        *OutSeq = seqA;
        return;
    }
    if (!hasA && hasB) {
        *OutFirstMask = STRATA_STORE_SLOT_MASK_A;
        *OutSecondMask = STRATA_STORE_SLOT_MASK_B;
        *OutSeq = seqB;
        return;
    }

    *OutSeq = (seqA >= seqB) ? seqA : seqB;
    if (validShutdownA && validShutdownB) {
        if (seqB < seqA) {
            *OutFirstMask = STRATA_STORE_SLOT_MASK_B;
            *OutSecondMask = STRATA_STORE_SLOT_MASK_A;
        } else {
            *OutFirstMask = STRATA_STORE_SLOT_MASK_A;
            *OutSecondMask = STRATA_STORE_SLOT_MASK_B;
        }
    } else if (validShutdownA) {
        *OutFirstMask = STRATA_STORE_SLOT_MASK_A;
    } else if (validShutdownB) {
        *OutFirstMask = STRATA_STORE_SLOT_MASK_B;
    }
}

_Use_decl_annotations_ STRATA_BOOL StrataStoreValidateDirectory(const STRATA_U8 *DirBuf,
                                                                STRATA_U64 DirectoryBytes,
                                                                STRATA_U32 VolumeCount,
                                                                STRATA_U64 PayloadBytes,
                                                                STRATA_STORE_VOL_ENTRY *OutEntries)
{
    if (VolumeCount > STRATA_STORE_MAX_VOLUMES ||
        DirectoryBytes != StrataStoreDirBytesForCount(VolumeCount)) {
        return STRATA_FALSE;
    }
    if (VolumeCount == 0u) {
        return (PayloadBytes == 0ULL) ? STRATA_TRUE : STRATA_FALSE;
    }
    if (DirBuf == NULL || OutEntries == NULL) {
        return STRATA_FALSE;
    }

    STRATA_U64 usedDirBytes = (STRATA_U64)VolumeCount * (STRATA_U64)sizeof(STRATA_STORE_VOL_ENTRY);
    for (STRATA_U64 i = usedDirBytes; i < DirectoryBytes; i++) {
        if (DirBuf[i] != 0u) {
            return STRATA_FALSE;
        }
    }

    for (STRATA_U32 i = 0u; i < VolumeCount; i++) {
        STRATA_STORE_VOL_ENTRY entry;
        StrataMemCopy(&entry, DirBuf + ((STRATA_U64)i * (STRATA_U64)sizeof(entry)), sizeof(entry));

        if (StrataStoreGuidIsZero(entry.GptPartitionGuid) ||
            StrataStoreGuidIsZero(entry.ContinuityId) || entry.CurrentEpochId == 0ULL ||
            entry.CurrentEpochId == STRATA_U64_MAX || entry.Reserved0 != 0u ||
            (entry.Flags & ~STRATA_STORE_VOL_ALL_ZERO) != 0u) {
            return STRATA_FALSE;
        }

        STRATA_U64 expBlocks = 0ULL;
        STRATA_U64 expWords = 0ULL;
        STRATA_U64 expBitmapBytes = 0ULL;
        if (!StrataCbtComputeLayout(entry.VolumeSizeBytes, &expBlocks, &expWords,
                                    &expBitmapBytes) ||
            entry.BlockCount != expBlocks) {
            return STRATA_FALSE;
        }

        if ((entry.Flags & STRATA_STORE_VOL_ALL_ZERO) != 0u) {
            if (entry.BitmapOffset != 0ULL || entry.BitmapBytes != 0ULL) {
                return STRATA_FALSE;
            }
        } else {
            if (entry.BitmapBytes != expBitmapBytes || (entry.BitmapOffset & 7ULL) != 0ULL ||
                entry.BitmapOffset > PayloadBytes ||
                entry.BitmapBytes > (PayloadBytes - entry.BitmapOffset)) {
                return STRATA_FALSE;
            }
        }

        for (STRATA_U32 j = 0u; j < i; j++) {
            const STRATA_STORE_VOL_ENTRY *prev = &OutEntries[j];
            if (StrataStoreGuidEquals(prev->GptPartitionGuid, entry.GptPartitionGuid)) {
                return STRATA_FALSE;
            }
            if ((entry.Flags & STRATA_STORE_VOL_ALL_ZERO) == 0u &&
                (prev->Flags & STRATA_STORE_VOL_ALL_ZERO) == 0u) {
                STRATA_U64 aStart = entry.BitmapOffset;
                STRATA_U64 aEnd = aStart + entry.BitmapBytes;
                STRATA_U64 bStart = prev->BitmapOffset;
                STRATA_U64 bEnd = bStart + prev->BitmapBytes;
                if (aStart < bEnd && bStart < aEnd) {
                    return STRATA_FALSE;
                }
            }
        }

        OutEntries[i] = entry;
    }

    return STRATA_TRUE;
}

_Use_decl_annotations_ STRATA_BOOL StrataStoreVerifyBodySha256(
    const STRATA_U8 *DirBuf, STRATA_U64 DirectoryBytes, const STRATA_U8 *PayloadBuf,
    STRATA_U64 PayloadBytes, const STRATA_U8 ExpectedSha256[STRATA_STORE_SHA256_LEN])
{
    if ((DirectoryBytes > 0ULL && DirBuf == NULL) || (PayloadBytes > 0ULL && PayloadBuf == NULL)) {
        return STRATA_FALSE;
    }

    STRATA_SHA256_CTX ctx;
    StrataSha256Init(&ctx);
    if (DirectoryBytes > 0ULL) {
        StrataSha256Update(&ctx, DirBuf, DirectoryBytes);
    }
    if (PayloadBytes > 0ULL) {
        StrataSha256Update(&ctx, PayloadBuf, PayloadBytes);
    }
    STRATA_U8 digest[STRATA_STORE_SHA256_LEN];
    StrataSha256Final(&ctx, digest);
    return StrataStoreDigestEquals(digest, ExpectedSha256);
}
