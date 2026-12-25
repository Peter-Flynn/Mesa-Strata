/* SPDX-License-Identifier: CC0-1.0 */

#include "cbt_core.h"

#define STRATA_EPOCH_CTRL_ACTIVE_MASK 0x1u
#define STRATA_EPOCH_CTRL_MODE_SHIFT 1u
#define STRATA_EPOCH_CTRL_MODE_MASK 0x3u
#define STRATA_EPOCH_CTRL_NO_FLUSH_BIT (1u << 3)

#define STRATA_FLAG_SEQ_SHIFT 8u
#define STRATA_FLAG_SEQ_STEP (1ULL << STRATA_FLAG_SEQ_SHIFT)
#define STRATA_CBT_PERSISTENT_FLAG_MASK (STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED)

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_INLINE STRATA_I32 StrataEpochCtrlPack(
    _In_ STRATA_CBT_MODE Mode, _In_ STRATA_U32 ActiveIdx, _In_ STRATA_BOOL NoFlushBarrier)
{
    STRATA_U32 packed =
        (((STRATA_U32)Mode & STRATA_EPOCH_CTRL_MODE_MASK) << STRATA_EPOCH_CTRL_MODE_SHIFT) |
        (ActiveIdx & STRATA_EPOCH_CTRL_ACTIVE_MASK) |
        (NoFlushBarrier ? STRATA_EPOCH_CTRL_NO_FLUSH_BIT : 0u);
    return (STRATA_I32)packed;
}

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_INLINE STRATA_U32
StrataEpochCtrlActiveIdx(_In_ STRATA_I32 Ctrl)
{
    return (STRATA_U32)Ctrl & STRATA_EPOCH_CTRL_ACTIVE_MASK;
}

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_INLINE STRATA_CBT_MODE
StrataEpochCtrlMode(_In_ STRATA_I32 Ctrl)
{
    return (STRATA_CBT_MODE)(((STRATA_U32)Ctrl >> STRATA_EPOCH_CTRL_MODE_SHIFT) &
                             STRATA_EPOCH_CTRL_MODE_MASK);
}

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_INLINE STRATA_BOOL
StrataEpochCtrlNoFlush(_In_ STRATA_I32 Ctrl)
{
    return (((STRATA_U32)Ctrl & STRATA_EPOCH_CTRL_NO_FLUSH_BIT) != 0u) ? STRATA_TRUE : STRATA_FALSE;
}

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_INLINE STRATA_U64
StrataNextNonZeroU64(_In_ STRATA_U64 Value)
{
    return (Value == STRATA_U64_MAX) ? 1ULL : (Value + 1ULL);
}

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_INLINE void
StrataCbtSetWordBits(_Inout_ STRATA_ATOMIC_U64 *Word, _In_ STRATA_U64 Mask)
{
    /* Avoid cache-line write-invalidate traffic when all target bits are already dirty. */
    STRATA_U64 cur = StrataAtomicLoadU64Relaxed(Word);
    if ((cur & Mask) != Mask) {
        (void)StrataAtomicFetchOrU64AcqRel(Word, Mask);
    }
}

_IRQL_requires_max_(DISPATCH_LEVEL) static void StrataCbtMarkBitsInEpoch(_Inout_updates_(WordCount)
                                                                         STRATA_ATOMIC_U64 *Words,
                                                                         _In_ STRATA_U64 WordCount,
                                                                         _In_ STRATA_U64 FirstBlock,
                                                                         _In_ STRATA_U64 LastBlock)
{
    STRATA_U64 firstWord = FirstBlock >> 6;
    STRATA_U64 lastWord = LastBlock >> 6;
    if (WordCount == 0ULL || firstWord > lastWord || lastWord >= WordCount) {
        return;
    }
    STRATA_U32 startBit = (STRATA_U32)(FirstBlock & 63ULL);
    STRATA_U32 endBit = (STRATA_U32)(LastBlock & 63ULL);

    if (firstWord == lastWord) {
        STRATA_U64 lowMask = STRATA_U64_MAX << startBit;
        STRATA_U64 highMask = STRATA_U64_MAX >> (63u - endBit);
        StrataCbtSetWordBits(&Words[firstWord], lowMask & highMask);
        return;
    }

    StrataCbtSetWordBits(&Words[firstWord], STRATA_U64_MAX << startBit);
    for (STRATA_U64 w = firstWord + 1ULL; w < lastWord; w++) {
        /* Setting all 64 bits is monotonic with concurrent ORs; avoid locked RMW per full word. */
        if (StrataAtomicLoadU64Relaxed(&Words[w]) != STRATA_U64_MAX) {
            StrataAtomicStoreU64Release(&Words[w], STRATA_U64_MAX);
        }
    }
    StrataCbtSetWordBits(&Words[lastWord], STRATA_U64_MAX >> (63u - endBit));
}

_IRQL_requires_max_(DISPATCH_LEVEL) static void
StrataCbtRaisePersistentFlags(_Inout_ STRATA_BITMAP_STATE *State, _In_ STRATA_U32 FlagsToSet)
{
    STRATA_U64 addBits = (STRATA_U64)(FlagsToSet & STRATA_CBT_PERSISTENT_FLAG_MASK);
    STRATA_U64 cur = StrataAtomicLoadU64Acquire(&State->FlagState);
    for (;;) {
        STRATA_U64 desired = (cur | addBits) + STRATA_FLAG_SEQ_STEP;
        if (StrataAtomicCompareExchangeU64AcqRel(&State->FlagState, &cur, desired)) {
            return;
        }
    }
}

_Use_decl_annotations_ STRATA_BOOL StrataCbtComputeLayout(STRATA_U64 VolumeSizeBytes,
                                                          STRATA_U64 *OutBlockCount,
                                                          STRATA_U64 *OutWordCount,
                                                          STRATA_U64 *OutBitmapBytes)
{
    *OutBlockCount = 0;
    *OutWordCount = 0;
    *OutBitmapBytes = 0;

    if (VolumeSizeBytes == 0 || VolumeSizeBytes > STRATA_CBT_MAX_VOLUME_BYTES) {
        return STRATA_FALSE;
    }

    STRATA_U64 blockCount =
        (VolumeSizeBytes + ((STRATA_U64)STRATA_CBT_BLOCK_SIZE - 1ULL)) >> STRATA_CBT_BLOCK_SHIFT;
    STRATA_U64 wordCount = (blockCount + 63ULL) >> 6;
    STRATA_U64 bitmapBytes = wordCount << 3;

    *OutBlockCount = blockCount;
    *OutWordCount = wordCount;
    *OutBitmapBytes = bitmapBytes;
    return STRATA_TRUE;
}

_Use_decl_annotations_ void StrataCbtClearEpoch(STRATA_ATOMIC_U64 *Words, STRATA_U64 WordCount)
{
    for (STRATA_U64 w = 0; w < WordCount; w++) {
        StrataAtomicStoreU64Relaxed(&Words[w], 0ULL);
    }
}

_Use_decl_annotations_ void StrataCbtMergeEpochInto(STRATA_ATOMIC_U64 *DstWords,
                                                    const STRATA_ATOMIC_U64 *SrcWords,
                                                    STRATA_U64 WordCount)
{
    for (STRATA_U64 w = 0; w < WordCount; w++) {
        STRATA_U64 bits = StrataAtomicLoadU64Relaxed(&SrcWords[w]);
        if (bits != 0ULL) {
            StrataCbtSetWordBits(&DstWords[w], bits);
        }
    }
}

_Use_decl_annotations_ void StrataCbtInitState(STRATA_BITMAP_STATE *State,
                                               STRATA_U64 VolumeSizeBytes, STRATA_U64 BlockCount,
                                               STRATA_U64 WordCount, STRATA_U64 BitmapBytes,
                                               STRATA_ATOMIC_U64 *BackingBuffer,
                                               STRATA_U32 InitialFlags)
{
    State->VolumeSizeBytes = VolumeSizeBytes;
    State->BlockCount = BlockCount;
    State->WordCount = WordCount;
    State->BitmapBytes = BitmapBytes;
    State->Epochs[0] = BackingBuffer;
    State->Epochs[1] = BackingBuffer + WordCount;

    StrataCbtClearEpoch(State->Epochs[0], WordCount);
    StrataCbtClearEpoch(State->Epochs[1], WordCount);

    StrataAtomicStoreI32Release(&State->EpochControl,
                                StrataEpochCtrlPack(STRATA_MODE_NORMAL, 0u, STRATA_FALSE));
    StrataAtomicStoreI32Release(&State->FlushObserved, 0);
    StrataAtomicStoreU64Release(&State->FlagState,
                                (STRATA_U64)(InitialFlags & STRATA_CBT_PERSISTENT_FLAG_MASK));

    /* Epoch IDs and ArmTokens start at 1 so zero-initialized IOCTL inputs never match. */
    State->CurrentEpochId = 1ULL;
    State->FrozenEpochId = 0ULL;
    State->ArmToken = 0ULL;
    State->ArmInvalidationSeq = 0ULL;
}

_Use_decl_annotations_ STRATA_CBT_MODE StrataCbtGetMode(const STRATA_BITMAP_STATE *State)
{
    return StrataEpochCtrlMode(StrataAtomicLoadI32Acquire(&State->EpochControl));
}

_Use_decl_annotations_ STRATA_U32 StrataCbtQueryFlags(const STRATA_BITMAP_STATE *State)
{
    STRATA_U64 flagSnap = StrataAtomicLoadU64Acquire(&State->FlagState);
    STRATA_I32 ctrl = StrataAtomicLoadI32Acquire(&State->EpochControl);
    STRATA_U32 flags = (STRATA_U32)(flagSnap & STRATA_CBT_PERSISTENT_FLAG_MASK);
    STRATA_CBT_MODE mode = StrataEpochCtrlMode(ctrl);

    if (mode == STRATA_MODE_DUAL_MARK) {
        flags |= STRATA_VOL_FLAG_ARMED;
    } else if (mode == STRATA_MODE_FROZEN_WAITING_ACK) {
        flags |= STRATA_VOL_FLAG_FROZEN;
        if (StrataEpochCtrlNoFlush(ctrl)) {
            flags |= STRATA_VOL_FLAG_NO_FLUSH_BARRIER;
        }
    }
    return flags;
}

_Use_decl_annotations_ STRATA_BOOL StrataCbtMarkRange(STRATA_BITMAP_STATE *State,
                                                      STRATA_U64 ByteOffset, STRATA_U64 ByteLength)
{
    if (ByteLength == 0ULL) {
        return STRATA_FALSE;
    }

    STRATA_U64 volSize = State->VolumeSizeBytes;
    STRATA_BOOL overflow = STRATA_FALSE;
    STRATA_U64 endByte;

    if (ByteOffset < volSize && ByteLength <= volSize - ByteOffset && State->BlockCount > 0ULL) {
        endByte = ByteOffset + ByteLength;
    } else {
        StrataCbtRaisePersistentFlags(State,
                                      STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED);
        if (State->BlockCount == 0ULL || ByteOffset >= volSize) {
            return STRATA_TRUE;
        }
        overflow = STRATA_TRUE;
        endByte = volSize;
    }

    STRATA_U64 firstBlock = ByteOffset >> STRATA_CBT_BLOCK_SHIFT;
    STRATA_U64 lastBlock = (endByte - 1ULL) >> STRATA_CBT_BLOCK_SHIFT;
    if (lastBlock >= State->BlockCount) {
        lastBlock = State->BlockCount - 1ULL;
    }
    if (firstBlock > lastBlock) {
        return overflow;
    }

    STRATA_I32 ctrl = StrataAtomicLoadI32Acquire(&State->EpochControl);
    STRATA_U32 activeIdx = StrataEpochCtrlActiveIdx(ctrl);
    STRATA_CBT_MODE mode = StrataEpochCtrlMode(ctrl);

    StrataCbtMarkBitsInEpoch(State->Epochs[activeIdx], State->WordCount, firstBlock, lastBlock);
    if (mode == STRATA_MODE_DUAL_MARK) {
        StrataCbtMarkBitsInEpoch(State->Epochs[activeIdx ^ 1u], State->WordCount, firstBlock,
                                 lastBlock);
    }

    return overflow;
}

_Use_decl_annotations_ STRATA_BOOL StrataCbtOnVolsnapFlush(STRATA_BITMAP_STATE *State)
{
    STRATA_I32 ctrl = StrataAtomicLoadI32Acquire(&State->EpochControl);
    if (StrataEpochCtrlMode(ctrl) != STRATA_MODE_DUAL_MARK) {
        return STRATA_FALSE;
    }
    StrataAtomicStoreI32Release(&State->FlushObserved, 1);
    return STRATA_TRUE;
}

_Use_decl_annotations_ void StrataCbtResetFlushObserved(STRATA_BITMAP_STATE *State)
{
    StrataAtomicStoreI32Release(&State->FlushObserved, 0);
}

_Use_decl_annotations_ STRATA_BOOL StrataCbtBeginArm(STRATA_BITMAP_STATE *State,
                                                     STRATA_U64 *OutArmToken,
                                                     STRATA_U64 *OutActiveEpochId,
                                                     STRATA_U32 *OutFlags)
{
    *OutArmToken = 0ULL;
    *OutActiveEpochId = 0ULL;
    *OutFlags = 0u;

    STRATA_I32 ctrl = StrataAtomicLoadI32Acquire(&State->EpochControl);
    STRATA_CBT_MODE mode = StrataEpochCtrlMode(ctrl);
    STRATA_U32 activeIdx = StrataEpochCtrlActiveIdx(ctrl);
    STRATA_U32 standbyIdx = activeIdx ^ 1u;

    if (mode == STRATA_MODE_DUAL_MARK) {
        return STRATA_FALSE;
    }

    if (mode == STRATA_MODE_FROZEN_WAITING_ACK) {
        /* Preserve uncommitted frozen bits before reusing the frozen buffer as standby. */
        StrataCbtMergeEpochInto(State->Epochs[activeIdx], State->Epochs[standbyIdx],
                                State->WordCount);
        State->FrozenEpochId = 0ULL;
    }

    StrataCbtClearEpoch(State->Epochs[standbyIdx], State->WordCount);
    StrataAtomicStoreI32Relaxed(&State->FlushObserved, 0);

    /* Snapshot before publishing DUAL_MARK so invalidations during DUAL_MARK/FROZEN survive Ack. */
    State->ArmInvalidationSeq =
        StrataAtomicLoadU64Acquire(&State->FlagState) >> STRATA_FLAG_SEQ_SHIFT;

    /* Release publishes the zeroed standby epoch and cleared FlushObserved to writers. */
    StrataAtomicStoreI32Release(
        &State->EpochControl, StrataEpochCtrlPack(STRATA_MODE_DUAL_MARK, activeIdx, STRATA_FALSE));

    State->ArmToken = StrataNextNonZeroU64(State->ArmToken);
    *OutArmToken = State->ArmToken;
    *OutActiveEpochId = State->CurrentEpochId;
    *OutFlags = StrataCbtQueryFlags(State);
    return STRATA_TRUE;
}

_Use_decl_annotations_ STRATA_BOOL StrataCbtFreezeEpoch(STRATA_BITMAP_STATE *State,
                                                        STRATA_U64 ArmToken, STRATA_U64 *OutEpochId,
                                                        STRATA_U32 *OutEpochFlags)
{
    *OutEpochId = 0ULL;
    *OutEpochFlags = 0u;

    STRATA_I32 ctrl = StrataAtomicLoadI32Acquire(&State->EpochControl);
    if (StrataEpochCtrlMode(ctrl) != STRATA_MODE_DUAL_MARK || ArmToken == 0ULL ||
        ArmToken != State->ArmToken) {
        return STRATA_FALSE;
    }

    STRATA_U32 oldIdx = StrataEpochCtrlActiveIdx(ctrl);
    STRATA_U32 newIdx = oldIdx ^ 1u;
    STRATA_BOOL noFlush =
        (StrataAtomicLoadI32Acquire(&State->FlushObserved) == 0) ? STRATA_TRUE : STRATA_FALSE;
    STRATA_U64 flagSnap = StrataAtomicLoadU64Acquire(&State->FlagState);

    STRATA_U32 epochFlags = (STRATA_U32)(flagSnap & STRATA_CBT_PERSISTENT_FLAG_MASK) |
                            STRATA_VOL_FLAG_FROZEN |
                            (noFlush ? STRATA_VOL_FLAG_NO_FLUSH_BARRIER : 0u);

    State->FrozenEpochId = State->CurrentEpochId;
    State->CurrentEpochId = StrataNextNonZeroU64(State->CurrentEpochId);

    StrataAtomicStoreI32Release(
        &State->EpochControl, StrataEpochCtrlPack(STRATA_MODE_FROZEN_WAITING_ACK, newIdx, noFlush));

    *OutEpochId = State->FrozenEpochId;
    *OutEpochFlags = epochFlags;
    return STRATA_TRUE;
}

_Success_(return != STRATA_FALSE) _Must_inspect_result_
_IRQL_requires_max_(PASSIVE_LEVEL) static STRATA_BOOL
StrataCbtCopyEpochBytes(_In_reads_(WordCount) const STRATA_ATOMIC_U64 *Words,
                        _In_ STRATA_U64 WordCount, _In_ STRATA_U64 BitmapBytes,
                        _In_ STRATA_U64 ByteOffset,
                        _Out_writes_bytes_to_opt_(OutCapacity, *OutBytesCopied)
                        STRATA_U8 *OutBuffer,
                        _In_ STRATA_U64 OutCapacity, _Out_ STRATA_U64 *OutBytesCopied)
{
    *OutBytesCopied = 0ULL;
    if (WordCount > (STRATA_U64_MAX >> 3) || BitmapBytes > (WordCount << 3) ||
        ByteOffset > BitmapBytes) {
        return STRATA_FALSE;
    }

    STRATA_U64 remaining = BitmapBytes - ByteOffset;
    STRATA_U64 toCopy = (OutCapacity < remaining) ? OutCapacity : remaining;
    if (toCopy == 0ULL) {
        return STRATA_TRUE;
    }
    if (OutBuffer == NULL) {
        return STRATA_FALSE;
    }

    STRATA_U64 copied = 0ULL;
    while (copied < toCopy) {
        STRATA_U64 pos = ByteOffset + copied;
        STRATA_U64 wordIdx = pos >> 3;
        if (wordIdx >= WordCount) {
            return STRATA_FALSE;
        }
        STRATA_U32 lane = (STRATA_U32)(pos & 7ULL);
        STRATA_U64 word = StrataAtomicLoadU64Relaxed(&Words[wordIdx]);

        if (lane == 0u && (toCopy - copied) >= 8ULL) {
            STRATA_U8 *dst = OutBuffer + copied;
            dst[0] = (STRATA_U8)(word & 0xFFu);
            dst[1] = (STRATA_U8)((word >> 8u) & 0xFFu);
            dst[2] = (STRATA_U8)((word >> 16u) & 0xFFu);
            dst[3] = (STRATA_U8)((word >> 24u) & 0xFFu);
            dst[4] = (STRATA_U8)((word >> 32u) & 0xFFu);
            dst[5] = (STRATA_U8)((word >> 40u) & 0xFFu);
            dst[6] = (STRATA_U8)((word >> 48u) & 0xFFu);
            dst[7] = (STRATA_U8)((word >> 56u) & 0xFFu);
            copied += 8ULL;
            continue;
        }

        STRATA_U64 avail = 8ULL - (STRATA_U64)lane;
        STRATA_U64 step = (toCopy - copied < avail) ? (toCopy - copied) : avail;
        for (STRATA_U64 i = 0; i < step; i++) {
            OutBuffer[copied + i] = (STRATA_U8)((word >> ((lane + (STRATA_U32)i) * 8u)) & 0xFFu);
        }
        copied += step;
    }

    *OutBytesCopied = copied;
    return STRATA_TRUE;
}

_Use_decl_annotations_ STRATA_BOOL StrataCbtReadFrozenChunk(
    const STRATA_BITMAP_STATE *State, STRATA_U64 EpochId, STRATA_U64 ByteOffset,
    STRATA_U8 *OutBuffer, STRATA_U64 OutCapacity, STRATA_U64 *OutBytesCopied)
{
    *OutBytesCopied = 0ULL;

    STRATA_I32 ctrl = StrataAtomicLoadI32Acquire(&State->EpochControl);
    if (StrataEpochCtrlMode(ctrl) != STRATA_MODE_FROZEN_WAITING_ACK || EpochId == 0ULL ||
        EpochId != State->FrozenEpochId) {
        return STRATA_FALSE;
    }

    const STRATA_ATOMIC_U64 *words = State->Epochs[StrataEpochCtrlActiveIdx(ctrl) ^ 1u];
    return StrataCbtCopyEpochBytes(words, State->WordCount, State->BitmapBytes, ByteOffset,
                                   OutBuffer, OutCapacity, OutBytesCopied);
}

_Use_decl_annotations_ STRATA_BOOL StrataCbtAckCommit(STRATA_BITMAP_STATE *State,
                                                      STRATA_U64 EpochId)
{
    STRATA_I32 ctrl = StrataAtomicLoadI32Acquire(&State->EpochControl);
    if (StrataEpochCtrlMode(ctrl) != STRATA_MODE_FROZEN_WAITING_ACK || EpochId == 0ULL ||
        EpochId != State->FrozenEpochId) {
        return STRATA_FALSE;
    }

    STRATA_U32 activeIdx = StrataEpochCtrlActiveIdx(ctrl);
    STRATA_U32 frozenIdx = activeIdx ^ 1u;

    StrataCbtClearEpoch(State->Epochs[frozenIdx], State->WordCount);
    State->FrozenEpochId = 0ULL;
    StrataAtomicStoreI32Relaxed(&State->FlushObserved, 0);
    StrataAtomicStoreI32Release(&State->EpochControl,
                                StrataEpochCtrlPack(STRATA_MODE_NORMAL, activeIdx, STRATA_FALSE));

    /* Only clear OVERFLOW/RESYNC_REQUIRED if no invalidation occurred after BeginArm. */
    STRATA_U64 cur = StrataAtomicLoadU64Acquire(&State->FlagState);
    while ((cur >> STRATA_FLAG_SEQ_SHIFT) == State->ArmInvalidationSeq) {
        STRATA_U64 desired = cur & ~(STRATA_U64)STRATA_CBT_PERSISTENT_FLAG_MASK;
        if (desired == cur ||
            StrataAtomicCompareExchangeU64AcqRel(&State->FlagState, &cur, desired)) {
            break;
        }
    }

    return STRATA_TRUE;
}

_Use_decl_annotations_ void StrataCbtAbortMerge(STRATA_BITMAP_STATE *State,
                                                STRATA_BOOL *OutNeedsDrain)
{
    STRATA_BOOL needsDrain = STRATA_FALSE;
    STRATA_I32 ctrl = StrataAtomicLoadI32Acquire(&State->EpochControl);
    STRATA_CBT_MODE mode = StrataEpochCtrlMode(ctrl);
    STRATA_U32 activeIdx = StrataEpochCtrlActiveIdx(ctrl);

    if (mode == STRATA_MODE_FROZEN_WAITING_ACK) {
        STRATA_U32 frozenIdx = activeIdx ^ 1u;
        StrataCbtMergeEpochInto(State->Epochs[activeIdx], State->Epochs[frozenIdx],
                                State->WordCount);
        StrataCbtClearEpoch(State->Epochs[frozenIdx], State->WordCount);
        State->FrozenEpochId = 0ULL;
        StrataAtomicStoreI32Relaxed(&State->FlushObserved, 0);
        StrataAtomicStoreI32Release(
            &State->EpochControl, StrataEpochCtrlPack(STRATA_MODE_NORMAL, activeIdx, STRATA_FALSE));
    } else if (mode == STRATA_MODE_DUAL_MARK) {
        /*
         * ActiveIdx already received every write made during DUAL_MARK. Flip back to NORMAL
         * without touching standby; caller drains pre-abort writers before clearing standby.
         */
        StrataAtomicStoreI32Relaxed(&State->FlushObserved, 0);
        StrataAtomicStoreI32Release(
            &State->EpochControl, StrataEpochCtrlPack(STRATA_MODE_NORMAL, activeIdx, STRATA_FALSE));
        needsDrain = STRATA_TRUE;
    }

    if (OutNeedsDrain != NULL) {
        *OutNeedsDrain = needsDrain;
    }
}

_Use_decl_annotations_ void StrataCbtClearStandby(STRATA_BITMAP_STATE *State)
{
    STRATA_I32 ctrl = StrataAtomicLoadI32Acquire(&State->EpochControl);
    if (StrataEpochCtrlMode(ctrl) != STRATA_MODE_NORMAL) {
        return;
    }
    STRATA_U32 standbyIdx = StrataEpochCtrlActiveIdx(ctrl) ^ 1u;
    StrataCbtClearEpoch(State->Epochs[standbyIdx], State->WordCount);
}

_Use_decl_annotations_ void StrataCbtMarkResyncRequired(STRATA_BITMAP_STATE *State)
{
    StrataCbtRaisePersistentFlags(State, STRATA_VOL_FLAG_RESYNC_REQUIRED);
}

_Use_decl_annotations_ STRATA_BOOL StrataCbtResetBaseline(STRATA_BITMAP_STATE *State,
                                                          STRATA_U32 NewFlags)
{
    STRATA_I32 ctrl = StrataAtomicLoadI32Acquire(&State->EpochControl);
    if (StrataEpochCtrlMode(ctrl) != STRATA_MODE_NORMAL) {
        return STRATA_FALSE;
    }

    StrataCbtClearEpoch(State->Epochs[0], State->WordCount);
    StrataCbtClearEpoch(State->Epochs[1], State->WordCount);
    State->FrozenEpochId = 0ULL;
    StrataAtomicStoreI32Release(&State->FlushObserved, 0);
    State->CurrentEpochId = StrataNextNonZeroU64(State->CurrentEpochId);

    STRATA_U64 newBits = (STRATA_U64)(NewFlags & STRATA_CBT_PERSISTENT_FLAG_MASK);
    STRATA_U64 cur = StrataAtomicLoadU64Acquire(&State->FlagState);
    for (;;) {
        STRATA_U64 nextSeq = (cur & ~(STRATA_U64)0xFFULL) + STRATA_FLAG_SEQ_STEP;
        if (StrataAtomicCompareExchangeU64AcqRel(&State->FlagState, &cur, nextSeq | newBits)) {
            break;
        }
    }

    return STRATA_TRUE;
}

_Use_decl_annotations_ void StrataCbtCopyForResize(STRATA_BITMAP_STATE *NewState,
                                                   const STRATA_BITMAP_STATE *OldState)
{
    STRATA_U64 validBlocks =
        (OldState->BlockCount < NewState->BlockCount) ? OldState->BlockCount : NewState->BlockCount;
    STRATA_U64 copyWords = (validBlocks + 63ULL) >> 6;
    STRATA_U32 tailBits = (STRATA_U32)(validBlocks & 63ULL);

    STRATA_I32 oldCtrl = StrataAtomicLoadI32Acquire(&OldState->EpochControl);
    STRATA_U32 oldActive = StrataEpochCtrlActiveIdx(oldCtrl);
    STRATA_CBT_MODE oldMode = StrataEpochCtrlMode(oldCtrl);

    STRATA_I32 newCtrl = StrataAtomicLoadI32Acquire(&NewState->EpochControl);
    STRATA_U32 newActive = StrataEpochCtrlActiveIdx(newCtrl);
    STRATA_CBT_MODE newMode = StrataEpochCtrlMode(newCtrl);

    for (STRATA_U64 w = 0; w < copyWords; w++) {
        STRATA_U64 bits = StrataAtomicLoadU64Relaxed(&OldState->Epochs[oldActive][w]);
        if (oldMode != STRATA_MODE_NORMAL) {
            bits |= StrataAtomicLoadU64Relaxed(&OldState->Epochs[oldActive ^ 1u][w]);
        }
        if (tailBits != 0u && w == copyWords - 1ULL) {
            bits &= (1ULL << tailBits) - 1ULL;
        }
        if (bits != 0ULL) {
            StrataCbtSetWordBits(&NewState->Epochs[newActive][w], bits);
            if (newMode == STRATA_MODE_DUAL_MARK) {
                StrataCbtSetWordBits(&NewState->Epochs[newActive ^ 1u][w], bits);
            }
        }
    }

    if (NewState->CurrentEpochId <= OldState->CurrentEpochId) {
        NewState->CurrentEpochId = StrataNextNonZeroU64(OldState->CurrentEpochId);
    }
    if (NewState->ArmToken <= OldState->ArmToken) {
        NewState->ArmToken = StrataNextNonZeroU64(OldState->ArmToken);
    }

    StrataCbtMarkResyncRequired(NewState);
}

_Use_decl_annotations_ STRATA_BOOL StrataCbtIsActiveEpochAllZero(const STRATA_BITMAP_STATE *State)
{
    STRATA_I32 ctrl = StrataAtomicLoadI32Acquire(&State->EpochControl);
    if (StrataEpochCtrlMode(ctrl) != STRATA_MODE_NORMAL) {
        return STRATA_FALSE;
    }
    const STRATA_ATOMIC_U64 *words = State->Epochs[StrataEpochCtrlActiveIdx(ctrl)];
    for (STRATA_U64 w = 0; w < State->WordCount; w++) {
        if (StrataAtomicLoadU64Relaxed(&words[w]) != 0ULL) {
            return STRATA_FALSE;
        }
    }
    return STRATA_TRUE;
}

_Use_decl_annotations_ STRATA_BOOL StrataCbtReadActiveChunk(const STRATA_BITMAP_STATE *State,
                                                            STRATA_U64 ByteOffset,
                                                            STRATA_U8 *OutBuffer,
                                                            STRATA_U64 OutCapacity,
                                                            STRATA_U64 *OutBytesCopied)
{
    *OutBytesCopied = 0ULL;

    STRATA_I32 ctrl = StrataAtomicLoadI32Acquire(&State->EpochControl);
    if (StrataEpochCtrlMode(ctrl) != STRATA_MODE_NORMAL) {
        return STRATA_FALSE;
    }
    const STRATA_ATOMIC_U64 *words = State->Epochs[StrataEpochCtrlActiveIdx(ctrl)];
    return StrataCbtCopyEpochBytes(words, State->WordCount, State->BitmapBytes, ByteOffset,
                                   OutBuffer, OutCapacity, OutBytesCopied);
}

_Use_decl_annotations_ STRATA_BOOL StrataCbtMergePersisted(
    STRATA_BITMAP_STATE *State, STRATA_U64 ExpectedBlockCount, STRATA_U64 SavedEpochId,
    const STRATA_U8 *BitmapData, STRATA_U64 BitmapBytes, STRATA_BOOL AllZero)
{
    if (SavedEpochId == 0ULL || SavedEpochId == STRATA_U64_MAX || State->BlockCount == 0ULL ||
        State->BlockCount != ExpectedBlockCount || State->CurrentEpochId != 1ULL) {
        return STRATA_FALSE;
    }

    if (AllZero) {
        if (BitmapBytes != 0ULL) {
            return STRATA_FALSE;
        }
    } else if (BitmapData == NULL || BitmapBytes != State->BitmapBytes) {
        return STRATA_FALSE;
    }

    STRATA_I32 ctrl = StrataAtomicLoadI32Acquire(&State->EpochControl);
    if (StrataEpochCtrlMode(ctrl) != STRATA_MODE_NORMAL) {
        return STRATA_FALSE;
    }

    /* Reject if any overflow or resync invalidation already occurred after fresh init. */
    STRATA_U64 initialFlags = StrataAtomicLoadU64Acquire(&State->FlagState);
    if ((initialFlags >> STRATA_FLAG_SEQ_SHIFT) != 0ULL) {
        return STRATA_FALSE;
    }

    if (!AllZero) {
        STRATA_ATOMIC_U64 *dstWords = State->Epochs[StrataEpochCtrlActiveIdx(ctrl)];
        STRATA_U32 tailBits = (STRATA_U32)(State->BlockCount & 63ULL);
        for (STRATA_U64 w = 0; w < State->WordCount; w++) {
            const STRATA_U8 *p = BitmapData + (w << 3);
            STRATA_U64 word = ((STRATA_U64)p[0]) | ((STRATA_U64)p[1] << 8u) |
                              ((STRATA_U64)p[2] << 16u) | ((STRATA_U64)p[3] << 24u) |
                              ((STRATA_U64)p[4] << 32u) | ((STRATA_U64)p[5] << 40u) |
                              ((STRATA_U64)p[6] << 48u) | ((STRATA_U64)p[7] << 56u);
            if (tailBits != 0u && w == State->WordCount - 1ULL) {
                word &= (1ULL << tailBits) - 1ULL;
            }
            if (word != 0ULL) {
                StrataCbtSetWordBits(&dstWords[w], word);
            }
        }
    }

    /*
     * Clear ONLY RESYNC_REQUIRED while invalidation seq remains 0 so any pre-existing or
     * concurrent OVERFLOW (or concurrent resize/resync raising seq > 0) stays preserved.
     * If a concurrent invalidation raised seq > 0 during the bitmap copy, fail closed so callers
     * do not record persisted continuity or clear RESYNC_REQUIRED.
     */
    STRATA_U64 cur = StrataAtomicLoadU64Acquire(&State->FlagState);
    for (;;) {
        if ((cur >> STRATA_FLAG_SEQ_SHIFT) != 0ULL) {
            return STRATA_FALSE;
        }
        STRATA_U64 desired = cur & ~(STRATA_U64)STRATA_VOL_FLAG_RESYNC_REQUIRED;
        if (desired == cur ||
            StrataAtomicCompareExchangeU64AcqRel(&State->FlagState, &cur, desired)) {
            break;
        }
    }

    State->CurrentEpochId = SavedEpochId;
    return STRATA_TRUE;
}
