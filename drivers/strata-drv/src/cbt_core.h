/* SPDX-License-Identifier: CC0-1.0 */

#ifndef STRATA_CBT_CORE_H
#define STRATA_CBT_CORE_H

/*
 * Lock-free 64 KiB dual-epoch dirty bitmap and snapshot-barrier state machine.
 *
 * Concurrency contract between cbt_core and the KMDF driver (or host tests):
 * - Writers call StrataCbtMarkRange() and StrataCbtOnVolsnapFlush() at <= DISPATCH_LEVEL
 *   under write-path rundown protection, without taking StateLock.
 * - Control transitions (BeginArm, FreezeEpoch, ReadFrozenChunk, AckCommit, AbortMerge,
 *   ClearStandby, ResetBaseline, CopyForResize) run at PASSIVE_LEVEL under StateLock.
 * - EpochControl packs (Mode, ActiveIdx) into one 32-bit atomic word so writers observe
 *   a consistent pair in a single Acquire load.
 * - FlagState packs persistent STRATA_VOL_FLAG_* bits (bits 0..7) and a 56-bit monotonic
 *   invalidation sequence (bits 8..63) into one 64-bit atomic word so AckCommit cannot
 *   clear an OVERFLOW or RESYNC_REQUIRED bit raised after FreezeEpoch.
 * - Caller MUST run a write-path rundown drain:
 *   1. After StrataCbtBeginArm() (then call StrataCbtResetFlushObserved()) before returning
 *      to userspace, so pre-arm writers finish before VSS DoSnapshotSet starts.
 *   2. After StrataCbtFreezeEpoch() before reading the frozen bitmap or acknowledging it,
 *      so dual-mark writers finish before the frozen epoch becomes immutable.
 *   3. After StrataCbtAbortMerge() reports OutNeedsDrain == TRUE (DUAL_MARK -> NORMAL),
 *      before calling StrataCbtClearStandby() or re-arming.
 *   4. After swapping ActiveState on resize and before calling StrataCbtCopyForResize().
 */

#include "strata_cbt_ioctl.h"

#if defined(_MSC_VER)
#define STRATA_INLINE static __inline
#else
#define STRATA_INLINE static inline
#endif

#define STRATA_U64_MAX (~(STRATA_U64)0ULL)

#if defined(_KERNEL_MODE)
typedef LONG STRATA_I32;
typedef volatile LONG STRATA_ATOMIC_I32;
typedef volatile LONG64 STRATA_ATOMIC_U64;
typedef BOOLEAN STRATA_BOOL;
#define STRATA_TRUE TRUE
#define STRATA_FALSE FALSE
#else
#include <stdatomic.h>
#include <stdbool.h>
typedef int32_t STRATA_I32;
typedef _Atomic int32_t STRATA_ATOMIC_I32;
typedef _Atomic uint64_t STRATA_ATOMIC_U64;
typedef bool STRATA_BOOL;
#define STRATA_TRUE true
#define STRATA_FALSE false

#ifndef PASSIVE_LEVEL
#define PASSIVE_LEVEL 0
#endif
#ifndef DISPATCH_LEVEL
#define DISPATCH_LEVEL 2
#endif
#ifndef _In_
#define _In_
#endif
#ifndef _In_opt_
#define _In_opt_
#endif
#ifndef _Out_
#define _Out_
#endif
#ifndef _Out_opt_
#define _Out_opt_
#endif
#ifndef _Inout_
#define _Inout_
#endif
#ifndef _In_reads_
#define _In_reads_(size)
#endif
#ifndef _Out_writes_all_
#define _Out_writes_all_(size)
#endif
#ifndef _Inout_updates_
#define _Inout_updates_(size)
#endif
#ifndef _Out_writes_bytes_to_opt_
#define _Out_writes_bytes_to_opt_(size, count)
#endif
#ifndef _Must_inspect_result_
#define _Must_inspect_result_
#endif
#ifndef _Use_decl_annotations_
#define _Use_decl_annotations_
#endif
#ifndef _IRQL_requires_max_
#define _IRQL_requires_max_(irql)
#endif
#ifndef _IRQL_requires_
#define _IRQL_requires_(irql)
#endif
#endif

STRATA_STATIC_ASSERT(sizeof(STRATA_ATOMIC_I32) == 4, "STRATA_ATOMIC_I32 must be 32-bit");
STRATA_STATIC_ASSERT(sizeof(STRATA_ATOMIC_U64) == 8, "STRATA_ATOMIC_U64 must be 64-bit");

#ifdef __cplusplus
extern "C" {
#endif

STRATA_INLINE STRATA_U64 StrataAtomicLoadU64Relaxed(_In_ const STRATA_ATOMIC_U64 *Target)
{
#if defined(_KERNEL_MODE)
    return (STRATA_U64)ReadNoFence64(Target);
#else
    return atomic_load_explicit(Target, memory_order_relaxed);
#endif
}

STRATA_INLINE STRATA_U64 StrataAtomicLoadU64Acquire(_In_ const STRATA_ATOMIC_U64 *Target)
{
#if defined(_KERNEL_MODE)
    return (STRATA_U64)ReadAcquire64(Target);
#else
    return atomic_load_explicit(Target, memory_order_acquire);
#endif
}

STRATA_INLINE void StrataAtomicStoreU64Relaxed(_Out_ STRATA_ATOMIC_U64 *Target,
                                               _In_ STRATA_U64 Value)
{
#if defined(_KERNEL_MODE)
    WriteNoFence64(Target, (LONG64)Value);
#else
    atomic_store_explicit(Target, Value, memory_order_relaxed);
#endif
}

STRATA_INLINE void StrataAtomicStoreU64Release(_Out_ STRATA_ATOMIC_U64 *Target,
                                               _In_ STRATA_U64 Value)
{
#if defined(_KERNEL_MODE)
    WriteRelease64(Target, (LONG64)Value);
#else
    atomic_store_explicit(Target, Value, memory_order_release);
#endif
}

STRATA_INLINE STRATA_U64 StrataAtomicFetchOrU64AcqRel(_Inout_ STRATA_ATOMIC_U64 *Target,
                                                      _In_ STRATA_U64 Mask)
{
#if defined(_KERNEL_MODE)
    return (STRATA_U64)InterlockedOr64(Target, (LONG64)Mask);
#else
    return atomic_fetch_or_explicit(Target, Mask, memory_order_acq_rel);
#endif
}

STRATA_INLINE STRATA_BOOL StrataAtomicCompareExchangeU64AcqRel(_Inout_ STRATA_ATOMIC_U64 *Target,
                                                               _Inout_ STRATA_U64 *Expected,
                                                               _In_ STRATA_U64 Desired)
{
#if defined(_KERNEL_MODE)
    LONG64 prev = InterlockedCompareExchange64(Target, (LONG64)Desired, (LONG64)(*Expected));
    if ((STRATA_U64)prev == *Expected) {
        return STRATA_TRUE;
    }
    *Expected = (STRATA_U64)prev;
    return STRATA_FALSE;
#else
    return atomic_compare_exchange_weak_explicit(Target, Expected, Desired, memory_order_acq_rel,
                                                 memory_order_acquire);
#endif
}

STRATA_INLINE STRATA_I32 StrataAtomicLoadI32Acquire(_In_ const STRATA_ATOMIC_I32 *Target)
{
#if defined(_KERNEL_MODE)
    return ReadAcquire(Target);
#else
    return atomic_load_explicit(Target, memory_order_acquire);
#endif
}

STRATA_INLINE void StrataAtomicStoreI32Relaxed(_Out_ STRATA_ATOMIC_I32 *Target,
                                               _In_ STRATA_I32 Value)
{
#if defined(_KERNEL_MODE)
    WriteNoFence(Target, Value);
#else
    atomic_store_explicit(Target, Value, memory_order_relaxed);
#endif
}

STRATA_INLINE void StrataAtomicStoreI32Release(_Out_ STRATA_ATOMIC_I32 *Target,
                                               _In_ STRATA_I32 Value)
{
#if defined(_KERNEL_MODE)
    WriteRelease(Target, Value);
#else
    atomic_store_explicit(Target, Value, memory_order_release);
#endif
}

typedef enum _STRATA_CBT_MODE {
    STRATA_MODE_NORMAL = 0,
    STRATA_MODE_DUAL_MARK = 1,
    STRATA_MODE_FROZEN_WAITING_ACK = 2
} STRATA_CBT_MODE;

typedef struct _STRATA_BITMAP_STATE {
    STRATA_U64 VolumeSizeBytes;
    STRATA_U64 BlockCount;
    STRATA_U64 WordCount;
    STRATA_U64 BitmapBytes;
    /* Caller-owned contiguous 2 * WordCount NonPagedNx buffer split into two epochs. */
    STRATA_ATOMIC_U64 *Epochs[2];
    /* Bit 0: ActiveIdx (0 or 1); bits 1..2: STRATA_CBT_MODE; bit 3: FrozenNoFlushBarrier. */
    STRATA_ATOMIC_I32 EpochControl;
    STRATA_ATOMIC_I32 FlushObserved;
    /* Bits 0..7: persistent STRATA_VOL_FLAG_* bits; bits 8..63: monotonic invalidation seq. */
    STRATA_ATOMIC_U64 FlagState;
    STRATA_U64 CurrentEpochId;
    STRATA_U64 FrozenEpochId;
    STRATA_U64 ArmToken;
    STRATA_U64 FrozenInvalidationSeq;
} STRATA_BITMAP_STATE;

_Must_inspect_result_ _IRQL_requires_max_(DISPATCH_LEVEL) STRATA_BOOL
StrataCbtComputeLayout(_In_ STRATA_U64 VolumeSizeBytes, _Out_ STRATA_U64 *OutBlockCount,
                       _Out_ STRATA_U64 *OutWordCount, _Out_ STRATA_U64 *OutBitmapBytes);

_IRQL_requires_max_(DISPATCH_LEVEL) void StrataCbtInitState(
    _Out_ STRATA_BITMAP_STATE *State, _In_ STRATA_U64 VolumeSizeBytes, _In_ STRATA_U64 BlockCount,
    _In_ STRATA_U64 WordCount, _In_ STRATA_U64 BitmapBytes,
    _Out_writes_all_(2 * WordCount) STRATA_ATOMIC_U64 *BackingBuffer, _In_ STRATA_U32 InitialFlags);

_IRQL_requires_max_(DISPATCH_LEVEL) void StrataCbtClearEpoch(_Out_writes_all_(WordCount)
                                                                 STRATA_ATOMIC_U64 *Words,
                                                             _In_ STRATA_U64 WordCount);

_IRQL_requires_max_(DISPATCH_LEVEL) void StrataCbtMergeEpochInto(_Inout_updates_(WordCount)
                                                                     STRATA_ATOMIC_U64 *DstWords,
                                                                 _In_reads_(WordCount)
                                                                 const STRATA_ATOMIC_U64 *SrcWords,
                                                                 _In_ STRATA_U64 WordCount);

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_CBT_MODE
StrataCbtGetMode(_In_ const STRATA_BITMAP_STATE *State);

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_U32
StrataCbtQueryFlags(_In_ const STRATA_BITMAP_STATE *State);

/*
 * Lock-free write/TRIM hot path. Returns TRUE if the range exceeded VolumeSizeBytes
 * (atomically raising OVERFLOW | RESYNC_REQUIRED and clamping writes to BlockCount - 1).
 */
_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_BOOL StrataCbtMarkRange(
    _Inout_ STRATA_BITMAP_STATE *State, _In_ STRATA_U64 ByteOffset, _In_ STRATA_U64 ByteLength);

/* Lock-free volsnap FLUSH_AND_HOLD_WRITES barrier notification. */
_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_BOOL
StrataCbtOnVolsnapFlush(_Inout_ STRATA_BITMAP_STATE *State);

_IRQL_requires_max_(PASSIVE_LEVEL) void
StrataCbtResetFlushObserved(_Inout_ STRATA_BITMAP_STATE *State);

/*
 * Caller holds StateLock. Returns FALSE if State is already in DUAL_MARK (caller must
 * call StrataCbtAbortMerge + rundown drain first so clearing standby cannot race writers).
 */
_Must_inspect_result_ _IRQL_requires_max_(PASSIVE_LEVEL) STRATA_BOOL
StrataCbtBeginArm(_Inout_ STRATA_BITMAP_STATE *State, _Out_ STRATA_U64 *OutArmToken,
                  _Out_ STRATA_U64 *OutActiveEpochId, _Out_ STRATA_U32 *OutFlags);

/*
 * Caller holds StateLock. Flips active epoch and transitions DUAL_MARK -> FROZEN_WAITING_ACK.
 * Caller must drain write-path rundown before exposing the frozen epoch to userspace.
 */
_Must_inspect_result_ _IRQL_requires_max_(PASSIVE_LEVEL) STRATA_BOOL
StrataCbtFreezeEpoch(_Inout_ STRATA_BITMAP_STATE *State, _In_ STRATA_U64 ArmToken,
                     _Out_ STRATA_U64 *OutEpochId, _Out_ STRATA_U32 *OutEpochFlags);

/* Caller holds StateLock and has drained writers after FreezeEpoch. */
_Must_inspect_result_ _IRQL_requires_max_(PASSIVE_LEVEL) STRATA_BOOL StrataCbtReadFrozenChunk(
    _In_ const STRATA_BITMAP_STATE *State, _In_ STRATA_U64 EpochId, _In_ STRATA_U64 ByteOffset,
    _Out_writes_bytes_to_opt_(OutCapacity, *OutBytesCopied) STRATA_U8 *OutBuffer,
    _In_ STRATA_U64 OutCapacity, _Out_ STRATA_U64 *OutBytesCopied);

/* Caller holds StateLock and has drained writers after FreezeEpoch. */
_Must_inspect_result_ _IRQL_requires_max_(PASSIVE_LEVEL) STRATA_BOOL
StrataCbtAckCommit(_Inout_ STRATA_BITMAP_STATE *State, _In_ STRATA_U64 EpochId);

/*
 * Caller holds StateLock. Merges frozen bits back into live when FROZEN_WAITING_ACK.
 * When exiting DUAL_MARK, sets *OutNeedsDrain = TRUE so caller drains writers before
 * clearing standby or re-arming.
 */
_IRQL_requires_max_(PASSIVE_LEVEL) void StrataCbtAbortMerge(_Inout_ STRATA_BITMAP_STATE *State,
                                                            _Out_opt_ STRATA_BOOL *OutNeedsDrain);

/* Caller holds StateLock, Mode == NORMAL, and has drained any prior DUAL_MARK writers. */
_IRQL_requires_max_(PASSIVE_LEVEL) void StrataCbtClearStandby(_Inout_ STRATA_BITMAP_STATE *State);

_IRQL_requires_max_(DISPATCH_LEVEL) void
StrataCbtMarkResyncRequired(_Inout_ STRATA_BITMAP_STATE *State);

/*
 * Caller holds StateLock with Mode == NORMAL and write tracking suppressed/drained.
 * Resets both epochs and establishes a fresh baseline epoch with NewFlags.
 */
_Must_inspect_result_ _IRQL_requires_max_(PASSIVE_LEVEL) STRATA_BOOL
StrataCbtResetBaseline(_Inout_ STRATA_BITMAP_STATE *State, _In_ STRATA_U32 NewFlags);

/*
 * Caller holds StateLock after swapping ActiveState and draining writers off OldState.
 * Copies overlapping dirty bits from OldState into NewState (safe concurrently with new
 * writers marking NewState), advances EpochId/ArmToken past OldState, and sets RESYNC_REQUIRED.
 */
_IRQL_requires_max_(PASSIVE_LEVEL) void
StrataCbtCopyForResize(_Inout_ STRATA_BITMAP_STATE *NewState,
                       _In_ const STRATA_BITMAP_STATE *OldState);

#ifdef __cplusplus
}
#endif

#endif /* STRATA_CBT_CORE_H */
