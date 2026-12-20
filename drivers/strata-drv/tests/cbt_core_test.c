/* SPDX-License-Identifier: CC0-1.0 */

#define _POSIX_C_SOURCE 200809L

#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cbt_core.h"

#define TEST_ASSERT(cond)                                                                          \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                        \
            abort();                                                                               \
        }                                                                                          \
    } while (0)

static bool bitmap_get_bit(const uint8_t *buf, uint64_t block_idx)
{
    return (((uint32_t)buf[block_idx >> 3] >> (uint32_t)(block_idx & 7u)) & 1u) != 0u;
}

static void read_full_frozen(const STRATA_BITMAP_STATE *state, uint64_t epoch_id, uint8_t *out,
                             uint64_t len)
{
    uint64_t copied = 0;
    TEST_ASSERT(StrataCbtReadFrozenChunk(state, epoch_id, 0, out, len, &copied));
    TEST_ASSERT(copied == len);
}

static STRATA_ATOMIC_U64 *init_test_state(STRATA_BITMAP_STATE *state, uint64_t vol_size,
                                          uint32_t initial_flags)
{
    uint64_t blocks = 0;
    uint64_t words = 0;
    uint64_t bytes = 0;
    TEST_ASSERT(StrataCbtComputeLayout(vol_size, &blocks, &words, &bytes));
    STRATA_ATOMIC_U64 *backing = calloc((size_t)(words * 2ULL), sizeof(*backing));
    TEST_ASSERT(backing != NULL);
    StrataCbtInitState(state, vol_size, blocks, words, bytes, backing, initial_flags);
    return backing;
}

static uint64_t arm_flush_freeze(STRATA_BITMAP_STATE *state, uint32_t *out_flags)
{
    uint64_t token = 0;
    uint64_t active_epoch = 0;
    uint32_t arm_flags = 0;
    TEST_ASSERT(StrataCbtBeginArm(state, &token, &active_epoch, &arm_flags));
    TEST_ASSERT(StrataCbtOnVolsnapFlush(state));
    uint64_t frozen_epoch = 0;
    uint32_t freeze_flags = 0;
    TEST_ASSERT(StrataCbtFreezeEpoch(state, token, &frozen_epoch, &freeze_flags));
    if (out_flags != NULL) {
        *out_flags = freeze_flags;
    }
    return frozen_epoch;
}

static void test_ioctl_abi(void)
{
    TEST_ASSERT(IOCTL_STRATA_GET_DRIVER_INFO == 0x837A6000u);
    TEST_ASSERT(IOCTL_STRATA_CHECKIN == 0x837AE004u);
    TEST_ASSERT(IOCTL_STRATA_QUERY_VOLUME == 0x837A6008u);
    TEST_ASSERT(IOCTL_STRATA_ARM_SNAPSHOT == 0x837AE00Cu);
    TEST_ASSERT(IOCTL_STRATA_FREEZE_EPOCH == 0x837AE010u);
    TEST_ASSERT(IOCTL_STRATA_READ_BITMAP == 0x837A6016u);
    TEST_ASSERT(IOCTL_STRATA_ACK_EPOCH == 0x837AE018u);
}

static void test_layout_math(void)
{
    uint64_t blocks = 99;
    uint64_t words = 99;
    uint64_t bytes = 99;

    TEST_ASSERT(!StrataCbtComputeLayout(0, &blocks, &words, &bytes));
    TEST_ASSERT(blocks == 0 && words == 0 && bytes == 0);

    TEST_ASSERT(StrataCbtComputeLayout(1, &blocks, &words, &bytes));
    TEST_ASSERT(blocks == 1 && words == 1 && bytes == 8);

    TEST_ASSERT(StrataCbtComputeLayout(STRATA_CBT_BLOCK_SIZE, &blocks, &words, &bytes));
    TEST_ASSERT(blocks == 1 && words == 1 && bytes == 8);

    TEST_ASSERT(StrataCbtComputeLayout(STRATA_CBT_BLOCK_SIZE + 1ULL, &blocks, &words, &bytes));
    TEST_ASSERT(blocks == 2 && words == 1 && bytes == 8);

    TEST_ASSERT(StrataCbtComputeLayout(64ULL * STRATA_CBT_BLOCK_SIZE, &blocks, &words, &bytes));
    TEST_ASSERT(blocks == 64 && words == 1 && bytes == 8);

    TEST_ASSERT(
        StrataCbtComputeLayout(64ULL * STRATA_CBT_BLOCK_SIZE + 1ULL, &blocks, &words, &bytes));
    TEST_ASSERT(blocks == 65 && words == 2 && bytes == 16);

    /* 1 TiB volume -> 2 MiB per epoch (4 MiB dual-epoch total). */
    TEST_ASSERT(StrataCbtComputeLayout(1ULL << 40, &blocks, &words, &bytes));
    TEST_ASSERT(blocks == (1ULL << 24));
    TEST_ASSERT(words == (1ULL << 18));
    TEST_ASSERT(bytes == (2ULL << 20));

    TEST_ASSERT(StrataCbtComputeLayout(STRATA_CBT_MAX_VOLUME_BYTES, &blocks, &words, &bytes));
    TEST_ASSERT(blocks == (1ULL << 40));
    TEST_ASSERT(words == (1ULL << 34));
    TEST_ASSERT(bytes == (1ULL << 37));

    TEST_ASSERT(
        !StrataCbtComputeLayout(STRATA_CBT_MAX_VOLUME_BYTES + 1ULL, &blocks, &words, &bytes));
    TEST_ASSERT(!StrataCbtComputeLayout(UINT64_MAX, &blocks, &words, &bytes));
}

static void test_mark_range_edges(void)
{
    const uint64_t volSize = 200ULL * STRATA_CBT_BLOCK_SIZE + 1234ULL;
    STRATA_BITMAP_STATE state;
    STRATA_ATOMIC_U64 *backing = init_test_state(&state, volSize, 0u);
    TEST_ASSERT(state.BlockCount == 201 && state.WordCount == 4 && state.BitmapBytes == 32);

    /* Zero-length writes mark nothing and never overflow. */
    TEST_ASSERT(!StrataCbtMarkRange(&state, 0, 0));
    TEST_ASSERT(!StrataCbtMarkRange(&state, volSize, 0));
    TEST_ASSERT(StrataCbtQueryFlags(&state) == 0u);

    /* Single byte at offset 0 -> block 0 only. */
    TEST_ASSERT(!StrataCbtMarkRange(&state, 0, 1));
    /* Unaligned cross-block boundary -> blocks 1 and 2. */
    TEST_ASSERT(!StrataCbtMarkRange(&state, 2ULL * STRATA_CBT_BLOCK_SIZE - 1ULL, 2ULL));
    /* Cross 64-block word boundary -> blocks 62..66. */
    TEST_ASSERT(!StrataCbtMarkRange(&state, 62ULL * STRATA_CBT_BLOCK_SIZE + 512ULL,
                                    4ULL * STRATA_CBT_BLOCK_SIZE));
    /* Multi-word span covering full middle word -> blocks 70..195. */
    TEST_ASSERT(
        !StrataCbtMarkRange(&state, 70ULL * STRATA_CBT_BLOCK_SIZE, 126ULL * STRATA_CBT_BLOCK_SIZE));

    uint32_t freezeFlags = 0;
    uint64_t frozenEpoch = arm_flush_freeze(&state, &freezeFlags);
    TEST_ASSERT((freezeFlags & (STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED |
                                STRATA_VOL_FLAG_NO_FLUSH_BARRIER)) == 0u);

    uint8_t raw[32] = {0};
    read_full_frozen(&state, frozenEpoch, raw, sizeof(raw));

    /* Verify unaligned chunk read spanning across a full 8-byte aligned word matches full read. */
    uint8_t slice[20] = {0};
    uint64_t sliceCopied = 0;
    TEST_ASSERT(
        StrataCbtReadFrozenChunk(&state, frozenEpoch, 3, slice, sizeof(slice), &sliceCopied));
    TEST_ASSERT(sliceCopied == sizeof(slice));
    TEST_ASSERT(memcmp(slice, raw + 3, sizeof(slice)) == 0);

    for (uint64_t b = 0; b < state.BlockCount; b++) {
        bool expected =
            (b == 0) || (b == 1) || (b == 2) || (b >= 62 && b <= 66) || (b >= 70 && b <= 195);
        TEST_ASSERT(bitmap_get_bit(raw, b) == expected);
    }
    TEST_ASSERT(StrataCbtAckCommit(&state, frozenEpoch));

    /* Partial tail overflow clamps cleanly to the last block without OOB. */
    TEST_ASSERT(StrataCbtMarkRange(&state, volSize - 10ULL, 100ULL));
    TEST_ASSERT((StrataCbtQueryFlags(&state) &
                 (STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED)) ==
                (STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED));

    /* Offset at or beyond EOF and UINT64_MAX wrap overflow safely without OOB. */
    TEST_ASSERT(StrataCbtMarkRange(&state, volSize, 1ULL));
    TEST_ASSERT(StrataCbtMarkRange(&state, UINT64_MAX, 1ULL));
    TEST_ASSERT(StrataCbtMarkRange(&state, UINT64_MAX - 16ULL, 64ULL));

    frozenEpoch = arm_flush_freeze(&state, &freezeFlags);
    TEST_ASSERT((freezeFlags & STRATA_VOL_FLAG_OVERFLOW) != 0u);
    read_full_frozen(&state, frozenEpoch, raw, sizeof(raw));
    for (uint64_t b = 0; b < state.BlockCount; b++) {
        TEST_ASSERT(bitmap_get_bit(raw, b) == (b == 200));
    }
    TEST_ASSERT(StrataCbtAckCommit(&state, frozenEpoch));

    /* Full-span UINT64_MAX length marks all blocks 0..BlockCount-1 without OOB. */
    TEST_ASSERT(StrataCbtMarkRange(&state, 0ULL, UINT64_MAX));
    frozenEpoch = arm_flush_freeze(&state, &freezeFlags);
    read_full_frozen(&state, frozenEpoch, raw, sizeof(raw));
    for (uint64_t b = 0; b < state.BlockCount; b++) {
        TEST_ASSERT(bitmap_get_bit(raw, b));
    }
    for (uint64_t b = state.BlockCount; b < state.WordCount * 64ULL; b++) {
        TEST_ASSERT(!bitmap_get_bit(raw, b));
    }
    TEST_ASSERT(StrataCbtAckCommit(&state, frozenEpoch));

    free(backing);
}

static void test_epoch_lifecycle_and_flags(void)
{
    const uint64_t volSize = 128ULL * STRATA_CBT_BLOCK_SIZE;
    STRATA_BITMAP_STATE state;
    STRATA_ATOMIC_U64 *backing = init_test_state(&state, volSize, STRATA_VOL_FLAG_RESYNC_REQUIRED);
    TEST_ASSERT(state.BitmapBytes == 16);

    TEST_ASSERT(StrataCbtGetMode(&state) == STRATA_MODE_NORMAL);
    TEST_ASSERT(StrataCbtQueryFlags(&state) == STRATA_VOL_FLAG_RESYNC_REQUIRED);
    TEST_ASSERT(!StrataCbtOnVolsnapFlush(&state));

    /* Pre-arm write lands in epoch A (block 3). */
    TEST_ASSERT(!StrataCbtMarkRange(&state, 3ULL * STRATA_CBT_BLOCK_SIZE, 4096ULL));

    uint64_t token = 0;
    uint64_t activeEpoch = 0;
    uint32_t armFlags = 0;
    TEST_ASSERT(StrataCbtBeginArm(&state, &token, &activeEpoch, &armFlags));
    TEST_ASSERT(token == 1ULL && activeEpoch == 1ULL);
    TEST_ASSERT((armFlags & STRATA_VOL_FLAG_ARMED) != 0u);
    TEST_ASSERT((armFlags & STRATA_VOL_FLAG_RESYNC_REQUIRED) != 0u);

    /* Second ARM while already in DUAL_MARK must fail so caller drains first. */
    uint64_t badTok = 0;
    uint64_t badEp = 0;
    uint32_t badFl = 0;
    TEST_ASSERT(!StrataCbtBeginArm(&state, &badTok, &badEp, &badFl));

    /* Write during DUAL_MARK (block 70) must land in BOTH epoch A and epoch B. */
    TEST_ASSERT(!StrataCbtMarkRange(&state, 70ULL * STRATA_CBT_BLOCK_SIZE, 4096ULL));
    TEST_ASSERT(StrataCbtOnVolsnapFlush(&state));

    /* ResetFlushObserved discards a pre-DoSnapshotSet flush. */
    StrataCbtResetFlushObserved(&state);
    TEST_ASSERT(StrataCbtOnVolsnapFlush(&state));

    uint64_t frozenEpoch = 0;
    uint32_t freezeFlags = 0;
    TEST_ASSERT(!StrataCbtFreezeEpoch(&state, 0ULL, &frozenEpoch, &freezeFlags));
    TEST_ASSERT(!StrataCbtFreezeEpoch(&state, token + 1ULL, &frozenEpoch, &freezeFlags));
    TEST_ASSERT(StrataCbtFreezeEpoch(&state, token, &frozenEpoch, &freezeFlags));
    TEST_ASSERT(frozenEpoch == 1ULL);
    TEST_ASSERT((freezeFlags & STRATA_VOL_FLAG_FROZEN) != 0u);
    TEST_ASSERT((freezeFlags & STRATA_VOL_FLAG_RESYNC_REQUIRED) != 0u);
    TEST_ASSERT((freezeFlags & STRATA_VOL_FLAG_NO_FLUSH_BARRIER) == 0u);

    /* Post-freeze write (block 120) lands ONLY in new live epoch B. */
    TEST_ASSERT(!StrataCbtMarkRange(&state, 120ULL * STRATA_CBT_BLOCK_SIZE, 4096ULL));

    /* Chunked & unaligned reads of frozen epoch A. */
    uint8_t raw[16] = {0};
    uint64_t copied = 0;
    TEST_ASSERT(!StrataCbtReadFrozenChunk(&state, 0ULL, 0, raw, 5, &copied));
    TEST_ASSERT(!StrataCbtReadFrozenChunk(&state, frozenEpoch + 1ULL, 0, raw, 5, &copied));
    TEST_ASSERT(!StrataCbtReadFrozenChunk(&state, frozenEpoch, 17, raw, 5, &copied));
    TEST_ASSERT(!StrataCbtReadFrozenChunk(&state, frozenEpoch, 0, NULL, 5, &copied));

    TEST_ASSERT(StrataCbtReadFrozenChunk(&state, frozenEpoch, 0, raw, 5, &copied));
    TEST_ASSERT(copied == 5);
    TEST_ASSERT(StrataCbtReadFrozenChunk(&state, frozenEpoch, 5, raw + 5, 7, &copied));
    TEST_ASSERT(copied == 7);
    TEST_ASSERT(StrataCbtReadFrozenChunk(&state, frozenEpoch, 12, raw + 12, 100, &copied));
    TEST_ASSERT(copied == 4);
    TEST_ASSERT(StrataCbtReadFrozenChunk(&state, frozenEpoch, 16, NULL, 0, &copied));
    TEST_ASSERT(copied == 0);

    TEST_ASSERT(bitmap_get_bit(raw, 3));
    TEST_ASSERT(bitmap_get_bit(raw, 70));
    TEST_ASSERT(!bitmap_get_bit(raw, 120));

    /* AckCommit rejects wrong epoch and clears pre-arm RESYNC_REQUIRED on matching epoch. */
    TEST_ASSERT(!StrataCbtAckCommit(&state, 0ULL));
    TEST_ASSERT(!StrataCbtAckCommit(&state, frozenEpoch + 1ULL));
    TEST_ASSERT(StrataCbtAckCommit(&state, frozenEpoch));
    TEST_ASSERT(StrataCbtGetMode(&state) == STRATA_MODE_NORMAL);
    TEST_ASSERT(StrataCbtQueryFlags(&state) == 0u);

    /* Cycle 2 without OnVolsnapFlush must report NO_FLUSH_BARRIER and contain blocks 70 & 120. */
    TEST_ASSERT(StrataCbtBeginArm(&state, &token, &activeEpoch, &armFlags));
    TEST_ASSERT(activeEpoch == 2ULL);
    TEST_ASSERT(StrataCbtFreezeEpoch(&state, token, &frozenEpoch, &freezeFlags));
    TEST_ASSERT(frozenEpoch == 2ULL);
    TEST_ASSERT((freezeFlags & STRATA_VOL_FLAG_NO_FLUSH_BARRIER) != 0u);
    TEST_ASSERT((StrataCbtQueryFlags(&state) & STRATA_VOL_FLAG_NO_FLUSH_BARRIER) != 0u);

    read_full_frozen(&state, frozenEpoch, raw, sizeof(raw));
    TEST_ASSERT(!bitmap_get_bit(raw, 3));
    TEST_ASSERT(bitmap_get_bit(raw, 70));
    TEST_ASSERT(bitmap_get_bit(raw, 120));

    /* Post-freeze overflow must survive AckCommit so the next backup resyncs. */
    TEST_ASSERT(StrataCbtMarkRange(&state, volSize, 4096ULL));
    TEST_ASSERT(StrataCbtAckCommit(&state, frozenEpoch));
    TEST_ASSERT((StrataCbtQueryFlags(&state) &
                 (STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED)) ==
                (STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED));

    /* ResetBaseline clears epochs and persistent flags when in NORMAL. */
    TEST_ASSERT(StrataCbtResetBaseline(&state, 0u));
    TEST_ASSERT(StrataCbtQueryFlags(&state) == 0u);
    TEST_ASSERT(StrataCbtBeginArm(&state, &token, &activeEpoch, &armFlags));
    TEST_ASSERT(!StrataCbtResetBaseline(&state, 0u));
    bool needsDrain = false;
    StrataCbtAbortMerge(&state, &needsDrain);
    TEST_ASSERT(needsDrain);
    StrataCbtClearStandby(&state);

    free(backing);
}

static void test_dual_mark_invalidation_survives_ack(void)
{
    const uint64_t volSize = 128ULL * STRATA_CBT_BLOCK_SIZE;
    STRATA_BITMAP_STATE state;
    STRATA_ATOMIC_U64 *backing = init_test_state(&state, volSize, 0u);

    /* Case 1: OVERFLOW raised during DUAL_MARK survives Epoch A AckCommit into Epoch B. */
    uint64_t token = 0;
    uint64_t activeEpoch = 0;
    uint32_t armFlags = 0;
    TEST_ASSERT(StrataCbtBeginArm(&state, &token, &activeEpoch, &armFlags));
    TEST_ASSERT(StrataCbtMarkRange(&state, volSize, 4096ULL));
    TEST_ASSERT(StrataCbtOnVolsnapFlush(&state));

    uint64_t frozenEpoch = 0;
    uint32_t freezeFlags = 0;
    TEST_ASSERT(StrataCbtFreezeEpoch(&state, token, &frozenEpoch, &freezeFlags));
    TEST_ASSERT((freezeFlags & (STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED)) ==
                (STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED));
    TEST_ASSERT(StrataCbtAckCommit(&state, frozenEpoch));
    TEST_ASSERT((StrataCbtQueryFlags(&state) &
                 (STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED)) ==
                (STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED));

    /* Next clean ARM -> FLUSH -> FREEZE -> ACK_COMMIT observes the flag on Epoch B, then clears. */
    frozenEpoch = arm_flush_freeze(&state, &freezeFlags);
    TEST_ASSERT((freezeFlags & (STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED)) ==
                (STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED));
    TEST_ASSERT(StrataCbtAckCommit(&state, frozenEpoch));
    TEST_ASSERT(StrataCbtQueryFlags(&state) == 0u);

    /* Case 2: Entire-range DSM / MarkResyncRequired during DUAL_MARK survives AckCommit too. */
    TEST_ASSERT(StrataCbtBeginArm(&state, &token, &activeEpoch, &armFlags));
    StrataCbtMarkResyncRequired(&state);
    TEST_ASSERT(StrataCbtOnVolsnapFlush(&state));
    TEST_ASSERT(StrataCbtFreezeEpoch(&state, token, &frozenEpoch, &freezeFlags));
    TEST_ASSERT((freezeFlags & STRATA_VOL_FLAG_RESYNC_REQUIRED) != 0u);
    TEST_ASSERT((freezeFlags & STRATA_VOL_FLAG_OVERFLOW) == 0u);
    TEST_ASSERT(StrataCbtAckCommit(&state, frozenEpoch));
    TEST_ASSERT(StrataCbtQueryFlags(&state) == STRATA_VOL_FLAG_RESYNC_REQUIRED);

    frozenEpoch = arm_flush_freeze(&state, &freezeFlags);
    TEST_ASSERT((freezeFlags & STRATA_VOL_FLAG_RESYNC_REQUIRED) != 0u);
    TEST_ASSERT(StrataCbtAckCommit(&state, frozenEpoch));
    TEST_ASSERT(StrataCbtQueryFlags(&state) == 0u);

    /* Case 3: Pre-arm invalidation in NORMAL still clears on the first clean AckCommit. */
    StrataCbtMarkResyncRequired(&state);
    frozenEpoch = arm_flush_freeze(&state, &freezeFlags);
    TEST_ASSERT((freezeFlags & STRATA_VOL_FLAG_RESYNC_REQUIRED) != 0u);
    TEST_ASSERT(StrataCbtAckCommit(&state, frozenEpoch));
    TEST_ASSERT(StrataCbtQueryFlags(&state) == 0u);

    free(backing);
}

static void test_abort_merge_and_rearm(void)
{
    STRATA_BITMAP_STATE state;
    STRATA_ATOMIC_U64 *backing = init_test_state(&state, 128ULL * STRATA_CBT_BLOCK_SIZE, 0u);

    /* Abort from DUAL_MARK retains both pre-arm and dual-mark writes. */
    TEST_ASSERT(!StrataCbtMarkRange(&state, 1ULL * STRATA_CBT_BLOCK_SIZE, 1ULL));
    uint64_t token = 0;
    uint64_t activeEpoch = 0;
    uint32_t armFlags = 0;
    TEST_ASSERT(StrataCbtBeginArm(&state, &token, &activeEpoch, &armFlags));
    TEST_ASSERT(!StrataCbtMarkRange(&state, 2ULL * STRATA_CBT_BLOCK_SIZE, 1ULL));

    bool needsDrain = false;
    StrataCbtAbortMerge(&state, &needsDrain);
    TEST_ASSERT(needsDrain);
    TEST_ASSERT(StrataCbtGetMode(&state) == STRATA_MODE_NORMAL);
    StrataCbtClearStandby(&state);

    /* Abort from FROZEN_WAITING_ACK merges frozen writes back into live. */
    (void)arm_flush_freeze(&state, NULL);
    TEST_ASSERT(!StrataCbtMarkRange(&state, 99ULL * STRATA_CBT_BLOCK_SIZE, 1ULL));

    StrataCbtAbortMerge(&state, &needsDrain);
    TEST_ASSERT(!needsDrain);
    TEST_ASSERT(StrataCbtGetMode(&state) == STRATA_MODE_NORMAL);

    /* Re-ARM directly from FROZEN_WAITING_ACK also merges uncommitted frozen bits. */
    (void)arm_flush_freeze(&state, NULL);
    TEST_ASSERT(!StrataCbtMarkRange(&state, 110ULL * STRATA_CBT_BLOCK_SIZE, 1ULL));

    uint64_t frozenEpoch = arm_flush_freeze(&state, NULL);
    uint8_t raw[16] = {0};
    read_full_frozen(&state, frozenEpoch, raw, sizeof(raw));
    TEST_ASSERT(bitmap_get_bit(raw, 1));
    TEST_ASSERT(bitmap_get_bit(raw, 2));
    TEST_ASSERT(bitmap_get_bit(raw, 99));
    TEST_ASSERT(bitmap_get_bit(raw, 110));
    TEST_ASSERT(StrataCbtAckCommit(&state, frozenEpoch));

    free(backing);
}

static void test_resize_migration(void)
{
    /* Grow from 100 blocks (while FROZEN_WAITING_ACK) to 200 blocks. */
    STRATA_BITMAP_STATE oldState;
    STRATA_ATOMIC_U64 *oldBacking = init_test_state(&oldState, 100ULL * STRATA_CBT_BLOCK_SIZE, 0u);
    TEST_ASSERT(!StrataCbtMarkRange(&oldState, 5ULL * STRATA_CBT_BLOCK_SIZE, 1ULL));
    (void)arm_flush_freeze(&oldState, NULL);
    TEST_ASSERT(!StrataCbtMarkRange(&oldState, 99ULL * STRATA_CBT_BLOCK_SIZE, 1ULL));

    STRATA_BITMAP_STATE growState;
    STRATA_ATOMIC_U64 *growBacking =
        init_test_state(&growState, 200ULL * STRATA_CBT_BLOCK_SIZE, 0u);
    StrataCbtCopyForResize(&growState, &oldState);

    TEST_ASSERT((StrataCbtQueryFlags(&growState) & STRATA_VOL_FLAG_RESYNC_REQUIRED) != 0u);
    TEST_ASSERT(growState.CurrentEpochId > oldState.CurrentEpochId);
    TEST_ASSERT(growState.ArmToken > oldState.ArmToken);

    /* Shrink from 200 blocks (mark block 69 and block 150) down to 70 blocks (non-64-aligned). */
    TEST_ASSERT(!StrataCbtMarkRange(&growState, 69ULL * STRATA_CBT_BLOCK_SIZE, 1ULL));
    TEST_ASSERT(!StrataCbtMarkRange(&growState, 150ULL * STRATA_CBT_BLOCK_SIZE, 1ULL));

    STRATA_BITMAP_STATE shrinkState;
    STRATA_ATOMIC_U64 *shrinkBacking =
        init_test_state(&shrinkState, 70ULL * STRATA_CBT_BLOCK_SIZE, 0u);
    StrataCbtCopyForResize(&shrinkState, &growState);

    uint32_t freezeFlags = 0;
    uint64_t frozenEpoch = arm_flush_freeze(&shrinkState, &freezeFlags);
    TEST_ASSERT((freezeFlags & STRATA_VOL_FLAG_RESYNC_REQUIRED) != 0u);

    uint8_t raw[16] = {0};
    read_full_frozen(&shrinkState, frozenEpoch, raw, shrinkState.BitmapBytes);
    TEST_ASSERT(bitmap_get_bit(raw, 5));
    TEST_ASSERT(bitmap_get_bit(raw, 69));
    for (uint64_t b = 70; b < shrinkState.WordCount * 64ULL; b++) {
        TEST_ASSERT(!bitmap_get_bit(raw, b));
    }
    TEST_ASSERT(StrataCbtAckCommit(&shrinkState, frozenEpoch));

    free(oldBacking);
    free(growBacking);
    free(shrinkBacking);
}

/*
 * ABA-free monotonic ActiveGen + per-slot refcount drain matching the KMDF driver's
 * TeardownRundown + ActiveGen + CpuSlots[cpu].Ref[2] protocol.
 * Intentionally uses fewer slots (4) than STRESS_WRITERS (8) and varies slot index per
 * iteration to stress concurrent slot sharing and CPU migration under TSan.
 */
#define TEST_CPU_SLOTS 4u

typedef struct _TEST_CPU_SLOT {
    _Alignas(64) _Atomic int32_t ref[2];
} TEST_CPU_SLOT;

typedef struct _TEST_WRITE_GUARD {
    uint32_t cpu;
    uint32_t slot;
} TEST_WRITE_GUARD;

typedef struct _TEST_RUNDOWN {
    _Atomic int64_t activeGen;
    TEST_CPU_SLOT cpuSlots[TEST_CPU_SLOTS];
} TEST_RUNDOWN;

static void rundown_init(TEST_RUNDOWN *rd)
{
    atomic_init(&rd->activeGen, 0);
    for (uint32_t c = 0u; c < TEST_CPU_SLOTS; c++) {
        atomic_init(&rd->cpuSlots[c].ref[0], 0);
        atomic_init(&rd->cpuSlots[c].ref[1], 0);
    }
}

static void rundown_destroy(TEST_RUNDOWN *rd)
{
    for (uint32_t c = 0u; c < TEST_CPU_SLOTS; c++) {
        TEST_ASSERT(atomic_load_explicit(&rd->cpuSlots[c].ref[0], memory_order_acquire) == 0);
        TEST_ASSERT(atomic_load_explicit(&rd->cpuSlots[c].ref[1], memory_order_acquire) == 0);
    }
}

static TEST_WRITE_GUARD rundown_acquire(TEST_RUNDOWN *rd, uint32_t cpu)
{
    cpu %= TEST_CPU_SLOTS;
    for (;;) {
        int64_t gen = atomic_load_explicit(&rd->activeGen, memory_order_acquire);
        uint32_t slot = (uint32_t)((uint64_t)gen & 1ULL);
        atomic_fetch_add_explicit(&rd->cpuSlots[cpu].ref[slot], 1, memory_order_seq_cst);
        if (atomic_load_explicit(&rd->activeGen, memory_order_seq_cst) == gen) {
            TEST_WRITE_GUARD guard = {cpu, slot};
            return guard;
        }
        atomic_fetch_sub_explicit(&rd->cpuSlots[cpu].ref[slot], 1, memory_order_seq_cst);
        sched_yield();
    }
}

static void rundown_release(TEST_RUNDOWN *rd, TEST_WRITE_GUARD guard)
{
    atomic_fetch_sub_explicit(&rd->cpuSlots[guard.cpu].ref[guard.slot], 1, memory_order_seq_cst);
}

static void rundown_drain(TEST_RUNDOWN *rd)
{
    int64_t oldGen = atomic_fetch_add_explicit(&rd->activeGen, 1, memory_order_seq_cst);
    uint32_t oldSlot = (uint32_t)((uint64_t)oldGen & 1ULL);

    for (uint32_t c = 0u; c < TEST_CPU_SLOTS; c++) {
        uint32_t spins = 0u;
        while (atomic_load_explicit(&rd->cpuSlots[c].ref[oldSlot], memory_order_seq_cst) != 0) {
            if (spins < 64u) {
                spins++;
            } else {
                sched_yield();
            }
        }
    }
}

#define STRESS_WRITERS 8
#define STRESS_BLOCKS_PER_WRITER 192u
#define STRESS_TOTAL_BLOCKS (STRESS_WRITERS * STRESS_BLOCKS_PER_WRITER)
#define STRESS_WORDS (STRESS_TOTAL_BLOCKS / 64u)
#define STRESS_BYTES (STRESS_WORDS * 8u)

typedef struct _STRESS_CTX {
    STRATA_BITMAP_STATE state;
    TEST_RUNDOWN rundown;
    _Atomic bool stop;
    _Atomic uint64_t writtenEver[STRESS_WORDS];
    _Atomic uint64_t writtenRecent[STRESS_WORDS];
} STRESS_CTX;

typedef struct _WRITER_ARG {
    STRESS_CTX *ctx;
    uint32_t id;
} WRITER_ARG;

static void *stress_writer_thread(void *rawArg)
{
    const WRITER_ARG *arg = (const WRITER_ARG *)rawArg;
    STRESS_CTX *ctx = arg->ctx;
    uint32_t baseBlock = arg->id * STRESS_BLOCKS_PER_WRITER;
    uint64_t rng = 0x9E3779B97F4A7C15ULL ^ ((uint64_t)(arg->id + 1u) * 0xBF58476D1CE4E5B9ULL);

    for (uint32_t iter = 0; iter < 2000u || !atomic_load_explicit(&ctx->stop, memory_order_acquire);
         iter++) {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;

        uint32_t relBlock;
        uint32_t span;
        if ((iter & 31u) == 0u) {
            /* Span 3 words (lastWord - firstWord == 2) to exercise middle-word release store. */
            relBlock = (uint32_t)(rng & 63u);
            uint32_t endRel = 128u + (uint32_t)((rng >> 16) & 63u);
            span = (endRel - relBlock) + 1u;
        } else {
            relBlock = (uint32_t)(rng % STRESS_BLOCKS_PER_WRITER);
            span = 1u + (uint32_t)((rng >> 16) % 8u);
            if (relBlock + span > STRESS_BLOCKS_PER_WRITER) {
                span = STRESS_BLOCKS_PER_WRITER - relBlock;
            }
        }
        uint64_t startBlock = (uint64_t)baseBlock + (uint64_t)relBlock;
        uint64_t byteOff = startBlock * STRATA_CBT_BLOCK_SIZE + ((rng >> 24) & 4095ULL);
        uint64_t byteLen = ((uint64_t)span * STRATA_CBT_BLOCK_SIZE) - ((rng >> 24) & 4095ULL);

        TEST_WRITE_GUARD guard = rundown_acquire(&ctx->rundown, arg->id + iter);
        bool overflow = StrataCbtMarkRange(&ctx->state, byteOff, byteLen);
        for (uint32_t k = 0; k < span; k++) {
            uint64_t b = startBlock + (uint64_t)k;
            uint64_t mask = 1ULL << (b & 63u);
            atomic_fetch_or_explicit(&ctx->writtenEver[b >> 6], mask, memory_order_release);
            atomic_fetch_or_explicit(&ctx->writtenRecent[b >> 6], mask, memory_order_release);
        }
        rundown_release(&ctx->rundown, guard);
        TEST_ASSERT(!overflow);

        if ((iter & 63u) == 0u) {
            (void)StrataCbtQueryFlags(&ctx->state);
        }
    }
    return NULL;
}

static void test_concurrent_tsan_stress(void)
{
    STRESS_CTX ctx;
    STRATA_ATOMIC_U64 *backing =
        init_test_state(&ctx.state, (uint64_t)STRESS_TOTAL_BLOCKS * STRATA_CBT_BLOCK_SIZE, 0u);
    TEST_ASSERT(ctx.state.BlockCount == STRESS_TOTAL_BLOCKS &&
                ctx.state.WordCount == STRESS_WORDS && ctx.state.BitmapBytes == STRESS_BYTES);

    rundown_init(&ctx.rundown);
    atomic_init(&ctx.stop, false);
    for (uint32_t w = 0; w < STRESS_WORDS; w++) {
        atomic_init(&ctx.writtenEver[w], 0ULL);
        atomic_init(&ctx.writtenRecent[w], 0ULL);
    }

    pthread_t threads[STRESS_WRITERS];
    WRITER_ARG args[STRESS_WRITERS];
    for (uint32_t i = 0; i < STRESS_WRITERS; i++) {
        args[i].ctx = &ctx;
        args[i].id = i;
        TEST_ASSERT(pthread_create(&threads[i], NULL, stress_writer_thread, &args[i]) == 0);
    }

    uint8_t capturedUnion[STRESS_BYTES];
    uint8_t prevCommitted[STRESS_BYTES];
    uint8_t chunk[STRESS_BYTES];
    uint64_t pendingPreArm[STRESS_WORDS];
    memset(capturedUnion, 0, sizeof(capturedUnion));
    memset(prevCommitted, 0, sizeof(prevCommitted));
    memset(pendingPreArm, 0, sizeof(pendingPreArm));

    for (uint32_t cycle = 0; cycle < 40u; cycle++) {
        for (uint32_t w = 0; w < STRESS_WORDS; w++) {
            pendingPreArm[w] |=
                atomic_exchange_explicit(&ctx.writtenRecent[w], 0ULL, memory_order_acq_rel);
        }

        uint64_t token = 0;
        uint64_t activeEpoch = 0;
        uint32_t armFlags = 0;
        TEST_ASSERT(StrataCbtBeginArm(&ctx.state, &token, &activeEpoch, &armFlags));
        rundown_drain(&ctx.rundown);
        StrataCbtResetFlushObserved(&ctx.state);

        if ((cycle % 5u) == 4u) {
            /* Exercise ABORT_MERGE directly from DUAL_MARK under live writers. */
            bool needsDrain = false;
            StrataCbtAbortMerge(&ctx.state, &needsDrain);
            TEST_ASSERT(needsDrain);
            rundown_drain(&ctx.rundown);
            StrataCbtClearStandby(&ctx.state);
            continue;
        }

        sched_yield();
        TEST_ASSERT(StrataCbtOnVolsnapFlush(&ctx.state));

        uint64_t frozenEpoch = 0;
        uint32_t freezeFlags = 0;
        TEST_ASSERT(StrataCbtFreezeEpoch(&ctx.state, token, &frozenEpoch, &freezeFlags));
        TEST_ASSERT((freezeFlags & STRATA_VOL_FLAG_NO_FLUSH_BARRIER) == 0u);
        rundown_drain(&ctx.rundown);

        if ((cycle % 5u) == 3u) {
            /* Exercise ABORT_MERGE from FROZEN_WAITING_ACK without losing bits. */
            bool needsDrain = false;
            StrataCbtAbortMerge(&ctx.state, &needsDrain);
            TEST_ASSERT(!needsDrain);
            continue;
        }

        read_full_frozen(&ctx.state, frozenEpoch, chunk, sizeof(chunk));
        for (uint32_t i = 0; i < STRESS_BYTES; i++) {
            capturedUnion[i] |= chunk[i];
        }

        /*
         * Every write completed since the previous cycle's pre-arm exchange must appear in
         * either prevCommitted (if it landed before the previous freeze) or this chunk.
         */
        for (uint32_t b = 0; b < STRESS_TOTAL_BLOCKS; b++) {
            if ((pendingPreArm[b >> 6] & (1ULL << (b & 63u))) != 0ULL) {
                TEST_ASSERT(bitmap_get_bit(prevCommitted, b) || bitmap_get_bit(chunk, b));
            }
        }
        memcpy(prevCommitted, chunk, sizeof(prevCommitted));
        memset(pendingPreArm, 0, sizeof(pendingPreArm));

        TEST_ASSERT(StrataCbtAckCommit(&ctx.state, frozenEpoch));
    }

    atomic_store_explicit(&ctx.stop, true, memory_order_release);
    for (uint32_t i = 0; i < STRESS_WRITERS; i++) {
        TEST_ASSERT(pthread_join(threads[i], NULL) == 0);
    }

    /* Final quiesced freeze must capture every remaining dirty block from all writers. */
    for (uint32_t w = 0; w < STRESS_WORDS; w++) {
        pendingPreArm[w] |= atomic_load_explicit(&ctx.writtenRecent[w], memory_order_acquire);
    }
    uint64_t frozenEpoch = arm_flush_freeze(&ctx.state, NULL);
    rundown_drain(&ctx.rundown);
    read_full_frozen(&ctx.state, frozenEpoch, chunk, sizeof(chunk));
    for (uint32_t i = 0; i < STRESS_BYTES; i++) {
        capturedUnion[i] |= chunk[i];
    }
    TEST_ASSERT(StrataCbtAckCommit(&ctx.state, frozenEpoch));

    uint32_t totalWrittenBlocks = 0;
    for (uint32_t b = 0; b < STRESS_TOTAL_BLOCKS; b++) {
        if ((pendingPreArm[b >> 6] & (1ULL << (b & 63u))) != 0ULL) {
            TEST_ASSERT(bitmap_get_bit(prevCommitted, b) || bitmap_get_bit(chunk, b));
        }
        uint64_t w = atomic_load_explicit(&ctx.writtenEver[b >> 6], memory_order_acquire);
        if ((w & (1ULL << (b & 63u))) != 0ULL) {
            TEST_ASSERT(bitmap_get_bit(capturedUnion, b));
            totalWrittenBlocks++;
        }
    }
    TEST_ASSERT(totalWrittenBlocks > 0u);

    rundown_destroy(&ctx.rundown);
    free(backing);
}

int main(void)
{
    test_ioctl_abi();
    test_layout_math();
    test_mark_range_edges();
    test_epoch_lifecycle_and_flags();
    test_dual_mark_invalidation_survives_ack();
    test_abort_merge_and_rearm();
    test_resize_migration();
    test_concurrent_tsan_stress();
    printf("cbt_core_test: all tests passed\n");
    return 0;
}
