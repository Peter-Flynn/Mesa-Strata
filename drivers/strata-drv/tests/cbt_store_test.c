/* SPDX-License-Identifier: CC0-1.0 */

#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cbt_store.h"

#define TEST_ASSERT(cond)                                                                          \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                        \
            abort();                                                                               \
        }                                                                                          \
    } while (0)

static bool hex_equals(const uint8_t digest[32], const char *hex)
{
    static const char kHex[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; i++) {
        if (hex[i * 2] != kHex[(digest[i] >> 4u) & 0xFu] ||
            hex[i * 2 + 1] != kHex[digest[i] & 0xFu]) {
            return false;
        }
    }
    return hex[64] == '\0';
}

static bool bitmap_get_bit(const uint8_t *buf, uint64_t block_idx)
{
    return (((uint32_t)buf[block_idx >> 3] >> (uint32_t)(block_idx & 7u)) & 1u) != 0u;
}

static STRATA_ATOMIC_U64 *init_state(STRATA_BITMAP_STATE *state, uint64_t vol_size,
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

static void test_abi_and_guid(void)
{
    TEST_ASSERT(IOCTL_STRATA_STORE_CONTROL == 0x837AE01Cu);
    static const uint8_t got[16] = STRATA_CBT_STORE_TYPE_GUID_BYTES;
    static const uint8_t want[16] = {0xC4, 0x52, 0x7E, 0x9B, 0x8A, 0x3F, 0x61, 0x4D,
                                     0xA8, 0x2E, 0x1C, 0x4F, 0x7B, 0x90, 0xE3, 0x52};
    TEST_ASSERT(memcmp(got, want, 16) == 0);
}

static void test_sha256_nist_vectors(void)
{
    uint8_t digest[32];

    StrataSha256OneShot(NULL, 0, digest);
    TEST_ASSERT(
        hex_equals(digest, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));

    StrataSha256OneShot("abc", 3, digest);
    TEST_ASSERT(
        hex_equals(digest, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

    const char *vec3 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    StrataSha256OneShot(vec3, strlen(vec3), digest);
    TEST_ASSERT(
        hex_equals(digest, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));

    /* Streaming update across arbitrary chunk sizes matches one-shot. */
    STRATA_SHA256_CTX ctx;
    StrataSha256Init(&ctx);
    uint8_t chunk[1000];
    memset(chunk, 'a', sizeof(chunk));
    for (int i = 0; i < 1000; i++) {
        StrataSha256Update(&ctx, chunk, sizeof(chunk));
    }
    StrataSha256Final(&ctx, digest);
    TEST_ASSERT(
        hex_equals(digest, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
}

static void test_geometry_and_ab_selection(void)
{
    uint64_t slot_bytes = 0;
    TEST_ASSERT(!StrataStoreComputeGeometry(STRATA_STORE_MIN_BYTES - 1ULL, &slot_bytes));
    TEST_ASSERT(!StrataStoreComputeGeometry(STRATA_STORE_MAX_BYTES + 1ULL, &slot_bytes));

    TEST_ASSERT(StrataStoreComputeGeometry(STRATA_STORE_MIN_BYTES, &slot_bytes));
    TEST_ASSERT(slot_bytes == 8ULL * 1024ULL * 1024ULL);

    TEST_ASSERT(StrataStoreComputeGeometry(STRATA_STORE_MAX_BYTES, &slot_bytes));
    TEST_ASSERT(slot_bytes == 32ULL * 1024ULL * 1024ULL);

    /* Non-8KiB-multiple partition size aligns each slot half down to 4 KiB. */
    TEST_ASSERT(StrataStoreComputeGeometry(STRATA_STORE_MIN_BYTES + 512ULL, &slot_bytes));
    TEST_ASSERT(slot_bytes == 8ULL * 1024ULL * 1024ULL);

    const uint8_t store_guid[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    const uint8_t wrong_guid[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 99};
    uint8_t empty_sha[32];
    StrataSha256OneShot(NULL, 0, empty_sha);

    STRATA_STORE_SLOT_HEADER slot_a;
    STRATA_STORE_SLOT_HEADER slot_b;
    memset(&slot_a, 0, sizeof(slot_a));
    memset(&slot_b, 0, sizeof(slot_b));

    int32_t load_slot = 99;
    int32_t last_slot = 99;
    uint64_t max_seq = 99;
    StrataStoreSelectSlot(&slot_a, &slot_b, store_guid, slot_bytes, &load_slot, &last_slot,
                          &max_seq);
    TEST_ASSERT(load_slot == -1 && last_slot == -1 && max_seq == 0);

    /* Fresh `strata cbt-store bind` writes CONSUMED seq=0 to both A and B. */
    StrataStoreBuildConsumedHeader(&slot_a, 0ULL, store_guid);
    StrataStoreBuildConsumedHeader(&slot_b, 0ULL, store_guid);
    StrataStoreSelectSlot(&slot_a, &slot_b, store_guid, slot_bytes, &load_slot, &last_slot,
                          &max_seq);
    TEST_ASSERT(load_slot == -1 && last_slot == -1 && max_seq == 0);

    /* Slot A VALID_SHUTDOWN seq=5 vs Slot B CONSUMED seq=4 -> Slot A wins. */
    StrataStoreBuildHeader(&slot_a, STRATA_STORE_STATE_VALID_SHUTDOWN, 5ULL, store_guid, 1u, 4096u,
                           4096u, empty_sha);
    StrataStoreBuildConsumedHeader(&slot_b, 4ULL, store_guid);
    StrataStoreSelectSlot(&slot_a, &slot_b, store_guid, slot_bytes, &load_slot, &last_slot,
                          &max_seq);
    TEST_ASSERT(load_slot == 0 && last_slot == 0 && max_seq == 5ULL);

    /* Slot B VALID_SHUTDOWN seq=6 beats Slot A seq=5. */
    StrataStoreBuildHeader(&slot_b, STRATA_STORE_STATE_VALID_SHUTDOWN, 6ULL, store_guid, 1u, 4096u,
                           4096u, empty_sha);
    StrataStoreSelectSlot(&slot_a, &slot_b, store_guid, slot_bytes, &load_slot, &last_slot,
                          &max_seq);
    TEST_ASSERT(load_slot == 1 && last_slot == 1 && max_seq == 6ULL);

    /* Newer CONSUMED slot (seq=6) suppresses older VALID_SHUTDOWN slot (seq=5): fail closed. */
    StrataStoreBuildConsumedHeader(&slot_b, 6ULL, store_guid);
    StrataStoreSelectSlot(&slot_a, &slot_b, store_guid, slot_bytes, &load_slot, &last_slot,
                          &max_seq);
    TEST_ASSERT(load_slot == -1 && last_slot == 1 && max_seq == 6ULL);

    /* Equal sequence numbers across both VALID_SHUTDOWN slots fail closed. */
    StrataStoreBuildHeader(&slot_b, STRATA_STORE_STATE_VALID_SHUTDOWN, 5ULL, store_guid, 1u, 4096u,
                           4096u, empty_sha);
    StrataStoreSelectSlot(&slot_a, &slot_b, store_guid, slot_bytes, &load_slot, &last_slot,
                          &max_seq);
    TEST_ASSERT(load_slot == -1 && max_seq == 5ULL);

    /* Wrong StorePartitionGuid or header tampering is rejected. */
    TEST_ASSERT(!StrataStoreValidateHeader(&slot_a, wrong_guid, slot_bytes));
    STRATA_STORE_SLOT_HEADER tampered = slot_a;
    tampered.SlotSeq = 99ULL;
    TEST_ASSERT(!StrataStoreValidateHeader(&tampered, store_guid, slot_bytes));

    tampered = slot_a;
    tampered.Reserved[17] = 1u;
    TEST_ASSERT(!StrataStoreValidateHeader(&tampered, store_guid, slot_bytes));

    /* Directory + Payload exceeding SlotBytes is rejected even with valid header SHA-256. */
    StrataStoreBuildHeader(&tampered, STRATA_STORE_STATE_VALID_SHUTDOWN, 7ULL, store_guid, 1u,
                           4096u, slot_bytes, empty_sha);
    TEST_ASSERT(!StrataStoreValidateHeader(&tampered, store_guid, slot_bytes));

    /* SlotSeq == UINT64_MAX is rejected for both VALID_SHUTDOWN and CONSUMED; UINT64_MAX-1 ok. */
    StrataStoreBuildHeader(&tampered, STRATA_STORE_STATE_VALID_SHUTDOWN, STRATA_U64_MAX, store_guid,
                           1u, 4096u, 4096u, empty_sha);
    TEST_ASSERT(!StrataStoreValidateHeader(&tampered, store_guid, slot_bytes));
    StrataStoreBuildConsumedHeader(&tampered, STRATA_U64_MAX, store_guid);
    TEST_ASSERT(!StrataStoreValidateHeader(&tampered, store_guid, slot_bytes));
    StrataStoreBuildHeader(&tampered, STRATA_STORE_STATE_VALID_SHUTDOWN, STRATA_U64_MAX - 1ULL,
                           store_guid, 1u, 4096u, 4096u, empty_sha);
    TEST_ASSERT(StrataStoreValidateHeader(&tampered, store_guid, slot_bytes));

    /* VolumeCount == 0 with non-zero PayloadBytes is rejected; zero PayloadBytes is valid. */
    StrataStoreBuildHeader(&tampered, STRATA_STORE_STATE_VALID_SHUTDOWN, 8ULL, store_guid, 0u, 0ULL,
                           4096ULL, empty_sha);
    TEST_ASSERT(!StrataStoreValidateHeader(&tampered, store_guid, slot_bytes));
    StrataStoreBuildHeader(&tampered, STRATA_STORE_STATE_VALID_SHUTDOWN, 8ULL, store_guid, 0u, 0ULL,
                           0ULL, empty_sha);
    TEST_ASSERT(StrataStoreValidateHeader(&tampered, store_guid, slot_bytes));
}

static void test_directory_all_zero_and_capacity_omission(void)
{
    uint8_t dir_buf[STRATA_STORE_MAX_DIR_BYTES];
    memset(dir_buf, 0, sizeof(dir_buf));
    uint8_t payload[STRATA_STORE_PAGE_SIZE];
    memset(payload, 0, sizeof(payload));

    /* Volume 0: non-zero dirty bitmap (64 blocks -> 8 bytes); Volume 1: ALL_ZERO clean volume. */
    STRATA_STORE_VOL_ENTRY e0;
    memset(&e0, 0, sizeof(e0));
    e0.GptPartitionGuid[0] = 0xA1;
    e0.ContinuityId[0] = 0xC1;
    e0.VolumeSizeBytes = 64ULL * STRATA_CBT_BLOCK_SIZE;
    e0.BlockCount = 64ULL;
    e0.CurrentEpochId = 7ULL;
    e0.Flags = 0u;
    e0.BitmapOffset = 0ULL;
    e0.BitmapBytes = 8ULL;

    STRATA_STORE_VOL_ENTRY e1;
    memset(&e1, 0, sizeof(e1));
    e1.GptPartitionGuid[0] = 0xA2;
    e1.ContinuityId[0] = 0xC2;
    e1.VolumeSizeBytes = 1024ULL * STRATA_CBT_BLOCK_SIZE;
    e1.BlockCount = 1024ULL;
    e1.CurrentEpochId = 11ULL;
    e1.Flags = STRATA_STORE_VOL_ALL_ZERO;
    e1.BitmapOffset = 0ULL;
    e1.BitmapBytes = 0ULL;

    memcpy(dir_buf, &e0, sizeof(e0));
    memcpy(dir_buf + sizeof(e0), &e1, sizeof(e1));
    payload[0] = 0x05u; /* blocks 0 and 2 dirty */

    uint8_t body_sha[32];
    STRATA_SHA256_CTX sha;
    StrataSha256Init(&sha);
    StrataSha256Update(&sha, dir_buf, 4096u);
    StrataSha256Update(&sha, payload, 4096u);
    StrataSha256Final(&sha, body_sha);

    TEST_ASSERT(StrataStoreVerifyBodySha256(dir_buf, 4096u, payload, 4096u, body_sha));
    payload[100] ^= 0x01u;
    TEST_ASSERT(!StrataStoreVerifyBodySha256(dir_buf, 4096u, payload, 4096u, body_sha));
    payload[100] ^= 0x01u;

    STRATA_STORE_VOL_ENTRY parsed[2];
    TEST_ASSERT(StrataStoreValidateDirectory(dir_buf, 4096u, 2u, 4096u, parsed));
    TEST_ASSERT(parsed[0].CurrentEpochId == 7ULL && parsed[0].BitmapBytes == 8ULL);
    TEST_ASSERT(parsed[1].Flags == STRATA_STORE_VOL_ALL_ZERO && parsed[1].BitmapBytes == 0ULL);

    /* Reject ALL_ZERO with non-zero BitmapBytes or BitmapOffset. */
    STRATA_STORE_VOL_ENTRY bad_e1 = e1;
    bad_e1.BitmapBytes = 8ULL;
    memcpy(dir_buf + sizeof(e0), &bad_e1, sizeof(bad_e1));
    TEST_ASSERT(!StrataStoreValidateDirectory(dir_buf, 4096u, 2u, 4096u, parsed));

    /* Reject duplicate GptPartitionGuid. */
    bad_e1 = e1;
    memcpy(bad_e1.GptPartitionGuid, e0.GptPartitionGuid, 16);
    memcpy(dir_buf + sizeof(e0), &bad_e1, sizeof(bad_e1));
    TEST_ASSERT(!StrataStoreValidateDirectory(dir_buf, 4096u, 2u, 4096u, parsed));

    /* Reject overlapping non-zero bitmap slices. */
    bad_e1 = e1;
    bad_e1.Flags = 0u;
    bad_e1.VolumeSizeBytes = 64ULL * STRATA_CBT_BLOCK_SIZE;
    bad_e1.BlockCount = 64ULL;
    bad_e1.BitmapOffset = 0ULL;
    bad_e1.BitmapBytes = 8ULL;
    memcpy(dir_buf + sizeof(e0), &bad_e1, sizeof(bad_e1));
    TEST_ASSERT(!StrataStoreValidateDirectory(dir_buf, 4096u, 2u, 4096u, parsed));

    /* Reject CurrentEpochId == STRATA_U64_MAX (would wrap to 0 on next freeze/reset). */
    bad_e1 = e1;
    bad_e1.CurrentEpochId = STRATA_U64_MAX;
    memcpy(dir_buf + sizeof(e0), &bad_e1, sizeof(bad_e1));
    TEST_ASSERT(!StrataStoreValidateDirectory(dir_buf, 4096u, 2u, 4096u, parsed));

    /* Reject non-zero trailing directory padding. */
    memcpy(dir_buf + sizeof(e0), &e1, sizeof(e1));
    dir_buf[4095] = 0xFFu;
    TEST_ASSERT(!StrataStoreValidateDirectory(dir_buf, 4096u, 2u, 4096u, parsed));
    dir_buf[4095] = 0u;

    /* Capacity omission checks: 8 MiB slot = 4 KiB hdr + 4 KiB dir + (8 MiB - 8 KiB) payload. */
    uint64_t slot_8m = 8ULL * 1024ULL * 1024ULL;
    uint64_t max_payload_1page_dir = slot_8m - 8192ULL;
    TEST_ASSERT(StrataStoreCanFitEntry(slot_8m, 0u, 0ULL, max_payload_1page_dir, STRATA_FALSE));
    TEST_ASSERT(
        !StrataStoreCanFitEntry(slot_8m, 0u, 0ULL, max_payload_1page_dir + 8ULL, STRATA_FALSE));
    /* Even when payload is full, clean ALL_ZERO volumes still fit while dir stays 1 page. */
    TEST_ASSERT(StrataStoreCanFitEntry(slot_8m, 1u, max_payload_1page_dir, 0ULL, STRATA_TRUE));
    /* Crossing 51 -> 52 entries grows dir from 4 KiB to 8 KiB, refusing when payload fills 1-page
     * budget. */
    TEST_ASSERT(!StrataStoreCanFitEntry(slot_8m, 51u, max_payload_1page_dir, 0ULL, STRATA_TRUE));
    TEST_ASSERT(
        StrataStoreCanFitEntry(slot_8m, 51u, max_payload_1page_dir - 4096ULL, 0ULL, STRATA_TRUE));
    /* Exceeding STRATA_STORE_MAX_VOLUMES (64) is refused. */
    TEST_ASSERT(
        !StrataStoreCanFitEntry(slot_8m, STRATA_STORE_MAX_VOLUMES, 0ULL, 0ULL, STRATA_TRUE));
}

typedef struct _CONCURRENT_WRITER_ARG {
    STRATA_BITMAP_STATE *State;
    atomic_bool Stop;
    bool TriggerOverflow;
} CONCURRENT_WRITER_ARG;

static void *concurrent_writer_fn(void *raw)
{
    CONCURRENT_WRITER_ARG *arg = (CONCURRENT_WRITER_ARG *)raw;
    for (uint64_t iter = 0; iter < 5000ULL && !atomic_load(&arg->Stop); iter++) {
        uint64_t blk = 100ULL + (iter % 20ULL);
        (void)StrataCbtMarkRange(arg->State, blk * STRATA_CBT_BLOCK_SIZE, STRATA_CBT_BLOCK_SIZE);
        if (arg->TriggerOverflow && iter == 100ULL) {
            (void)StrataCbtMarkRange(arg->State, arg->State->VolumeSizeBytes,
                                     STRATA_CBT_BLOCK_SIZE);
        }
    }
    return NULL;
}

static void test_merge_persisted_and_concurrency(void)
{
    uint64_t vol_size = 256ULL * STRATA_CBT_BLOCK_SIZE;
    STRATA_BITMAP_STATE state;
    STRATA_ATOMIC_U64 *backing = init_state(&state, vol_size, STRATA_VOL_FLAG_RESYNC_REQUIRED);

    /* Simulate early-boot live write to block 3 before Model 1B load runs. */
    TEST_ASSERT(!StrataCbtMarkRange(&state, 3ULL * STRATA_CBT_BLOCK_SIZE, STRATA_CBT_BLOCK_SIZE));
    TEST_ASSERT(!StrataCbtIsActiveEpochAllZero(&state));

    /* Persisted bitmap has blocks 0, 5, and 255 dirty at epoch 9. */
    uint8_t persisted[32];
    memset(persisted, 0, sizeof(persisted));
    persisted[0] = (uint8_t)((1u << 0u) | (1u << 5u));
    persisted[31] = (uint8_t)(1u << 7u);

    TEST_ASSERT(StrataCbtMergePersisted(&state, state.BlockCount, 9ULL, persisted,
                                        sizeof(persisted), STRATA_FALSE));
    TEST_ASSERT(state.CurrentEpochId == 9ULL);
    TEST_ASSERT((StrataCbtQueryFlags(&state) & STRATA_VOL_FLAG_RESYNC_REQUIRED) == 0u);

    /* Active chunk contains union of persisted {0, 5, 255} and early-boot {3}. */
    uint8_t readback[32];
    uint64_t copied = 0;
    TEST_ASSERT(StrataCbtReadActiveChunk(&state, 0, readback, sizeof(readback), &copied));
    TEST_ASSERT(copied == sizeof(readback));
    TEST_ASSERT(bitmap_get_bit(readback, 0));
    TEST_ASSERT(bitmap_get_bit(readback, 3));
    TEST_ASSERT(bitmap_get_bit(readback, 5));
    TEST_ASSERT(bitmap_get_bit(readback, 255));
    TEST_ASSERT(!bitmap_get_bit(readback, 1));

    /* Second merge attempt fails because CurrentEpochId != 1. */
    TEST_ASSERT(!StrataCbtMergePersisted(&state, state.BlockCount, 10ULL, persisted,
                                         sizeof(persisted), STRATA_FALSE));
    free(backing);

    /* ALL_ZERO merge preserves clean state and clears RESYNC_REQUIRED. */
    backing = init_state(&state, vol_size, STRATA_VOL_FLAG_RESYNC_REQUIRED);
    TEST_ASSERT(StrataCbtIsActiveEpochAllZero(&state));
    TEST_ASSERT(StrataCbtMergePersisted(&state, state.BlockCount, 4ULL, NULL, 0ULL, STRATA_TRUE));
    TEST_ASSERT(state.CurrentEpochId == 4ULL);
    TEST_ASSERT(StrataCbtQueryFlags(&state) == 0u);
    TEST_ASSERT(StrataCbtIsActiveEpochAllZero(&state));
    free(backing);

    /* Pre-existing OVERFLOW at seq==0 stays preserved while RESYNC_REQUIRED clears. */
    backing =
        init_state(&state, vol_size, STRATA_VOL_FLAG_RESYNC_REQUIRED | STRATA_VOL_FLAG_OVERFLOW);
    TEST_ASSERT(StrataCbtMergePersisted(&state, state.BlockCount, 6ULL, NULL, 0ULL, STRATA_TRUE));
    TEST_ASSERT((StrataCbtQueryFlags(&state) & STRATA_VOL_FLAG_OVERFLOW) != 0u);
    TEST_ASSERT((StrataCbtQueryFlags(&state) & STRATA_VOL_FLAG_RESYNC_REQUIRED) == 0u);
    free(backing);

    /* Non-zero invalidation sequence rejects merge cleanly without mutating epoch. */
    backing = init_state(&state, vol_size, STRATA_VOL_FLAG_RESYNC_REQUIRED);
    StrataCbtMarkResyncRequired(&state);
    TEST_ASSERT(!StrataCbtMergePersisted(&state, state.BlockCount, 8ULL, persisted,
                                         sizeof(persisted), STRATA_FALSE));
    TEST_ASSERT(state.CurrentEpochId == 1ULL);
    TEST_ASSERT((StrataCbtQueryFlags(&state) & STRATA_VOL_FLAG_RESYNC_REQUIRED) != 0u);
    free(backing);

    /* Wrong BlockCount, STRATA_U64_MAX epoch, or non-NORMAL mode rejects merge. */
    backing = init_state(&state, vol_size, STRATA_VOL_FLAG_RESYNC_REQUIRED);
    TEST_ASSERT(!StrataCbtMergePersisted(&state, state.BlockCount + 1ULL, 8ULL, persisted,
                                         sizeof(persisted), STRATA_FALSE));
    TEST_ASSERT(!StrataCbtMergePersisted(&state, state.BlockCount, STRATA_U64_MAX, persisted,
                                         sizeof(persisted), STRATA_FALSE));
    TEST_ASSERT(state.CurrentEpochId == 1ULL);
    uint64_t tok = 0;
    uint64_t ep = 0;
    uint32_t fl = 0;
    TEST_ASSERT(StrataCbtBeginArm(&state, &tok, &ep, &fl));
    TEST_ASSERT(!StrataCbtMergePersisted(&state, state.BlockCount, 8ULL, persisted,
                                         sizeof(persisted), STRATA_FALSE));
    free(backing);

    /* Concurrent writer thread (TSan check) triggering OVERFLOW during live merge. */
    backing = init_state(&state, vol_size, STRATA_VOL_FLAG_RESYNC_REQUIRED);
    CONCURRENT_WRITER_ARG arg;
    arg.State = &state;
    atomic_init(&arg.Stop, false);
    arg.TriggerOverflow = true;

    pthread_t th;
    TEST_ASSERT(pthread_create(&th, NULL, concurrent_writer_fn, &arg) == 0);
    bool merged = StrataCbtMergePersisted(&state, state.BlockCount, 12ULL, persisted,
                                          sizeof(persisted), STRATA_FALSE);
    atomic_store(&arg.Stop, true);
    TEST_ASSERT(pthread_join(th, NULL) == 0);

    /* Whether overflow arrived before or during merge, fail-closed invariants must hold. */
    if (merged) {
        TEST_ASSERT(state.CurrentEpochId == 12ULL);
        TEST_ASSERT(StrataCbtReadActiveChunk(&state, 0, readback, sizeof(readback), &copied));
        TEST_ASSERT(bitmap_get_bit(readback, 0));
        TEST_ASSERT(bitmap_get_bit(readback, 5));
        TEST_ASSERT(bitmap_get_bit(readback, 255));
    } else {
        TEST_ASSERT(state.CurrentEpochId == 1ULL);
        TEST_ASSERT((StrataCbtQueryFlags(&state) &
                     (STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED)) ==
                    (STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED));
    }
    free(backing);

    /* Large-bitmap merge raced against concurrent OVERFLOW exercises mid-copy rejection (L16). */
    const uint64_t big_blocks = 1ULL << 20; /* 1M blocks -> 128 KiB bitmap */
    uint8_t *big_persisted = malloc((size_t)(big_blocks >> 3));
    TEST_ASSERT(big_persisted != NULL);
    memset(big_persisted, 0xA5, (size_t)(big_blocks >> 3));

    backing =
        init_state(&state, big_blocks * STRATA_CBT_BLOCK_SIZE, STRATA_VOL_FLAG_RESYNC_REQUIRED);
    arg.State = &state;
    atomic_store(&arg.Stop, false);
    arg.TriggerOverflow = true;

    TEST_ASSERT(pthread_create(&th, NULL, concurrent_writer_fn, &arg) == 0);
    merged = StrataCbtMergePersisted(&state, state.BlockCount, 20ULL, big_persisted,
                                     big_blocks >> 3, STRATA_FALSE);
    atomic_store(&arg.Stop, true);
    TEST_ASSERT(pthread_join(th, NULL) == 0);

    if (merged) {
        TEST_ASSERT(state.CurrentEpochId == 20ULL);
    } else {
        TEST_ASSERT(state.CurrentEpochId == 1ULL);
        TEST_ASSERT((StrataCbtQueryFlags(&state) &
                     (STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED)) ==
                    (STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED));
    }
    free(big_persisted);
    free(backing);
}

static void test_epoch_and_token_wrap_nonzero(void)
{
    uint64_t vol_size = 64ULL * STRATA_CBT_BLOCK_SIZE;
    STRATA_BITMAP_STATE state;
    STRATA_ATOMIC_U64 *backing = init_state(&state, vol_size, 0u);

    state.ArmToken = STRATA_U64_MAX;
    state.CurrentEpochId = STRATA_U64_MAX;

    uint64_t tok = 0;
    uint64_t ep = 0;
    uint32_t fl = 0;
    TEST_ASSERT(StrataCbtBeginArm(&state, &tok, &ep, &fl));
    TEST_ASSERT(tok == 1ULL && state.ArmToken == 1ULL);
    TEST_ASSERT(ep == STRATA_U64_MAX);
    TEST_ASSERT(StrataCbtOnVolsnapFlush(&state));

    uint64_t frozen = 0;
    uint32_t freeze_fl = 0;
    TEST_ASSERT(StrataCbtFreezeEpoch(&state, tok, &frozen, &freeze_fl));
    TEST_ASSERT(frozen == STRATA_U64_MAX && state.CurrentEpochId == 1ULL);
    TEST_ASSERT(StrataCbtAckCommit(&state, frozen));

    state.CurrentEpochId = STRATA_U64_MAX;
    TEST_ASSERT(StrataCbtResetBaseline(&state, 0u));
    TEST_ASSERT(state.CurrentEpochId == 1ULL);

    state.ArmToken = STRATA_U64_MAX;
    state.CurrentEpochId = STRATA_U64_MAX;
    STRATA_BITMAP_STATE resized;
    STRATA_ATOMIC_U64 *resized_backing = init_state(&resized, vol_size * 2ULL, 0u);
    StrataCbtCopyForResize(&resized, &state);
    TEST_ASSERT(resized.ArmToken == 1ULL && resized.CurrentEpochId == 1ULL);

    free(resized_backing);
    free(backing);
}

static void test_plan_consumed_masks_and_power_cut_invariants(void)
{
    const uint64_t slot_bytes = 8ULL * 1024ULL * 1024ULL;
    const uint8_t store_guid[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    const uint8_t zero_guid[16] = {0};
    const uint8_t wrong_guid[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 99};
    uint8_t empty_sha[32];
    StrataSha256OneShot(NULL, 0, empty_sha);

    STRATA_STORE_SLOT_HEADER slot_a;
    STRATA_STORE_SLOT_HEADER slot_b;
    STRATA_STORE_SLOT_HEADER empty_hdr;
    memset(&empty_hdr, 0, sizeof(empty_hdr));

    uint32_t first_mask = 99u;
    uint32_t second_mask = 99u;
    uint64_t out_seq = 99ULL;

    /* Both reads failed -> (0, 0, 0): caller must detach without downgrading Slot A to seq 0. */
    StrataStoreBuildHeader(&slot_a, STRATA_STORE_STATE_VALID_SHUTDOWN, 10ULL, store_guid, 1u, 4096u,
                           4096u, empty_sha);
    StrataStoreBuildConsumedHeader(&slot_b, 9ULL, store_guid);
    StrataStorePlanConsumedMasks(&slot_a, STRATA_FALSE, &slot_b, STRATA_FALSE, store_guid,
                                 slot_bytes, &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == 0u && second_mask == 0u && out_seq == 0ULL);

    StrataStorePlanConsumedMasks(NULL, STRATA_TRUE, NULL, STRATA_TRUE, store_guid, slot_bytes,
                                 &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == 0u && second_mask == 0u && out_seq == 0ULL);

    /* Invalid geometry or zero GUID -> (0, 0, 0). */
    StrataStorePlanConsumedMasks(&slot_a, STRATA_TRUE, &slot_b, STRATA_TRUE, zero_guid, slot_bytes,
                                 &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == 0u && second_mask == 0u && out_seq == 0ULL);
    StrataStorePlanConsumedMasks(&slot_a, STRATA_TRUE, &slot_b, STRATA_TRUE, store_guid, 4096ULL,
                                 &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == 0u && second_mask == 0u && out_seq == 0ULL);

    /* Single read failure: Slot A failed, Slot B valid CONSUMED(10) -> failed A first, B second. */
    StrataStoreBuildConsumedHeader(&slot_b, 10ULL, store_guid);
    StrataStorePlanConsumedMasks(&empty_hdr, STRATA_FALSE, &slot_b, STRATA_TRUE, store_guid,
                                 slot_bytes, &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == STRATA_STORE_SLOT_MASK_A && second_mask == STRATA_STORE_SLOT_MASK_B &&
                out_seq == 10ULL);

    /* Single read failure: Slot A failed, Slot B valid VALID_SHUTDOWN(7) -> A first, B second. */
    StrataStoreBuildHeader(&slot_b, STRATA_STORE_STATE_VALID_SHUTDOWN, 7ULL, store_guid, 1u, 4096u,
                           4096u, empty_sha);
    StrataStorePlanConsumedMasks(&empty_hdr, STRATA_FALSE, &slot_b, STRATA_TRUE, store_guid,
                                 slot_bytes, &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == STRATA_STORE_SLOT_MASK_A && second_mask == STRATA_STORE_SLOT_MASK_B &&
                out_seq == 7ULL);
    /* After flushing CONSUMED(7) to failed Slot A, equal-seq tie with Slot B fails closed. */
    STRATA_STORE_SLOT_HEADER sim_a;
    StrataStoreBuildConsumedHeader(&sim_a, out_seq, store_guid);
    int32_t load_slot = 99;
    int32_t last_slot = 99;
    uint64_t max_seq = 99ULL;
    StrataStoreSelectSlot(&sim_a, &slot_b, store_guid, slot_bytes, &load_slot, &last_slot,
                          &max_seq);
    TEST_ASSERT(load_slot == -1 && max_seq == 7ULL);
    /* Torn second write on Slot B still fails closed because Slot A is durably CONSUMED(7). */
    StrataStoreSelectSlot(&sim_a, &empty_hdr, store_guid, slot_bytes, &load_slot, &last_slot,
                          &max_seq);
    TEST_ASSERT(load_slot == -1 && max_seq == 7ULL);

    /* Single read failure: Slot A failed, Slot B invalid -> A first, B second, seq 0. */
    StrataStorePlanConsumedMasks(&empty_hdr, STRATA_FALSE, &empty_hdr, STRATA_TRUE, store_guid,
                                 slot_bytes, &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == STRATA_STORE_SLOT_MASK_A && second_mask == STRATA_STORE_SLOT_MASK_B &&
                out_seq == 0ULL);

    /* Symmetric single read failure: Slot B failed, Slot A valid CONSUMED(12) / VALID_SHUTDOWN /
     * invalid. */
    StrataStoreBuildConsumedHeader(&slot_a, 12ULL, store_guid);
    StrataStorePlanConsumedMasks(&slot_a, STRATA_TRUE, &empty_hdr, STRATA_FALSE, store_guid,
                                 slot_bytes, &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == STRATA_STORE_SLOT_MASK_B && second_mask == STRATA_STORE_SLOT_MASK_A &&
                out_seq == 12ULL);

    StrataStoreBuildHeader(&slot_a, STRATA_STORE_STATE_VALID_SHUTDOWN, 9ULL, store_guid, 1u, 4096u,
                           4096u, empty_sha);
    StrataStorePlanConsumedMasks(&slot_a, STRATA_TRUE, NULL, STRATA_TRUE, store_guid, slot_bytes,
                                 &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == STRATA_STORE_SLOT_MASK_B && second_mask == STRATA_STORE_SLOT_MASK_A &&
                out_seq == 9ULL);

    StrataStorePlanConsumedMasks(&empty_hdr, STRATA_TRUE, &empty_hdr, STRATA_FALSE, store_guid,
                                 slot_bytes, &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == STRATA_STORE_SLOT_MASK_B && second_mask == STRATA_STORE_SLOT_MASK_A &&
                out_seq == 0ULL);

    /* Normal boot: winning VALID_SHUTDOWN vs alternate CONSUMED -> single-slot write (0 extra I/O).
     */
    StrataStoreBuildHeader(&slot_a, STRATA_STORE_STATE_VALID_SHUTDOWN, 5ULL, store_guid, 1u, 4096u,
                           4096u, empty_sha);
    StrataStoreBuildConsumedHeader(&slot_b, 4ULL, store_guid);
    StrataStorePlanConsumedMasks(&slot_a, STRATA_TRUE, &slot_b, STRATA_TRUE, store_guid, slot_bytes,
                                 &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == STRATA_STORE_SLOT_MASK_A && second_mask == 0u && out_seq == 5ULL);

    StrataStoreBuildConsumedHeader(&slot_a, 5ULL, store_guid);
    StrataStoreBuildHeader(&slot_b, STRATA_STORE_STATE_VALID_SHUTDOWN, 6ULL, store_guid, 1u, 4096u,
                           4096u, empty_sha);
    StrataStorePlanConsumedMasks(&slot_a, STRATA_TRUE, &slot_b, STRATA_TRUE, store_guid, slot_bytes,
                                 &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == STRATA_STORE_SLOT_MASK_B && second_mask == 0u && out_seq == 6ULL);

    /* Single VALID_SHUTDOWN vs empty/corrupt alternate -> single-slot write. */
    StrataStoreBuildHeader(&slot_a, STRATA_STORE_STATE_VALID_SHUTDOWN, 3ULL, store_guid, 1u, 4096u,
                           4096u, empty_sha);
    StrataStorePlanConsumedMasks(&slot_a, STRATA_TRUE, &empty_hdr, STRATA_TRUE, store_guid,
                                 slot_bytes, &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == STRATA_STORE_SLOT_MASK_A && second_mask == 0u && out_seq == 3ULL);
    StrataStorePlanConsumedMasks(&empty_hdr, STRATA_TRUE, &slot_a, STRATA_TRUE, store_guid,
                                 slot_bytes, &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == STRATA_STORE_SLOT_MASK_B && second_mask == 0u && out_seq == 3ULL);

    /* Dormant non-winning VALID_SHUTDOWN (below newer CONSUMED) -> clear only dormant slot with
     * maxSeq. */
    StrataStoreBuildConsumedHeader(&slot_a, 10ULL, store_guid);
    StrataStoreBuildHeader(&slot_b, STRATA_STORE_STATE_VALID_SHUTDOWN, 9ULL, store_guid, 1u, 4096u,
                           4096u, empty_sha);
    StrataStorePlanConsumedMasks(&slot_a, STRATA_TRUE, &slot_b, STRATA_TRUE, store_guid, slot_bytes,
                                 &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == STRATA_STORE_SLOT_MASK_B && second_mask == 0u && out_seq == 10ULL);

    StrataStoreBuildHeader(&slot_a, STRATA_STORE_STATE_VALID_SHUTDOWN, 9ULL, store_guid, 1u, 4096u,
                           4096u, empty_sha);
    StrataStoreBuildConsumedHeader(&slot_b, 10ULL, store_guid);
    StrataStorePlanConsumedMasks(&slot_a, STRATA_TRUE, &slot_b, STRATA_TRUE, store_guid, slot_bytes,
                                 &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == STRATA_STORE_SLOT_MASK_A && second_mask == 0u && out_seq == 10ULL);

    /* Equal seq CONSUMED + VALID_SHUTDOWN -> clear only the VALID_SHUTDOWN slot. */
    StrataStoreBuildConsumedHeader(&slot_a, 10ULL, store_guid);
    StrataStoreBuildHeader(&slot_b, STRATA_STORE_STATE_VALID_SHUTDOWN, 10ULL, store_guid, 1u, 4096u,
                           4096u, empty_sha);
    StrataStorePlanConsumedMasks(&slot_a, STRATA_TRUE, &slot_b, STRATA_TRUE, store_guid, slot_bytes,
                                 &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == STRATA_STORE_SLOT_MASK_B && second_mask == 0u && out_seq == 10ULL);
    StrataStorePlanConsumedMasks(&slot_b, STRATA_TRUE, &slot_a, STRATA_TRUE, store_guid, slot_bytes,
                                 &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == STRATA_STORE_SLOT_MASK_A && second_mask == 0u && out_seq == 10ULL);

    /* Dual VALID_SHUTDOWN (Slot A seq 10, Slot B seq 9): lower seq B first, higher seq A second. */
    StrataStoreBuildHeader(&slot_a, STRATA_STORE_STATE_VALID_SHUTDOWN, 10ULL, store_guid, 1u, 4096u,
                           4096u, empty_sha);
    StrataStoreBuildHeader(&slot_b, STRATA_STORE_STATE_VALID_SHUTDOWN, 9ULL, store_guid, 1u, 4096u,
                           4096u, empty_sha);
    StrataStorePlanConsumedMasks(&slot_a, STRATA_TRUE, &slot_b, STRATA_TRUE, store_guid, slot_bytes,
                                 &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == STRATA_STORE_SLOT_MASK_B && second_mask == STRATA_STORE_SLOT_MASK_A &&
                out_seq == 10ULL);

    /* Power-cut simulation for dual VALID_SHUTDOWN (A=10, B=9):
     * 1. Torn write on first (B): stale B(9) cannot resurrect; A(10) stays winner.
     * 2. After first (B) flushed as CONSUMED(10): equal-seq tie fails closed (-1).
     * 3. Torn write on second (A): B=CONSUMED(10) fails closed (-1).
     * 4. Final state (both CONSUMED(10)): fails closed (-1, maxSeq=10). */
    StrataStoreSelectSlot(&slot_a, &empty_hdr, store_guid, slot_bytes, &load_slot, &last_slot,
                          &max_seq);
    TEST_ASSERT(load_slot == 0 && max_seq == 10ULL);

    STRATA_STORE_SLOT_HEADER sim_b;
    StrataStoreBuildConsumedHeader(&sim_b, out_seq, store_guid);
    StrataStoreSelectSlot(&slot_a, &sim_b, store_guid, slot_bytes, &load_slot, &last_slot,
                          &max_seq);
    TEST_ASSERT(load_slot == -1 && max_seq == 10ULL);

    StrataStoreSelectSlot(&empty_hdr, &sim_b, store_guid, slot_bytes, &load_slot, &last_slot,
                          &max_seq);
    TEST_ASSERT(load_slot == -1 && max_seq == 10ULL);

    StrataStoreBuildConsumedHeader(&sim_a, out_seq, store_guid);
    StrataStoreSelectSlot(&sim_a, &sim_b, store_guid, slot_bytes, &load_slot, &last_slot, &max_seq);
    TEST_ASSERT(load_slot == -1 && max_seq == 10ULL);

    /* Symmetric dual VALID_SHUTDOWN (Slot A seq 9, Slot B seq 10): A first, B second. */
    StrataStoreBuildHeader(&slot_a, STRATA_STORE_STATE_VALID_SHUTDOWN, 9ULL, store_guid, 1u, 4096u,
                           4096u, empty_sha);
    StrataStoreBuildHeader(&slot_b, STRATA_STORE_STATE_VALID_SHUTDOWN, 10ULL, store_guid, 1u, 4096u,
                           4096u, empty_sha);
    StrataStorePlanConsumedMasks(&slot_a, STRATA_TRUE, &slot_b, STRATA_TRUE, store_guid, slot_bytes,
                                 &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == STRATA_STORE_SLOT_MASK_A && second_mask == STRATA_STORE_SLOT_MASK_B &&
                out_seq == 10ULL);
    StrataStoreBuildConsumedHeader(&sim_a, out_seq, store_guid);
    StrataStoreSelectSlot(&sim_a, &slot_b, store_guid, slot_bytes, &load_slot, &last_slot,
                          &max_seq);
    TEST_ASSERT(load_slot == -1 && max_seq == 10ULL);
    StrataStoreSelectSlot(&sim_a, &empty_hdr, store_guid, slot_bytes, &load_slot, &last_slot,
                          &max_seq);
    TEST_ASSERT(load_slot == -1 && max_seq == 10ULL);

    /* Equal-seq dual VALID_SHUTDOWN (both seq 8): A first, B second, fail-closed once A flushes. */
    StrataStoreBuildHeader(&slot_a, STRATA_STORE_STATE_VALID_SHUTDOWN, 8ULL, store_guid, 1u, 4096u,
                           4096u, empty_sha);
    StrataStoreBuildHeader(&slot_b, STRATA_STORE_STATE_VALID_SHUTDOWN, 8ULL, store_guid, 1u, 4096u,
                           4096u, empty_sha);
    StrataStorePlanConsumedMasks(&slot_a, STRATA_TRUE, &slot_b, STRATA_TRUE, store_guid, slot_bytes,
                                 &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == STRATA_STORE_SLOT_MASK_A && second_mask == STRATA_STORE_SLOT_MASK_B &&
                out_seq == 8ULL);
    StrataStoreBuildConsumedHeader(&sim_a, out_seq, store_guid);
    StrataStoreSelectSlot(&sim_a, &slot_b, store_guid, slot_bytes, &load_slot, &last_slot,
                          &max_seq);
    TEST_ASSERT(load_slot == -1 && max_seq == 8ULL);

    /* No VALID_SHUTDOWN slots (both CONSUMED, both empty, or wrong GUID) -> (0, 0, maxSeq). */
    StrataStoreBuildConsumedHeader(&slot_a, 10ULL, store_guid);
    StrataStoreBuildConsumedHeader(&slot_b, 9ULL, store_guid);
    StrataStorePlanConsumedMasks(&slot_a, STRATA_TRUE, &slot_b, STRATA_TRUE, store_guid, slot_bytes,
                                 &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == 0u && second_mask == 0u && out_seq == 10ULL);

    StrataStoreBuildConsumedHeader(&slot_a, 0ULL, store_guid);
    StrataStoreBuildConsumedHeader(&slot_b, 0ULL, store_guid);
    StrataStorePlanConsumedMasks(&slot_a, STRATA_TRUE, &slot_b, STRATA_TRUE, store_guid, slot_bytes,
                                 &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == 0u && second_mask == 0u && out_seq == 0ULL);

    StrataStoreBuildHeader(&slot_a, STRATA_STORE_STATE_VALID_SHUTDOWN, 11ULL, wrong_guid, 1u, 4096u,
                           4096u, empty_sha);
    StrataStorePlanConsumedMasks(&slot_a, STRATA_TRUE, &empty_hdr, STRATA_TRUE, store_guid,
                                 slot_bytes, &first_mask, &second_mask, &out_seq);
    TEST_ASSERT(first_mask == 0u && second_mask == 0u && out_seq == 0ULL);
}

int main(void)
{
    test_abi_and_guid();
    test_sha256_nist_vectors();
    test_geometry_and_ab_selection();
    test_directory_all_zero_and_capacity_omission();
    test_merge_persisted_and_concurrency();
    test_epoch_and_token_wrap_nonzero();
    test_plan_consumed_masks_and_power_cut_invariants();
    printf("cbt_store_test: all tests passed\n");
    return 0;
}
