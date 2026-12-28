/* SPDX-License-Identifier: CC0-1.0 */

#ifndef STRATA_CBT_IOCTL_H
#define STRATA_CBT_IOCTL_H

/*
 * Shared IOCTL ABI between strata_drv.sys (WDK KMDF), strata-disk (Win32,
 * shared by strata-svc and strata-restore), and Linux host C11 unit tests.
 * All structs are naturally aligned with explicit padding and verified with
 * compile-time size/offset assertions.
 */

#if defined(_KERNEL_MODE)
#include <wdm.h>
typedef UINT8 STRATA_U8;
typedef UINT16 STRATA_U16;
typedef UINT32 STRATA_U32;
typedef UINT64 STRATA_U64;
#elif defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <stddef.h>
#include <stdint.h>
#include <windows.h>
#include <winioctl.h>
typedef uint8_t STRATA_U8;
typedef uint16_t STRATA_U16;
typedef uint32_t STRATA_U32;
typedef uint64_t STRATA_U64;
#else
#include <stddef.h>
#include <stdint.h>
typedef uint8_t STRATA_U8;
typedef uint16_t STRATA_U16;
typedef uint32_t STRATA_U32;
typedef uint64_t STRATA_U64;

#ifndef METHOD_BUFFERED
#define METHOD_BUFFERED 0u
#endif
#ifndef METHOD_OUT_DIRECT
#define METHOD_OUT_DIRECT 2u
#endif
#ifndef FILE_ANY_ACCESS
#define FILE_ANY_ACCESS 0u
#endif
#ifndef FILE_READ_ACCESS
#define FILE_READ_ACCESS 0x0001u
#endif
#ifndef FILE_WRITE_ACCESS
#define FILE_WRITE_ACCESS 0x0002u
#endif
#ifndef CTL_CODE
#define CTL_CODE(DeviceType, Function, Method, Access)                                             \
    (((STRATA_U32)(DeviceType) << 16) | ((STRATA_U32)(Access) << 14) |                             \
     ((STRATA_U32)(Function) << 2) | (STRATA_U32)(Method))
#endif
#endif

#if defined(_KERNEL_MODE) || (defined(_MSC_VER) && !defined(__cplusplus) &&                        \
                              (!defined(__STDC_VERSION__) || __STDC_VERSION__ < 201112L))
#define STRATA_STATIC_ASSERT(cond, msg) C_ASSERT(cond)
#elif defined(__cplusplus)
#define STRATA_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define STRATA_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

#if defined(_KERNEL_MODE)
#define STRATA_OFFSETOF(type, field) ((SIZE_T)FIELD_OFFSET(type, field))
#else
#define STRATA_OFFSETOF(type, field) offsetof(type, field)
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define STRATA_CBT_ABI_VERSION 1u
#define STRATA_CBT_BLOCK_SHIFT 16u
#define STRATA_CBT_BLOCK_SIZE (1u << STRATA_CBT_BLOCK_SHIFT) /* 64 KiB */
/* 64 PiB ceiling matching strata-blockio::hash::MAX_BLOCK_SIZE_BYTES (1 << 56). */
#define STRATA_CBT_MAX_VOLUME_BYTES (64ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL)
#define STRATA_CBT_MAX_NAME_CHARS 260u

#define STRATA_CBT_DEVICE_NAME L"\\Device\\MesaStrataCbt"
#define STRATA_CBT_DOS_NAME L"\\DosDevices\\MesaStrataCbt"
#define STRATA_CBT_USER_PATH L"\\\\.\\MesaStrataCbt"

/*
 * Dedicated Model 1B raw CBT store GPT PartitionType GUID:
 * {9B7E52C4-3F8A-4D61-A82E-1C4F7B90E352} (mixed-endian UEFI/Win32 wire bytes).
 */
#define STRATA_CBT_STORE_TYPE_GUID_BYTES                                                           \
    {                                                                                              \
        0xC4u, 0x52u, 0x7Eu, 0x9Bu, 0x8Au, 0x3Fu, 0x61u, 0x4Du, 0xA8u, 0x2Eu, 0x1Cu, 0x4Fu, 0x7Bu, \
            0x90u, 0xE3u, 0x52u                                                                    \
    }

/* Vendor-assigned device type in the Microsoft custom range (0x8000..0xFFFF). */
#define FILE_DEVICE_STRATA_CBT 0x837Au

#define IOCTL_STRATA_GET_DRIVER_INFO                                                               \
    CTL_CODE(FILE_DEVICE_STRATA_CBT, 0x800u, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_STRATA_CHECKIN                                                                       \
    CTL_CODE(FILE_DEVICE_STRATA_CBT, 0x801u, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_STRATA_QUERY_VOLUME                                                                  \
    CTL_CODE(FILE_DEVICE_STRATA_CBT, 0x802u, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_STRATA_ARM_SNAPSHOT                                                                  \
    CTL_CODE(FILE_DEVICE_STRATA_CBT, 0x803u, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_STRATA_FREEZE_EPOCH                                                                  \
    CTL_CODE(FILE_DEVICE_STRATA_CBT, 0x804u, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_STRATA_READ_BITMAP                                                                   \
    CTL_CODE(FILE_DEVICE_STRATA_CBT, 0x805u, METHOD_OUT_DIRECT, FILE_READ_ACCESS)
#define IOCTL_STRATA_ACK_EPOCH                                                                     \
    CTL_CODE(FILE_DEVICE_STRATA_CBT, 0x806u, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_STRATA_STORE_CONTROL                                                                 \
    CTL_CODE(FILE_DEVICE_STRATA_CBT, 0x807u, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#define STRATA_ACK_COMMIT 1u
#define STRATA_ACK_ABORT_MERGE 2u
#define STRATA_ACK_SUPPRESS_START 3u
#define STRATA_ACK_RESET_BASELINE 4u

#define STRATA_STORE_ACTION_CONFIGURE 1u
#define STRATA_STORE_ACTION_CLEAR 2u
#define STRATA_STORE_ACTION_INVALIDATE 3u

#define STRATA_DRV_FLAG_PASSTHROUGH (1u << 0)
#define STRATA_DRV_FLAG_DISABLED_REG (1u << 1)
#define STRATA_DRV_FLAG_STRIKE_TRIPPED (1u << 2)
#define STRATA_DRV_FLAG_STORE_CONFIGURED (1u << 3)
#define STRATA_DRV_FLAG_STORE_BOUND (1u << 4)
#define STRATA_DRV_FLAG_STORE_LOADED_BOOT (1u << 5)

#define STRATA_VOL_FLAG_TRACKING (1u << 0)
#define STRATA_VOL_FLAG_OVERFLOW (1u << 1)
#define STRATA_VOL_FLAG_RESYNC_REQUIRED (1u << 2)
#define STRATA_VOL_FLAG_SUPPRESSED (1u << 3)
#define STRATA_VOL_FLAG_ARMED (1u << 4)
#define STRATA_VOL_FLAG_FROZEN (1u << 5)
#define STRATA_VOL_FLAG_NO_FLUSH_BARRIER (1u << 6)
#define STRATA_VOL_FLAG_PERSISTED_BOOT (1u << 7)
#define STRATA_VOL_FLAG_HAS_GPT_GUID (1u << 8)

typedef struct _STRATA_DRIVER_INFO_OUT {
    STRATA_U32 AbiVersion;
    STRATA_U32 DriverFlags;
    STRATA_U32 BootStrikeCount;
    STRATA_U32 AttachedVolumeCount;
    STRATA_U8 BootId[16];
    STRATA_U8 StorePartitionGuid[16];
    STRATA_U64 StoreSlotSeq;
    STRATA_U32 StorePersistedVolumes;
    STRATA_U32 StoreLastStatus;
} STRATA_DRIVER_INFO_OUT;

/* UTF-16LE NT PDO name (e.g., \Device\HarddiskVolume3), NUL-terminated. */
typedef struct _STRATA_VOLUME_NAME_IN {
    STRATA_U32 AbiVersion;
    STRATA_U32 NameChars;
    STRATA_U16 PdoName[STRATA_CBT_MAX_NAME_CHARS];
} STRATA_VOLUME_NAME_IN;

typedef struct _STRATA_VOLUME_INFO_OUT {
    STRATA_U32 AbiVersion;
    STRATA_U32 VolumeFlags;
    STRATA_U32 BlockSize;
    STRATA_U32 Reserved0;
    STRATA_U64 InstanceId;
    STRATA_U64 VolumeSizeBytes;
    STRATA_U64 BlockCount;
    STRATA_U64 CurrentEpochId;
    STRATA_U64 VolsnapFlushSeq;
    STRATA_U8 ContinuityId[16];
    STRATA_U8 GptPartitionGuid[16];
} STRATA_VOLUME_INFO_OUT;

typedef struct _STRATA_ARM_IN {
    STRATA_U32 AbiVersion;
    STRATA_U32 NameChars;
    STRATA_U64 ExpectedInstanceId;
    STRATA_U16 PdoName[STRATA_CBT_MAX_NAME_CHARS];
} STRATA_ARM_IN;

typedef struct _STRATA_ARM_OUT {
    STRATA_U32 AbiVersion;
    STRATA_U32 VolumeFlags;
    STRATA_U64 ArmToken;
    STRATA_U64 ActiveEpochId;
    STRATA_U64 VolumeSizeBytes;
    STRATA_U64 BlockCount;
} STRATA_ARM_OUT;

typedef struct _STRATA_FREEZE_IN {
    STRATA_U32 AbiVersion;
    STRATA_U32 NameChars;
    STRATA_U64 ExpectedInstanceId;
    STRATA_U64 ArmToken;
    STRATA_U16 PdoName[STRATA_CBT_MAX_NAME_CHARS];
} STRATA_FREEZE_IN;

typedef struct _STRATA_FREEZE_OUT {
    STRATA_U32 AbiVersion;
    STRATA_U32 EpochFlags;
    STRATA_U64 EpochId;
    STRATA_U64 VolumeSizeBytes;
    STRATA_U64 BlockCount;
    STRATA_U64 BitmapBytes;
    STRATA_U8 ContinuityId[16];
} STRATA_FREEZE_OUT;

/* METHOD_OUT_DIRECT output buffer receives raw little-endian bitmap bytes. */
typedef struct _STRATA_READ_BITMAP_IN {
    STRATA_U32 AbiVersion;
    STRATA_U32 NameChars;
    STRATA_U64 ExpectedInstanceId;
    STRATA_U64 EpochId;
    STRATA_U64 ByteOffset;
    STRATA_U16 PdoName[STRATA_CBT_MAX_NAME_CHARS];
} STRATA_READ_BITMAP_IN;

typedef struct _STRATA_ACK_IN {
    STRATA_U32 AbiVersion;
    STRATA_U32 NameChars;
    STRATA_U64 ExpectedInstanceId;
    STRATA_U64 EpochId;
    STRATA_U32 Action;
    STRATA_U32 Reserved0;
    STRATA_U16 PdoName[STRATA_CBT_MAX_NAME_CHARS];
} STRATA_ACK_IN;

typedef struct _STRATA_STORE_CONTROL_IN {
    STRATA_U32 AbiVersion;
    STRATA_U32 Action;
    STRATA_U32 Reserved0;
    STRATA_U8 StorePartitionGuid[16];
} STRATA_STORE_CONTROL_IN;

STRATA_STATIC_ASSERT(sizeof(STRATA_DRIVER_INFO_OUT) == 64, "STRATA_DRIVER_INFO_OUT size");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_DRIVER_INFO_OUT, BootId) == 16,
                     "STRATA_DRIVER_INFO_OUT.BootId offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_DRIVER_INFO_OUT, StorePartitionGuid) == 32,
                     "STRATA_DRIVER_INFO_OUT.StorePartitionGuid offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_DRIVER_INFO_OUT, StoreSlotSeq) == 48,
                     "STRATA_DRIVER_INFO_OUT.StoreSlotSeq offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_DRIVER_INFO_OUT, StorePersistedVolumes) == 56,
                     "STRATA_DRIVER_INFO_OUT.StorePersistedVolumes offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_DRIVER_INFO_OUT, StoreLastStatus) == 60,
                     "STRATA_DRIVER_INFO_OUT.StoreLastStatus offset");

STRATA_STATIC_ASSERT(sizeof(STRATA_VOLUME_NAME_IN) == 528, "STRATA_VOLUME_NAME_IN size");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_VOLUME_NAME_IN, PdoName) == 8,
                     "STRATA_VOLUME_NAME_IN.PdoName offset");

STRATA_STATIC_ASSERT(sizeof(STRATA_VOLUME_INFO_OUT) == 88, "STRATA_VOLUME_INFO_OUT size");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_VOLUME_INFO_OUT, InstanceId) == 16,
                     "STRATA_VOLUME_INFO_OUT.InstanceId offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_VOLUME_INFO_OUT, VolsnapFlushSeq) == 48,
                     "STRATA_VOLUME_INFO_OUT.VolsnapFlushSeq offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_VOLUME_INFO_OUT, ContinuityId) == 56,
                     "STRATA_VOLUME_INFO_OUT.ContinuityId offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_VOLUME_INFO_OUT, GptPartitionGuid) == 72,
                     "STRATA_VOLUME_INFO_OUT.GptPartitionGuid offset");

STRATA_STATIC_ASSERT(sizeof(STRATA_ARM_IN) == 536, "STRATA_ARM_IN size");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_ARM_IN, ExpectedInstanceId) == 8,
                     "STRATA_ARM_IN.ExpectedInstanceId offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_ARM_IN, PdoName) == 16, "STRATA_ARM_IN.PdoName offset");

STRATA_STATIC_ASSERT(sizeof(STRATA_ARM_OUT) == 40, "STRATA_ARM_OUT size");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_ARM_OUT, ArmToken) == 8,
                     "STRATA_ARM_OUT.ArmToken offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_ARM_OUT, BlockCount) == 32,
                     "STRATA_ARM_OUT.BlockCount offset");

STRATA_STATIC_ASSERT(sizeof(STRATA_FREEZE_IN) == 544, "STRATA_FREEZE_IN size");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_FREEZE_IN, ArmToken) == 16,
                     "STRATA_FREEZE_IN.ArmToken offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_FREEZE_IN, PdoName) == 24,
                     "STRATA_FREEZE_IN.PdoName offset");

STRATA_STATIC_ASSERT(sizeof(STRATA_FREEZE_OUT) == 56, "STRATA_FREEZE_OUT size");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_FREEZE_OUT, EpochId) == 8,
                     "STRATA_FREEZE_OUT.EpochId offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_FREEZE_OUT, BitmapBytes) == 32,
                     "STRATA_FREEZE_OUT.BitmapBytes offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_FREEZE_OUT, ContinuityId) == 40,
                     "STRATA_FREEZE_OUT.ContinuityId offset");

STRATA_STATIC_ASSERT(sizeof(STRATA_READ_BITMAP_IN) == 552, "STRATA_READ_BITMAP_IN size");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_READ_BITMAP_IN, ByteOffset) == 24,
                     "STRATA_READ_BITMAP_IN.ByteOffset offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_READ_BITMAP_IN, PdoName) == 32,
                     "STRATA_READ_BITMAP_IN.PdoName offset");

STRATA_STATIC_ASSERT(sizeof(STRATA_ACK_IN) == 552, "STRATA_ACK_IN size");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_ACK_IN, Action) == 24, "STRATA_ACK_IN.Action offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_ACK_IN, Reserved0) == 28,
                     "STRATA_ACK_IN.Reserved0 offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_ACK_IN, PdoName) == 32, "STRATA_ACK_IN.PdoName offset");

STRATA_STATIC_ASSERT(sizeof(STRATA_STORE_CONTROL_IN) == 28, "STRATA_STORE_CONTROL_IN size");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_CONTROL_IN, Action) == 4,
                     "STRATA_STORE_CONTROL_IN.Action offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_CONTROL_IN, Reserved0) == 8,
                     "STRATA_STORE_CONTROL_IN.Reserved0 offset");
STRATA_STATIC_ASSERT(STRATA_OFFSETOF(STRATA_STORE_CONTROL_IN, StorePartitionGuid) == 12,
                     "STRATA_STORE_CONTROL_IN.StorePartitionGuid offset");

#ifdef __cplusplus
}
#endif

#endif /* STRATA_CBT_IOCTL_H */
