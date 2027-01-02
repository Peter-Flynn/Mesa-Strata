# SPDX-License-Identifier: CC0-1.0

CLANG ?= clang
MINGW_CC ?= x86_64-w64-mingw32-gcc
CPPCHECK ?= cppcheck
CLANG_FORMAT ?= clang-format

BUILD_DIR := build
INC_FLAGS := -Iinclude -Isrc
CORE_SRCS := src/cbt_core.c src/cbt_store.c
TEST_SRCS := tests/cbt_core_test.c
STORE_TEST_SRCS := tests/cbt_store_test.c
KERNEL_FILES := src/driver.h src/driver.c src/volume.c src/control.c src/store.c
ALL_C_FILES := $(shell find include src tests -maxdepth 2 \( -name '*.h' -o -name '*.c' \) | sort)

ASAN_FLAGS := -std=c11 -g -O1 -Wall -Wextra -Werror -Wconversion -Wshadow -pthread \
              -fsanitize=address,undefined -fno-omit-frame-pointer
TSAN_FLAGS := -std=c11 -g -O2 -Wall -Wextra -Werror -Wconversion -Wshadow -pthread \
              -fsanitize=thread -fno-omit-frame-pointer
MINGW_FLAGS := -std=c11 -O2 -Wall -Wextra -Werror -Wconversion -Wshadow

CPPCHECK_COMMON := --std=c11 --enable=warning,style,performance,portability \
                   --error-exitcode=1 --inline-suppr --suppress=missingIncludeSystem \
                   -Iinclude -Isrc

CPPCHECK_WDK_DEFS := -D_KERNEL_MODE \
                     -D'WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(t,f)=' \
                     -D'SYSTEM_CACHE_ALIGNMENT_SIZE=64' \
                     -D'_IRQL_requires_(x)=' -D'_IRQL_requires_max_(x)=' \
                     -D'_Requires_lock_held_(x)=' -D'_Acquires_lock_(x)=' -D'_Releases_lock_(x)=' \
                     -D'_Analysis_assume_lock_acquired_(x)=' \
                     -D'_Analysis_assume_lock_released_(x)=' \
                     -D'_Must_inspect_result_=' -D'_Use_decl_annotations_=' \
                     -D'_Success_(x)=' -D'_Always_(x)=' \
                     -D'_In_=' -D'_In_opt_=' -D'_Out_=' -D'_Out_opt_=' -D'_Inout_=' \
                     -D'_In_range_(a,b)=' -D'_Field_range_(a,b)=' \
                     -D'_Outptr_=' -D'_Post_invalid_=' -D'__drv_freesMem(x)=' -D'_In_reads_(x)=' \
                     -D'_In_reads_bytes_(x)=' -D'_In_reads_bytes_opt_(x)=' \
                     -D'_Out_writes_all_(x)=' -D'_Out_writes_all_opt_(x)='                         \
                     -D'_Out_writes_to_(x,y)=' -D'_Inout_updates_(x)='                             \
                     -D'_Inout_updates_bytes_(x)=' \
                     -D'_Out_writes_bytes_all_(x)=' -D'_Out_writes_bytes_to_opt_(x,y)=' \
                     -D'DECLARE_CONST_UNICODE_STRING(n,s)=static const UNICODE_STRING n = {0}' \
                     -D'C_ASSERT(e)=typedef char strata_ca_t[1]' \
                     -D'UNREFERENCED_PARAMETER(x)=(void)(x)' \
                     -D'NT_SUCCESS(s)=((s) >= 0)' \
                     -D'RTL_NUMBER_OF(a)=(sizeof(a)/sizeof((a)[0]))' \
                     -D'RTL_SIZEOF_THROUGH_FIELD(t,f)=sizeof(t)' \
                     -D'IO_COMPLETION_ROUTINE=NTSTATUS' \
                     -D'DRIVER_NOTIFICATION_CALLBACK_ROUTINE=NTSTATUS' \
                     -D'EVT_WDF_DEVICE_SHUTDOWN_NOTIFICATION=VOID' \
                     -D'EVT_WDF_WORKITEM=VOID' \
                     -D'IOCTL_STORAGE_MANAGE_BYPASS_IO=1' \
                     -D'STORAGE_SUPPORTED_FEATURES_BYPASS_IO=1'

.PHONY: all check test asan tsan mingw cppcheck fmt-check fmt clean

all: check
test: check

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

asan: $(BUILD_DIR)
	$(CLANG) $(ASAN_FLAGS) $(INC_FLAGS) $(CORE_SRCS) $(TEST_SRCS) -o $(BUILD_DIR)/cbt_core_test_asan
	./$(BUILD_DIR)/cbt_core_test_asan
	$(CLANG) $(ASAN_FLAGS) $(INC_FLAGS) $(CORE_SRCS) $(STORE_TEST_SRCS) -o $(BUILD_DIR)/cbt_store_test_asan
	./$(BUILD_DIR)/cbt_store_test_asan

tsan: $(BUILD_DIR)
	$(CLANG) $(TSAN_FLAGS) $(INC_FLAGS) $(CORE_SRCS) $(TEST_SRCS) -o $(BUILD_DIR)/cbt_core_test_tsan
	./$(BUILD_DIR)/cbt_core_test_tsan
	$(CLANG) $(TSAN_FLAGS) $(INC_FLAGS) $(CORE_SRCS) $(STORE_TEST_SRCS) -o $(BUILD_DIR)/cbt_store_test_tsan
	./$(BUILD_DIR)/cbt_store_test_tsan

mingw: $(BUILD_DIR)
	$(MINGW_CC) $(MINGW_FLAGS) $(INC_FLAGS) -c src/cbt_core.c -o $(BUILD_DIR)/cbt_core_mingw.o
	$(MINGW_CC) $(MINGW_FLAGS) $(INC_FLAGS) -c src/cbt_store.c -o $(BUILD_DIR)/cbt_store_mingw.o

cppcheck:
	$(CPPCHECK) $(CPPCHECK_COMMON) -U_KERNEL_MODE include/strata_cbt_ioctl.h src/cbt_core.h src/cbt_core.c src/cbt_store.h src/cbt_store.c
	$(CPPCHECK) $(CPPCHECK_COMMON) $(CPPCHECK_WDK_DEFS) include/strata_cbt_ioctl.h src/cbt_core.h src/cbt_core.c src/cbt_store.h src/cbt_store.c $(KERNEL_FILES)

fmt-check:
	$(CLANG_FORMAT) --dry-run --Werror $(ALL_C_FILES)

fmt:
	$(CLANG_FORMAT) -i $(ALL_C_FILES)

check: asan tsan mingw cppcheck fmt-check

clean:
	rm -rf $(BUILD_DIR)
