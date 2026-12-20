# SPDX-License-Identifier: CC0-1.0

CLANG ?= clang
MINGW_CC ?= x86_64-w64-mingw32-gcc
CPPCHECK ?= cppcheck
CLANG_FORMAT ?= clang-format

BUILD_DIR := build
INC_FLAGS := -Iinclude -Isrc
CORE_SRCS := src/cbt_core.c
TEST_SRCS := tests/cbt_core_test.c
ALL_C_FILES := $(shell find include src tests -maxdepth 2 \( -name '*.h' -o -name '*.c' \) | sort)

ASAN_FLAGS := -std=c11 -g -O1 -Wall -Wextra -Werror -Wconversion -Wshadow -pthread \
              -fsanitize=address,undefined -fno-omit-frame-pointer
TSAN_FLAGS := -std=c11 -g -O2 -Wall -Wextra -Werror -Wconversion -Wshadow -pthread \
              -fsanitize=thread -fno-omit-frame-pointer
MINGW_FLAGS := -std=c11 -O2 -Wall -Wextra -Werror -Wconversion -Wshadow

.PHONY: all check test asan tsan mingw cppcheck fmt-check fmt clean

all: check
test: check

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

asan: $(BUILD_DIR)
	$(CLANG) $(ASAN_FLAGS) $(INC_FLAGS) $(CORE_SRCS) $(TEST_SRCS) -o $(BUILD_DIR)/cbt_core_test_asan
	./$(BUILD_DIR)/cbt_core_test_asan

tsan: $(BUILD_DIR)
	$(CLANG) $(TSAN_FLAGS) $(INC_FLAGS) $(CORE_SRCS) $(TEST_SRCS) -o $(BUILD_DIR)/cbt_core_test_tsan
	./$(BUILD_DIR)/cbt_core_test_tsan

mingw: $(BUILD_DIR)
	$(MINGW_CC) $(MINGW_FLAGS) $(INC_FLAGS) -c src/cbt_core.c -o $(BUILD_DIR)/cbt_core_mingw.o

cppcheck:
	$(CPPCHECK) --std=c11 --enable=warning,style,performance,portability \
		--error-exitcode=1 --inline-suppr --suppress=missingIncludeSystem \
		-Iinclude -Isrc include/strata_cbt_ioctl.h src/cbt_core.h src/cbt_core.c

fmt-check:
	$(CLANG_FORMAT) --dry-run --Werror $(ALL_C_FILES)

fmt:
	$(CLANG_FORMAT) -i $(ALL_C_FILES)

check: asan tsan mingw cppcheck fmt-check

clean:
	rm -rf $(BUILD_DIR)
