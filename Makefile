# SPDX-License-Identifier: GPL-3.0-only
# smg-c: High-Performance Low-Latency C17 + x86_64 ASM rewrite of secure-my-games

CC ?= gcc
AS ?= $(CC)
AR ?= ar
MINGW_CC := $(shell command -v i686-w64-mingw32-gcc 2>/dev/null)

BUILD_DIR ?= build
PROFILE ?= release

# Strict C17 warnings (shared between GCC and Clang)
WARN_FLAGS := -Wall -Wextra -Werror -Wconversion -Wshadow -Wformat=2 \
              -Wstrict-prototypes -Wmissing-prototypes -Wimplicit-fallthrough \
              -Wundef -Wcast-align -Wdouble-promotion -Wnull-dereference

BASE_CFLAGS := -std=c17 -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -Isrc -Ithird_party/zstd-1.4.4 \
               -Ithird_party/libdeflate-gdeflate \
               $(shell pkg-config --cflags yyjson liblzma zlib)
BASE_LDFLAGS := -pthread -Wl,-z,noexecstack -Wl,-z,relro -Wl,-z,now \
                $(shell pkg-config --libs yyjson liblzma zlib) -lm

ifeq ($(PROFILE),release)
  OPT_FLAGS := -O3 -flto=auto -DNDEBUG -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 \
               -fstack-protector-strong -fpie -ftrivial-auto-var-init=zero
  LINK_EXTRA := -pie -flto=auto
else ifeq ($(PROFILE),asan)
  OPT_FLAGS := -O1 -g3 -fno-omit-frame-pointer -fsanitize=address,undefined \
               -fno-sanitize-recover=all
  LINK_EXTRA := -fsanitize=address,undefined
else ifeq ($(PROFILE),tsan)
  OPT_FLAGS := -O1 -g3 -fno-omit-frame-pointer -fsanitize=thread
  LINK_EXTRA := -fsanitize=thread
else ifeq ($(PROFILE),debug)
  OPT_FLAGS := -Og -g3 -fno-omit-frame-pointer
  LINK_EXTRA :=
else
  $(error Unknown PROFILE=$(PROFILE); use release, asan, tsan, or debug)
endif

# -MMD -MP: rebuild objects when any included header changes (also ../gpui-c headers);
# without it smg-gui linked objects built against different struct layouts.
DEP_FLAGS := -MMD -MP
CFLAGS := $(BASE_CFLAGS) $(WARN_FLAGS) $(OPT_FLAGS) $(EXTRA_OPT) $(DEP_FLAGS)
ASFLAGS := -I$(BUILD_DIR)/embedded
LDFLAGS := $(BASE_LDFLAGS) $(LINK_EXTRA) $(EXTRA_LINK)

# Zstandard 1.4.4 (exact bitstream required by XTool)
ZSTD_SRCS := $(wildcard third_party/zstd-1.4.4/common/*.c \
                        third_party/zstd-1.4.4/compress/*.c \
                        third_party/zstd-1.4.4/decompress/*.c)
ZSTD_OBJS := $(patsubst %.c,$(BUILD_DIR)/$(PROFILE)/zstd/%.o,$(ZSTD_SRCS))
ZSTD_LIB  := $(BUILD_DIR)/$(PROFILE)/libzstd144.a
ZSTD_CFLAGS := -O3 -DDYNAMIC_BMI2=1 -DZSTD_STATIC_LINKING_ONLY -DZSTD_DISABLE_ASM=0 \
               -Ithird_party/zstd-1.4.4 -Ithird_party/zstd-1.4.4/common \
               -fpie -fno-strict-aliasing -Wno-unused-parameter -Wno-sign-conversion $(EXTRA_OPT)
ifeq ($(PROFILE),asan)
  ZSTD_CFLAGS := -O1 -g3 -fsanitize=address,undefined -Ithird_party/zstd-1.4.4 -Ithird_party/zstd-1.4.4/common
endif
ifeq ($(PROFILE),tsan)
  ZSTD_CFLAGS := -O1 -g3 -fsanitize=thread -Ithird_party/zstd-1.4.4 -Ithird_party/zstd-1.4.4/common
endif

# DirectStorage GDeflate (NVIDIA/libdeflate 8ba9502f — exact bitstream for XTool xt3gd)
GDEFLATE_SRCS := third_party/libdeflate-gdeflate/lib/deflate_compress.c \
                 third_party/libdeflate-gdeflate/lib/gdeflate_compress.c \
                 third_party/libdeflate-gdeflate/lib/utils.c \
                 third_party/libdeflate-gdeflate/lib/x86/cpu_features.c
GDEFLATE_OBJS := $(patsubst %.c,$(BUILD_DIR)/$(PROFILE)/gdeflate/%.o,$(GDEFLATE_SRCS))
GDEFLATE_LIB  := $(BUILD_DIR)/$(PROFILE)/libgdeflate.a
GDEFLATE_CFLAGS := -O3 -Ithird_party/libdeflate-gdeflate -Ithird_party/libdeflate-gdeflate/lib \
                   -fpie -fno-strict-aliasing -Wno-unused-parameter -Wno-sign-conversion $(EXTRA_OPT)
ifeq ($(PROFILE),asan)
  GDEFLATE_CFLAGS := -O1 -g3 -fsanitize=address,undefined -Ithird_party/libdeflate-gdeflate -Ithird_party/libdeflate-gdeflate/lib
endif
ifeq ($(PROFILE),tsan)
  GDEFLATE_CFLAGS := -O1 -g3 -fsanitize=thread -Ithird_party/libdeflate-gdeflate -Ithird_party/libdeflate-gdeflate/lib
endif

# Project C & ASM sources
C_SRCS := $(wildcard src/*.c src/common/*.c src/codecs/*.c src/inno/*.c src/app/*.c)
ASM_SRCS := $(wildcard src/asm/*.S)

C_OBJS := $(patsubst %.c,$(BUILD_DIR)/$(PROFILE)/%.o,$(C_SRCS))
ASM_OBJS := $(patsubst %.S,$(BUILD_DIR)/$(PROFILE)/%.o,$(ASM_SRCS))

EMBED_UNARC := $(BUILD_DIR)/embedded/smg-unarc.exe
EMBED_XINPUT := $(BUILD_DIR)/embedded/xinput-test.exe
EMBED_XTOOL_BRIDGE := $(BUILD_DIR)/embedded/smg-xtool-bridge.exe

BIN := $(BUILD_DIR)/$(PROFILE)/smg

# GPUI-C graphical installer (smg-gui)
GPUI_C_DIR ?= ../gpui-c
GPUI_LIB_RELEASE := $(GPUI_C_DIR)/build/release/libgpuic.a
GPUI_LIB_ASAN    := $(GPUI_C_DIR)/build/asan/libgpuic.a
ifeq ($(PROFILE),asan)
  GPUI_LIB := $(if $(wildcard $(GPUI_LIB_ASAN)),$(GPUI_LIB_ASAN),$(GPUI_LIB_RELEASE))
else
  GPUI_LIB := $(GPUI_LIB_RELEASE)
endif
GUI_PKG_CFLAGS := $(shell pkg-config --cflags yyjson freetype2 fontconfig wayland-client wayland-cursor wayland-egl xkbcommon egl glesv2 x11 libpng libjpeg)
GUI_PKG_LIBS   := $(shell pkg-config --libs yyjson freetype2 fontconfig wayland-client wayland-cursor wayland-egl xkbcommon egl glesv2 x11 libpng libjpeg)
GUI_CFLAGS     := -std=c17 -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -Igui/src -I$(GPUI_C_DIR)/include $(GUI_PKG_CFLAGS) $(WARN_FLAGS) $(OPT_FLAGS) $(DEP_FLAGS)
GUI_LDFLAGS    := -pthread -Wl,-z,noexecstack -Wl,-z,relro -Wl,-z,now $(GUI_PKG_LIBS) -lm $(LINK_EXTRA)

GUI_CORE_SRCS := gui/src/gui_state.c gui/src/gui_views.c
GUI_CORE_OBJS := $(patsubst %.c,$(BUILD_DIR)/$(PROFILE)/%.o,$(GUI_CORE_SRCS))
GUI_MAIN_OBJ  := $(BUILD_DIR)/$(PROFILE)/gui/src/main.o
GUI_TEST_OBJ  := $(BUILD_DIR)/$(PROFILE)/gui/tests/test_gui.o
GUI_BIN       := $(BUILD_DIR)/$(PROFILE)/smg-gui
GUI_TEST_BIN  := $(BUILD_DIR)/$(PROFILE)/test_gui

BENCH_SRC := scripts/bench/bench_kernels.c
BENCH_OBJ := $(BUILD_DIR)/$(PROFILE)/scripts/bench/bench_kernels.o
BENCH_BIN := $(BUILD_DIR)/$(PROFILE)/bench_kernels
# Link almost all of smg except main() for codec stress benches.
BENCH_LINK_OBJS := $(filter-out $(BUILD_DIR)/$(PROFILE)/src/main.o,$(C_OBJS)) $(ASM_OBJS)

.PHONY: all gui test-gui release asan tsan debug clang pgo install uninstall clean check-hardening bench

all: $(BIN) $(GUI_BIN)
	@ln -sf $(PROFILE)/smg $(BUILD_DIR)/smg
	@ln -sf $(PROFILE)/smg-gui $(BUILD_DIR)/smg-gui

gui: $(GUI_BIN)
	@ln -sf $(PROFILE)/smg-gui $(BUILD_DIR)/smg-gui

test-gui: $(GUI_TEST_BIN)
	./$(GUI_TEST_BIN)

pgo:
	@rm -rf $(BUILD_DIR)/pgo-data && mkdir -p $(BUILD_DIR)/pgo-data
	@$(MAKE) PROFILE=release EXTRA_OPT="-fprofile-generate=$(CURDIR)/$(BUILD_DIR)/pgo-data" EXTRA_LINK="-fprofile-generate=$(CURDIR)/$(BUILD_DIR)/pgo-data" -B $(BIN)
	@./$(BIN) inspect e2e/datos/inno-native/setup.exe --json >/dev/null
	@./$(BIN) archive decode-srep e2e/datos/srep/future-lz.srep --output $(BUILD_DIR)/pgo-data/srep.out --size 10240000 >/dev/null
	@./$(BIN) archive decode-xtool e2e/datos/xtool/streams.xtl --output $(BUILD_DIR)/pgo-data/xtl.out --size 1513 --jobs 2 >/dev/null
	@./$(BIN) archive extract e2e/datos/freearc/lzma.arc $(BUILD_DIR)/pgo-data/lzma-out >/dev/null
	@$(MAKE) PROFILE=release EXTRA_OPT="-fprofile-use=$(CURDIR)/$(BUILD_DIR)/pgo-data -fprofile-correction" EXTRA_LINK="-fprofile-use=$(CURDIR)/$(BUILD_DIR)/pgo-data" -B $(BIN)
	@rm -rf $(BUILD_DIR)/pgo-data
	@ln -sf release/smg $(BUILD_DIR)/smg

release:
	@$(MAKE) PROFILE=release all

asan:
	@$(MAKE) PROFILE=asan all

tsan:
	@$(MAKE) PROFILE=tsan all

debug:
	@$(MAKE) PROFILE=debug all

clang:
	@$(MAKE) CC=clang PROFILE=release all

$(EMBED_UNARC): tools/smg-unarc/smg-unarc.c
	@mkdir -p $(dir $@)
ifneq ($(MINGW_CC),)
	$(MINGW_CC) -O2 -s -Wl,--large-address-aware -o $@ $<
else
	@: > $@
endif

$(EMBED_XINPUT): tools/xinput-test/xinput-test.c
	@mkdir -p $(dir $@)
ifneq ($(MINGW_CC),)
	$(MINGW_CC) -O2 -s -o $@ $<
else
	@: > $@
endif

$(EMBED_XTOOL_BRIDGE): tools/smg-xtool-bridge/smg-xtool-bridge.c
	@mkdir -p $(dir $@)
ifneq ($(MINGW_CC),)
	$(MINGW_CC) -O2 -s -o $@ $<
else
	@: > $@
endif

$(BUILD_DIR)/$(PROFILE)/zstd/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(ZSTD_CFLAGS) -c $< -o $@

$(ZSTD_LIB): $(ZSTD_OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(BUILD_DIR)/$(PROFILE)/gdeflate/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(GDEFLATE_CFLAGS) -c $< -o $@

$(GDEFLATE_LIB): $(GDEFLATE_OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(BUILD_DIR)/$(PROFILE)/gui/%.o: gui/%.c gui/src/gui_state.h gui/src/gui_views.h
	@mkdir -p $(dir $@)
	$(CC) $(GUI_CFLAGS) -c $< -o $@

$(BUILD_DIR)/$(PROFILE)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/$(PROFILE)/src/asm/embedded_bins.o: src/asm/embedded_bins.S $(EMBED_UNARC) $(EMBED_XINPUT) $(EMBED_XTOOL_BRIDGE)
	@mkdir -p $(dir $@)
	$(AS) $(ASFLAGS) -c $< -o $@

$(BUILD_DIR)/$(PROFILE)/%.o: %.S
	@mkdir -p $(dir $@)
	$(AS) $(ASFLAGS) -c $< -o $@

$(BIN): $(C_OBJS) $(ASM_OBJS) $(ZSTD_LIB) $(GDEFLATE_LIB)
	@mkdir -p $(dir $@)
	$(CC) $(C_OBJS) $(ASM_OBJS) $(ZSTD_LIB) $(GDEFLATE_LIB) $(LDFLAGS) -o $@

$(GUI_BIN): $(GUI_CORE_OBJS) $(GUI_MAIN_OBJ) $(GPUI_LIB)
	@mkdir -p $(dir $@)
	$(CC) $(GUI_CORE_OBJS) $(GUI_MAIN_OBJ) $(GPUI_LIB) $(GUI_LDFLAGS) -o $@

$(GUI_TEST_BIN): $(GUI_CORE_OBJS) $(GUI_TEST_OBJ) $(GPUI_LIB)
	@mkdir -p $(dir $@)
	$(CC) $(GUI_CORE_OBJS) $(GUI_TEST_OBJ) $(GPUI_LIB) $(GUI_LDFLAGS) -o $@

$(BENCH_OBJ): $(BENCH_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Ithird_party/libdeflate-gdeflate -c $< -o $@

$(BENCH_BIN): $(BENCH_OBJ) $(BENCH_LINK_OBJS) $(ZSTD_LIB) $(GDEFLATE_LIB)
	@mkdir -p $(dir $@)
	$(CC) $(BENCH_OBJ) $(BENCH_LINK_OBJS) $(ZSTD_LIB) $(GDEFLATE_LIB) $(LDFLAGS) -o $@

bench: $(BENCH_BIN)
	@ln -sf $(PROFILE)/bench_kernels $(BUILD_DIR)/bench_kernels
	./$(BENCH_BIN) check
	./$(BENCH_BIN) bench --bytes $$((32*1024*1024)) --iters 6

check-hardening: $(BIN) $(GUI_BIN)
	@echo "=== smg ==="
	@readelf -lW $(BIN) | grep -E "GNU_STACK|GNU_RELRO|Type:" || true
	@echo "=== smg-gui ==="
	@readelf -lW $(GUI_BIN) | grep -E "GNU_STACK|GNU_RELRO|Type:" || true

PREFIX ?= $(HOME)/.local
ICON_DIR := $(PREFIX)/share/icons/hicolor

install:
	@$(MAKE) PROFILE=release all
	@install -d "$(PREFIX)/bin"
	@install -m 0755 $(BUILD_DIR)/release/smg "$(PREFIX)/bin/smg"
	@install -m 0755 $(BUILD_DIR)/release/smg-gui "$(PREFIX)/bin/smg-gui"
	@install -d "$(ICON_DIR)/scalable/apps" "$(ICON_DIR)/256x256/apps" \
	            "$(ICON_DIR)/128x128/apps" "$(ICON_DIR)/64x64/apps" "$(ICON_DIR)/48x48/apps"
	@install -m 0644 gui/assets/smg-logo.svg "$(ICON_DIR)/scalable/apps/smg-catalogo.svg"
	@if command -v rsvg-convert >/dev/null 2>&1; then \
		rsvg-convert -w 256 -h 256 gui/assets/smg-logo.svg -o "$(ICON_DIR)/256x256/apps/smg-catalogo.png"; \
		rsvg-convert -w 128 -h 128 gui/assets/smg-logo.svg -o "$(ICON_DIR)/128x128/apps/smg-catalogo.png"; \
		rsvg-convert -w 64  -h 64  gui/assets/smg-logo.svg -o "$(ICON_DIR)/64x64/apps/smg-catalogo.png"; \
		rsvg-convert -w 48  -h 48  gui/assets/smg-logo.svg -o "$(ICON_DIR)/48x48/apps/smg-catalogo.png"; \
	elif [ -f gui/assets/smg-logo.png ]; then \
		install -m 0644 gui/assets/smg-logo.png "$(ICON_DIR)/256x256/apps/smg-catalogo.png"; \
	fi
	@"$(PREFIX)/bin/smg" integrate
	@gtk-update-icon-cache -f -t "$(ICON_DIR)" 2>/dev/null || true
	@update-desktop-database "$(PREFIX)/share/applications" 2>/dev/null || true
	@kbuildsycoca6 --noincremental 2>/dev/null || true

uninstall:
	@rm -f "$(PREFIX)/bin/smg" "$(PREFIX)/bin/smg-gui"
	@rm -f "$(PREFIX)/share/applications/smg-catalogo.desktop" \
	       "$(PREFIX)/share/applications/smg-instalador.desktop" \
	       "$(PREFIX)/share/kio/servicemenus/smg-instalar.desktop" \
	       "$(PREFIX)/share/nemo/actions/smg-instalar.nemo_action"
	@rm -f "$(ICON_DIR)/scalable/apps/smg-catalogo.svg" \
	       "$(ICON_DIR)/256x256/apps/smg-catalogo.png" \
	       "$(ICON_DIR)/128x128/apps/smg-catalogo.png" \
	       "$(ICON_DIR)/64x64/apps/smg-catalogo.png" \
	       "$(ICON_DIR)/48x48/apps/smg-catalogo.png"
	@gtk-update-icon-cache -f -t "$(ICON_DIR)" 2>/dev/null || true
	@update-desktop-database "$(PREFIX)/share/applications" 2>/dev/null || true
	@kbuildsycoca6 --noincremental 2>/dev/null || true

clean:
	rm -rf $(BUILD_DIR)

-include $(C_OBJS:.o=.d) $(GUI_CORE_OBJS:.o=.d) $(GUI_MAIN_OBJ:.o=.d) $(GUI_TEST_OBJ:.o=.d)
