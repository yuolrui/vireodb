CC      ?= gcc
AR      ?= ar

INCFLAGS := -Iinclude \
            -Isrc/platform \
            -Isrc/common \
            -Isrc/storage \
            -Isrc/wal \
            -Isrc/query \
            -Isrc/core \
            -Isrc/modules

CFLAGS  ?= -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic $(INCFLAGS)
DEPFLAGS := -MMD -MP
LDFLAGS ?= -pthread

SRCS := src/platform/vireo_os.c \
        src/common/vireo_crc.c \
        src/common/vireo_mem.c \
        src/common/vireo_cache.c \
        src/storage/vireo_record.c \
        src/storage/vireo_manifest.c \
        src/storage/vireo_archive.c \
        src/storage/vireo_partition.c \
        src/wal/vireo_wal.c \
        src/query/vireo_index.c \
        src/query/vireo_query.c \
        src/core/vireo_db.c \
        src/core/vireo_api.c \
        src/modules/vireo_crypto.c \
        src/modules/vireo_sync.c \
        src/modules/vireo_upgrade.c \
        src/modules/vireo_ipc.c \
        src/modules/vireo_sql.c \
        src/modules/vireo_state.c

OBJS     := $(patsubst src/%.c,build/obj/%.o,$(SRCS))
PIC_OBJS := $(patsubst src/%.c,build/pic/%.o,$(SRCS))
DEPS     := $(OBJS:.o=.d) $(PIC_OBJS:.o=.d)

PREFIX  ?= /usr/local
TEST_BINS := build/test_unit build/test_integration build/test_fault_injection build/test_stage5

.PHONY: all clean test asan bench install

all: build/libvireodb.a build/libvireodb.so build/basic_usage build/vireoctl $(TEST_BINS) build/test_bench

build/obj/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(DEPFLAGS) -c $< -o $@

build/pic/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(DEPFLAGS) -fPIC -c $< -o $@

-include $(DEPS)

build/libvireodb.a: $(OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

build/libvireodb.so: $(PIC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) -shared -o $@ $^ $(LDFLAGS)

build/basic_usage: examples/basic_usage.c build/libvireodb.a
	$(CC) $(CFLAGS) $< build/libvireodb.a -o $@ $(LDFLAGS)

build/vireoctl: tools/vireoctl.c build/libvireodb.a
	$(CC) $(CFLAGS) $< build/libvireodb.a -o $@ $(LDFLAGS)

build/test_unit: tests/test_unit.c build/libvireodb.a
	$(CC) $(CFLAGS) $< build/libvireodb.a -o $@ $(LDFLAGS)

build/test_integration: tests/test_integration.c build/libvireodb.a
	$(CC) $(CFLAGS) $< build/libvireodb.a -o $@ $(LDFLAGS)

build/test_fault_injection: tests/test_fault_injection.c build/libvireodb.a
	$(CC) $(CFLAGS) $< build/libvireodb.a -o $@ $(LDFLAGS)

build/test_stage5: tests/test_stage5.c build/libvireodb.a
	$(CC) $(CFLAGS) $< build/libvireodb.a -o $@ $(LDFLAGS)

build/test_bench: tests/test_bench.c build/libvireodb.a
	$(CC) $(CFLAGS) $< build/libvireodb.a -o $@ $(LDFLAGS)

test: all
	./build/test_unit
	./build/test_integration
	./build/test_fault_injection
	./build/test_stage5

bench: build/test_bench
	./build/test_bench

install: build/libvireodb.a build/libvireodb.so build/vireoctl
	@mkdir -p $(DESTDIR)$(PREFIX)/include $(DESTDIR)$(PREFIX)/lib/pkgconfig $(DESTDIR)$(PREFIX)/bin
	install -m 644 include/vireodb.h $(DESTDIR)$(PREFIX)/include/vireodb.h
	install -m 644 build/libvireodb.a $(DESTDIR)$(PREFIX)/lib/libvireodb.a
	install -m 755 build/libvireodb.so $(DESTDIR)$(PREFIX)/lib/libvireodb.so
	install -m 755 build/vireoctl $(DESTDIR)$(PREFIX)/bin/vireoctl
	sed 's|@PREFIX@|$(PREFIX)|g' vireodb.pc.in > $(DESTDIR)$(PREFIX)/lib/pkgconfig/vireodb.pc
	chmod 644 $(DESTDIR)$(PREFIX)/lib/pkgconfig/vireodb.pc

asan:
	@mkdir -p build/asan
	$(CC) -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
		-Wall -Wextra -Werror -Wpedantic $(INCFLAGS) $(SRCS) tests/test_unit.c \
		-o build/asan/test_unit $(LDFLAGS)
	$(CC) -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
		-Wall -Wextra -Werror -Wpedantic $(INCFLAGS) $(SRCS) tests/test_integration.c \
		-o build/asan/test_integration $(LDFLAGS)
	$(CC) -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
		-Wall -Wextra -Werror -Wpedantic $(INCFLAGS) $(SRCS) tests/test_fault_injection.c \
		-o build/asan/test_fault_injection $(LDFLAGS)
	$(CC) -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
		-Wall -Wextra -Werror -Wpedantic $(INCFLAGS) $(SRCS) tests/test_stage5.c \
		-o build/asan/test_stage5 $(LDFLAGS)
	./build/asan/test_unit
	./build/asan/test_integration
	./build/asan/test_fault_injection
	./build/asan/test_stage5

clean:
	rm -rf build
