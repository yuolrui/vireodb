CC      ?= gcc
AR      ?= ar
CFLAGS  ?= -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic -Iinclude -Isrc
LDFLAGS ?= -pthread

SRCS := src/vireo_os.c src/vireo_crc.c src/vireo_mem.c src/vireo_cache.c \
        src/vireo_record.c src/vireo_manifest.c src/vireo_index.c \
        src/vireo_partition.c src/vireo_wal.c src/vireo_archive.c \
        src/vireo_db.c src/vireo_query.c src/vireo_api.c

OBJS := $(patsubst src/%.c,build/%.o,$(SRCS))
PIC_OBJS := $(patsubst src/%.c,build/%.pic.o,$(SRCS))

.PHONY: all clean test asan bench

all: build/libvireodb.a build/libvireodb.so build/basic_usage \
     build/test_unit build/test_integration build/test_fault_injection build/test_bench

build:
	mkdir -p build

build/%.o: src/%.c | build
	$(CC) $(CFLAGS) -c $< -o $@

build/%.pic.o: src/%.c | build
	$(CC) $(CFLAGS) -fPIC -c $< -o $@

build/libvireodb.a: $(OBJS)
	$(AR) rcs $@ $^

build/libvireodb.so: $(PIC_OBJS)
	$(CC) -shared -o $@ $^ $(LDFLAGS)

build/basic_usage: examples/basic_usage.c build/libvireodb.a
	$(CC) $(CFLAGS) $< build/libvireodb.a -o $@ $(LDFLAGS)

build/test_unit: tests/test_unit.c build/libvireodb.a
	$(CC) $(CFLAGS) $< build/libvireodb.a -o $@ $(LDFLAGS)

build/test_integration: tests/test_integration.c build/libvireodb.a
	$(CC) $(CFLAGS) $< build/libvireodb.a -o $@ $(LDFLAGS)

build/test_fault_injection: tests/test_fault_injection.c build/libvireodb.a
	$(CC) $(CFLAGS) $< build/libvireodb.a -o $@ $(LDFLAGS)

build/test_bench: tests/test_bench.c build/libvireodb.a
	$(CC) $(CFLAGS) $< build/libvireodb.a -o $@ $(LDFLAGS)

test: all
	./build/test_unit
	./build/test_integration
	./build/test_fault_injection

bench: build/test_bench
	./build/test_bench

asan:
	mkdir -p build/asan
	$(CC) -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
		-Wall -Wextra -Werror -Wpedantic -Iinclude -Isrc $(SRCS) tests/test_unit.c \
		-o build/asan/test_unit $(LDFLAGS)
	$(CC) -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
		-Wall -Wextra -Werror -Wpedantic -Iinclude -Isrc $(SRCS) tests/test_integration.c \
		-o build/asan/test_integration $(LDFLAGS)
	$(CC) -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
		-Wall -Wextra -Werror -Wpedantic -Iinclude -Isrc $(SRCS) tests/test_fault_injection.c \
		-o build/asan/test_fault_injection $(LDFLAGS)
	./build/asan/test_unit
	./build/asan/test_integration
	./build/asan/test_fault_injection

clean:
	rm -rf build
