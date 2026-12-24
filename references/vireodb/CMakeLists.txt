cmake_minimum_required(VERSION 3.16)
project(vireodb VERSION 0.2.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

find_package(Threads REQUIRED)

set(VIREO_SRCS
    src/vireo_os.c
    src/vireo_crc.c
    src/vireo_mem.c
    src/vireo_cache.c
    src/vireo_record.c
    src/vireo_manifest.c
    src/vireo_index.c
    src/vireo_partition.c
    src/vireo_wal.c
    src/vireo_archive.c
    src/vireo_db.c
    src/vireo_query.c
    src/vireo_api.c
)

set(VIREO_CFLAGS -Wall -Wextra -Werror -Wpedantic)

add_library(vireodb_static STATIC ${VIREO_SRCS})
set_target_properties(vireodb_static PROPERTIES OUTPUT_NAME vireodb)
target_include_directories(vireodb_static PUBLIC include PRIVATE src)
target_compile_options(vireodb_static PRIVATE ${VIREO_CFLAGS})
target_link_libraries(vireodb_static PUBLIC Threads::Threads)

add_library(vireodb_shared SHARED ${VIREO_SRCS})
set_target_properties(vireodb_shared PROPERTIES OUTPUT_NAME vireodb VERSION 0.2.0 SOVERSION 0)
target_include_directories(vireodb_shared PUBLIC include PRIVATE src)
target_compile_options(vireodb_shared PRIVATE ${VIREO_CFLAGS})
target_link_libraries(vireodb_shared PUBLIC Threads::Threads)

add_executable(basic_usage examples/basic_usage.c)
target_include_directories(basic_usage PRIVATE include)
target_compile_options(basic_usage PRIVATE ${VIREO_CFLAGS})
target_link_libraries(basic_usage PRIVATE vireodb_static)

enable_testing()

foreach(t test_unit test_integration test_fault_injection test_bench)
    add_executable(${t} tests/${t}.c)
    target_include_directories(${t} PRIVATE include src)
    target_compile_options(${t} PRIVATE ${VIREO_CFLAGS})
    target_link_libraries(${t} PRIVATE vireodb_static)
    if(NOT "${t}" STREQUAL "test_bench")
        add_test(NAME ${t} COMMAND ${t})
    endif()
endforeach()
