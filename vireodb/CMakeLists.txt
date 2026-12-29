cmake_minimum_required(VERSION 3.16)
project(vireodb VERSION 0.3.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

find_package(Threads REQUIRED)

set(VIREO_INTERNAL_INCLUDES
    src/platform
    src/common
    src/storage
    src/wal
    src/query
    src/core
    src/modules
)

set(VIREO_SRCS
    src/platform/vireo_os.c
    src/common/vireo_crc.c
    src/common/vireo_mem.c
    src/common/vireo_cache.c
    src/storage/vireo_record.c
    src/storage/vireo_manifest.c
    src/storage/vireo_archive.c
    src/storage/vireo_partition.c
    src/wal/vireo_wal.c
    src/query/vireo_index.c
    src/query/vireo_query.c
    src/core/vireo_db.c
    src/core/vireo_api.c
    src/modules/vireo_crypto.c
    src/modules/vireo_sync.c
    src/modules/vireo_upgrade.c
    src/modules/vireo_ipc.c
    src/modules/vireo_sql.c
    src/modules/vireo_state.c
)

set(VIREO_CFLAGS -Wall -Wextra -Werror -Wpedantic)

add_library(vireodb_static STATIC ${VIREO_SRCS})
set_target_properties(vireodb_static PROPERTIES OUTPUT_NAME vireodb)
target_include_directories(vireodb_static PUBLIC include PRIVATE ${VIREO_INTERNAL_INCLUDES})
target_compile_options(vireodb_static PRIVATE ${VIREO_CFLAGS})
target_link_libraries(vireodb_static PUBLIC Threads::Threads)

add_library(vireodb_shared SHARED ${VIREO_SRCS})
set_target_properties(vireodb_shared PROPERTIES OUTPUT_NAME vireodb VERSION 0.3.0 SOVERSION 0)
target_include_directories(vireodb_shared PUBLIC include PRIVATE ${VIREO_INTERNAL_INCLUDES})
target_compile_options(vireodb_shared PRIVATE ${VIREO_CFLAGS})
target_link_libraries(vireodb_shared PUBLIC Threads::Threads)

add_executable(basic_usage examples/basic_usage.c)
target_include_directories(basic_usage PRIVATE include)
target_compile_options(basic_usage PRIVATE ${VIREO_CFLAGS})
target_link_libraries(basic_usage PRIVATE vireodb_static)

add_executable(vireoctl tools/vireoctl.c)
target_include_directories(vireoctl PRIVATE include)
target_compile_options(vireoctl PRIVATE ${VIREO_CFLAGS})
target_link_libraries(vireoctl PRIVATE vireodb_static)

enable_testing()

foreach(t test_unit test_integration test_fault_injection test_stage5 test_bench)
    add_executable(${t} tests/${t}.c)
    target_include_directories(${t} PRIVATE include ${VIREO_INTERNAL_INCLUDES})
    target_compile_options(${t} PRIVATE ${VIREO_CFLAGS})
    target_link_libraries(${t} PRIVATE vireodb_static)
    if(NOT "${t}" STREQUAL "test_bench")
        add_test(NAME ${t} COMMAND ${t})
    endif()
endforeach()

include(GNUInstallDirs)
set(PREFIX "${CMAKE_INSTALL_PREFIX}")
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/vireodb.pc.in
               ${CMAKE_CURRENT_BINARY_DIR}/vireodb.pc @ONLY)

install(TARGETS vireodb_static vireodb_shared vireoctl
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
install(FILES include/vireodb.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/vireodb.pc
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
