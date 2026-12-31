cmake_minimum_required(VERSION 3.14)

cmake_policy(SET CMP0091 NEW)

project(cjs LANGUAGES C)

include(ExternalProject)
include(FetchContent)
include(GNUInstallDirs)
include(CTest)

if (NOT CMAKE_BUILD_TYPE)
    message(STATUS "No build type selected, default to Release")
    set(CMAKE_BUILD_TYPE "Release")
endif()
message(STATUS "Building in ${CMAKE_BUILD_TYPE} mode")
message(STATUS "Building with ${CMAKE_C_COMPILER_ID} ${CMAKE_C_COMPILER_VERSION} on ${CMAKE_SYSTEM}")

set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)
set(CMAKE_C_STANDARD 11)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Release builds: minimize size across every target configured from here
# down (qjs, uv_a, vmlib, libcjs, cjs-cli) — dead-strip at the section
# level, strip symbols/debug info at link time, and enable LTO.
if(NOT MSVC AND NOT CMAKE_BUILD_TYPE MATCHES "Debug")
    add_compile_options(-Os -ffunction-sections -fdata-sections)
    if(APPLE)
        # Apple's linker uses -dead_strip and does not accept GNU ld's
        # --gc-sections. Keep exported host symbols available to native modules.
        add_link_options(-Wl,-dead_strip)
    else()
        add_link_options(-Wl,--gc-sections -s)
    endif()
    include(CheckIPOSupported)
    check_ipo_supported(RESULT _cjs_ipo_supported OUTPUT _cjs_ipo_error LANGUAGES C)
    if(_cjs_ipo_supported)
        set(CMAKE_INTERPROCEDURAL_OPTIMIZATION TRUE)
    else()
        message(STATUS "LTO not supported, skipping: ${_cjs_ipo_error}")
    endif()
endif()

set(cjs_cflags "")
set(cjs_ldflags "")

# add_compile_definitions(CJS_DISABLE_DEBUG) # reverse the comment to disable debug

if(MSVC)
    list(APPEND cjs_cflags
        /std:c11 /experimental:c11atomics /W4 /Zi /WX /permissive- /utf-8
        /wd4100 /wd4996 /wd4127 /wd4244 /wd4267 /wd4152
        /wd4456 /wd4457 /wd4458 /wd4459 /wd4200 /wd4068 /wd4310 /wd4702
        /D_CRT_SECURE_NO_WARNINGS /D_CRT_DECLARE_NONSTDC_NAMES
    )
    # Fresh's Babel parser can legitimately need more than the historical
    # 8 MiB main-thread reserve when it transforms the generated server entry.
    # Keep QuickJS's soft stack limit below the native guard page (the runtime
    # clamps it), while giving that limit enough real native stack to be useful.
    list(APPEND cjs_ldflags /STACK:16777216 /WX /INCREMENTAL:NO /FORCE:MULTIPLE)
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
    if (CMAKE_BUILD_TYPE MATCHES "Debug")
        list(APPEND cjs_cflags /Od)
        add_compile_definitions(DEBUG)
    endif()
else()
    list(APPEND cjs_cflags -Wall -Wno-unknown-pragmas -Werror)
    list(APPEND cjs_ldflags -rdynamic)
    if (CMAKE_BUILD_TYPE MATCHES "Debug")
        list(APPEND cjs_cflags -g -ggdb -O0 -fno-omit-frame-pointer)
        add_compile_definitions(DEBUG)
    endif()
endif()

if(ENABLE_ASAN)
    if(MSVC)
        list(APPEND cjs_cflags /fsanitize=address)
        list(APPEND cjs_ldflags /DEBUG)
    else()
        list(APPEND cjs_cflags -fsanitize=address -fno-omit-frame-pointer)
        list(APPEND cjs_ldflags -fsanitize=address)
    endif()
    add_compile_definitions(CJS__ASAN)
    message(STATUS "AddressSanitizer enabled")
endif()

set(CJS__VERSION_MAJOR 4)
set(CJS__VERSION_MINOR 0)
set(CJS__VERSION_PATCH 0)
set(CJS__VERSION_SUFFIX "")
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/src/version.h.in"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/version.h"
)

macro(cpr_option OPTION_NAME OPTION_TEXT OPTION_DEFAULT)
    option(${OPTION_NAME} ${OPTION_TEXT} ${OPTION_DEFAULT})
    if(DEFINED ENV{${OPTION_NAME}})
        set(${OPTION_NAME} $ENV{${OPTION_NAME}})
    endif()
    if(${OPTION_NAME})
        add_definitions(-D${OPTION_NAME})
    endif()
    message(STATUS "  ${OPTION_NAME}: ${${OPTION_NAME}}")
endmacro()

cpr_option(BUILD_WITH_MIMALLOC "If ON (default), build with mimalloc" OFF)
cpr_option(USE_EXTERNAL_FFI "Specify to use external ffi dependency" ON)
cpr_option(BUILD_WITH_WASM "Enable WebAssembly support" ON)
cpr_option(CJS_USE_SYMBOL_INTERNAL "use symbol to pass through use fn instead of import.meta.use" OFF)

if(CMAKE_BUILD_TYPE MATCHES "Debug")
    set(_asan_default ON)
else()
    set(_asan_default OFF)
endif()
cpr_option(ENABLE_ASAN "Enable AddressSanitizer (ASan)" ${_asan_default})

if (WIN32)
    set(BUILD_SHARED_LIBS ON CACHE BOOL "Build shared library for QJS" FORCE)
endif()
set(QJS_ENABLE_ASAN ${ENABLE_ASAN} CACHE BOOL "Enable AddressSanitizer (ASan)" FORCE)
add_subdirectory(deps/quickjs EXCLUDE_FROM_ALL)
if(NOT WIN32)
    # qjs is linked statically into cjs-cli, but loadable native modules still
    # resolve JS_* from the host executable. Mark the QuickJS C API with default
    # visibility so ENABLE_EXPORTS/-rdynamic can place it in the dynamic table.
    target_compile_definitions(qjs PRIVATE BUILDING_QJS_SHARED)
endif()

if(BUILD_WITH_MIMALLOC)
    option(MI_OVERRIDE "" OFF)
    option(MI_BUILD_SHARED "" OFF)
    option(MI_BUILD_STATIC "" ON)
    option(MI_BUILD_OBJECT "" OFF)
    option(MI_BUILD_TESTS "" OFF)
    add_subdirectory(deps/mimalloc EXCLUDE_FROM_ALL)
endif()

# some old gcc don't have thread.h but have _Thread_local keyword
include(CheckIncludeFile)
check_include_file(threads.h HAVE_THREADS_H)
if(NOT HAVE_THREADS_H)
    add_compile_definitions(L_NO_THREADS_H)
    add_compile_definitions(thread_local=_Thread_local)
endif()

if (CJS_USE_SYMBOL_INTERNAL)
    add_compile_definitions(CJS__DISABLE_MODULE_USE)
endif()

find_package(SQLite3 REQUIRED)
find_package(OpenSSL REQUIRED)

# Resolve the SQLite3 link item ONCE, here, so the feature checks below probe
# exactly what libcjs links against further down. Probing SQLite3_LIBRARIES while
# linking SQLite3::SQLite3 lets the two disagree, which is how a cross build ends
# up checking the host SQLite and linking the target's.
if(TARGET SQLite3::SQLite3)
    set(CJS_SQLITE3_LINK SQLite3::SQLite3)
elseif(TARGET SQLite::SQLite3)
    set(CJS_SQLITE3_LINK SQLite::SQLite3)
else()
    set(CJS_SQLITE3_LINK sqlite3)
endif()

include(cmake/GenerateSQLiteErrorNames.cmake)
cjs_generate_sqlite_error_names("${SQLite3_INCLUDE_DIR}/sqlite3.h"
    "${CMAKE_CURRENT_BINARY_DIR}/sqlite3-error-names.inc")

include(CheckCSourceCompiles)

set(CMAKE_REQUIRED_INCLUDES ${SQLite3_INCLUDE_DIRS})
set(CMAKE_REQUIRED_LIBRARIES ${CJS_SQLITE3_LINK})
check_c_source_compiles("
    #include <sqlite3.h>
    int main() {
        sqlite3 *db;
        sqlite3_load_extension(db, \"test\", 0, 0);
        return 0;
    }
" SQLITE_HAS_LOAD_EXTENSION)

if(NOT SQLITE_HAS_LOAD_EXTENSION)
    message(WARNING "SQLite3 does not support extension loading. Some features may be disabled.")
endif()

# sqlite3_column_origin_name/table_name/database_name exist only when SQLite was
# built with SQLITE_ENABLE_COLUMN_METADATA. sqlite3.h declares them
# unconditionally, so compiling proves nothing -- only a successful LINK does.
# Two things are required for that to actually be true:
#   1. try_compile must produce an executable. Cross and vcpkg toolchains set
#      CMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY, which skips linking
#      entirely; the check then passes on the declaration alone and the three
#      symbols come back as undefined references when libcjs is linked.
#   2. It must probe the same library libcjs links (CJS_SQLITE3_LINK above).
# The symbol addresses are funnelled through a volatile sink so neither the
# optimizer nor LTO can drop the references before the linker resolves them.
# sqlite3_column_decltype needs no flag and is used unconditionally.
set(CJS_SAVED_TRY_COMPILE_TARGET_TYPE "${CMAKE_TRY_COMPILE_TARGET_TYPE}")
set(CMAKE_TRY_COMPILE_TARGET_TYPE EXECUTABLE)
check_c_source_compiles("
    #include <sqlite3.h>
    int main(void) {
        void * volatile sink[3];
        sink[0] = (void *) &sqlite3_column_origin_name;
        sink[1] = (void *) &sqlite3_column_table_name;
        sink[2] = (void *) &sqlite3_column_database_name;
        return sink[0] && sink[1] && sink[2] ? 0 : 1;
    }
" SQLITE_HAS_COLUMN_METADATA)
option(CJS_WITH_SQLITE_SESSION "Enable SQLite sessions when supported by the linked library" ON)
if(CJS_WITH_SQLITE_SESSION)
    check_c_source_compiles("
        #define SQLITE_ENABLE_SESSION 1
        #define SQLITE_ENABLE_PREUPDATE_HOOK 1
        #include <sqlite3.h>
        int main(void) {
            void * volatile sink[7];
            sink[0] = (void *) &sqlite3session_create;
            sink[1] = (void *) &sqlite3session_delete;
            sink[2] = (void *) &sqlite3session_attach;
            sink[3] = (void *) &sqlite3session_changeset;
            sink[4] = (void *) &sqlite3session_patchset;
            sink[5] = (void *) &sqlite3changeset_apply;
            sink[6] = (void *) &sqlite3_preupdate_hook;
            return sink[0] && sink[1] && sink[2] && sink[3] && sink[4] && sink[5] && sink[6] ? 0 : 1;
        }
    " SQLITE_HAS_SESSION)
endif()
set(CMAKE_TRY_COMPILE_TARGET_TYPE "${CJS_SAVED_TRY_COMPILE_TARGET_TYPE}")
unset(CJS_SAVED_TRY_COMPILE_TARGET_TYPE)

if(NOT SQLITE_HAS_COLUMN_METADATA)
    message(WARNING "SQLite3 lacks column metadata; StatementSync.columns() will report null for column/table/database.")
endif()

# Scoped to the SQLite probes only -- leaving these set would silently add
# SQLite's includes and libraries to every later check in this file.
unset(CMAKE_REQUIRED_INCLUDES)
unset(CMAKE_REQUIRED_LIBRARIES)

find_package(ZLIB REQUIRED)
find_package(EXPAT REQUIRED)
find_package(Iconv REQUIRED)
find_package(CURL REQUIRED)
find_package(llhttp)

include(CMakePushCheckState)
option(CJS_WITH_ZSTD "Enable native Zstandard compression when available" ON)
option(CJS_WITH_BROTLI "Enable native Brotli compression when available" ON)
if(CJS_WITH_ZSTD)
    find_package(zstd 1.4 CONFIG QUIET)
    if(TARGET zstd::libzstd_static)
        set(CJS_ZSTD_LINK zstd::libzstd_static)
    elseif(TARGET zstd::libzstd_shared)
        set(CJS_ZSTD_LINK zstd::libzstd_shared)
    else()
        find_path(ZSTD_INCLUDE_DIR zstd.h)
        find_library(ZSTD_LIBRARY NAMES zstd zstd_static)
        if(ZSTD_INCLUDE_DIR AND ZSTD_LIBRARY)
            cmake_push_check_state(RESET)
            set(CMAKE_REQUIRED_INCLUDES "${ZSTD_INCLUDE_DIR}")
            set(CMAKE_REQUIRED_LIBRARIES "${ZSTD_LIBRARY}")
            check_c_source_compiles("
                #include <zstd.h>
                #include <zstd_errors.h>
                #if ZSTD_VERSION_NUMBER < 10400
                #error Zstandard 1.4.0 or newer is required
                #endif
                int main(void) { return ZSTD_compressStream2(0, 0, 0, ZSTD_e_end) != 0; }
            " ZSTD_HAS_STREAM_API)
            cmake_pop_check_state()
            if(ZSTD_HAS_STREAM_API)
                set(CJS_ZSTD_LINK "${ZSTD_LIBRARY}")
            endif()
        endif()
    endif()
endif()

set(CJS_HAVE_BROTLI OFF)
if(CJS_WITH_BROTLI)
    find_path(BROTLI_INCLUDE_DIR brotli/encode.h)
    find_library(BROTLIENC_LIBRARY NAMES brotlienc brotlienc-static)
    find_library(BROTLIDEC_LIBRARY NAMES brotlidec brotlidec-static)
    find_library(BROTLICOMMON_LIBRARY NAMES brotlicommon brotlicommon-static)
    if(BROTLI_INCLUDE_DIR AND BROTLIENC_LIBRARY AND BROTLIDEC_LIBRARY)
        set(CJS_BROTLI_LIBRARIES ${BROTLIENC_LIBRARY} ${BROTLIDEC_LIBRARY})
        if(BROTLICOMMON_LIBRARY)
            list(APPEND CJS_BROTLI_LIBRARIES ${BROTLICOMMON_LIBRARY})
        endif()
        cmake_push_check_state(RESET)
        set(CMAKE_REQUIRED_INCLUDES "${BROTLI_INCLUDE_DIR}")
        set(CMAKE_REQUIRED_LIBRARIES ${CJS_BROTLI_LIBRARIES})
        check_c_source_compiles("
            #include <brotli/encode.h>
            #include <brotli/decode.h>
            int main(void) {
                return BrotliEncoderVersion() != BrotliDecoderVersion() || BROTLI_LARGE_MAX_WINDOW_BITS < 24;
            }
        " BROTLI_HAS_STREAM_API)
        cmake_pop_check_state()
        set(CJS_HAVE_BROTLI ${BROTLI_HAS_STREAM_API})
    endif()
endif()

if(EXPAT_FOUND)
    set(CMAKE_REQUIRED_INCLUDES ${EXPAT_INCLUDE_DIRS})
    set(CMAKE_REQUIRED_LIBRARIES ${EXPAT_LIBRARIES})
    check_c_source_compiles("
        #include <expat.h>
        int main() {
            const char* v = XML_ExpatVersion();
            (void)v;
            return 0;
        }
    " HAVE_XML_EXPAT_VERSION)

    if(NOT HAVE_XML_EXPAT_VERSION)
        message(STATUS "Old expat detected - using version macros instead of XML_ExpatVersion()")
        add_compile_definitions(CJS__NO_XML_EXPAT_VERSION)
    endif()
endif()

option(libuv_buildtests "" OFF)
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/deps/libuv/include/uv/version.h"
    _cjs_libuv_major REGEX "^#define UV_VERSION_MAJOR ")
if(NOT _cjs_libuv_major MATCHES "UV_VERSION_MAJOR +1$")
    message(FATAL_ERROR
        "circu.js requires libuv 1.x. Use the stable v1.53.0 tag; "
        "libuv 2.x has incompatible file descriptor and other APIs.")
endif()
add_subdirectory(deps/libuv EXCLUDE_FROM_ALL)
if(WIN32)
    target_compile_definitions(uv_a PRIVATE BUILDING_UV_SHARED)
endif()

set(_cjs_enable_static_esm_test OFF)
if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR AND BUILD_TESTING)
    set(_cjs_enable_static_esm_test ON)
    list(APPEND CJS_EXTRA_SOURCES
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/native/static_esm_module.c")
    list(APPEND CJS_EXTRA_MODULE_NAMES "cjs:test-native-esm")
    list(APPEND CJS_EXTRA_MODULE_INITS "cjs_test_native_esm_init")
    list(APPEND CJS_EXTRA_MODULE_WORKER_SAFE "true")
    list(APPEND CJS_EXTRA_MODULE_USE "false")
    list(APPEND CJS_EXTRA_MODULE_ESM "true")
endif()

add_library(libcjs STATIC
    src/binary.c
    src/capability.c
    src/mod_error.c
    src/mem.c
    src/modules.c
    src/mod_signals.c
    src/mod_timers.c
    src/utils.c
    src/version.c
    src/vm.c
    src/message_clone.c
    src/mod_worker.c
    src/console.c
    src/evbus.c
    src/sourcemap.c
    src/mod_algorithm.c
    src/mod_bjson.c
    src/mod_dns.c
    src/mod_engine.c
    src/evaluation.c
    src/mod_ffi.c
    src/mod_fs.c
    src/mod_asyncfs.c
    src/mod_fswatch.c
    src/mod_os.c
    src/mod_process.c
    src/mod_sqlite3.c
    src/mod_streams.c
    src/mod_udp.c
    src/mod_zlib.c
    src/mod_ssl.c
    src/mod_xml.c
    src/mod_crypto.c
    src/mod_http.c
    src/mod_socket.c
    src/mod_curl.c
    src/mod_debug.c
    src/mod_nodeapi.c
)

if(CJS_EXTRA_MODULE_NAMES)
    list(LENGTH CJS_EXTRA_MODULE_NAMES _cjs_extra_name_count)
    list(LENGTH CJS_EXTRA_MODULE_INITS _cjs_extra_init_count)
    list(LENGTH CJS_EXTRA_MODULE_WORKER_SAFE _cjs_extra_safe_count)
    list(LENGTH CJS_EXTRA_MODULE_USE _cjs_extra_use_count)
    list(LENGTH CJS_EXTRA_MODULE_ESM _cjs_extra_esm_count)
    if(NOT _cjs_extra_name_count EQUAL _cjs_extra_init_count OR
       NOT _cjs_extra_name_count EQUAL _cjs_extra_safe_count OR
       NOT _cjs_extra_name_count EQUAL _cjs_extra_use_count OR
       NOT _cjs_extra_name_count EQUAL _cjs_extra_esm_count)
        message(FATAL_ERROR "CJS_EXTRA_MODULE_NAMES, CJS_EXTRA_MODULE_INITS, CJS_EXTRA_MODULE_WORKER_SAFE, CJS_EXTRA_MODULE_USE, and CJS_EXTRA_MODULE_ESM must have the same length")
    endif()

    set(_cjs_extra_externs "")
    set(_cjs_extra_entries "")
    math(EXPR _cjs_extra_last "${_cjs_extra_name_count} - 1")
    foreach(_i RANGE 0 ${_cjs_extra_last})
        list(GET CJS_EXTRA_MODULE_NAMES ${_i} _cjs_extra_name)
        list(GET CJS_EXTRA_MODULE_INITS ${_i} _cjs_extra_init)
        list(GET CJS_EXTRA_MODULE_WORKER_SAFE ${_i} _cjs_extra_safe)
        list(GET CJS_EXTRA_MODULE_USE ${_i} _cjs_extra_use)
        list(GET CJS_EXTRA_MODULE_ESM ${_i} _cjs_extra_esm)
        foreach(_flag IN ITEMS _cjs_extra_safe _cjs_extra_use _cjs_extra_esm)
            if(NOT "${${_flag}}" MATCHES "^(true|false)$")
                message(FATAL_ERROR
                    "${_flag} entry ${_i} must be the C literal true or false")
            endif()
        endforeach()
        string(APPEND _cjs_extra_externs "void ${_cjs_extra_init}(JSContext *ctx, JSValue ns);\n")
        string(APPEND _cjs_extra_entries "    { \"${_cjs_extra_name}\", ${_cjs_extra_init}, ${_cjs_extra_safe}, ${_cjs_extra_use}, ${_cjs_extra_esm} },\n")
    endforeach()

    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/extra_externs.h" "${_cjs_extra_externs}")
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/extra_entries.h" "${_cjs_extra_entries}")

    target_compile_definitions(libcjs PRIVATE CJS_HAS_EXTRA_MODULES ${CJS_EXTRA_DEFINES})
    target_include_directories(libcjs PRIVATE "${CMAKE_CURRENT_BINARY_DIR}" ${CJS_EXTRA_INCLUDE_DIRS})
    target_sources(libcjs PRIVATE ${CJS_EXTRA_SOURCES})
    target_link_libraries(libcjs PRIVATE ${CJS_EXTRA_LIBS})
endif()

if (WIN32)
    target_sources(libcjs PRIVATE src/mod_win32.c)
endif()

if(llhttp_FOUND)
    target_link_libraries(libcjs PRIVATE llhttp)
else()
    message(NOTICE "build with llhttp github repo")
    FetchContent_Declare(llhttp
        URL "https://github.com/nodejs/llhttp/archive/refs/tags/release/v9.3.0.tar.gz")

    set(BUILD_SHARED_LIBS OFF CACHE INTERNAL "")
    set(BUILD_STATIC_LIBS ON CACHE INTERNAL "")
    FetchContent_MakeAvailable(llhttp)

    # llhttp's generated parser has a NEON path whose u8/u16 vector mixing
    # relies on clang's default lax vector conversions. GCC rejects those
    # implicit conversions, so enable its documented lax mode for GCC only.
    # Bitwise u8/u16 vector ops compile to the same instructions.
    if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
        if(TARGET llhttp_static)
            target_compile_options(llhttp_static PRIVATE -flax-vector-conversions)
        endif()
        if(TARGET llhttp_shared)
            target_compile_options(llhttp_shared PRIVATE -flax-vector-conversions)
        endif()
    endif()

    target_link_libraries(libcjs PRIVATE llhttp::llhttp)
endif()

if (Iconv_FOUND)
    add_compile_definitions(CJS__HAS_ICONV)
    target_sources(libcjs PRIVATE src/mod_text.c)
    target_link_libraries(libcjs PRIVATE Iconv::Iconv)
else()
    message(NOTICE "build without iconv")
endif()

if (BUILD_WITH_WASM)
    add_compile_definitions(CJS__HAS_WASM)
    target_sources(libcjs PRIVATE src/mod_wasm.c)

    set(WAMR_ROOT_DIR ${CMAKE_CURRENT_SOURCE_DIR}/deps/wamr)

    if(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
        set(WAMR_BUILD_PLATFORM "darwin")
    elseif(CMAKE_SYSTEM_NAME STREQUAL "Windows")
        set(WAMR_BUILD_PLATFORM "windows")
    else()
        set(WAMR_BUILD_PLATFORM "linux")
    endif()

    set(WAMR_BUILD_INTERP 1)
    set(WAMR_BUILD_FAST_INTERP 1)
    set(WAMR_BUILD_AOT 0)
    set(WAMR_BUILD_JIT 0)
    set(WAMR_BUILD_LIBC_BUILTIN 1)
    set(WAMR_BUILD_LIBC_WASI 1)
    set(WAMR_BUILD_MULTI_MODULE 1)
    set(WAMR_BUILD_SIMD 0)
    set(WAMR_BUILD_REF_TYPES 1)
    set(WAMR_BUILD_BULK_MEMORY 1)
    set(WAMR_BUILD_LIB_PTHREAD 0)
    set(WAMR_BUILD_MINI_LOADER 0)
    set(WAMR_BUILD_LOAD_CUSTOM_SECTION 1)
    set(WAMR_DISABLE_HW_BOUND_CHECK 1)
    set(WAMR_DISABLE_STACK_HW_BOUND_CHECK 1)
    include(${WAMR_ROOT_DIR}/build-scripts/runtime_lib.cmake)

    add_library(vmlib STATIC ${WAMR_RUNTIME_LIB_SOURCE})
    target_include_directories(vmlib PUBLIC ${WAMR_ROOT_DIR}/core/iwasm/include)
    if(WIN32)
        target_link_libraries(vmlib PUBLIC ntdll)
    endif()
    target_include_directories(libcjs PRIVATE ${WAMR_ROOT_DIR}/core/iwasm/include)
    target_link_libraries(libcjs PRIVATE vmlib)
endif()

find_library(FFI_LIB NAMES libffi ffi REQUIRED)
find_path(FFI_INCLUDE_DIR NAMES ffi.h PATH_SUFFIXES ffi REQUIRED)
target_include_directories(libcjs PRIVATE ${FFI_INCLUDE_DIR})
target_link_libraries(libcjs PRIVATE ${FFI_LIB})

file(READ "${FFI_INCLUDE_DIR}/ffi.h" FFI_HEADER)
string(FIND "${FFI_HEADER}" "FFI_BAD_ARGTYPE" FFI_HAS_BAD_ARGTYPE)
if(FFI_HAS_BAD_ARGTYPE EQUAL -1)
    add_definitions(-DFFI_BAD_ARGTYPE=3)
endif()

if (BUILD_WITH_MIMALLOC)
    target_compile_definitions(libcjs PRIVATE CJS__HAS_MIMALLOC)
    target_link_libraries(libcjs PRIVATE mimalloc-static)
endif()

set_target_properties(libcjs PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
)

string(TOLOWER ${CMAKE_SYSTEM_NAME} TJS_PLATFORM)
target_compile_options(libcjs PRIVATE ${cjs_cflags})
target_link_options(libcjs PRIVATE ${cjs_ldflags})
target_compile_definitions(libcjs PRIVATE TJS__PLATFORM="${TJS_PLATFORM}")
# The feature check above only sets a CMake variable; without this the #ifdef in
# mod_sqlite3.c is dead. (SQLITE_HAS_LOAD_EXTENSION is checked but never plumbed,
# which is why its TJS_CFUNC_DEF never registers -- left alone here on purpose,
# since enabling extension loading is a security-relevant change, not a fix.)
if(SQLITE_HAS_COLUMN_METADATA)
    target_compile_definitions(libcjs PRIVATE TJS_SQLITE_HAS_COLUMN_METADATA)
endif()
if(CJS_WITH_SQLITE_SESSION AND SQLITE_HAS_SESSION)
    target_compile_definitions(libcjs PRIVATE TJS_SQLITE_HAS_SESSION SQLITE_ENABLE_SESSION SQLITE_ENABLE_PREUPDATE_HOOK)
else()
    message(STATUS "SQLite sessions disabled or unavailable")
endif()
target_include_directories(libcjs PUBLIC src)
target_include_directories(libcjs PRIVATE deps/nodeapi)
# qjs is PRIVATE so USING_QJS_SHARED doesn't propagate automatically on Windows
if(WIN32)
    target_compile_definitions(libcjs PRIVATE USING_QJS_SHARED)
endif()
target_link_libraries(libcjs PRIVATE qjs uv_a OpenSSL::SSL OpenSSL::Crypto CURL::libcurl ZLIB::ZLIB EXPAT::EXPAT)
target_include_directories(libcjs BEFORE PRIVATE "${OPENSSL_INCLUDE_DIR}")
if(CJS_HAVE_BROTLI)
    message(STATUS "Brotli found: ${CJS_BROTLI_LIBRARIES}")
    target_sources(libcjs PRIVATE src/mod_brotli.c)
    target_compile_definitions(libcjs PRIVATE CJS_HAVE_BROTLI)
    target_include_directories(libcjs PRIVATE ${BROTLI_INCLUDE_DIR})
    target_link_libraries(libcjs PRIVATE ${CJS_BROTLI_LIBRARIES})
else()
    message(STATUS "Native Brotli disabled or unavailable")
endif()
if(CJS_ZSTD_LINK)
    message(STATUS "Zstandard found: ${CJS_ZSTD_LINK}")
    target_sources(libcjs PRIVATE src/mod_zstd.c)
    target_compile_definitions(libcjs PRIVATE CJS_HAVE_ZSTD)
    if(ZSTD_INCLUDE_DIR AND NOT TARGET ${CJS_ZSTD_LINK})
        target_include_directories(libcjs PRIVATE "${ZSTD_INCLUDE_DIR}")
    endif()
    target_link_libraries(libcjs PRIVATE ${CJS_ZSTD_LINK})
else()
    message(STATUS "Native Zstandard disabled or unavailable")
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_compile_definitions(libcjs PRIVATE _FILE_OFFSET_BITS=64)
    target_link_libraries(libcjs PRIVATE util ${CMAKE_DL_LIBS})
endif()
# CJS_SQLITE3_LINK is resolved next to find_package(SQLite3) and is the same item
# the COLUMN_METADATA check probed.
target_link_libraries(libcjs PRIVATE ${CJS_SQLITE3_LINK})

file(GLOB _CJS_ABI_HEADERS CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/deps/quickjs/*.h")
set(_CJS_ABI_FILES
    ${_CJS_ABI_HEADERS}
    CMakeLists.txt deps/quickjs/CMakeLists.txt
    deps/quickjs/quickjs.c deps/quickjs/libregexp.c
    deps/quickjs/libunicode.c deps/quickjs/dtoa.c
    src/mod_engine.c src/modules.c src/private.h src/utils.c src/vm.c)
get_target_property(_CJS_QJS_DEFINES qjs COMPILE_DEFINITIONS)
get_target_property(_CJS_QJS_OPTIONS qjs COMPILE_OPTIONS)
get_directory_property(_CJS_DIRECTORY_DEFINES COMPILE_DEFINITIONS)
string(TOUPPER "${CMAKE_BUILD_TYPE}" _CJS_BUILD_TYPE)
set(_CJS_ABI_INPUT "${CMAKE_SYSTEM_NAME};${CMAKE_SYSTEM_PROCESSOR};${CMAKE_SIZEOF_VOID_P};${CMAKE_C_COMPILER_ID};${CMAKE_C_COMPILER_VERSION};${CMAKE_C_FLAGS};${CMAKE_C_FLAGS_${_CJS_BUILD_TYPE}};${_CJS_QJS_DEFINES};${_CJS_QJS_OPTIONS};${_CJS_DIRECTORY_DEFINES}")
foreach(_CJS_ABI_FILE IN LISTS _CJS_ABI_FILES)
    get_filename_component(_CJS_ABI_PATH "${_CJS_ABI_FILE}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
    file(SHA256 "${_CJS_ABI_PATH}" _CJS_ABI_HASH)
    string(APPEND _CJS_ABI_INPUT ";${_CJS_ABI_HASH}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_CJS_ABI_PATH}")
endforeach()
string(SHA256 CJS_BYTECODE_ABI "${_CJS_ABI_INPUT}")
configure_file(src/bytecode-abi.h.in "${CMAKE_CURRENT_BINARY_DIR}/bytecode-abi.h" @ONLY)
target_include_directories(libcjs PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")

add_executable(cjs-cli
    src/cli.c
)
if(WIN32)
    target_sources(cjs-cli PRIVATE src/cno.manifest.rc)
endif()
target_link_libraries(cjs-cli PRIVATE libcjs uv_a)
target_link_options(cjs-cli PRIVATE ${cjs_ldflags})
if(WIN32)
    target_link_options(cjs-cli PRIVATE "/MANIFEST:NO")
endif()
set_target_properties(cjs-cli
    PROPERTIES OUTPUT_NAME cjs
               ENABLE_EXPORTS ON
)

if(WIN32)
    if(CNO_NODEAPI_HOST_ARCH STREQUAL "arm64"
       OR CMAKE_C_COMPILER_ARCHITECTURE_ID MATCHES "^(ARM64|arm64)$"
       OR CMAKE_SYSTEM_PROCESSOR MATCHES "^(ARM64|arm64|aarch64)$")
        set(_NODEAPI_HOST_ARCH arm64)
        set(_NODEAPI_HOST_ASM_SUFFIX armasm64.asm)
    else()
        set(_NODEAPI_HOST_ARCH x64)
        set(_NODEAPI_HOST_ASM_SUFFIX masm.asm)
    endif()
    enable_language(ASM_MASM)
    find_program(NODE_EXECUTABLE NAMES node.exe node REQUIRED)
    set(_NODEAPI_HOST_DEF "${CMAKE_CURRENT_BINARY_DIR}/nodeapi-host.def")
    set(_NODEAPI_HOST_SHIM_DEF "${CMAKE_CURRENT_BINARY_DIR}/nodeapi-host-shim.def")
    set(_NODEAPI_HOST_BINDINGS "${CMAKE_CURRENT_BINARY_DIR}/nodeapi-host-bindings.h")
    set(_NODEAPI_HOST_ASM "${CMAKE_CURRENT_BINARY_DIR}/nodeapi-host-${_NODEAPI_HOST_ASM_SUFFIX}")
    add_custom_command(
        OUTPUT "${_NODEAPI_HOST_DEF}" "${_NODEAPI_HOST_SHIM_DEF}"
               "${_NODEAPI_HOST_BINDINGS}" "${_NODEAPI_HOST_ASM}"
        COMMAND "${NODE_EXECUTABLE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/scripts/generate-nodeapi-host-def.mjs"
                "$<TARGET_FILE:uv_a>"
                "${CMAKE_CURRENT_SOURCE_DIR}/src/mod_nodeapi.c"
                "${_NODEAPI_HOST_DEF}"
                "${_NODEAPI_HOST_SHIM_DEF}"
                "${_NODEAPI_HOST_BINDINGS}"
                "${_NODEAPI_HOST_ASM}"
                "${_NODEAPI_HOST_ARCH}"
        DEPENDS uv_a
                scripts/generate-nodeapi-host-def.mjs
                src/mod_nodeapi.c
        COMMENT "Generate Node-API proxy exports"
        VERBATIM)
    set_source_files_properties(
        "${_NODEAPI_HOST_DEF}" "${_NODEAPI_HOST_SHIM_DEF}"
        "${_NODEAPI_HOST_BINDINGS}" "${_NODEAPI_HOST_ASM}"
        PROPERTIES GENERATED TRUE)
    add_custom_target(cno-nodeapi-host-exports DEPENDS
        "${_NODEAPI_HOST_DEF}" "${_NODEAPI_HOST_SHIM_DEF}"
        "${_NODEAPI_HOST_BINDINGS}" "${_NODEAPI_HOST_ASM}")
    add_dependencies(cjs-cli cno-nodeapi-host-exports)
    target_link_options(cjs-cli PRIVATE "/DEF:${_NODEAPI_HOST_DEF}")
    set_property(TARGET cjs-cli APPEND PROPERTY LINK_DEPENDS "${_NODEAPI_HOST_DEF}")
    add_library(cno-nodeapi-host SHARED src/nodeapi_host_shim.c "${_NODEAPI_HOST_ASM}"
        "${_NODEAPI_HOST_BINDINGS}")
    add_dependencies(cno-nodeapi-host cno-nodeapi-host-exports)
    target_include_directories(cno-nodeapi-host PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
    target_link_options(cno-nodeapi-host PRIVATE "/DEF:${_NODEAPI_HOST_SHIM_DEF}")
    set_target_properties(cno-nodeapi-host PROPERTIES
        OUTPUT_NAME node
        PREFIX ""
        SUFFIX ".exe"
    )
endif()

# ffi and capability test.
add_library(ffi_fixture SHARED tests/native/ffi_fixture.c)
set_target_properties(ffi_fixture PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
)
if(NOT WIN32)
    find_package(Threads REQUIRED)
    target_link_libraries(ffi_fixture PRIVATE Threads::Threads)
endif()
add_dependencies(cjs-cli ffi_fixture)

if(BUILD_TESTING)
    function(cjs_configure_native_target TARGET)
        target_compile_options(${TARGET} PRIVATE ${cjs_cflags})
        target_link_options(${TARGET} PRIVATE ${cjs_ldflags})
        target_link_libraries(${TARGET} PRIVATE libcjs uv_a)
        target_include_directories(${TARGET} PRIVATE src deps/quickjs)
    endfunction()

    function(cjs_add_native_test TARGET SOURCE)
        add_executable(${TARGET} ${SOURCE})
        cjs_configure_native_target(${TARGET})
        add_test(NAME ${TARGET} COMMAND ${TARGET} ${ARGN})
    endfunction()

    cjs_add_native_test(capability_test tests/native/capability.c)
    cjs_add_native_test(class_ids_test tests/native/class_ids.c)
    cjs_add_native_test(own_property_names_limited_test
        tests/native/own_property_names_limited.c)
    if(CJS_HAVE_BROTLI)
        target_compile_definitions(class_ids_test PRIVATE CJS_HAVE_BROTLI)
    endif()
    if(CJS_ZSTD_LINK)
        target_compile_definitions(class_ids_test PRIVATE CJS_HAVE_ZSTD)
    endif()
    cjs_add_native_test(evbus_api_test tests/native/evbus_api.c)
    cjs_add_native_test(evaluation_test tests/native/evaluation.c)
    set_tests_properties(evaluation_test PROPERTIES TIMEOUT 10)
    if(UNIX)
        cjs_add_native_test(signal_ingress_overflow_test
            tests/native/signal_ingress_overflow.c)
        set_tests_properties(signal_ingress_overflow_test PROPERTIES TIMEOUT 10)
        cjs_add_native_test(threadpool_open_interrupt_test
            tests/native/threadpool_open_interrupt.c)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            target_compile_definitions(threadpool_open_interrupt_test PRIVATE TEST_INTERRUPT_INIT_FORK)
            target_link_options(threadpool_open_interrupt_test PRIVATE
                "LINKER:--wrap=sigaction" "LINKER:--wrap=pthread_sigmask")
        endif()
        set_tests_properties(threadpool_open_interrupt_test PROPERTIES TIMEOUT 15)
        add_test(NAME threadpool_open_interrupt_conflict_test
            COMMAND threadpool_open_interrupt_test --signal-conflict)
        set_tests_properties(threadpool_open_interrupt_conflict_test PROPERTIES TIMEOUT 15)
        add_test(NAME threadpool_open_interrupt_watcher_test
            COMMAND threadpool_open_interrupt_test --watcher-conflict)
        set_tests_properties(threadpool_open_interrupt_watcher_test PROPERTIES TIMEOUT 15)
    endif()
    cjs_add_native_test(message_clone_test tests/native/message_clone.c)
    cjs_add_native_test(dns_error_test tests/native/dns_error.c)
    cjs_add_native_test(streams_runtime_test tests/native/streams_runtime.c)
    cjs_add_native_test(fswatch_runtime_test tests/native/fswatch_runtime.c)
    set_tests_properties(fswatch_runtime_test PROPERTIES TIMEOUT 10)
    cjs_add_native_test(process_usage_test tests/native/process_usage.c)
    set_tests_properties(process_usage_test PROPERTIES TIMEOUT 15 SKIP_RETURN_CODE 77)
    if(UNIX)
        cjs_add_native_test(process_adoption_test tests/native/process_adoption.c)
        set_tests_properties(process_adoption_test PROPERTIES TIMEOUT 15 SKIP_RETURN_CODE 77)
    endif()
    cjs_add_native_test(worker_runtime_test tests/native/worker_runtime.c)
    set_tests_properties(worker_runtime_test PROPERTIES TIMEOUT 15)
    cjs_add_native_test(teardown_runtime_test tests/native/teardown_runtime.c)
    if(CJS_HAVE_BROTLI)
        target_compile_definitions(teardown_runtime_test PRIVATE CJS_HAVE_BROTLI)
    endif()
    cjs_add_native_test(asyncfs_runtime_test tests/native/asyncfs_runtime.c)
    set_tests_properties(asyncfs_runtime_test PROPERTIES TIMEOUT 30)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        cjs_add_native_test(asyncfs_fifo_interrupt_test tests/native/asyncfs_fifo_interrupt.c)
        target_include_directories(asyncfs_fifo_interrupt_test PRIVATE deps/libuv/src)
        target_compile_options(asyncfs_fifo_interrupt_test PRIVATE -UNDEBUG)
        target_link_options(asyncfs_fifo_interrupt_test PRIVATE "LINKER:--wrap=pthread_mutex_unlock")
        set_tests_properties(asyncfs_fifo_interrupt_test PROPERTIES TIMEOUT 10)
        add_test(NAME asyncfs_fifo_interrupt_conflict_test
            COMMAND asyncfs_fifo_interrupt_test --signal-conflict)
        set_tests_properties(asyncfs_fifo_interrupt_conflict_test PROPERTIES TIMEOUT 10)
        add_test(NAME asyncfs_fifo_interrupt_exhaustion_test
            COMMAND asyncfs_fifo_interrupt_test --signal-exhaustion)
        set_tests_properties(asyncfs_fifo_interrupt_exhaustion_test PROPERTIES TIMEOUT 10)
        add_test(NAME asyncfs_fifo_interrupt_sqpoll_test
            COMMAND asyncfs_fifo_interrupt_test --sqpoll)
        set_tests_properties(asyncfs_fifo_interrupt_sqpoll_test
            PROPERTIES TIMEOUT 15 SKIP_RETURN_CODE 77)
        add_test(NAME asyncfs_fifo_open_cancel_sqpoll_test
            COMMAND asyncfs_fifo_interrupt_test --sqpoll-open-cancel)
        set_tests_properties(asyncfs_fifo_open_cancel_sqpoll_test
            PROPERTIES TIMEOUT 15 SKIP_RETURN_CODE 77)

        cjs_add_native_test(process_runtime_test tests/native/process_runtime.c)
        set_tests_properties(process_runtime_test PROPERTIES TIMEOUT 30)

        add_library(nodeapi_runtime_fixture MODULE tests/native/nodeapi_runtime.c)
        target_compile_definitions(nodeapi_runtime_fixture PRIVATE NODEAPI_TEST_FIXTURE)
        target_include_directories(nodeapi_runtime_fixture PRIVATE src deps/quickjs deps/nodeapi deps/libuv/include)
        target_compile_options(nodeapi_runtime_fixture PRIVATE ${cjs_cflags})
        target_link_options(nodeapi_runtime_fixture PRIVATE ${cjs_ldflags})
        cjs_add_native_test(nodeapi_runtime_test tests/native/nodeapi_runtime.c
            $<TARGET_FILE:nodeapi_runtime_fixture>
        )
        target_include_directories(nodeapi_runtime_test PRIVATE deps/nodeapi)
        add_dependencies(nodeapi_runtime_test nodeapi_runtime_fixture)
        set_tests_properties(nodeapi_runtime_test PROPERTIES TIMEOUT 30)
    endif()

    cjs_add_native_test(sandbox_lifetime_test tests/native/sandbox_lifetime.c)

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        cjs_add_native_test(copyfile_eof_test tests/native/copyfile_eof.c)
        set_tests_properties(copyfile_eof_test PROPERTIES TIMEOUT 5 SKIP_RETURN_CODE 77)
    endif()

    if(_cjs_enable_static_esm_test)
        cjs_add_native_test(static_esm_test tests/native/static_esm.c)
    endif()

    # Manual, non-gating microbenchmark. Timings are deliberately not a test:
    # CI scheduling noise makes fixed performance thresholds misleading.
    add_executable(capability_benchmark EXCLUDE_FROM_ALL benchmark/capability.c)
    cjs_configure_native_target(capability_benchmark)
endif()
# cjs-cli includes tjs.h which needs uv.h and iconv.h
if(Iconv_FOUND)
    target_include_directories(cjs-cli PRIVATE ${Iconv_INCLUDE_DIR})
    target_link_libraries(cjs-cli PRIVATE Iconv::Iconv)
endif()

if(CJS_BLOB_C)
    target_compile_definitions(libcjs PRIVATE CJS_BLOB_EMBEDDED)
    target_include_directories(libcjs PRIVATE "${CMAKE_BINARY_DIR}")
    target_sources(libcjs PRIVATE "${CJS_BLOB_C}")
    set_source_files_properties("${CJS_BLOB_C}" PROPERTIES GENERATED TRUE)
    message(STATUS "Embedding blob: ${CJS_BLOB_C}")
endif()

if(WIN32)
    add_executable(align_binary EXCLUDE_FROM_ALL cmake/align_binary.c)
    add_custom_command(TARGET cjs-cli POST_BUILD
        COMMAND $<TARGET_FILE:align_binary> "$<TARGET_FILE:cjs-cli>" 64
    )
endif()

add_executable(cjsc EXCLUDE_FROM_ALL
    src/binary.c
    src/qjsc.c
)
target_link_libraries(cjsc qjs)
target_link_options(cjsc PRIVATE ${cjs_ldflags})

if (WIN32)
    add_custom_command(TARGET cjs-cli POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            $<TARGET_FILE:qjs>
            $<TARGET_FILE_DIR:cjs-cli>/qjs.dll
        COMMENT "Copying qjs.dll to cjs-cli output directory"
    )
    add_custom_command(TARGET cjsc POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            $<TARGET_FILE:qjs>
            $<TARGET_FILE_DIR:cjsc>/qjs.dll
        COMMENT "Copying qjs.dll to cjsc output directory"
    )
endif()
