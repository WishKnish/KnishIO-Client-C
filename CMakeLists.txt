# KnishIO C Client SDK
cmake_minimum_required(VERSION 3.16)
project(KnishIO-Client-C
    VERSION 1.9.0
    DESCRIPTION "KnishIO C Client SDK for post-blockchain DLT"
    LANGUAGES C
)

# C standard and features - upgraded to C17 for 2025 best practices
set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Emit compile_commands.json for clang-tidy (the `lint` target below) + IDE tooling.
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Enable modern C safety features
add_compile_definitions(_FORTIFY_SOURCE=2)  # Buffer overflow protection
add_compile_options(-fstack-protector-strong)  # Stack protection

# glibc (Linux) gates POSIX/GNU functions — strdup, strcasecmp, strnlen, explicit_bzero —
# behind _GNU_SOURCE; they are declared-by-default on macOS but NOT on Linux, so the library
# sources (fingerprint.c, policy/rule.c, utils/memory.c) fail to compile in CI without it.
# Define it globally for ALL targets (cycle 127); the per-target `c_self_test` _GNU_SOURCE
# below is now redundant. Harmless on macOS.
add_compile_definitions(_GNU_SOURCE)

# Build options
option(KNISHIO_BUILD_TESTS "Build tests" ON)  # knishio_tests is fully green (SHAKE256 + molecule + wallet + cross-SDK suites, fixtures refreshed cycles 37-38). Run via ctest or ./build/knishio_tests. c_self_test (cross-SDK parity) is built unconditionally.
option(KNISHIO_BUILD_DOCS "Build documentation" OFF)
option(KNISHIO_ENABLE_COVERAGE "Enable code coverage" OFF)
option(KNISHIO_ENABLE_SANITIZERS "Enable sanitizers" OFF)
option(KNISHIO_USE_KCORE "Use the KnishIO Crypto Core (kcore) for WOTS+ chains/address and ML-KEM" OFF)

# Set default build type
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE "Release" CACHE STRING "Build type" FORCE)
endif()

# Dependencies. Each one is linked through an imported target, so the exported CMake package
# names targets rather than this machine's library paths. For each dependency found,
# KNISHIO_CONFIG_DEPS collects the line cmake/KnishIOClientConfig.cmake.in replays to recreate
# that target on the consumer's machine, and KNISHIO_PC_REQUIRES / KNISHIO_PC_LIBS_PRIVATE
# collect its knishio-client.pc contribution.
find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)

set(KNISHIO_CONFIG_DEPS "")
set(KNISHIO_PC_REQUIRES "")
set(KNISHIO_PC_LIBS_PRIVATE "")

# liboqs (optional)
pkg_check_modules(LIBOQS IMPORTED_TARGET liboqs)
if(LIBOQS_FOUND)
    message(STATUS "liboqs found via pkg-config: ${LIBOQS_VERSION}")
    set(HAVE_LIBOQS TRUE)
    set(KNISHIO_LIBOQS_TARGET PkgConfig::LIBOQS)
    string(APPEND KNISHIO_CONFIG_DEPS "pkg_check_modules(LIBOQS REQUIRED IMPORTED_TARGET liboqs)\n")
    list(APPEND KNISHIO_PC_LIBS_PRIVATE -loqs)
else()
    message(STATUS "liboqs not found via pkg-config, trying find_package")
    find_package(liboqs CONFIG)
    if(liboqs_FOUND)
        set(HAVE_LIBOQS TRUE)
        set(KNISHIO_LIBOQS_TARGET liboqs::oqs)
        string(APPEND KNISHIO_CONFIG_DEPS "find_dependency(liboqs CONFIG)\n")
        list(APPEND KNISHIO_PC_LIBS_PRIVATE -loqs)
        message(STATUS "liboqs found via find_package")
    else()
        message(WARNING "liboqs not found, ML-KEM-768 and XMSS will not be available")
        set(HAVE_LIBOQS FALSE)
        set(KNISHIO_LIBOQS_TARGET "")
    endif()
endif()

# libwebsockets (optional)
pkg_check_modules(LIBWEBSOCKETS IMPORTED_TARGET libwebsockets)
if(LIBWEBSOCKETS_FOUND)
    message(STATUS "libwebsockets found: ${LIBWEBSOCKETS_VERSION}")
    set(HAVE_LIBWEBSOCKETS TRUE)
    set(KNISHIO_LWS_TARGET PkgConfig::LIBWEBSOCKETS)
    string(APPEND KNISHIO_CONFIG_DEPS "pkg_check_modules(LIBWEBSOCKETS REQUIRED IMPORTED_TARGET libwebsockets)\n")
    list(APPEND KNISHIO_PC_LIBS_PRIVATE -lwebsockets)
else()
    message(WARNING "libwebsockets not found, WebSocket subscriptions will use stub implementation")
    set(HAVE_LIBWEBSOCKETS FALSE)
    set(KNISHIO_LWS_TARGET "")
endif()

# curl (required)
pkg_check_modules(CURL IMPORTED_TARGET libcurl)
if(CURL_FOUND)
    set(KNISHIO_CURL_TARGET PkgConfig::CURL)
    string(APPEND KNISHIO_CONFIG_DEPS "pkg_check_modules(CURL REQUIRED IMPORTED_TARGET libcurl)\n")
    list(APPEND KNISHIO_PC_REQUIRES libcurl)
else()
    find_package(CURL REQUIRED)
    set(KNISHIO_CURL_TARGET CURL::libcurl)
    string(APPEND KNISHIO_CONFIG_DEPS "find_dependency(CURL)\n")
    list(APPEND KNISHIO_PC_LIBS_PRIVATE -lcurl)
endif()

# cJSON (required; the public policy headers include <cjson/cJSON.h>). Debian and Homebrew
# name the pkg-config module libcjson; some distributions name it cjson.
pkg_check_modules(CJSON IMPORTED_TARGET libcjson)
if(CJSON_FOUND)
    set(KNISHIO_CJSON_MODULE libcjson)
else()
    pkg_check_modules(CJSON REQUIRED IMPORTED_TARGET cjson)
    set(KNISHIO_CJSON_MODULE cjson)
endif()
string(APPEND KNISHIO_CONFIG_DEPS "pkg_check_modules(CJSON REQUIRED IMPORTED_TARGET ${KNISHIO_CJSON_MODULE})\n")
list(APPEND KNISHIO_PC_REQUIRES ${KNISHIO_CJSON_MODULE})

# GMP for BigInt arithmetic (required for wallet key derivation). The package config
# recreates KnishIO::GMP the same way on the consumer's machine.
find_library(GMP_LIBRARY NAMES gmp libgmp)
find_path(GMP_INCLUDE_DIR NAMES gmp.h)

if(GMP_LIBRARY AND GMP_INCLUDE_DIR)
    set(GMP_FOUND TRUE)
    message(STATUS "GMP found: ${GMP_LIBRARY}")
else()
    set(GMP_FOUND FALSE)
    message(FATAL_ERROR "GMP library not found. Please install GMP development package (libgmp-dev on Ubuntu/Debian, gmp-devel on CentOS/RHEL)")
endif()
add_library(KnishIO::GMP UNKNOWN IMPORTED)
set_target_properties(KnishIO::GMP PROPERTIES
    IMPORTED_LOCATION "${GMP_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${GMP_INCLUDE_DIR}"
)
pkg_check_modules(GMP_PC QUIET gmp)
if(GMP_PC_FOUND)
    list(APPEND KNISHIO_PC_REQUIRES gmp)
else()
    list(APPEND KNISHIO_PC_LIBS_PRIVATE -lgmp)
endif()

# Conditional WebSocket sources
# Temporarily disable WebSocket to focus on core functionality
set(WEBSOCKET_SOURCES
    src/http/websocket.c
)
message(STATUS "Using stub WebSocket implementation (forced for now)")

# Original WebSocket configuration (commented out)
# if(HAVE_LIBWEBSOCKETS)
#     set(WEBSOCKET_SOURCES
#         src/http/websocket_libws.c
#         src/graphql/websocket_protocol.c
#     )
#     message(STATUS "Using production libwebsockets implementation")
# else()
#     set(WEBSOCKET_SOURCES
#         src/http/websocket.c
#     )
#     message(STATUS "Using stub WebSocket implementation")
# endif()

# Source files
set(KNISHIO_SOURCES
    # Core components
    src/knishio.c
    src/client.c
    src/client_ops.c
    src/proposal.c
    src/wallet.c
    src/molecule.c
    src/atom.c
    src/meta.c
    src/auth_token.c
    src/token_unit.c
    src/policy_meta.c
    src/policy/rule.c

    # Guest fingerprint
    src/fingerprint.c

    # Utilities
    src/utils/memory.c
    src/utils/string.c
    src/utils/array.c
    src/utils/map.c
    src/utils/logging.c
    src/utils/security.c
    
    # Cryptographic implementations
    src/crypto/shake256.c
    src/crypto/bigint.c
    src/crypto/mlkem.c
    src/crypto/mldsa.c
    src/crypto/aes_gcm.c
    src/crypto/cipher_hash.c


    # Secret storage
    src/storage/types.c
    src/storage/envelope.c
    src/storage/backend.c
    src/storage/provider.c
    # JSON handling
    src/json/parser.c
    src/json/builder.c
    src/json/serializers.c
    
    # HTTP/GraphQL communication
    src/http.c
    src/graphql.c
    src/graphql/query.c
    src/graphql/mutation.c
    src/graphql/subscription.c
    
    # WebSocket implementation (conditional)
    ${WEBSOCKET_SOURCES}
    

    # Response system
    src/response/response.c
    src/response/response_types.c
    src/response/response_balance.c
    src/response/response_wallet_list.c
    src/response/responses.c
    
    # Error handling
    src/error/context.c
    src/exceptions.c
    src/error/exceptions.c
    
    # Libraries (utilities)
    # check_molecule.c is the molecule verifier — the full CheckMolecule.js port (OTS,
    # ContinuID, batch ID, all isotope checks). It was omitted here for years because
    # molecule.c defined a competing knishio_molecule_check and ld64 rejects duplicates;
    # molecule.c's subset has been removed, so this is now the sole definition.
    src/libraries/check_molecule.c
    # Served-molecule verification (knishio_verify_from_server_data) on top of the verifier.
    src/libraries/served_molecule.c
    src/libraries/base64.c
    
    # Version handling
    src/versions/hash_atom.c
    src/versions/version4.c
    
    # Policy engine system removed (not in JavaScript SDK)
    
    # Operations (JS SDK alignment)
    src/operations/transfer.c
    src/operations/wallet.c
    src/operations/token.c
    src/operations/query.c
    src/operations/policy.c
    src/operations/identity.c
    src/operations/auth.c
)

# mlkem-native multilevel source file (FIPS 203, builds both 768 and 1024)
list(APPEND KNISHIO_SOURCES src/crypto/mlkem_native_multilevel.c)

# mldsa-native v2.1.0 (FIPS 204), ML-DSA-87 only, portable C, prefix mldsa87. The unit selects its
# configuration file by a path relative to mldsa-native's own sources and every other include is
# relative and quoted, so it needs no include directory and cannot pick up mlkem-native's headers
# of the same names (sys.h, common.h) through the target's -I list.
if(NOT EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/external/mldsa-native/mldsa/mldsa_native.c)
    message(FATAL_ERROR "external/mldsa-native is missing: run `git submodule update --init external/mldsa-native`")
endif()
list(APPEND KNISHIO_SOURCES src/crypto/mldsa_native_unit.c)

# Create shared library
add_library(knishio-client SHARED ${KNISHIO_SOURCES})
add_library(KnishIO::Client ALIAS knishio-client)
# Versioned shared library: libknishio-client.<version> with install name / SONAME at the major.
set_target_properties(knishio-client PROPERTIES VERSION ${PROJECT_VERSION} SOVERSION ${PROJECT_VERSION_MAJOR})

# Create static library
add_library(knishio-client-static STATIC ${KNISHIO_SOURCES})
add_library(KnishIO::ClientStatic ALIAS knishio-client-static)

# Include directories
target_include_directories(knishio-client PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/external/mlkem-native/mlkem/src>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/external/mlkem-native/mlkem>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/external/mlkem-native/test>
)

target_include_directories(knishio-client-static PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/external/mlkem-native/mlkem/src>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/external/mlkem-native/mlkem>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/external/mlkem-native/test>
)

# mlkem-native configuration for ML-KEM multilevel build
target_compile_definitions(knishio-client PUBLIC
    HAVE_MLKEM_NATIVE=1
    MLK_CONFIG_MULTILEVEL_BUILD=1
    MLK_CONFIG_NO_SUPERCOP=1
    MLK_CONFIG_NO_RANDOMIZED_API=1
)

target_compile_definitions(knishio-client-static PUBLIC
    HAVE_MLKEM_NATIVE=1
    MLK_CONFIG_MULTILEVEL_BUILD=1
    MLK_CONFIG_NO_SUPERCOP=1
    MLK_CONFIG_NO_RANDOMIZED_API=1
)

# Add HAVE_LIBOQS if available
if(HAVE_LIBOQS)
    target_compile_definitions(knishio-client PUBLIC HAVE_LIBOQS=1)
    target_compile_definitions(knishio-client-static PUBLIC HAVE_LIBOQS=1)
endif()

# kcore (optional, KNISHIO_USE_KCORE=ON): the KnishIO Crypto Core computes the WOTS+ chains and
# address and ML-KEM. Point CMAKE_PREFIX_PATH at an extracted knishio-crypto-core-<ver>-<target>
# package. kcore is linked statically and privately; the vendored mlkem-native and SHAKE256 stay
# compiled for input kcore is not given (see src/kcore_bridge.h). The static library's export
# still names KnishIO::kcore-static, so the installed package config finds kcore again.
if(KNISHIO_USE_KCORE)
    find_package(KnishIOCryptoCore 0.2.1 CONFIG REQUIRED)
    message(STATUS "kcore: KnishIOCryptoCore ${KnishIOCryptoCore_VERSION}")
    # ML-DSA-87 entered kcore in 0.3.0; with an older kcore the vendored mldsa-native signs.
    if(KnishIOCryptoCore_VERSION VERSION_GREATER_EQUAL 0.3.0)
        set(KNISHIO_KCORE_HAS_MLDSA ON)
        message(STATUS "kcore: ML-DSA-87 through kcore")
    else()
        set(KNISHIO_KCORE_HAS_MLDSA OFF)
        message(STATUS "kcore: ML-DSA-87 through the vendored mldsa-native (kcore < 0.3.0)")
    endif()
    foreach(knishio_lib knishio-client knishio-client-static)
        target_link_libraries(${knishio_lib} PRIVATE KnishIO::kcore-static)
        target_compile_definitions(${knishio_lib} PRIVATE KNISHIO_HAVE_KCORE=1)
        if(KNISHIO_KCORE_HAS_MLDSA)
            target_compile_definitions(${knishio_lib} PRIVATE KNISHIO_KCORE_HAS_MLDSA=1)
        endif()
    endforeach()
    # kcore.h gives kcore_* default visibility, so without this the shared library would
    # re-export the whole kcore API next to the SDK's own.
    if(APPLE)
        target_link_options(knishio-client PRIVATE "LINKER:-load_hidden,$<TARGET_FILE:KnishIO::kcore-static>")
    elseif(NOT WIN32)
        target_link_options(knishio-client PRIVATE "LINKER:--exclude-libs,libkcore.a")
    endif()
    string(APPEND KNISHIO_CONFIG_DEPS "find_dependency(KnishIOCryptoCore ${KnishIOCryptoCore_VERSION} CONFIG)\n")
    list(APPEND KNISHIO_PC_LIBS_PRIVATE -lkcore)
endif()

# Link libraries
target_link_libraries(knishio-client PUBLIC
    ${KNISHIO_LIBOQS_TARGET}
    ${KNISHIO_CURL_TARGET}
    PkgConfig::CJSON
    KnishIO::GMP
    ${KNISHIO_LWS_TARGET}
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
    m  # Math library for cryptographic functions
)

target_link_libraries(knishio-client-static PUBLIC
    ${KNISHIO_LIBOQS_TARGET}
    ${KNISHIO_CURL_TARGET}
    PkgConfig::CJSON
    KnishIO::GMP
    ${KNISHIO_LWS_TARGET}
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
    m  # Math library for cryptographic functions
)

# Compiler-specific options
if(CMAKE_C_COMPILER_ID STREQUAL "GNU" OR CMAKE_C_COMPILER_ID STREQUAL "Clang")
    # Enhanced security and optimization flags
    target_compile_options(knishio-client PRIVATE
        -Wall -Wextra -Wpedantic
        -Wformat=2 -Wformat-security
        -Wnull-dereference
        -Wstack-protector
        -Wtrampolines
        -Walloca
        -Wvla
        -Warray-bounds=2
        -Wimplicit-fallthrough
        -Wtraditional-conversion
        -Wshift-overflow=2
        -Wcast-qual
        -Wstringop-overflow=4
        -Wconversion
        -Warith-conversion
        -Wlogical-op
        -Wduplicated-cond
        -Wduplicated-branches
        -Wformat-overflow=2
        -Wformat-truncation=2
        -Wstringop-truncation
        -Wattribute-alias=2
    )
    
    target_compile_options(knishio-client-static PRIVATE
        -Wall -Wextra -Wpedantic
        -Wformat=2 -Wformat-security
        -Wnull-dereference
        -Wstack-protector
        -Wtrampolines
        -Walloca
        -Wvla
        -Warray-bounds=2
        -Wimplicit-fallthrough
        -Wtraditional-conversion
        -Wshift-overflow=2
        -Wcast-qual
        -Wstringop-overflow=4
        -Wconversion
        -Warith-conversion
        -Wlogical-op
        -Wduplicated-cond
        -Wduplicated-branches
        -Wformat-overflow=2
        -Wformat-truncation=2
        -Wstringop-truncation
        -Wattribute-alias=2
    )
    
    # Release optimizations
    target_compile_options(knishio-client PRIVATE
        $<$<CONFIG:Release>:-O3 -DNDEBUG>
        $<$<CONFIG:Debug>:-O0 -g3 -DDEBUG>
    )
    
    target_compile_options(knishio-client-static PRIVATE
        $<$<CONFIG:Release>:-O3 -DNDEBUG>
        $<$<CONFIG:Debug>:-O0 -g3 -DDEBUG>
    )
endif()

# Sanitizers (optional)
if(KNISHIO_ENABLE_SANITIZERS)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(knishio-client PRIVATE -fsanitize=address -fsanitize=undefined)
        target_link_options(knishio-client PRIVATE -fsanitize=address -fsanitize=undefined)
        target_compile_options(knishio-client-static PRIVATE -fsanitize=address -fsanitize=undefined)
        # Consumers of the static library (the test executables) must link the sanitizer runtime.
        target_link_options(knishio-client-static INTERFACE
            "$<BUILD_INTERFACE:-fsanitize=address>" "$<BUILD_INTERFACE:-fsanitize=undefined>")
    else()
        message(FATAL_ERROR "KNISHIO_ENABLE_SANITIZERS needs GCC or Clang, not ${CMAKE_C_COMPILER_ID}")
    endif()
endif()

# Coverage support (optional)
if(KNISHIO_ENABLE_COVERAGE)
    if(CMAKE_C_COMPILER_ID STREQUAL "GNU" OR CMAKE_C_COMPILER_ID STREQUAL "Clang")
        target_compile_options(knishio-client PRIVATE --coverage)
        target_link_options(knishio-client PRIVATE --coverage)
        target_compile_options(knishio-client-static PRIVATE --coverage)
        target_link_options(knishio-client-static PRIVATE --coverage)
    endif()
endif()

# Set build timestamp for configuration
string(TIMESTAMP KNISHIO_BUILD_TIMESTAMP "%Y-%m-%d %H:%M:%S UTC" UTC)

# Generate configuration header
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/src/config.h.in"
    "${CMAKE_CURRENT_BINARY_DIR}/config.h"
    @ONLY
)

target_include_directories(knishio-client PRIVATE
    ${CMAKE_CURRENT_BINARY_DIR}
)
target_include_directories(knishio-client-static PRIVATE
    ${CMAKE_CURRENT_BINARY_DIR}
)

# Tests
if(KNISHIO_BUILD_TESTS)
    # Unity test framework
    include(FetchContent)
    FetchContent_Declare(
        Unity
        GIT_REPOSITORY https://github.com/ThrowTheSwitch/Unity.git
        GIT_TAG v2.6.1
    )
    FetchContent_MakeAvailable(Unity)
    
    enable_testing()
    
    # Define test executables
    # Single-main consistent set. test_json.c defines its own main() (duplicate-main link
    # error) and is not built.
    set(TEST_SOURCES
        tests/test_main.c
        tests/test_shake256.c
        tests/test_wallet.c
        tests/test_molecule.c
        tests/test_encrypted_transport.c
        tests/test_propose_status.c
        tests/test_http_connection_reuse.c
    )
    
    add_executable(knishio_tests ${TEST_SOURCES})
    target_link_libraries(knishio_tests PRIVATE
        knishio-client-static
        unity
    )
    
    target_include_directories(knishio_tests PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    
    # Policy engine test executable removed (not in JavaScript SDK)
    
    # Individual test targets for better control
    # Each entry runs ONE suite: main() reads only `--filter=` (tests/test_main.c), so a bare
    # argument used to be ignored and ran every suite under every name. The exit status is
    # non-zero if any suite that ran had a failure, or if the filter matched no suite at all.
    add_test(NAME shake256_tests COMMAND knishio_tests --filter=shake256)
    add_test(NAME wallet_tests COMMAND knishio_tests --filter=wallet)
    add_test(NAME molecule_tests COMMAND knishio_tests --filter=molecule)
    add_test(NAME encrypted_transport_tests COMMAND knishio_tests --filter=encrypted_transport)
    # The cross-SDK block ran under every positional-argument entry before; filtered, it needs
    # its own.
    add_test(NAME cross_sdk_tests COMMAND knishio_tests --filter=cross_sdk)
    add_test(NAME propose_status_tests COMMAND knishio_tests --filter=propose_status)
    add_test(NAME http_connection_reuse_tests COMMAND knishio_tests --filter=http_connection_reuse)
    # A filter that matches no suite must fail rather than report "0 Tests 0 Failures" as a pass.
    # The wrapper requires the non-zero exit AND the runner's no-match line, so a crash cannot
    # stand in for the guard. See tests/expect_filter_no_match_fails.cmake.
    add_test(NAME filter_matching_nothing_fails
             COMMAND ${CMAKE_COMMAND} -DEXE=$<TARGET_FILE:knishio_tests>
                     -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/expect_filter_no_match_fails.cmake)

    # Every function an installed header declares is defined by the library.
    add_test(NAME HeaderSymbols
             COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/packaging/check-header-symbols.sh
                     ${CMAKE_CURRENT_SOURCE_DIR}/include $<TARGET_FILE:knishio-client-static>)
    set_tests_properties(HeaderSymbols PROPERTIES LABELS "packaging;headers")
endif()

# C SDK Self-Test executable removed - only working self-test is maintained

# C SDK Working Self-Test (complete JavaScript parity)
add_executable(c_self_test self-test.c)
target_link_libraries(c_self_test PRIVATE
    knishio-client-static
    m
    ${CMAKE_THREAD_LIBS_INIT}
)
target_include_directories(c_self_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

# C SDK Minimal Self-Test removed - only working self-test is maintained

# Add compiler definitions for self-tests
target_compile_definitions(c_self_test PRIVATE _GNU_SOURCE)

# Install self-test binaries
install(TARGETS c_self_test DESTINATION bin)

# Performance benchmark tool removed - only working self-test is maintained

# Add tests
if(KNISHIO_BUILD_TESTS)
    # Legacy validator and generator targets removed for SDK self-containment
    # C SDK now has embedded cross-validation in c_self_test executable

    # PQ-transport (Phase E): live ML-KEM CipherHash round-trip test. Gated at runtime on
    # CIPHERHASH_TEST_URL: unset, it exits 77 and ctest reports it Skipped, not Passed.
    add_executable(cipherhash_live_test tests/cipherhash_live_test.c)
    target_link_libraries(cipherhash_live_test PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(cipherhash_live_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(cipherhash_live_test PRIVATE _GNU_SOURCE)
    add_test(NAME CipherHashLive COMMAND cipherhash_live_test)
    set_tests_properties(CipherHashLive PROPERTIES LABELS "integration;network;pq-transport" TIMEOUT 60 SKIP_RETURN_CODE 77)

    # Live OTS version migration of one identity (v1 sign-in, v2 sign-in, v2 createMeta, v1
    # sign-in), gated on OTS_MIGRATION_TEST_URL: unset, it exits 77 and ctest reports it Skipped.
    add_executable(ots_migration_live_test tests/ots_migration_live_test.c)
    target_link_libraries(ots_migration_live_test PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(ots_migration_live_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(ots_migration_live_test PRIVATE _GNU_SOURCE)
    add_test(NAME OtsMigrationLive COMMAND ots_migration_live_test)
    set_tests_properties(OtsMigrationLive PROPERTIES LABELS "integration;network;ots" TIMEOUT 120 SKIP_RETURN_CODE 77)

    # Prove-the-gate: ML-KEM encapsulation must draw its message m from a fresh CSPRNG,
    # not the mlkem-native test RNG stub. Cross-process determinism = the bug.
    # See tests/run_encaps_entropy_twice.cmake.
    add_executable(mlkem_encaps_entropy tests/mlkem_encaps_entropy.c)
    target_link_libraries(mlkem_encaps_entropy PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(mlkem_encaps_entropy PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(mlkem_encaps_entropy PRIVATE _GNU_SOURCE)
    add_test(NAME MlkemEncapsEntropy
             COMMAND ${CMAKE_COMMAND} -DEXE=$<TARGET_FILE:mlkem_encaps_entropy>
                     -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_encaps_entropy_twice.cmake)
    set_tests_properties(MlkemEncapsEntropy PROPERTIES LABELS "crypto;rng;pq")

    # A build whose default ML-KEM parameter set is 1024 must still READ pre-bump ML-KEM-768
    # records (frozen cross-SDK envelope + frozen signed auth molecule) and must still restore a
    # pre-bump session as 768. Fixture path is baked in so the test is cwd-independent.
    add_executable(mlkem_backcompat tests/mlkem_backcompat.c)
    target_link_libraries(mlkem_backcompat PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(mlkem_backcompat PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(mlkem_backcompat PRIVATE
        _GNU_SOURCE
        KNISHIO_TEST_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/cross-platform-test-vectors.json"
    )
    add_test(NAME MlkemBackCompat COMMAND mlkem_backcompat)
    set_tests_properties(MlkemBackCompat PROPERTIES LABELS "crypto;pq;compat")

    # ML-DSA-87 against the shared cross-SDK vectors vendored at tests/fixtures/mldsa-vectors.json
    # (a missing file fails): keygen (incl. NIST ACVP samples), exact deterministic, context and
    # fixed-rnd signatures, verification (incl. context and ACVP sigVer), and the wallet identity
    # rule. The backend check makes the kcore lane prove it signed with kcore.
    add_executable(mldsa_vectors tests/mldsa_vectors.c)
    target_link_libraries(mldsa_vectors PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(mldsa_vectors PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto)
    target_compile_definitions(mldsa_vectors PRIVATE
        _GNU_SOURCE
        KNISHIO_MLDSA_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/mldsa-vectors.json"
    )
    if(KNISHIO_USE_KCORE AND KNISHIO_KCORE_HAS_MLDSA)
        target_compile_definitions(mldsa_vectors PRIVATE KNISHIO_EXPECT_MLDSA_BACKEND="kcore")
    else()
        target_compile_definitions(mldsa_vectors PRIVATE KNISHIO_EXPECT_MLDSA_BACKEND="mldsa-native")
    endif()
    add_test(NAME MldsaVectors COMMAND mldsa_vectors)
    set_tests_properties(MldsaVectors PROPERTIES LABELS "crypto;pq;vectors;parity;signature")

    # knishio_molecule_from_json() + knishio_molecule_check() must verify a molecule another SDK
    # signed (the frozen JS-signed wotsSignedMetadataMolecule), reject a forged signature or an
    # altered hashed field, and accept every peer's JSON shape. C must also sign that molecule
    # byte-identically and read its own output back, and reject a mismatched V-atom token; the
    # json/serializers.h parse entry points must go through the same parser. Fixture path is
    # baked in.
    add_executable(molecule_from_json tests/molecule_from_json.c)
    target_link_libraries(molecule_from_json PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(molecule_from_json PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(molecule_from_json PRIVATE
        _GNU_SOURCE
        KNISHIO_TEST_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/cross-platform-test-vectors.json"
    )
    add_test(NAME MoleculeFromJson COMMAND molecule_from_json)
    set_tests_properties(MoleculeFromJson PROPERTIES LABELS "vectors;parity;signature")

    # OTS v2 (64-chain keys): OtsV2RoundTrip always runs (a v2 wallet signs, verifies, and a
    # changed signature character is rejected); OtsV2Client always runs (the client OTS version
    # option, own-wallet version detection against a loopback stub, AuthToken snapshots);
    # OtsV2Vectors checks the shared OTS v2 vectors vendored at tests/fixtures/ots-v2-vectors.json;
    # a missing or unparsable file fails the test.
    add_executable(ots_v2_vectors tests/ots_v2_vectors.c)
    target_link_libraries(ots_v2_vectors PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(ots_v2_vectors PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_compile_definitions(ots_v2_vectors PRIVATE
        _GNU_SOURCE
        KNISHIO_OTS_V2_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/ots-v2-vectors.json"
    )
    add_test(NAME OtsV2RoundTrip COMMAND ots_v2_vectors roundtrip)
    set_tests_properties(OtsV2RoundTrip PROPERTIES LABELS "ots;signature")
    add_test(NAME OtsV2Client COMMAND ots_v2_vectors client)
    set_tests_properties(OtsV2Client PROPERTIES LABELS "ots;client" TIMEOUT 120)
    add_test(NAME OtsV2Vectors COMMAND ots_v2_vectors vectors)
    set_tests_properties(OtsV2Vectors PROPERTIES
        LABELS "ots;vectors;parity;signature")

    # kcore parity: the 16 shared full-molecule vectors (vendored from the cross-SDK master)
    # verify and re-sign byte for byte on this build's backend, so the gate-kcore lane proves
    # kcore and the default lane proves the pure path. The fixture is vendored, so a missing
    # file fails rather than skips. With kcore linked the test also calls kcore directly.
    add_executable(kcore_parity_vectors tests/kcore_parity_vectors.c)
    target_link_libraries(kcore_parity_vectors PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(kcore_parity_vectors PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(kcore_parity_vectors PRIVATE
        _GNU_SOURCE
        KNISHIO_KCORE_PARITY_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/kcore-parity-vectors.json"
    )
    if(KNISHIO_USE_KCORE)
        target_link_libraries(kcore_parity_vectors PRIVATE KnishIO::kcore-static)
        target_compile_definitions(kcore_parity_vectors PRIVATE KNISHIO_HAVE_KCORE=1)
    endif()
    add_test(NAME KcoreParityVectors COMMAND kcore_parity_vectors)
    set_tests_properties(KcoreParityVectors PROPERTIES LABELS "kcore;vectors;parity;signature")

    # Served molecules (knishio_verify_from_server_data) and the Version4 hash vectors, both
    # vendored from the shared cross-SDK masters; a missing fixture fails the test.
    add_executable(served_molecules tests/served_molecules.c)
    target_link_libraries(served_molecules PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(served_molecules PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(served_molecules PRIVATE
        _GNU_SOURCE
        KNISHIO_SERVED_MOLECULES_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/served-molecules.json"
        KNISHIO_VERSION4_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/version4-hash-vectors.json"
    )
    add_test(NAME ServedMolecules COMMAND served_molecules)
    set_tests_properties(ServedMolecules PROPERTIES
        LABELS "vectors;parity;signature")

    # The JS reference verifier rules (CheckMolecule.js) on correctly signed molecules: V value,
    # self-transfer and token rules, index-ordered checking, and the M/T/R/P/A isotope rules.
    add_executable(check_molecule_rules tests/check_molecule_rules.c)
    target_link_libraries(check_molecule_rules PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(check_molecule_rules PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(check_molecule_rules PRIVATE _GNU_SOURCE)
    add_test(NAME CheckMoleculeRules COMMAND check_molecule_rules)
    set_tests_properties(CheckMoleculeRules PROPERTIES LABELS "check;signature")

    # Molecules the C builders make hash to the JS SDK's molecular hash (digests pinned from a
    # paired JS/C probe), and P/A molecules signed by the JS SDK parse and verify.
    add_executable(signed_bytes_parity tests/signed_bytes_parity.c)
    target_link_libraries(signed_bytes_parity PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(signed_bytes_parity PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(signed_bytes_parity PRIVATE
        _GNU_SOURCE
        KNISHIO_PEERING_APPEND_FIXTURE_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/peering-append-molecules.json"
    )
    add_test(NAME SignedBytesParity COMMAND signed_bytes_parity)
    set_tests_properties(SignedBytesParity PROPERTIES LABELS "vectors;parity;signature")

    # The cross-SDK signingWallet forgery fixture (built with JS 1.2.1): knishio_molecule_check()
    # accepts B's normally signed molecule and rejects B's signature under victim A's address even
    # when atoms[0] names B in a signingWallet meta. Fixture path is baked in.
    add_executable(signing_wallet_forgery tests/signing_wallet_forgery.c)
    target_link_libraries(signing_wallet_forgery PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(signing_wallet_forgery PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(signing_wallet_forgery PRIVATE
        _GNU_SOURCE
        KNISHIO_SIGNING_WALLET_FIXTURE_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/signing-wallet-forgery.json"
    )
    add_test(NAME SigningWalletForgery COMMAND signing_wallet_forgery)
    set_tests_properties(SigningWalletForgery PROPERTIES LABELS "vectors;parity;signature")

    # Profile login from the ContinuID pointer: a returning user's authorization is signed by the
    # USER wallet at the bundle's ContinuID position (validator 0.5.0 then marks the token proven),
    # a first login keeps the fresh AUTH wallet, and a rejected pointer-signed login falls back to
    # AUTH once. The binary serves the GraphQL endpoint itself on an ephemeral 127.0.0.1 port.
    add_executable(profile_auth_continuid tests/profile_auth_continuid.c)
    target_link_libraries(profile_auth_continuid PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(profile_auth_continuid PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(profile_auth_continuid PRIVATE _GNU_SOURCE)
    add_test(NAME ProfileAuthContinuId COMMAND profile_auth_continuid)
    set_tests_properties(ProfileAuthContinuId PROPERTIES LABELS "auth;continuid" TIMEOUT 120)

    # No signature and no proposal after a failed ContinuID read, for every operation that reads the
    # head and for the profile login. The operation sources are compiled into the test with
    # knishio_molecule_sign renamed, so the test counts every signature they ask for.
    add_executable(continuid_head_reads tests/continuid_head_reads.c
        src/client_ops.c
        src/proposal.c
        src/operations/auth.c
        src/operations/identity.c
        src/operations/policy.c
        src/operations/token.c
        src/operations/transfer.c
        src/operations/wallet.c
    )
    target_link_libraries(continuid_head_reads PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(continuid_head_reads PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_compile_definitions(continuid_head_reads PRIVATE _GNU_SOURCE knishio_molecule_sign=counted_molecule_sign)
    add_test(NAME ContinuIdHeadReads COMMAND continuid_head_reads)
    set_tests_properties(ContinuIdHeadReads PROPERTIES LABELS "continuid;client;loopback" TIMEOUT 180)

    # A signed molecule is sent once; a lost reply is KNISHIO_ERROR_OUTCOME_UNKNOWN with the hash and
    # a recovery handle. Runs against a loopback validator that stores proposals and drops replies.
    # The client's one signing function is compiled in, so the test sees every signature it makes.
    add_executable(proposal_outcome tests/proposal_outcome.c src/proposal.c)
    target_link_libraries(proposal_outcome PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(proposal_outcome PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_compile_definitions(proposal_outcome PRIVATE _GNU_SOURCE knishio_molecule_sign=recorded_molecule_sign)
    add_test(NAME ProposalOutcome COMMAND proposal_outcome)
    set_tests_properties(ProposalOutcome PROPERTIES LABELS "client;recovery;loopback" TIMEOUT 600)

    # Phase B client operations (validator 0.6.x): replenish sends C(action add)+I, fuse sends
    # V V F V, claim without a batch id claims the first shadow wallet, withdraw spends the buffer
    # wallet into a fresh remainder, and a built molecule that fails the SDK check is never sent
    # (the raw propose path still is). Same loopback GraphQL stub pattern as ProfileAuthContinuId.
    add_executable(phaseb_client_ops tests/phaseb_client_ops.c)
    target_link_libraries(phaseb_client_ops PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(phaseb_client_ops PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(phaseb_client_ops PRIVATE _GNU_SOURCE)
    add_test(NAME PhaseBClientOps COMMAND phaseb_client_ops)
    set_tests_properties(PhaseBClientOps PROPERTIES LABELS "phaseb;token;buffer;check" TIMEOUT 120)

    # Client operations against a loopback GraphQL stub: every operation goes through the
    # client transport (o1), variables and molecule JSON are sized from their content (s2),
    # identifier/policy/rule molecules are real and pass the SDK check (o2), and guest auth uses
    # a random per-process fingerprint and the guest wallet's ML-KEM key (o3).
    add_executable(client_operations_loopback tests/client_operations_loopback.c)
    target_link_libraries(client_operations_loopback PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(client_operations_loopback PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(client_operations_loopback PRIVATE _GNU_SOURCE)
    foreach(section o1 s2 o2 o3)
        add_test(NAME ClientOperationsLoopback_${section} COMMAND client_operations_loopback ${section})
        set_tests_properties(ClientOperationsLoopback_${section} PROPERTIES LABELS "client;loopback" TIMEOUT 180)
    endforeach()

    # Secret storage envelope tests (AES-256-GCM + PBKDF2 cross-SDK envelope, camelCase metadata, memory and file backends)
    add_executable(test_secret_storage tests/test_secret_storage.c)
    target_link_libraries(test_secret_storage PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(test_secret_storage PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(test_secret_storage PRIVATE
        _GNU_SOURCE
        KNISHIO_TEST_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/cross-platform-test-vectors.json"
    )
    add_test(NAME test_secret_storage COMMAND test_secret_storage)
    set_tests_properties(test_secret_storage PROPERTIES LABELS "storage;crypto;envelope")
    add_executable(secret_storage_cli tests/secret_storage_cli.c)
    target_link_libraries(secret_storage_cli PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(secret_storage_cli PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(secret_storage_cli PRIVATE _GNU_SOURCE)
    # ML-DSA-87 command-line helper for the cross-SDK matrix (scripts/mldsa-matrix.sh).
    add_executable(mldsa_cli tests/mldsa_cli.c)
    target_link_libraries(mldsa_cli PRIVATE
        knishio-client-static
        m
        ${CMAKE_THREAD_LIBS_INIT}
    )
    target_include_directories(mldsa_cli PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto)
    target_compile_definitions(mldsa_cli PRIVATE _GNU_SOURCE)
endif()

# Documentation
if(KNISHIO_BUILD_DOCS)
    find_package(Doxygen)
    if(DOXYGEN_FOUND)
        set(DOXYGEN_IN ${CMAKE_CURRENT_SOURCE_DIR}/docs/Doxyfile.in)
        set(DOXYGEN_OUT ${CMAKE_CURRENT_BINARY_DIR}/Doxyfile)
        configure_file(${DOXYGEN_IN} ${DOXYGEN_OUT} @ONLY)
        
        add_custom_target(docs
            COMMAND ${DOXYGEN_EXECUTABLE} ${DOXYGEN_OUT}
            WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
            COMMENT "Generating API documentation with Doxygen"
            VERBATIM
        )
    else()
        message(WARNING "Doxygen not found, documentation will not be generated")
    endif()
endif()

# Installation
include(GNUInstallDirs)

# Install libraries
install(TARGETS knishio-client knishio-client-static
    EXPORT KnishIOClientTargets
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

# Install headers
install(DIRECTORY include/
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    FILES_MATCHING PATTERN "*.h"
)

# Install configuration files
install(EXPORT KnishIOClientTargets
    FILE KnishIOClientTargets.cmake
    NAMESPACE KnishIO::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/KnishIOClient
)

include(CMakePackageConfigHelpers)
write_basic_package_version_file(
    KnishIOClientConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

# KNISHIO_CONFIG_DEPS (collected by the dependency discovery above) is substituted into the
# template, so the installed config recreates every dependency target the exports link to.
configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/KnishIOClientConfig.cmake.in
    KnishIOClientConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/KnishIOClient
)

install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/KnishIOClientConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/KnishIOClientConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/KnishIOClient
)

# pkg-config file. prefix is derived from the .pc file's own location (${pcfiledir}), so the
# installed package works wherever it is extracted. Requires and Libs.private come from the
# dependency discovery above.
file(RELATIVE_PATH KNISHIO_PC_RELPREFIX "/${CMAKE_INSTALL_LIBDIR}/pkgconfig" "/")
string(REGEX REPLACE "/$" "" KNISHIO_PC_RELPREFIX "${KNISHIO_PC_RELPREFIX}")
list(JOIN KNISHIO_PC_REQUIRES ", " KNISHIO_PC_REQUIRES)
list(JOIN KNISHIO_PC_LIBS_PRIVATE " " KNISHIO_PC_LIBS_PRIVATE)
configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/knishio-client.pc.in
    knishio-client.pc
    @ONLY
)

install(FILES ${CMAKE_CURRENT_BINARY_DIR}/knishio-client.pc
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig
)

# Create a symlink for compatibility
install(CODE "execute_process(COMMAND ${CMAKE_COMMAND} -E create_symlink libknishio-client.so libknishio.so WORKING_DIRECTORY ${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_LIBDIR})")

message(STATUS "KnishIO Client C SDK Configuration:")
message(STATUS "  Version: ${PROJECT_VERSION}")
message(STATUS "  Build type: ${CMAKE_BUILD_TYPE}")
message(STATUS "  C Standard: C${CMAKE_C_STANDARD}")
message(STATUS "  Install prefix: ${CMAKE_INSTALL_PREFIX}")
message(STATUS "  liboqs: ${HAVE_LIBOQS}")
message(STATUS "  libwebsockets: ${HAVE_LIBWEBSOCKETS}")
message(STATUS "  GMP: ${GMP_FOUND}")
message(STATUS "  CURL: ${CURL_FOUND}")
message(STATUS "  cJSON: ${CJSON_FOUND}")
message(STATUS "  kcore: ${KNISHIO_USE_KCORE}")
message(STATUS "  Build tests: ${KNISHIO_BUILD_TESTS}")
message(STATUS "  Build docs: ${KNISHIO_BUILD_DOCS}")
message(STATUS "  Coverage: ${KNISHIO_ENABLE_COVERAGE}")
message(STATUS "  Sanitizers: ${KNISHIO_ENABLE_SANITIZERS}")
message(STATUS "  GraphQL Operations: Complete implementation with 15+ queries, 20+ mutations")

# clang-tidy static-analysis lint gate (cycle 115; the C analog of the C++ SDK c114).
# Lints the compiled first-party sources (KNISHIO_SOURCES minus the vendored mlkem-native
# appended above) against the conservative .clang-tidy baseline (bugprone-/performance-*
# real-bug checks; the readability/modernize style firehose is left off). Read-only (no
# --fix) → cannot move the frozen self-test molecular hashes. Run: `cmake --build build --target lint`.
find_program(CLANG_TIDY_EXE NAMES clang-tidy HINTS /opt/homebrew/opt/llvm/bin)
if(CLANG_TIDY_EXE)
    set(KNISHIO_LINT_SOURCES ${KNISHIO_SOURCES})
    list(FILTER KNISHIO_LINT_SOURCES EXCLUDE REGEX "external/mlkem-native|mlkem_native_multilevel|external/mldsa-native|mldsa_native_unit")
    list(TRANSFORM KNISHIO_LINT_SOURCES PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")
    # macOS: the build uses Apple clang (/usr/bin/cc), whose implicit SDK sysroot differs
    # from Homebrew LLVM clang-tidy → pass the SDK sysroot so <stdlib.h> etc. resolve.
    set(KNISHIO_TIDY_EXTRA "")
    if(APPLE)
        execute_process(COMMAND xcrun --show-sdk-path
            OUTPUT_VARIABLE KNISHIO_MACOS_SDK OUTPUT_STRIP_TRAILING_WHITESPACE)
        set(KNISHIO_TIDY_EXTRA --extra-arg=-isysroot${KNISHIO_MACOS_SDK})
    endif()
    add_custom_target(lint
        COMMAND ${CLANG_TIDY_EXE} ${KNISHIO_TIDY_EXTRA} -p ${CMAKE_BINARY_DIR} ${KNISHIO_LINT_SOURCES}
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
        COMMENT "Running clang-tidy static analysis (lint gate)"
        VERBATIM)
else()
    message(STATUS "  clang-tidy: NOT found — `lint` target unavailable")
endif()
message(STATUS "  Policy Engine: Advanced rule-based policy enforcement system")