cmake_minimum_required(VERSION 3.11)
project(nv-attestation-unit-tests)

include(CTest)
include(FetchContent)

# Reuse SDK's in-repo Find-modules (not installed).
get_filename_component(_sdk_cmake_dir "${CMAKE_CURRENT_SOURCE_DIR}/../cmake" REALPATH)
list(APPEND CMAKE_MODULE_PATH "${_sdk_cmake_dir}")

include(nvat_fetch_gtest)

find_package(CURL REQUIRED)
find_package(LibXml2 REQUIRED)
find_package(OpenSSL REQUIRED)

if (CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    # Standalone mode: libnvat.so already has xmlsec statically linked, so we
    # only need headers + compile definitions (for nv_types.h) from the system.
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(XMLSEC1 REQUIRED xmlsec1-openssl)

    add_library(xmlsec::xmlsec INTERFACE IMPORTED)
    set_target_properties(xmlsec::xmlsec PROPERTIES
        INTERFACE_INCLUDE_DIRECTORIES "${XMLSEC1_INCLUDE_DIRS}"
        INTERFACE_COMPILE_OPTIONS "${XMLSEC1_CFLAGS_OTHER}"
    )
    add_library(xmlsec::xmlsec-openssl INTERFACE IMPORTED)
    set_target_properties(xmlsec::xmlsec-openssl PROPERTIES
        INTERFACE_LINK_LIBRARIES "xmlsec::xmlsec"
    )
elseif(NOT TARGET xmlsec::xmlsec)
    # Build-tree mode without USE_SYSTEM_DEPS: use the static xmlsec built by ExternalProject.
    find_package(xmlsec REQUIRED)
endif()

option(SANITIZER "Select a sanitizer" OFF)

# Unit-tests need internal rego headers from regorus in both build modes.
# - Build-tree mode: SDK already fetched regorus; reuse it via inherited variables.
# - Standalone mode: populate regorus source so headers are available.
if(NOT DEFINED regorus_SOURCE_DIR)
    FetchContent_Declare(
        regorus
        GIT_REPOSITORY https://github.com/microsoft/regorus.git
        GIT_TAG regorus-v0.4.0
        GIT_SHALLOW TRUE
    )
    FetchContent_Populate(regorus)
endif()

add_executable(nv-attestation-unit-tests
    main.cpp
    test_ear_mapper.cpp
    test_corim_parse.cpp
    test_corim_verify.cpp
    test_coev_parse.cpp
    test_coev_to_ect.cpp
    test_eat_to_ect.cpp
    test_corim_store.cpp
    test_cmw.cpp
    test_evidence_handler.cpp
    test_local_corim_verifier.cpp
    test_capi_corim_verifier.cpp
    local_https_test_server.cpp
    test_eat.cpp
    rim_test.cpp
    rego_engine/regorus_rego_engine_test.cpp
    attestation_test.cpp
    claims_evaluator_test.cpp
    gpu/spdm/spdm_req_test.cpp
    gpu/spdm/spdm_resp_test.cpp
    nv_x509_test.cpp
    test_certificate_validation.cpp
    error_test.cpp
    gpu/evidence_test.cpp
    gpu/verifier_test.cpp
    gpu/blackwell_fsp_test.cpp
    test_utils.cpp
    utils_test.cpp
    debug_test.cpp
    spdm_test_utils.cpp
    switch/spdm/spdm_req_test.cpp
    switch/spdm/spdm_resp_test.cpp
    switch/evidence_test.cpp
    switch/verifier_test.cpp
    switch_test_utils.cpp
    nv_http_test.cpp
    nv_jwt_test.cpp
    claims_test.cpp
    verify_eat_test.cpp
    verify_ear_test.cpp
    nv_cache_test.cpp
    observer_test.cpp
    dice_tcb_info_test.cpp
    test_dice_tcb_info_to_ect.cpp
    test_nv_ocsp.cpp
    verified_path_test.cpp
)

target_include_directories(nv-attestation-unit-tests PRIVATE
    nv-attestation
    ${regorus_SOURCE_DIR}/bindings/ffi
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if(NOT MSVC)
  target_compile_options(nv-attestation-unit-tests PRIVATE -Wno-unused)
endif()
target_compile_definitions(nv-attestation-unit-tests PRIVATE
    NVAT_REPOSITORY_ROOT="${CMAKE_CURRENT_SOURCE_DIR}/../.."
)
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_compile_options(nv-attestation-unit-tests PRIVATE -Wno-c++17-attribute-extensions)
endif()
if (SANITIZER)
    target_compile_options(nv-attestation-unit-tests PRIVATE -fsanitize=${SANITIZER} -fno-sanitize-recover=all)
    target_link_options(nv-attestation-unit-tests PRIVATE -fsanitize=${SANITIZER} -fno-sanitize-recover=all)
endif()

FetchContent_Declare(json GIT_REPOSITORY https://github.com/nlohmann/json.git GIT_TAG v3.12.0 GIT_SHALLOW TRUE EXCLUDE_FROM_ALL)
FetchContent_MakeAvailable(json)

# Fetch spdlog and fmt for header access only (nvat has them statically linked)
FetchContent_Declare(
    fmt
    GIT_REPOSITORY https://github.com/fmtlib/fmt.git
    GIT_TAG 10.2.1
    GIT_SHALLOW TRUE
)
FetchContent_Declare(
    spdlog
    GIT_REPOSITORY https://github.com/gabime/spdlog.git
    GIT_TAG v1.14.1
    GIT_SHALLOW TRUE
)

# Just populate to get source directories for headers (don't add to build)
FetchContent_GetProperties(fmt)
if(NOT fmt_POPULATED)
    FetchContent_Populate(fmt)
endif()

FetchContent_GetProperties(spdlog)
if(NOT spdlog_POPULATED)
    FetchContent_Populate(spdlog)
endif()

find_package(jwt-cpp QUIET)

if (CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    # the unit tests can be built as part of the sdk (in which case it will
    # link against the build tree) or it can be built standalone in which
    # case it will link against the installed version by manually locating lib+header.
    # if running as standalone, we need to fetch jwt-cpp

    # ideally, in both the cases, we should be able to fetch content jwt-cpp
    # but in the sdk build jwt-cpp is handled differently from other dependencies
    # because of that,
    # we cannot fetch it again here if we build as part of the sdk.

    # therefore, we fetch it only if we build as standalone

    # Set JWT-CPP options before fetching
    set(JWT_DISABLE_PICOJSON ON CACHE BOOL "Disable picojson support in jwt-cpp")
    set(JWT_BUILD_EXAMPLES OFF CACHE BOOL "Disable building jwt-cpp examples")

    FetchContent_Declare(
    jwt-cpp
    GIT_REPOSITORY https://github.com/Thalhammer/jwt-cpp.git
    GIT_TAG v0.7.1  # Use the latest stable version
    GIT_SHALLOW TRUE
    EXCLUDE_FROM_ALL
    )

    # the fetch content for jwt-cpp is being handled differently because
    # it's headers were getting installed even when using EXCLUDE_FROM_ALL
    # presumably, its because jwt-cpp is not respecting all of CMAKE's rules
    # this way prevents the headers being installed when the sdk is installed
    # the headers must not be installed because we want to just link to this
    # statically. there is no need to add unnecessary libraries to target machines.
    FetchContent_Populate(jwt-cpp)
    add_library(own-jwt-cpp INTERFACE)
    target_include_directories(own-jwt-cpp
        INTERFACE ${jwt-cpp_SOURCE_DIR}/include)
    # jwt-cpp is advertized as a c++11 library. but it somehow uses c++17 features,
    # but it should work with c++14 also. so disable this warning.
    if(NOT MSVC)
        target_compile_options(own-jwt-cpp INTERFACE -Wno-c++17-extensions)
    endif()
endif()

target_link_libraries(nv-attestation-unit-tests PRIVATE
    GTest::gtest
    GTest::gmock
    nlohmann_json::nlohmann_json
    # Explicitly link deps needed to compile internal SDK headers (nvat deps are PRIVATE).
    OpenSSL::SSL
    OpenSSL::Crypto
    CURL::libcurl
    LibXml2::LibXml2
    xmlsec::xmlsec
    xmlsec::xmlsec-openssl
    # link regarless of whether we are building as part of the sdk or standalone
    # if built as part of the sdk, the cmake in sdk will have
    # made this available.
    own-jwt-cpp
)

# spdlog/fmt headers needed for compilation (nvat has them statically linked, no need to link again)
target_include_directories(nv-attestation-unit-tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR}/../src
    ${GENERATED_DIR}
)
target_include_directories(nv-attestation-unit-tests SYSTEM PRIVATE
    ${spdlog_SOURCE_DIR}/include
    ${fmt_SOURCE_DIR}/include
)

if (CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    # CMake file is being run on its own (standalone) - testing installed version of sdk
    include("${CMAKE_CURRENT_SOURCE_DIR}/../cmake/nvat_locate_installed.cmake")
    nvat_locate_installed()

    target_link_libraries(nv-attestation-unit-tests PRIVATE nvat::nvat)
else()
    # CMake file is being invoked as part of subdirectory from another CMake file
    target_link_libraries(nv-attestation-unit-tests PRIVATE nvat)
    # Make build-tree test execution reliable via ctest without LD_LIBRARY_PATH.
    set_target_properties(nv-attestation-unit-tests PROPERTIES
        BUILD_RPATH "$<TARGET_FILE_DIR:nvat>"
    )
endif()

# .cbor is build output; a stale copy in the source tree must not land here.
file(COPY ${CMAKE_CURRENT_SOURCE_DIR}/testdata
        DESTINATION ${CMAKE_CURRENT_BINARY_DIR}
        PATTERN "*.cbor" EXCLUDE)

# Materialise unit-test fixtures (certs, .diag->.cbor, signed CoRIM) before the
# test binary runs. Always runs; the underlying script is idempotent. Also
# re-syncs the .diag source-of-truth so post-configure edits aren't masked by
# the configure-time file(COPY) above.
# Fixture preparation needs bash, openssl, cbor-diag and a Python venv. Where
# those are unavailable (e.g. Windows), turn this off and copy in fixtures
# prepared on another machine: the generated data is platform independent.
option(NVAT_PREPARE_TEST_DATA "Generate unit-test fixtures at build time" ON)
if(NVAT_PREPARE_TEST_DATA)
    add_custom_target(prepare-test-data-for-unit-tests ALL
        COMMAND ${CMAKE_COMMAND} -E copy_directory
            ${CMAKE_CURRENT_SOURCE_DIR}/testdata/sample_rims
            ${CMAKE_CURRENT_BINARY_DIR}/testdata/sample_rims
        COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/../scripts/prepare-test-data.sh
            ${CMAKE_CURRENT_BINARY_DIR}/testdata
        COMMENT "Preparing unit-test fixtures"
        VERBATIM
    )
    add_dependencies(nv-attestation-unit-tests prepare-test-data-for-unit-tests)
endif()

include(GoogleTest)

gtest_discover_tests(nv-attestation-unit-tests PROPERTIES LABELS "unit"
    XML_OUTPUT_DIR ${CMAKE_BINARY_DIR}/test-results
)
