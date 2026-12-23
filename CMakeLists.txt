cmake_minimum_required(VERSION 3.21)
project(keel_net VERSION 1.0.0 LANGUAGES CXX)

option(KEEL_NET_NO_EXCEPTIONS_RTTI "Compile keel_net without C++ exceptions and RTTI" OFF)
option(KEEL_NET_WARNINGS_AS_ERRORS "Treat compiler warnings as errors in keel_net" ${PROJECT_IS_TOP_LEVEL})
option(KEEL_NET_BUILD_TESTS "Build keel_net unit tests and header purity checks" ${PROJECT_IS_TOP_LEVEL})

if(NOT TARGET keel::keel)
    find_package(keel 1.5.0 QUIET CONFIG)
endif()
if(NOT TARGET keel::keel)
    include(FetchContent)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../keel/CMakeLists.txt" AND NOT DEFINED FETCHCONTENT_SOURCE_DIR_KEEL)
        set(FETCHCONTENT_SOURCE_DIR_KEEL "${CMAKE_CURRENT_SOURCE_DIR}/../keel" CACHE PATH "Local keel checkout")
    endif()
    if(KEEL_NET_NO_EXCEPTIONS_RTTI)
        set(KEEL_NO_EXCEPTIONS_RTTI ON CACHE BOOL "" FORCE)
    endif()
    set(KEEL_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(KEEL_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(
        keel
        GIT_REPOSITORY https://github.com/keelcpp/keel.git
        GIT_TAG        db60e336f83ea45ff9e6c70bf604c9810551119a
    )
    FetchContent_MakeAvailable(keel)
endif()

if(NOT TARGET keel::crypto)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../crypto/CMakeLists.txt")
        if(KEEL_NET_NO_EXCEPTIONS_RTTI)
            set(KEEL_CRYPTO_NO_EXCEPTIONS_RTTI ON CACHE BOOL "" FORCE)
        endif()
        set(KEEL_CRYPTO_BUILD_TESTS OFF CACHE BOOL "" FORCE)
        add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../crypto" "${CMAKE_CURRENT_BINARY_DIR}/_deps/keel_crypto")
    else()
        find_package(keel_crypto QUIET CONFIG)
        if(TARGET keel::keel_crypto AND NOT TARGET keel::crypto)
            add_library(keel::crypto ALIAS keel::keel_crypto)
        endif()
    endif()
endif()
if(NOT TARGET keel::crypto)
    include(FetchContent)
    if(KEEL_NET_NO_EXCEPTIONS_RTTI)
        set(KEEL_CRYPTO_NO_EXCEPTIONS_RTTI ON CACHE BOOL "" FORCE)
    endif()
    set(KEEL_CRYPTO_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(
        keel_crypto
        GIT_REPOSITORY https://github.com/keelcpp/crypto.git
        GIT_TAG        main
    )
    FetchContent_MakeAvailable(keel_crypto)
endif()

if(NOT TARGET keel::bignum)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../bignum/CMakeLists.txt")
        if(KEEL_NET_NO_EXCEPTIONS_RTTI)
            set(KEEL_BIGNUM_NO_EXCEPTIONS_RTTI ON CACHE BOOL "" FORCE)
        endif()
        set(KEEL_BIGNUM_BUILD_TESTS OFF CACHE BOOL "" FORCE)
        add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../bignum" "${CMAKE_CURRENT_BINARY_DIR}/_deps/keel_bignum")
    else()
        find_package(keel_bignum QUIET CONFIG)
        if(TARGET keel::keel_bignum AND NOT TARGET keel::bignum)
            add_library(keel::bignum ALIAS keel::keel_bignum)
        endif()
    endif()
endif()
if(NOT TARGET keel::bignum)
    include(FetchContent)
    if(KEEL_NET_NO_EXCEPTIONS_RTTI)
        set(KEEL_BIGNUM_NO_EXCEPTIONS_RTTI ON CACHE BOOL "" FORCE)
    endif()
    set(KEEL_BIGNUM_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(
        keel_bignum
        GIT_REPOSITORY https://github.com/keelcpp/bignum.git
        GIT_TAG        main
    )
    FetchContent_MakeAvailable(keel_bignum)
endif()

set(KEEL_NET_SOURCES
    src/addr.cpp
    src/uri.cpp
    src/tcp_poll.cpp
    src/tls_common.cpp
    src/x509.cpp
    src/tls_native.cpp
    src/tls_openssl.cpp
    src/tls_schannel.cpp
    src/tls_apple.cpp
)

add_library(keel_net STATIC ${KEEL_NET_SOURCES})
add_library(keel::net ALIAS keel_net)

target_link_libraries(keel_net PUBLIC keel::keel PRIVATE keel::crypto keel::bignum)

target_compile_features(keel_net PUBLIC cxx_std_20)
set_target_properties(keel_net PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON
)

target_include_directories(keel_net PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

if(WIN32)
    target_link_libraries(keel_net PRIVATE ws2_32 secur32 crypt32 ncrypt bcrypt advapi32)
elseif(APPLE)
    find_library(_KEEL_NET_SECURITY_FW Security REQUIRED)
    find_library(_KEEL_NET_COREFOUNDATION_FW CoreFoundation REQUIRED)
    target_link_libraries(keel_net PRIVATE ${_KEEL_NET_SECURITY_FW} ${_KEEL_NET_COREFOUNDATION_FW} ${CMAKE_DL_LIBS})
elseif(UNIX AND NOT EMSCRIPTEN)
    find_package(Threads REQUIRED)
    target_link_libraries(keel_net PRIVATE Threads::Threads ${CMAKE_DL_LIBS})
endif()

if(MSVC)
    if(KEEL_NET_NO_EXCEPTIONS_RTTI)
        string(REGEX REPLACE "/EH[a-z]+" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
        string(REGEX REPLACE "/GR" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
        target_compile_options(keel_net PUBLIC /EHs-c- /GR-)
        target_compile_definitions(keel_net PUBLIC _HAS_EXCEPTIONS=0)
    endif()
else()
    if(KEEL_NET_NO_EXCEPTIONS_RTTI)
        target_compile_options(keel_net PUBLIC -fno-exceptions -fno-rtti)
    endif()
endif()

if(KEEL_NET_BUILD_TESTS)
    enable_testing()
endif()

keel_enforce_guidelines(keel_net
    SCOPE ALL
    BAN_STL ON
    BAN_RAW_INTS ALL
    BAN_RAW_FLOATS ALL
    BAN_ARITHMETIC_STATIC_CAST ALL
    ALLOW_STDEXCEPT OFF
    HEADERS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/include"
    SCAN_DIRS "${CMAKE_CURRENT_SOURCE_DIR}/src"
    STANDALONE_HEADERS ${KEEL_NET_BUILD_TESTS}
    TEST_NAME test_guidelines_headers
    WARNINGS ON
    WARNINGS_AS_ERRORS ${KEEL_NET_WARNINGS_AS_ERRORS}
)

include(CMakePackageConfigHelpers)
install(TARGETS keel_net EXPORT keel_netTargets
    ARCHIVE DESTINATION lib
    LIBRARY DESTINATION lib
    RUNTIME DESTINATION bin
)
install(DIRECTORY include/keel DESTINATION include)
install(EXPORT keel_netTargets
    FILE keel_netTargets.cmake
    NAMESPACE keel::
    DESTINATION lib/cmake/keel_net
)
configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/keel_netConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/keel_netConfig.cmake"
    INSTALL_DESTINATION lib/cmake/keel_net
)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/keel_netConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMinorVersion
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/keel_netConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/keel_netConfigVersion.cmake"
    DESTINATION lib/cmake/keel_net
)

if(KEEL_NET_BUILD_TESTS)
    add_executable(test_net tests/test_net.cpp)
    target_link_libraries(test_net PRIVATE keel::net)
    keel_enforce_guidelines(test_net
        SCOPE ALL
        BAN_STL ON
        BAN_RAW_INTS ALL
        BAN_RAW_FLOATS ALL
        BAN_ARITHMETIC_STATIC_CAST ALL
        ALLOW_STDEXCEPT OFF
        WARNINGS ON
        WARNINGS_AS_ERRORS ${KEEL_NET_WARNINGS_AS_ERRORS}
    )
    add_test(NAME test_net COMMAND test_net)

    get_target_property(KEEL_CORE_INC_DIRS keel::keel INTERFACE_INCLUDE_DIRECTORIES)
    set(KEEL_CORE_INC_CLEAN "")
    foreach(IDIR IN LISTS KEEL_CORE_INC_DIRS)
        string(REGEX REPLACE "\\$<BUILD_INTERFACE:([^>]+)>" "\\1" IDIR_STRIPPED "${IDIR}")
        if(NOT IDIR_STRIPPED MATCHES "\\$<INSTALL_INTERFACE:" AND EXISTS "${IDIR_STRIPPED}")
            list(APPEND KEEL_CORE_INC_CLEAN "${IDIR_STRIPPED}")
        endif()
    endforeach()
    string(REPLACE ";" "|" KEEL_DEP_INC_JOINED "${KEEL_CORE_INC_CLEAN}")
    string(REPLACE ";" "|" KEEL_STD_INC_JOINED "${CMAKE_CXX_STANDARD_INCLUDE_DIRECTORIES}")

    add_test(
        NAME test_header_purity
        COMMAND ${CMAKE_COMMAND}
            "-DKEEL_INCLUDE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/include"
            "-DKEEL_DEP_INC_DIRS=${KEEL_DEP_INC_JOINED}"
            "-DCOMPILER_PATH=${CMAKE_CXX_COMPILER}"
            "-DCOMPILER_ID=${CMAKE_CXX_COMPILER_ID}"
            "-DSTD_INC_DIRS=${KEEL_STD_INC_JOINED}"
            "-DCMAKE_BINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/CheckHeaderPurity.cmake"
    )

    find_package(Python3 COMPONENTS Interpreter QUIET)
    if(Python3_Interpreter_FOUND)
        add_test(
            NAME test_verify_reference
            COMMAND ${Python3_EXECUTABLE}
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/verify_reference.py"
                "$<TARGET_FILE:test_net>"
        )
    endif()
endif()
