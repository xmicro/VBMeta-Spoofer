cmake_minimum_required(VERSION 3.22)
project(vbmeta_spoofer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(BUILD_HOST_TESTS "Build host-side DER parser unit tests" OFF)

if(BUILD_HOST_TESTS)
    add_executable(test_der_parser
        src/der_parser.cpp
        tests/test_der_parser.cpp
    )
    target_include_directories(test_der_parser PRIVATE src)
    target_compile_options(test_der_parser PRIVATE -Wall -Wextra -Werror)
endif()

if(ANDROID)
    if(NOT DEFINED AIDL_EXECUTABLE OR "${AIDL_EXECUTABLE}" STREQUAL "")
        find_program(AIDL_EXECUTABLE aidl REQUIRED)
    endif()

    set(AIDL_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/aidl")
    set(AIDL_GEN_DIR "${CMAKE_CURRENT_BINARY_DIR}/aidl_gen")
    set(AIDL_GEN_INC "${AIDL_GEN_DIR}/include")
    set(AIDL_GEN_SRC "${AIDL_GEN_DIR}/src")

    file(GLOB_RECURSE AIDL_SOURCES CONFIGURE_DEPENDS "${AIDL_ROOT}/*.aidl")
    if(NOT AIDL_SOURCES)
        message(FATAL_ERROR "No .aidl files found under ${AIDL_ROOT}")
    endif()

    file(REMOVE_RECURSE "${AIDL_GEN_DIR}")
    file(MAKE_DIRECTORY "${AIDL_GEN_INC}" "${AIDL_GEN_SRC}")

    # Generate all NDK AIDL stubs in one invocation. Enum .aidl files emit only
    # headers (no .cpp), so we glob the actual generated .cpp files afterward.
    execute_process(
        COMMAND "${AIDL_EXECUTABLE}"
            --lang=ndk
            --structured
            --stability=vintf
            --min_sdk_version=31
            -I "${AIDL_ROOT}"
            -h "${AIDL_GEN_INC}"
            -o "${AIDL_GEN_SRC}"
            ${AIDL_SOURCES}
        RESULT_VARIABLE _aidl_rc
        OUTPUT_VARIABLE _aidl_out
        ERROR_VARIABLE _aidl_err
    )
    if(NOT _aidl_rc EQUAL 0)
        message(FATAL_ERROR "aidl failed (exit ${_aidl_rc}):\n${_aidl_out}\n${_aidl_err}")
    endif()

    file(GLOB_RECURSE GENERATED_CPP_FILES "${AIDL_GEN_SRC}/*.cpp")
    if(NOT GENERATED_CPP_FILES)
        message(FATAL_ERROR "aidl produced no .cpp files under ${AIDL_GEN_SRC}")
    endif()

    # NDK r28+ moved libbinder_ndk C++ wrapper headers (binder_interface_utils.h,
    # binder_parcel_utils.h, etc.) out of the NDK sysroot into the SDK platform's
    # optional/libbinder_ndk_cpp directory.
    set(BINDER_NDK_CPP_INCLUDE "" CACHE PATH "Path to optional/libbinder_ndk_cpp headers for NDK r28+")
    if("${BINDER_NDK_CPP_INCLUDE}" STREQUAL "")
        foreach(_sdk_env ANDROID_SDK_ROOT ANDROID_HOME)
            if(DEFINED ENV{${_sdk_env}} AND NOT "$ENV{${_sdk_env}}" STREQUAL "")
                file(GLOB _binder_cpp_dirs "$ENV{${_sdk_env}}/platforms/android-*/optional/libbinder_ndk_cpp")
                if(_binder_cpp_dirs)
                    list(SORT _binder_cpp_dirs COMPARE NATURAL ORDER DESCENDING)
                    list(GET _binder_cpp_dirs 0 BINDER_NDK_CPP_INCLUDE)
                    break()
                endif()
            endif()
        endforeach()
    endif()

    add_executable(vbmeta_spoofer
        src/der_parser.cpp
        src/keystore_client.cpp
        src/main.cpp
        ${GENERATED_CPP_FILES}
    )

    target_include_directories(vbmeta_spoofer PRIVATE
        src
        "${AIDL_GEN_INC}"
    )
    if(BINDER_NDK_CPP_INCLUDE AND EXISTS "${BINDER_NDK_CPP_INCLUDE}")
        message(STATUS "Using libbinder_ndk_cpp headers: ${BINDER_NDK_CPP_INCLUDE}")
        target_include_directories(vbmeta_spoofer PRIVATE "${BINDER_NDK_CPP_INCLUDE}")
    endif()

    target_compile_options(vbmeta_spoofer PRIVATE
        -Os
        -ffunction-sections
        -fdata-sections
        -fvisibility=hidden
        -Wall
        -Wextra
        -Wno-unused-parameter
    )

    target_link_options(vbmeta_spoofer PRIVATE
        -Wl,--gc-sections
        -s
    )

    target_link_libraries(vbmeta_spoofer PRIVATE
        binder_ndk
        log
        dl
    )
endif()
