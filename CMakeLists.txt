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
    if(NOT DEFINED AIDL_EXECUTABLE)
        find_program(AIDL_EXECUTABLE aidl REQUIRED)
    endif()

    set(AIDL_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/aidl")
    set(AIDL_GEN_DIR "${CMAKE_CURRENT_BINARY_DIR}/aidl_gen")
    set(AIDL_GEN_INC "${AIDL_GEN_DIR}/include")
    set(AIDL_GEN_SRC "${AIDL_GEN_DIR}/src")

    file(GLOB_RECURSE AIDL_SOURCES CONFIGURE_DEPENDS "${AIDL_ROOT}/*.aidl")
    set(GENERATED_CPP_FILES "")

    foreach(AIDL_FILE ${AIDL_SOURCES})
        file(RELATIVE_PATH REL_AIDL "${AIDL_ROOT}" "${AIDL_FILE}")
        string(REGEX REPLACE "\.aidl$" ".cpp" REL_CPP "${REL_AIDL}")
        set(OUT_CPP "${AIDL_GEN_SRC}/${REL_CPP}")
        get_filename_component(OUT_CPP_DIR "${OUT_CPP}" DIRECTORY)

        add_custom_command(
            OUTPUT "${OUT_CPP}"
            COMMAND "${CMAKE_COMMAND}" -E make_directory "${AIDL_GEN_INC}" "${OUT_CPP_DIR}"
            COMMAND "${AIDL_EXECUTABLE}"
                --lang=ndk
                --structured
                --stability=vintf
                -I "${AIDL_ROOT}"
                -h "${AIDL_GEN_INC}"
                -o "${AIDL_GEN_SRC}"
                "${AIDL_FILE}"
            DEPENDS "${AIDL_FILE}"
            COMMENT "Generating NDK AIDL stub for ${REL_AIDL}"
            VERBATIM
        )
        list(APPEND GENERATED_CPP_FILES "${OUT_CPP}")
    endforeach()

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

    target_compile_options(vbmeta_spoofer PRIVATE
        -Os
        -ffunction-sections
        -fdata-sections
        -fvisibility=hidden
        -Wall
        -Wextra
    )

    target_link_options(vbmeta_spoofer PRIVATE
        -Wl,--gc-sections
        -s
    )

    target_link_libraries(vbmeta_spoofer PRIVATE
        binder_ndk
        log
    )
endif()
