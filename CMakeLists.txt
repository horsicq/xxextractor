# Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT
cmake_minimum_required(VERSION 3.21)
project(xxextractor VERSION 1.0.0 DESCRIPTION "Find and carve embedded file formats (C11, xxfclib)" LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(XXEXTRACTOR_BUILD_TESTS "Build the xxextractor unit tests" ${PROJECT_IS_TOP_LEVEL})

include("${CMAKE_CURRENT_LIST_DIR}/cmake/xxextractor_deps.cmake")

add_library(xxextractor STATIC
    include/xxextractor/xxextractor.h
    src/xxext_internal.h
    src/xxext_catalog.c
    src/xxext_records.c
    src/xxext_scan.c
    src/xxext_scan_registry.c
    src/xxext_scan_classic.c
    src/xxext_scan_generic.c
    src/xxext_carve.c
    src/xxext_report.c)
add_library(xxextractor::xxextractor ALIAS xxextractor)
target_include_directories(xxextractor PUBLIC "${CMAKE_CURRENT_LIST_DIR}/include" PRIVATE "${CMAKE_CURRENT_LIST_DIR}/src")
target_link_libraries(xxextractor PUBLIC xxfclib::xxfclib)
target_compile_features(xxextractor PUBLIC c_std_11)
if(MSVC)
    target_compile_options(xxextractor PRIVATE /W4 /utf-8)
    target_compile_definitions(xxextractor PRIVATE _CRT_SECURE_NO_WARNINGS _CRT_NONSTDC_NO_DEPRECATE WIN32_LEAN_AND_MEAN NOMINMAX)
else()
    target_compile_options(xxextractor PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(XXEXTRACTOR_BUILD_TESTS)
    include(CTest)
    add_executable(xxextractor_unit tests/unit.c)
    target_link_libraries(xxextractor_unit PRIVATE xxextractor::xxextractor)
    if(MSVC)
        target_compile_definitions(xxextractor_unit PRIVATE _CRT_SECURE_NO_WARNINGS)
    endif()
    # The shared xxfclib must sit next to the test executable on Windows.
    add_custom_command(TARGET xxextractor_unit POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_FILE:xxfclib::xxfclib> $<TARGET_FILE_DIR:xxextractor_unit>)
    add_test(NAME xxextractor.unit COMMAND xxextractor_unit "${CMAKE_CURRENT_BINARY_DIR}/unit_work")
    set_tests_properties(xxextractor.unit PROPERTIES LABELS unit)
endif()
