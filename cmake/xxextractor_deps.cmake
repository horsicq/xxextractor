# Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT
# Adds the shared, full-profile xxfclib that xxextractor needs (the format
# registry is only in the full profile), unless a parent already did.
if(TARGET xxfclib::xxfclib)
    return()
endif()

get_filename_component(_xxext_default_xxfclib "${CMAKE_CURRENT_LIST_DIR}/../../xxfclib" ABSOLUTE)
set(XXEXTRACTOR_XXFCLIB_SOURCE_DIR "${_xxext_default_xxfclib}" CACHE PATH "xxfclib source checkout used by xxextractor")
unset(_xxext_default_xxfclib)
if(NOT EXISTS "${XXEXTRACTOR_XXFCLIB_SOURCE_DIR}/CMakeLists.txt")
    message(FATAL_ERROR "xxextractor: xxfclib not found; set XXEXTRACTOR_XXFCLIB_SOURCE_DIR")
endif()

# Streams: resources are needed (PE resources in FORMAT mode); the rest are not.
set(XXFC_ENABLE_STREAM_DATASTRUCTS OFF)
set(XXFC_ENABLE_STREAM_IMPORT OFF)
set(XXFC_ENABLE_STREAM_EXPORT OFF)
set(XXFC_ENABLE_STREAM_RESOURCES ON)
set(XXFC_ENABLE_STREAM_METADATA OFF)
set(XXFC_ENABLE_STREAM_SYMBOLS OFF)

set(FETCHCONTENT_FULLY_DISCONNECTED ON CACHE BOOL "Do not download dependencies" FORCE)
set(BUILD_SHARED_LIBS ON CACHE BOOL "Build xxfclib as a shared library" FORCE)
set(XXFC_BUILD_BOTH OFF CACHE BOOL "Build only the selected shared linkage" FORCE)
set(XXFC_BUILD_PROFILE full CACHE STRING "Build the complete xxfclib source profile" FORCE)
set(XXFC_BUILD_DIE_ENGINE OFF CACHE BOOL "Do not build the separate static DIE engine" FORCE)
set(XXFC_STATIC_NO_CRT OFF CACHE BOOL "Hosted C runtime" FORCE)
set(XXFC_SHARED_NO_CRT OFF CACHE BOOL "Hosted C runtime" FORCE)
set(XXFC_BUILD_TESTS OFF CACHE BOOL "Build xxfclib tests" FORCE)
set(XXFC_BUILD_DISASM_TESTS OFF CACHE BOOL "Build xxfclib disassembly tests" FORCE)
set(XXFC_BUILD_SCAN_TESTS OFF CACHE BOOL "Build xxfclib scan tests" FORCE)
set(XXFC_BUILD_SAMPLES OFF CACHE BOOL "Build xxfclib samples" FORCE)
add_subdirectory("${XXEXTRACTOR_XXFCLIB_SOURCE_DIR}" "${CMAKE_BINARY_DIR}/deps/xxfclib" EXCLUDE_FROM_ALL)
if(NOT TARGET xxfclib::xxfclib)
    message(FATAL_ERROR "xxextractor requires xxfclib::xxfclib")
endif()
