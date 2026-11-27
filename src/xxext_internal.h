/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
#ifndef XXEXT_INTERNAL_H
#define XXEXT_INTERNAL_H

#include "xxextractor/xxextractor.h"

#include <xxfclib/extractor/xx_extractor.h>
#include <xxfclib/formats/xx_format_extractor.h>

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

/* One record while it is being built; strings are owned (malloc). */
typedef struct xxext_item {
    xxext_record pub;
    char *s_type, *s_info, *s_version, *s_ext, *s_name, *s_method;
    /* classic member backing (xx_extractor_extract_device) */
    xx_extractor_record classic;
    int has_classic;
    /* for the registry engine: which extractor found it (merge / skip rules) */
    const void *finder;
    uint64_t parent_number; /* scratch for xxext_result_sort */
} xxext_item;

struct xxext_result {
    xxext_item *items;
    size_t count, capacity;
    size_t matched;
    xxext_mode mode;
    xx_file_type_t container;
    int64_t input_size;
    const char *engine;
    int raw_ranges_valid; /* all RAW records refer to the input */
};

/* records */
xxext_result *xxext_result_new(void);
bool xxext_result_push(xxext_result *r, const xxext_item *item); /* takes the strings */
void xxext_item_free_strings(xxext_item *item);
char *xxext_strdup(const char *s);
int xxext_ascii_casecmp(const char *a, const char *b);
int xxext_ascii_contains(const char *haystack, const char *needle); /* case-insensitive */
/* Canonical order (offset, type, size), exact duplicates dropped, numbers,
 * public string pointers, parents and overlaps set. */
void xxext_result_finish(xxext_result *r, bool sort_and_dedup);

/* catalog */
typedef struct xxext_selection {
    Abstractextractor **finders;  /* unique registry searches */
    xx_format_extractor **legacy; /* same index: legacy vtable (may be NULL) */
    size_t finder_count;
    xx_file_type_t *types; /* accepted types */
    size_t type_count;
    bool filter_types; /* only report the accepted types */
} xxext_selection;
bool xxext_selection_make(const xxext_options *o, xxext_selection *s, const char **error);
void xxext_selection_free(xxext_selection *s);
bool xxext_selection_accepts(const xxext_selection *s, xx_file_type_t type);
const xx_file_type_t *xxext_preset_default_types(size_t *count);

/* engines */
xxext_status xxext_scan_registry(xx_io_device *device, const char *path, int64_t base, const xxext_options *o, xx_pd_struct *pd, xxext_result *r);
xxext_status xxext_scan_classic(xx_io_device *device, const xxext_options *o, xx_extractor_mode mode, xx_pd_struct *pd, xxext_result *r);
bool xxext_generic_available(xx_io_device *device, xx_file_type_t *type);
xxext_status xxext_scan_generic(xx_io_device *device, xx_file_type_t type, const xxext_options *o, xx_pd_struct *pd, xxext_result *r);
/* fill info / version / extension of a RAW find from its reader */
void xxext_describe(xx_io_device *device, xxext_item *item, const void *finder);
bool xxext_crc32_range(xx_io_device *device, int64_t offset, int64_t size, xx_pd_struct *pd, uint32_t *crc);

/* generic member extraction (xxext_scan_generic.c) */
xxext_status xxext_generic_extract(xx_io_device *input, xx_file_type_t container, uint64_t member_index, xx_io_device *output, xx_pd_struct *pd, const char **error);

#endif
