/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* xxextractor: find files of known formats inside a larger binary, list them
 * and carve them out. Pure C11 over xxfclib.
 *
 * Engines
 *   registry  every xxfclib format search (xx_format_extractor registry), one
 *             pass over the input for all selected types (presets default,
 *             strong, all, or an explicit type list).
 *   classic   xxfclib's xx_extractor: the XExtractor catalog used by Detect It
 *             Easy's "Extract" button (preset classic), plus its FORMAT mode
 *             (PE resources, ZIP/TAR/PDF members).
 *   generic   FORMAT mode for every other xxfclib archive reader (members).
 *
 * Nothing here keeps global state; every long call takes an xx_pd_struct for
 * progress and cancellation (NULL is allowed). Strings are UTF-8. */
#ifndef XXEXTRACTOR_H
#define XXEXTRACTOR_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include <xxfclib/data/xx_pd.h>
#include <xxfclib/formats/xx_format.h>
#include <xxfclib/io/xx_io.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XXEXT_VERSION_STRING "1.0.0"

typedef enum xxext_status {
    XXEXT_OK = 0,
    XXEXT_CANCELLED,
    XXEXT_INVALID, /* bad argument or option */
    XXEXT_IO,      /* the input cannot be read */
    XXEXT_NO_MEMORY,
    XXEXT_UNSUPPORTED, /* FORMAT mode is not available for this input */
    XXEXT_PARTIAL      /* carving: some items failed */
} xxext_status;

typedef enum xxext_mode {
    XXEXT_MODE_RAW = 0,  /* search the bytes for embedded formats */
    XXEXT_MODE_FORMAT,   /* list the parts of the input container */
    XXEXT_MODE_HEURISTIC /* FORMAT when the input is a supported container, else RAW */
} xxext_mode;

typedef enum xxext_preset {
    XXEXT_PRESET_DEFAULT = 0, /* curated common formats, registry engine */
    XXEXT_PRESET_CLASSIC,     /* Detect It Easy / XExtractor catalog and engine */
    XXEXT_PRESET_STRONG,      /* registry types with distinctive anchors */
    XXEXT_PRESET_ALL          /* the whole format registry (reader-only extractors by explicit type only) */
} xxext_preset;

typedef enum xxext_unknown_size {
    XXEXT_UNKNOWN_SKIP = 0, /* a find of unknown size is listed, not carved */
    XXEXT_UNKNOWN_TO_NEXT,  /* carve up to the next top-level find (or end) */
    XXEXT_UNKNOWN_TO_END    /* carve up to the end of the input */
} xxext_unknown_size;

typedef enum xxext_kind {
    XXEXT_KIND_RAW = 0,  /* a byte range of the input */
    XXEXT_KIND_RESOURCE, /* a PE resource (byte range of the input) */
    XXEXT_KIND_MEMBER,   /* an archive member decoded by the classic engine (ZIP / PDF) */
    XXEXT_KIND_ARCHIVE   /* an archive member of any other xxfclib archive reader */
} xxext_kind;

typedef enum xxext_item_status {
    XXEXT_ITEM_LISTED = 0,
    XXEXT_ITEM_EXTRACTED,
    XXEXT_ITEM_SKIPPED,
    XXEXT_ITEM_FAILED
} xxext_item_status;

/* ------------------------------------------------------------- catalog */

enum {
    XXEXT_TYPE_DEFAULT = 1u << 0,         /* in the default preset */
    XXEXT_TYPE_STRONG = 1u << 1,          /* in the strong preset */
    XXEXT_TYPE_CLASSIC = 1u << 2,         /* in the classic catalog */
    XXEXT_TYPE_CLASSIC_DEFAULT = 1u << 3, /* on by default in the classic catalog */
    XXEXT_TYPE_ANCHORED = 1u << 4,        /* can be found inside other data (has anchors) */
    XXEXT_TYPE_REGISTRY = 1u << 5,        /* has a search in the format registry (presets strong, all) */
    XXEXT_TYPE_READER_ONLY = 1u << 6      /* searchable only through a reader-only extractor: --type only */
};

typedef struct xxext_type_entry {
    xx_file_type_t type;
    const char *name;     /* xx_format_file_type_to_string, or the classic label */
    const char *category; /* archive, executable, image, ... ("other" when unknown) */
    unsigned flags;       /* XXEXT_TYPE_* */
    uint32_t min_anchor;  /* shortest anchor in bytes, 0 when not anchored */
} xxext_type_entry;

/* All types, sorted by name (ASCII, case-insensitive). Built on first use;
 * thread-safe after the first call returns. */
size_t xxext_catalog_count(void);
const xxext_type_entry *xxext_catalog_at(size_t index);
/* ASCII case-insensitive lookup by name; NULL when unknown. */
const xxext_type_entry *xxext_catalog_find(const char *name);
const xxext_type_entry *xxext_catalog_find_type(xx_file_type_t type);
const char *xxext_preset_name(xxext_preset preset);
int xxext_preset_from_name(const char *name, xxext_preset *preset);
const char *xxext_mode_name(xxext_mode mode);
int xxext_mode_from_name(const char *name, xxext_mode *mode);
const char *xxext_status_name(xxext_status status);

/* -------------------------------------------------------------- scanning */

typedef struct xxext_options {
    xxext_mode mode;
    xxext_preset preset;
    const xx_file_type_t *types; /* explicit selection (overrides the preset list, keeps its engine) */
    size_t type_count;
    int deep_scan;          /* resume one byte after a find instead of after its end */
    int64_t per_type_limit; /* at most N finds per type, 0 = none */
    int64_t range_offset;   /* scan this window of the input */
    int64_t range_size;     /* -1 = to the end */
    int crc32;              /* compute CRC32 per record */
    int details;            /* fill info / version / extension (costs one reader open per find) */
    unsigned threads;       /* 0 = auto, 1 = single thread; >1 needs xxext_scan_file */
} xxext_options;

typedef struct xxext_record {
    uint64_t number;       /* scan ordinal after the canonical sort */
    int64_t offset;        /* absolute offset in the input (RAW, RESOURCE); data offset for members */
    int64_t size;          /* bytes in the input; -1 = unknown */
    int64_t unpacked_size; /* decoded size for members; -1 = unknown */
    xx_file_type_t type;
    xxext_kind kind;
    const char *type_name; /* owned by the result */
    const char *info;      /* type + version, "" when not known */
    const char *version;   /* "" when not known */
    const char *ext;       /* extension without dot, "" when not known */
    const char *name;      /* member / resource name, "" for RAW */
    const char *method;    /* "Store", "Deflate", ... */
    int64_t parent;        /* index of the smallest enclosing record, -1 = top level */
    int overlaps;          /* starts inside another record but ends past it */
    uint32_t crc32;
    int has_crc32;
    uint64_t member_index; /* archive member / resource index (members only) */
} xxext_record;

typedef struct xxext_result xxext_result;

/* Option defaults: RAW, default preset, CRC32 and details on, threads auto. */
void xxext_options_init(xxext_options *options);

/* Scan an open device (single thread). The device must be seekable with a
 * known size; its cursor is preserved. */
xxext_status xxext_scan(xx_io_device *device, const xxext_options *options, xx_pd_struct *pd, xxext_result **result);
/* Scan a file; RAW registry scans may use several threads (one file handle each). */
xxext_status xxext_scan_file(const char *path, const xxext_options *options, xx_pd_struct *pd, xxext_result **result);

size_t xxext_result_count(const xxext_result *result);
const xxext_record *xxext_result_at(const xxext_result *result, size_t index);
size_t xxext_result_matched(const xxext_result *result);           /* before xxext_result_limit */
xxext_mode xxext_result_mode(const xxext_result *result);          /* RAW or FORMAT actually used */
xx_file_type_t xxext_result_container(const xxext_result *result); /* outer type (FORMAT) */
int64_t xxext_result_input_size(const xxext_result *result);
const char *xxext_result_engine(const xxext_result *result); /* "registry", "classic", "generic" */
void xxext_result_limit(xxext_result *result, size_t count); /* keep the first count records */
void xxext_result_free(xxext_result *result);

typedef enum xxext_sort_key {
    XXEXT_SORT_NUMBER = 0,
    XXEXT_SORT_OFFSET,
    XXEXT_SORT_SIZE,
    XXEXT_SORT_TYPE,
    XXEXT_SORT_NAME
} xxext_sort_key;
xxext_status xxext_result_sort(xxext_result *result, xxext_sort_key key, int descending);

typedef struct xxext_filter {
    const char *type;   /* substring of the type name, NULL/"" = any (case-insensitive) */
    const char *text;   /* substring of name, info, method or extension */
    int64_t min_size;   /* -1 = no bound */
    int64_t max_size;   /* -1 = no bound */
    int top_level_only; /* hide records that lie inside another record */
} xxext_filter;
/* Indices of the records the filter keeps, in result order (free()). */
xxext_status xxext_result_filter(const xxext_result *result, const xxext_filter *filter, size_t **indices, size_t *count);

/* -------------------------------------------------------------- carving */

typedef struct xxext_carve_options {
    const char *directory; /* output directory, created when missing */
    int overwrite;
    xxext_unknown_size unknown;
    int raw_members; /* members: write the stored (compressed) bytes, not the decoded data */
    int manifest;    /* write extract.json next to the outputs */
} xxext_carve_options;

typedef struct xxext_carve_item {
    size_t index; /* record index */
    xxext_item_status status;
    char *path;        /* output path when written (owned) */
    const char *error; /* static text, NULL when fine */
} xxext_carve_item;

typedef struct xxext_carve_report {
    xxext_carve_item *items; /* one per record of the result, in result order */
    size_t count;
    size_t extracted, skipped, failed;
} xxext_carve_report;

void xxext_carve_options_init(xxext_carve_options *options);
/* Carve the records named by indices (NULL/0 = all) into options->directory.
 * Every record of the result gets an item in the report; not requested ones
 * stay LISTED. Returns XXEXT_PARTIAL when an item failed. */
xxext_status xxext_carve(xx_io_device *input, const xxext_result *result, const size_t *indices, size_t index_count, const xxext_carve_options *options, xx_pd_struct *pd,
                         xxext_carve_report *report);
/* Write one record to an exact path (GUI "dump selected"). */
xxext_status xxext_carve_to_file(xx_io_device *input, const xxext_result *result, size_t index, const char *path, int overwrite, xxext_unknown_size unknown,
                                 int raw_members, xx_pd_struct *pd, const char **error);
/* Write one record to an open writable device. */
xxext_status xxext_carve_to_device(xx_io_device *input, const xxext_result *result, size_t index, xx_io_device *output, xxext_unknown_size unknown, int raw_members,
                                   xx_pd_struct *pd, const char **error);
/* Size a record carves to under the policy (-1 = would be skipped). */
int64_t xxext_carve_size(const xxext_result *result, size_t index, xxext_unknown_size unknown, int raw_members);
/* The flat file name a record gets in a directory carve (malloc'ed). */
char *xxext_carve_file_name(const xxext_result *result, size_t index);
void xxext_carve_report_free(xxext_carve_report *report);

/* -------------------------------------------------------------- reports */

typedef enum xxext_report_format {
    XXEXT_REPORT_TEXT = 0,
    XXEXT_REPORT_JSON,
    XXEXT_REPORT_XML,
    XXEXT_REPORT_CSV
} xxext_report_format;

typedef struct xxext_report_options {
    xxext_report_format format;
    int details;                     /* add info, ext, crc32, name, method, parent, kind (schema stays 1) */
    const char *input;               /* input path as given */
    const char *output_directory;    /* NULL when not extracting */
    int extract;                     /* command "extract" instead of "list" */
    const xxext_carve_report *carve; /* NULL when not extracting */
    const char *preset;              /* shown with details */
} xxext_report_options;

void xxext_report_options_init(xxext_report_options *options);
xxext_status xxext_report_write(const xxext_result *result, const xxext_report_options *options, FILE *stream);
/* Write the report to a file path (staged, replaced at the end). */
xxext_status xxext_report_write_file(const xxext_result *result, const xxext_report_options *options, const char *path);
/* --list-types: every catalog entry, or only one preset's types (preset < 0 = all). */
xxext_status xxext_report_types(FILE *stream, xxext_report_format format, int preset, int details);

#ifdef __cplusplus
}
#endif
#endif
