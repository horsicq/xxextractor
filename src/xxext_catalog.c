/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Type catalog: the xxfclib search registry, the classic (XExtractor / Detect
 * It Easy) catalog and the presets built on them. */
#include "xxext_internal.h"

#include <xxfclib/threads/xx_threads.h>

/* The default preset: the curated list the console has always used. */
static const xx_file_type_t k_default_types[] = {
    XX_FILE_TYPE_PE32,     XX_FILE_TYPE_PE64,     XX_FILE_TYPE_DOTNET, XX_FILE_TYPE_ELF32, XX_FILE_TYPE_ELF64,     XX_FILE_TYPE_MACHO32,
    XX_FILE_TYPE_MACHO64,  XX_FILE_TYPE_MACHOFAT, XX_FILE_TYPE_PDF,    XX_FILE_TYPE_PNG,   XX_FILE_TYPE_JPEG,      XX_FILE_TYPE_TIFF,
    XX_FILE_TYPE_BMP,      XX_FILE_TYPE_GIF,      XX_FILE_TYPE_ICO,    XX_FILE_TYPE_DEX,   XX_FILE_TYPE_ZIP,       XX_FILE_TYPE_ZIP64,
    XX_FILE_TYPE_RAR,      XX_FILE_TYPE_GZ,       XX_FILE_TYPE_ZLIB,   XX_FILE_TYPE_7ZIP,  XX_FILE_TYPE_CAB,       XX_FILE_TYPE_AUDIO_MPEG_MP3,
    XX_FILE_TYPE_MP4,      XX_FILE_TYPE_RIFF,     XX_FILE_TYPE_NE,     XX_FILE_TYPE_LE,    XX_FILE_TYPE_AMIGAHUNK, XX_FILE_TYPE_JAVA_CLASS,
    XX_FILE_TYPE_SFX_SZDD, XX_FILE_TYPE_BZ2,      XX_FILE_TYPE_LHA,    XX_FILE_TYPE_DJVU};

/* Folder of each format in xxfclib (tools/gen_categories.py). */
static const struct {
    xx_file_type_t type;
    const char *category;
} k_categories[] = {
#include "xxext_categories.inc"
};

/* Registry types that pass the anchor rule but are known to be noisy inside
 * unrelated data (measured on F:\xxfc_samples, see docs/FORMATS.md). */
static const xx_file_type_t k_noisy[] = {
    XX_FILE_TYPE_ZLIB,
};
/* Found in random data by the whole registry (258 MB of random bytes,
 * 2026-11-22: one false find each). Matched by name: some have no stable
 * enum spelling across xxfclib profiles. */
static const char *const k_noisy_names[] = {"IBMPACK", "UnixCompact", "MSDOS", "UHARC", "CopyQM", "BeatTheHouse"};

const xx_file_type_t *xxext_preset_default_types(size_t *count)
{
    *count = sizeof(k_default_types) / sizeof(k_default_types[0]);
    return k_default_types;
}

static xxext_type_entry *g_entries;
static size_t g_count;
static volatile int g_ready;

static const char *category_of(xx_file_type_t t)
{
    size_t i;
    for (i = 0; i < sizeof(k_categories) / sizeof(k_categories[0]); ++i)
        if (k_categories[i].type == t) return k_categories[i].category;
    return "other";
}

static xxext_type_entry *entry_for(xx_file_type_t t, size_t *cap)
{
    size_t i;
    for (i = 0; i < g_count; ++i)
        if (g_entries[i].type == t) return &g_entries[i];
    if (g_count == *cap) {
        size_t n = *cap ? *cap * 2 : 1024;
        xxext_type_entry *p = (xxext_type_entry *)realloc(g_entries, n * sizeof(*p));
        if (!p) return NULL;
        g_entries = p;
        *cap = n;
    }
    memset(&g_entries[g_count], 0, sizeof(g_entries[0]));
    g_entries[g_count].type = t;
    g_entries[g_count].name = xx_format_file_type_to_string(t);
    if (!g_entries[g_count].name) g_entries[g_count].name = "";
    g_entries[g_count].category = category_of(t);
    return &g_entries[g_count++];
}

static void anchor_facts(xxext_type_entry *e, Abstractextractor *a)
{
    const xx_format_anchor *anchors = NULL;
    size_t n, i;
    uint32_t min = 0;
    if (!a || !a->anchors) return;
    n = a->anchors(&anchors);
    for (i = 0; i < n; ++i)
        if (anchors[i].size && (!min || anchors[i].size < min)) min = anchors[i].size;
    if (n) e->flags |= XXEXT_TYPE_ANCHORED;
    e->min_anchor = min;
}

static int compare_entries(const void *pa, const void *pb)
{
    const xxext_type_entry *a = (const xxext_type_entry *)pa, *b = (const xxext_type_entry *)pb;
    int c = xxext_ascii_casecmp(a->name, b->name);
    if (c) return c;
    return a->type < b->type ? -1 : a->type > b->type;
}

static void build(void)
{
    size_t cap = 0, i, n;
    /* legacy registry, then reader-only abstract extractors */
    n = xx_format_extractor_count();
    for (i = 0; i < n; ++i) {
        xx_file_type_t t = XX_FILE_TYPE_UNKNOWN;
        xxext_type_entry *e;
        if (!xx_format_extractor_at(i, &t)) continue;
        e = entry_for(t, &cap);
        if (!e) return;
        e->flags |= XXEXT_TYPE_REGISTRY;
    }
    n = xx_abstract_extractor_count();
    for (i = 0; i < n; ++i) {
        xx_file_type_t t = XX_FILE_TYPE_UNKNOWN;
        xxext_type_entry *e;
        if (!xx_abstract_extractor_at(i, &t) || t == XX_FILE_TYPE_UNKNOWN) continue;
        e = entry_for(t, &cap);
        if (!e) return;
        if (!(e->flags & XXEXT_TYPE_REGISTRY)) e->flags |= XXEXT_TYPE_READER_ONLY;
    }
    for (i = 0; i < g_count; ++i) anchor_facts(&g_entries[i], xx_abstract_extractor_get(g_entries[i].type));
    n = xx_extractor_type_count();
    for (i = 0; i < n; ++i) {
        const xx_extractor_type *c = xx_extractor_type_at(i);
        xxext_type_entry *e;
        if (!c || c->file_type == XX_FILE_TYPE_BINARY) continue;
        e = entry_for(c->file_type, &cap);
        if (!e) return;
        e->flags |= XXEXT_TYPE_CLASSIC | (c->enabled_by_default ? XXEXT_TYPE_CLASSIC_DEFAULT : 0u);
    }
    for (i = 0; i < sizeof(k_default_types) / sizeof(k_default_types[0]); ++i) {
        xxext_type_entry *e = entry_for(k_default_types[i], &cap);
        if (e && (e->flags & XXEXT_TYPE_REGISTRY)) e->flags |= XXEXT_TYPE_DEFAULT;
    }
    for (i = 0; i < g_count; ++i) {
        xxext_type_entry *e = &g_entries[i];
        size_t k;
        int noisy = 0;
        for (k = 0; k < sizeof(k_noisy) / sizeof(k_noisy[0]); ++k)
            if (k_noisy[k] == e->type) noisy = 1;
        for (k = 0; k < sizeof(k_noisy_names) / sizeof(k_noisy_names[0]); ++k)
            if (!xxext_ascii_casecmp(k_noisy_names[k], e->name)) noisy = 1;
        /* Strong: either looked for at offset 0 only, or every anchor is at
         * least 4 bytes long. */
        if ((e->flags & XXEXT_TYPE_REGISTRY) && !noisy && (!(e->flags & XXEXT_TYPE_ANCHORED) || e->min_anchor >= 4)) e->flags |= XXEXT_TYPE_STRONG;
    }
    qsort(g_entries, g_count, sizeof(g_entries[0]), compare_entries);
}

static void ensure(void)
{
    static xx_mutex_t *lock;
    if (g_ready) return;
    /* First use normally comes from one thread; the mutex covers the rest. */
    if (!lock) lock = xx_mutex_create();
    if (lock) xx_mutex_lock(lock);
    if (!g_ready) {
        build();
        g_ready = 1;
    }
    if (lock) xx_mutex_unlock(lock);
}

size_t xxext_catalog_count(void)
{
    ensure();
    return g_count;
}

const xxext_type_entry *xxext_catalog_at(size_t index)
{
    ensure();
    return index < g_count ? &g_entries[index] : NULL;
}

const xxext_type_entry *xxext_catalog_find_type(xx_file_type_t type)
{
    size_t i;
    ensure();
    for (i = 0; i < g_count; ++i)
        if (g_entries[i].type == type) return &g_entries[i];
    return NULL;
}

const xxext_type_entry *xxext_catalog_find(const char *name)
{
    size_t i, n;
    if (!name || !name[0]) return NULL;
    ensure();
    /* Registry order first, as the console always resolved names. */
    n = xx_format_extractor_count();
    for (i = 0; i < n; ++i) {
        xx_file_type_t t = XX_FILE_TYPE_UNKNOWN;
        const char *s;
        if (!xx_format_extractor_at(i, &t)) continue;
        s = xx_format_file_type_to_string(t);
        if (s && !xxext_ascii_casecmp(s, name)) return xxext_catalog_find_type(t);
    }
    for (i = 0; i < g_count; ++i)
        if (!xxext_ascii_casecmp(g_entries[i].name, name)) return &g_entries[i];
    /* classic labels: "GZIP", "7-Zip", "Mach-O Fat", ... */
    n = xx_extractor_type_count();
    for (i = 0; i < n; ++i) {
        const xx_extractor_type *c = xx_extractor_type_at(i);
        if (c && c->name && !xxext_ascii_casecmp(c->name, name)) return xxext_catalog_find_type(c->file_type);
    }
    return NULL;
}

static const char *const k_presets[] = {"default", "classic", "strong", "all"};
static const char *const k_modes[] = {"raw", "format", "heuristic"};

const char *xxext_preset_name(xxext_preset p)
{
    return (unsigned)p < 4 ? k_presets[p] : "";
}

int xxext_preset_from_name(const char *name, xxext_preset *p)
{
    int i;
    for (i = 0; i < 4; ++i)
        if (name && !xxext_ascii_casecmp(name, k_presets[i])) {
            *p = (xxext_preset)i;
            return 1;
        }
    return 0;
}

const char *xxext_mode_name(xxext_mode m)
{
    return (unsigned)m < 3 ? k_modes[m] : "";
}

int xxext_mode_from_name(const char *name, xxext_mode *m)
{
    int i;
    for (i = 0; i < 3; ++i)
        if (name && !xxext_ascii_casecmp(name, k_modes[i])) {
            *m = (xxext_mode)i;
            return 1;
        }
    return 0;
}

const char *xxext_status_name(xxext_status s)
{
    switch (s) {
        case XXEXT_OK: return "ok";
        case XXEXT_CANCELLED: return "cancelled";
        case XXEXT_INVALID: return "invalid argument";
        case XXEXT_IO: return "cannot read the input";
        case XXEXT_NO_MEMORY: return "out of memory";
        case XXEXT_UNSUPPORTED: return "format mode is not available for this input";
        case XXEXT_PARTIAL: return "one or more items failed";
        default: return "error";
    }
}

/* ------------------------------------------------------------ selection */

static bool add_finder(xxext_selection *s, Abstractextractor *a, xx_format_extractor *legacy)
{
    size_t i;
    void *p;
    for (i = 0; i < s->finder_count; ++i)
        if (s->finders[i] == a) return true;
    p = realloc(s->finders, (s->finder_count + 1) * sizeof(*s->finders));
    if (!p) return false;
    s->finders = (Abstractextractor **)p;
    p = realloc(s->legacy, (s->finder_count + 1) * sizeof(*s->legacy));
    if (!p) return false;
    s->legacy = (xx_format_extractor **)p;
    s->finders[s->finder_count] = a;
    s->legacy[s->finder_count] = legacy;
    ++s->finder_count;
    return true;
}

static bool add_type(xxext_selection *s, xx_file_type_t t)
{
    Abstractextractor *a = xx_abstract_extractor_get(t);
    size_t i;
    void *p;
    if (!a) return false;
    for (i = 0; i < s->type_count; ++i)
        if (s->types[i] == t) return add_finder(s, a, xx_format_extractor_get(t));
    p = realloc(s->types, (s->type_count + 1) * sizeof(*s->types));
    if (!p) return false;
    s->types = (xx_file_type_t *)p;
    s->types[s->type_count++] = t;
    return add_finder(s, a, xx_format_extractor_get(t));
}

bool xxext_selection_make(const xxext_options *o, xxext_selection *s, const char **error)
{
    size_t i;
    memset(s, 0, sizeof(*s));
    ensure();
    *error = NULL;
    if (o->types && o->type_count) {
        s->filter_types = true;
        for (i = 0; i < o->type_count; ++i)
            if (!add_type(s, o->types[i])) {
                *error = "unknown or unsupported format type";
                return false;
            }
        return true;
    }
    if (o->preset == XXEXT_PRESET_ALL) {
        /* Every unique search once; every type it reports is kept. */
        size_t n = xx_format_extractor_count();
        for (i = 0; i < n; ++i) {
            xx_file_type_t t = XX_FILE_TYPE_UNKNOWN;
            xx_format_extractor *l = xx_format_extractor_at(i, &t);
            Abstractextractor *a = l ? xx_abstract_extractor_get(t) : NULL;
            if (a && !add_finder(s, a, l)) goto oom;
        }
        s->filter_types = false;
        return true;
    }
    s->filter_types = true;
    if (o->preset == XXEXT_PRESET_STRONG) {
        for (i = 0; i < g_count; ++i)
            if ((g_entries[i].flags & XXEXT_TYPE_STRONG) && !add_type(s, g_entries[i].type)) goto oom;
    } else {
        for (i = 0; i < sizeof(k_default_types) / sizeof(k_default_types[0]); ++i)
            if (xx_abstract_extractor_get(k_default_types[i]) && !add_type(s, k_default_types[i])) goto oom;
    }
    if (!s->finder_count) {
        *error = "no format extractors are available";
        return false;
    }
    return true;
oom:
    *error = "cannot allocate the extractor selection";
    return false;
}

void xxext_selection_free(xxext_selection *s)
{
    free(s->finders);
    free(s->legacy);
    free(s->types);
    memset(s, 0, sizeof(*s));
}

bool xxext_selection_accepts(const xxext_selection *s, xx_file_type_t t)
{
    size_t i;
    if (!s->filter_types) return true;
    for (i = 0; i < s->type_count; ++i)
        if (s->types[i] == t) return true;
    return false;
}
