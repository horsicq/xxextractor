/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Registry engine: every selected xxfclib format search in one pass.
 *
 * Each search in xxfclib scans the whole input for its own anchors, so N
 * types cost N passes. Here the anchors of all selected types go into one
 * two-byte bucket table and the input is read once. A candidate start is
 * tested with the search's own probe (Abstractextractor.probe: reader
 * accepts, detector names one of the format's types, size measured), in the
 * same per-type order and with the same resume rule as the search itself:
 * after a find the type resumes after its end (one byte later when its size
 * is unknown), or one byte later in deep scan. Offset 0 is always a
 * candidate, as in the search. So the finds are exactly those of the
 * per-type searches, only cheaper to get.
 *
 * Searches that do not publish anchors or a probe run their own search. */
#include "xxext_internal.h"

#include <xxfclib/algo/crc/xx_crc.h>
#include <xxfclib/threads/xx_threads.h>

#define CHUNK (1024u * 1024u)
#define DIRECT_ANCHOR_MAX (64u * 1024u) /* longer anchors compare by read_at */

typedef struct pending {
    int64_t *starts;
    size_t count, capacity;
} pending;

typedef struct finder_state {
    Abstractextractor *a;
    xx_format_extractor *legacy;
    const xx_format_anchor *anchors;
    size_t anchor_count;
    uint32_t max_end; /* deepest anchor end (offset + size) */
    int64_t next;     /* first start not skipped */
    int64_t found;
    bool done;
    pending cand;
} finder_state;

typedef struct bucket_entry {
    uint32_t finder, anchor;
    int32_t link;
} bucket_entry;

typedef struct worker {
    /* input */
    const char *path;     /* open own device when set */
    xx_io_device *device; /* else this device (single thread) */
    int64_t base, size;   /* window of the input that is scanned */
    const xxext_options *o;
    const xxext_selection *sel;
    size_t *finders; /* indices into sel */
    size_t finder_count;
    xx_pd_struct *pd; /* caller's progress (stop flag, progress of worker 0) */
    int report_progress;
    /* output */
    xxext_result *out;
    xxext_status status;
} worker;

bool xxext_crc32_range(xx_io_device *d, int64_t offset, int64_t size, xx_pd_struct *pd, uint32_t *crc)
{
    uint64_t v = 0;
    if (offset < 0 || size < 0) return false;
    if (!xx_crc_calculate_device_by_type(d, offset, size, XX_CRC_TYPE_CRC32, pd, &v)) return false;
    *crc = (uint32_t)v;
    return true;
}

static void set_text(char **slot, const char *text)
{
    free(*slot);
    *slot = xxext_strdup(text);
}

void xxext_describe(xx_io_device *d, xxext_item *it, const void *finder)
{
    const Abstractextractor *a = (const Abstractextractor *)finder;
    int64_t total = xx_io_total_size(d), length;
    xx_io_device *view;
    Abstractformat *f = NULL;
    char info[512];
    const char *type = xx_format_file_type_to_string(it->pub.type);
    if (it->pub.offset < 0 || it->pub.offset >= total) return;
    length = it->pub.size > 0 ? it->pub.size : total - it->pub.offset;
    view = xx_io_sub_open_ro(d, it->pub.offset, length);
    if (!view) return;
    if (a && a->create_reader) f = a->create_reader(view);
    if (f) {
        if (xx_format_is_valid(f, NULL) && xx_format_handle_base_info(f, NULL)) {
            const char *version = xx_format_get_version(f), *ext = xx_format_get_extension(f);
            set_text(&it->s_version, version ? version : "");
            set_text(&it->s_ext, ext ? ext : "");
        }
        if (a->free_reader) a->free_reader(f);
        else xx_format_free_reader(f);
    }
    xx_io_close(view);
    snprintf(info, sizeof(info), "%s%s%s", type ? type : "", it->s_version && it->s_version[0] ? " " : "", it->s_version ? it->s_version : "");
    set_text(&it->s_info, info);
}

static bool push_start(pending *p, int64_t s)
{
    if (p->count && p->starts[p->count - 1] == s) return true;
    if (p->count == p->capacity) {
        size_t n = p->capacity ? p->capacity * 2 : 64;
        int64_t *q = (int64_t *)realloc(p->starts, n * sizeof(*q));
        if (!q) return false;
        p->starts = q;
        p->capacity = n;
    }
    p->starts[p->count++] = s;
    return true;
}

static int compare_i64(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return x < y ? -1 : x > y;
}

/* Reader opens for details and CRC32 share lazily initialised xxfclib state
 * (tables, caches); with several workers they run one at a time. */
static xx_mutex_t *g_details_lock;

static bool add_find(worker *w, finder_state *fs, xx_io_device *d, xx_file_type_t type, int64_t start, int64_t size)
{
    xxext_item it;
    memset(&it, 0, sizeof(it));
    it.pub.offset = w->base + start;
    it.pub.size = size;
    it.pub.unpacked_size = size;
    it.pub.type = type;
    it.pub.kind = XXEXT_KIND_RAW;
    it.finder = fs->a;
    it.s_method = xxext_strdup("Store");
    if (g_details_lock) xx_mutex_lock(g_details_lock);
    if (w->o->details) {
        xxext_item local = it;
        local.pub.offset = start; /* d is the window */
        xxext_describe(d, &local, fs->a);
        it.s_info = local.s_info;
        it.s_version = local.s_version;
        it.s_ext = local.s_ext;
    }
    if (w->o->crc32 && size > 0) it.pub.has_crc32 = xxext_crc32_range(d, start, size, NULL, &it.pub.crc32);
    if (g_details_lock) xx_mutex_unlock(g_details_lock);
    if (!xxext_result_push(w->out, &it)) {
        xxext_item_free_strings(&it);
        return false;
    }
    return true;
}

/* The search's resume rule after a find at start. */
static void after_find(const worker *w, finder_state *fs, xx_file_type_t type, int64_t start, int64_t size)
{
    if (w->o->deep_scan && type != XX_FILE_TYPE_LHA) fs->next = start + 1;
    else fs->next = start + (size > 0 ? size : 1);
    ++fs->found;
    if (w->o->per_type_limit > 0 && fs->found >= w->o->per_type_limit) fs->done = true;
}

/* Test pending starts of one finder up to and including limit. */
static bool drain(worker *w, xx_io_device *d, finder_state *fs, int64_t limit)
{
    size_t i, keep = 0;
    pending *p = &fs->cand;
    if (!p->count) return true;
    qsort(p->starts, p->count, sizeof(p->starts[0]), compare_i64);
    for (i = 0; i < p->count; ++i) {
        int64_t s = p->starts[i];
        xx_file_type_t type = XX_FILE_TYPE_UNKNOWN;
        int64_t size = -1;
        if (s > limit) {
            p->starts[keep++] = s;
            continue;
        }
        if (fs->done || s < fs->next || (i && p->starts[i - 1] == s)) continue;
        if (xx_pd_is_stopped(w->pd)) return false;
        if (!fs->a->probe(d, s, false, NULL, &type, &size)) continue;
        if (xxext_selection_accepts(w->sel, type) && !add_find(w, fs, d, type, s, size)) {
            w->status = XXEXT_NO_MEMORY;
            return false;
        }
        after_find(w, fs, type, s, size);
    }
    p->count = keep;
    return true;
}

/* A search without anchors/probe: run it as it is. Deep scan restarts it one
 * byte after each find on a view of the rest of the input. */
static bool run_own_search(worker *w, xx_io_device *d, finder_state *fs)
{
    int64_t total = xx_io_total_size(d), origin = 0;
    while (!fs->done && origin < total) {
        xx_io_device *view = origin ? xx_io_sub_open_ro(d, origin, total - origin) : d;
        xx_format_search_state *state;
        int64_t restart = -1;
        if (!view) return false;
        state = fs->a->create_format_search(fs->a, view, NULL, w->report_progress ? w->pd : NULL);
        if (!state) {
            if (view != d) xx_io_close(view);
            return true; /* nothing to search */
        }
        for (;;) {
            const xx_format_search_info *info = fs->a->get_current_format_info(fs->a, state);
            if (!info) break;
            if (xxext_selection_accepts(w->sel, info->file_type) && !add_find(w, fs, d, info->file_type, origin + info->offset, info->size)) {
                fs->a->free_format_search(fs->a, state);
                if (view != d) xx_io_close(view);
                w->status = XXEXT_NO_MEMORY;
                return false;
            }
            after_find(w, fs, info->file_type, origin + info->offset, info->size);
            if (fs->done) break;
            if (w->o->deep_scan && info->file_type != XX_FILE_TYPE_LHA && info->size > 1) {
                restart = origin + info->offset + 1;
                break;
            }
            if (!fs->a->format_search_find_next(fs->a, state, w->report_progress ? w->pd : NULL)) break;
        }
        fs->a->free_format_search(fs->a, state);
        if (view != d) xx_io_close(view);
        if (xx_pd_is_stopped(w->pd)) return false;
        if (restart < 0) break;
        origin = restart;
    }
    return true;
}

static void free_states(finder_state *fs, size_t n)
{
    size_t i;
    for (i = 0; i < n; ++i) free(fs[i].cand.starts);
    free(fs);
}

static xxext_status scan_worker(worker *w, xx_io_device *d)
{
    int64_t total = xx_io_total_size(d), pos = 0;
    finder_state *fs;
    size_t i, j, n = w->finder_count, entry_count = 0;
    int32_t *heads2 = NULL, *heads1 = NULL;
    bucket_entry *entries = NULL;
    uint8_t *buffer = NULL;
    uint32_t overlap = 0;
    int level = -1;
    xxext_status st = XXEXT_OK;

    if (total < 0) return XXEXT_IO;
    fs = (finder_state *)calloc(n ? n : 1, sizeof(*fs));
    if (!fs) return XXEXT_NO_MEMORY;
    for (i = 0; i < n; ++i) {
        fs[i].a = w->sel->finders[w->finders[i]];
        fs[i].legacy = w->sel->legacy[w->finders[i]];
        fs[i].anchor_count = (fs[i].a->anchors && fs[i].a->probe) ? fs[i].a->anchors(&fs[i].anchors) : (size_t)-1;
        if (fs[i].anchor_count != (size_t)-1) {
            for (j = 0; j < fs[i].anchor_count; ++j) {
                uint32_t end = fs[i].anchors[j].offset + fs[i].anchors[j].size;
                if (end > fs[i].max_end) fs[i].max_end = end;
                if (fs[i].anchors[j].size > overlap && fs[i].anchors[j].size <= DIRECT_ANCHOR_MAX) overlap = fs[i].anchors[j].size;
                ++entry_count;
            }
        }
    }
    /* Searches that only look at offset 0, and searches we run as they are. */
    for (i = 0; i < n; ++i) {
        if (fs[i].anchor_count == (size_t)-1) {
            if (!run_own_search(w, d, &fs[i])) {
                st = w->status != XXEXT_OK ? w->status : XXEXT_CANCELLED;
                goto done;
            }
            fs[i].done = true;
        } else if (fs[i].anchor_count == 0) {
            xx_file_type_t type = XX_FILE_TYPE_UNKNOWN;
            int64_t size = -1;
            if (total > 0 && fs[i].a->probe(d, 0, false, NULL, &type, &size) && xxext_selection_accepts(w->sel, type) && !add_find(w, &fs[i], d, type, 0, size)) {
                st = XXEXT_NO_MEMORY;
                goto done;
            }
            fs[i].done = true;
        } else if (total > 0 && !push_start(&fs[i].cand, 0)) {
            st = XXEXT_NO_MEMORY;
            goto done;
        }
    }
    heads2 = (int32_t *)malloc(65536 * sizeof(*heads2));
    heads1 = (int32_t *)malloc(256 * sizeof(*heads1));
    entries = (bucket_entry *)malloc((entry_count ? entry_count : 1) * sizeof(*entries));
    buffer = (uint8_t *)malloc(CHUNK + overlap + 1);
    if (!heads2 || !heads1 || !entries || !buffer) {
        st = XXEXT_NO_MEMORY;
        goto done;
    }
    for (i = 0; i < 65536; ++i) heads2[i] = -1;
    for (i = 0; i < 256; ++i) heads1[i] = -1;
    entry_count = 0;
    for (i = 0; i < n; ++i) {
        if (fs[i].done || fs[i].anchor_count == (size_t)-1) continue;
        for (j = 0; j < fs[i].anchor_count; ++j) {
            const xx_format_anchor *an = &fs[i].anchors[j];
            bucket_entry *e = &entries[entry_count];
            if (!an->size || !an->bytes) continue;
            e->finder = (uint32_t)i;
            e->anchor = (uint32_t)j;
            if (an->size >= 2) {
                unsigned key = (unsigned)an->bytes[0] | ((unsigned)an->bytes[1] << 8);
                e->link = heads2[key];
                heads2[key] = (int32_t)entry_count;
            } else {
                e->link = heads1[an->bytes[0]];
                heads1[an->bytes[0]] = (int32_t)entry_count;
            }
            ++entry_count;
        }
    }
    if (w->report_progress) level = xx_pd_enter_level(w->pd, (uint64_t)total, "Searching embedded formats");
    while (pos < total) {
        size_t got, steps, k;
        int64_t remain = total - pos;
        got = (size_t)(remain < (int64_t)(CHUNK + overlap) ? remain : (int64_t)(CHUNK + overlap));
        steps = got > CHUNK ? CHUNK : got;
        if (xx_pd_is_stopped(w->pd)) {
            st = XXEXT_CANCELLED;
            goto done;
        }
        if (!xx_io_read_at(d, pos, buffer, got)) {
            st = XXEXT_IO;
            goto done;
        }
        buffer[got] = 0;
        for (k = 0; k < steps; ++k) {
            int64_t q = pos + (int64_t)k;
            int32_t e;
            int round;
            for (round = 0; round < 2; ++round) {
                if (round == 0) {
                    if (k + 1 >= got) continue;
                    e = heads2[(unsigned)buffer[k] | ((unsigned)buffer[k + 1] << 8)];
                } else e = heads1[buffer[k]];
                for (; e >= 0; e = entries[e].link) {
                    finder_state *f = &fs[entries[e].finder];
                    const xx_format_anchor *an = &f->anchors[entries[e].anchor];
                    int64_t start = q - (int64_t)an->offset;
                    if (f->done || start < 0 || start < f->next || (int64_t)an->size > total - q) continue;
                    if (an->size <= DIRECT_ANCHOR_MAX && k + an->size <= got) {
                        if (memcmp(buffer + k, an->bytes, an->size)) continue;
                    } else {
                        uint8_t tmp[256];
                        uint32_t at = 0;
                        bool match = true;
                        while (match && at < an->size) {
                            uint32_t m = an->size - at > sizeof(tmp) ? (uint32_t)sizeof(tmp) : an->size - at;
                            if (!xx_io_read_at(d, q + at, tmp, m) || memcmp(tmp, an->bytes + at, m)) match = false;
                            at += m;
                        }
                        if (!match) continue;
                    }
                    if (!push_start(&f->cand, start)) {
                        st = XXEXT_NO_MEMORY;
                        goto done;
                    }
                }
            }
        }
        pos += (int64_t)steps;
        /* Every anchor of a start s lies before s + max_end: starts up to
         * pos - max_end have all their candidates now. */
        for (i = 0; i < n; ++i) {
            if (fs[i].done || fs[i].anchor_count == (size_t)-1 || !fs[i].cand.count) continue;
            if (!drain(w, d, &fs[i], pos - (int64_t)fs[i].max_end)) {
                st = w->status != XXEXT_OK ? w->status : XXEXT_CANCELLED;
                goto done;
            }
        }
        if (level >= 0) xx_pd_set_current(w->pd, level, (uint64_t)pos);
    }
    for (i = 0; i < n; ++i) {
        if (fs[i].done || fs[i].anchor_count == (size_t)-1) continue;
        if (!drain(w, d, &fs[i], INT64_MAX)) {
            st = w->status != XXEXT_OK ? w->status : XXEXT_CANCELLED;
            goto done;
        }
    }
    if (xx_io_buffer_failed(d)) st = XXEXT_IO;
done:
    if (level >= 0) xx_pd_leave_level(w->pd, level);
    free(heads2);
    free(heads1);
    free(entries);
    free(buffer);
    free_states(fs, n);
    if (st == XXEXT_OK && xx_pd_is_stopped(w->pd)) st = XXEXT_CANCELLED;
    return st;
}

static xx_io_device *open_window(const char *path, int64_t base, int64_t size, xx_io_device **file)
{
    xx_io_device *view;
    *file = xx_io_file_open(path, "rb");
    if (!*file) return NULL;
    (void)xx_io_set_buffer_enabled(*file, true);
    if (base == 0 && size == xx_io_total_size(*file)) return *file;
    view = xx_io_sub_open_ro(*file, base, size);
    if (!view) {
        xx_io_close(*file);
        *file = NULL;
    }
    return view;
}

static int worker_thread(void *p)
{
    worker *w = (worker *)p;
    xx_io_device *file = NULL, *d = w->device;
    if (w->path) {
        d = open_window(w->path, w->base, w->size, &file);
        if (!d) {
            w->status = XXEXT_IO;
            return 0;
        }
    }
    w->status = XXEXT_OK;
    w->status = scan_worker(w, d);
    if (file) {
        if (d != file) xx_io_close(d);
        xx_io_close(file);
    }
    return 0;
}

xxext_status xxext_scan_registry(xx_io_device *device, const char *path, int64_t base, const xxext_options *o, xx_pd_struct *pd, xxext_result *r)
{
    xxext_selection sel;
    const char *error = NULL;
    worker *workers = NULL;
    xx_thread_t **threads = NULL;
    unsigned count, t;
    size_t i;
    xxext_status st = XXEXT_OK;
    int64_t size = xx_io_total_size(device);

    if (!xxext_selection_make(o, &sel, &error)) {
        if (pd) xx_pd_set_error(pd, 1, error);
        return error && strstr(error, "allocate") ? XXEXT_NO_MEMORY : XXEXT_INVALID;
    }
    /* xxfclib's readers and detector are not safe for concurrent use in one
     * process: with several workers (each with its own file handle) scans
     * crashed or deadlocked inside the readers about half the time on a 1 KB
     * carrier (2026-11-21). Until xxfclib documents thread safety the engine
     * runs one worker; the multi-worker path is kept for that day and is
     * enabled only by XXEXT_EXPERIMENTAL_THREADS=1. */
    count = o->threads ? o->threads : xx_thread_cpu_count();
    {
        const char *experimental = getenv("XXEXT_EXPERIMENTAL_THREADS");
        if (!experimental || strcmp(experimental, "1")) count = 1;
    }
    if (count < 1) count = 1;
    if (count > 32) count = 32;
    if (!path) count = 1;
    if (count > sel.finder_count) count = sel.finder_count ? (unsigned)sel.finder_count : 1;
    workers = (worker *)calloc(count, sizeof(*workers));
    threads = (xx_thread_t **)calloc(count, sizeof(*threads));
    if (!workers || !threads) {
        st = XXEXT_NO_MEMORY;
        goto done;
    }
    for (t = 0; t < count; ++t) {
        workers[t].finders = (size_t *)malloc((sel.finder_count / count + 2) * sizeof(size_t));
        workers[t].out = t ? xxext_result_new() : r;
        if (!workers[t].finders || !workers[t].out) {
            st = XXEXT_NO_MEMORY;
            goto done;
        }
        workers[t].path = count > 1 ? path : NULL;
        workers[t].device = device;
        workers[t].base = base;
        workers[t].size = size;
        workers[t].o = o;
        workers[t].sel = &sel;
        workers[t].pd = pd;
        workers[t].report_progress = t == 0;
    }
    /* Round-robin keeps the expensive families spread over the workers. */
    for (i = 0; i < sel.finder_count; ++i) {
        worker *w = &workers[i % count];
        w->finders[w->finder_count++] = i;
    }
    if (count == 1) worker_thread(&workers[0]);
    else {
        static xx_mutex_t *lock;
        uint32_t warm = 0;
        unsigned char byte = 0;
        if (!lock) lock = xx_mutex_create();
        g_details_lock = lock;
        for (t = 0; t < count; ++t) {
            /* readers keep large buffers on the stack: give workers the room the main thread has */
            threads[t] = xx_thread_create_ex(worker_thread, &workers[t], 16u * 1024u * 1024u);
            if (!threads[t]) worker_thread(&workers[t]);
        }
        for (t = 0; t < count; ++t)
            if (threads[t]) (void)xx_thread_join(threads[t], NULL);
        g_details_lock = NULL;
    }
    for (t = 0; t < count; ++t)
        if (workers[t].status != XXEXT_OK && st == XXEXT_OK) st = workers[t].status;
    for (t = 1; t < count && st == XXEXT_OK; ++t) {
        xxext_result *part = workers[t].out;
        for (i = 0; i < part->count; ++i)
            if (!xxext_result_push(r, &part->items[i])) {
                st = XXEXT_NO_MEMORY;
                break;
            } else memset(&part->items[i], 0, sizeof(part->items[i]));
    }
done:
    if (workers) {
        for (t = 0; t < count; ++t) {
            free(workers[t].finders);
            if (t && workers[t].out) xxext_result_free(workers[t].out);
        }
    }
    free(workers);
    free(threads);
    xxext_selection_free(&sel);
    return st;
}
