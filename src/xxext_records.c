/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Result store: records, canonical order, nesting, sort and filter views. */
#include "xxext_internal.h"

#include <stdint.h>

char *xxext_strdup(const char *s)
{
    size_t n;
    char *p;
    if (!s) s = "";
    n = strlen(s);
    p = (char *)malloc(n + 1);
    if (p) memcpy(p, s, n + 1);
    return p;
}

static int lower(int c)
{
    return (c >= 'A' && c <= 'Z') ? c - 'A' + 'a' : c;
}

int xxext_ascii_casecmp(const char *a, const char *b)
{
    while (*a && *b) {
        int x = lower((unsigned char)*a++), y = lower((unsigned char)*b++);
        if (x != y) return x < y ? -1 : 1;
    }
    if (*a) return 1;
    if (*b) return -1;
    return 0;
}

int xxext_ascii_contains(const char *h, const char *n)
{
    size_t i, j, hn, nn;
    if (!n || !n[0]) return 1;
    if (!h) return 0;
    hn = strlen(h);
    nn = strlen(n);
    for (i = 0; i + nn <= hn; ++i) {
        for (j = 0; j < nn; ++j)
            if (lower((unsigned char)h[i + j]) != lower((unsigned char)n[j])) break;
        if (j == nn) return 1;
    }
    return 0;
}

xxext_result *xxext_result_new(void)
{
    xxext_result *r = (xxext_result *)calloc(1, sizeof(*r));
    if (r) {
        r->engine = "registry";
        r->container = XX_FILE_TYPE_UNKNOWN;
    }
    return r;
}

void xxext_item_free_strings(xxext_item *it)
{
    free(it->s_type);
    free(it->s_info);
    free(it->s_version);
    free(it->s_ext);
    free(it->s_name);
    free(it->s_method);
    it->s_type = it->s_info = it->s_version = it->s_ext = it->s_name = it->s_method = NULL;
}

bool xxext_result_push(xxext_result *r, const xxext_item *item)
{
    if (r->count == r->capacity) {
        size_t cap = r->capacity ? r->capacity * 2 : 64;
        xxext_item *p;
        if (cap > SIZE_MAX / sizeof(*p)) return false;
        p = (xxext_item *)realloc(r->items, cap * sizeof(*p));
        if (!p) return false;
        r->items = p;
        r->capacity = cap;
    }
    r->items[r->count++] = *item;
    return true;
}

static void bind_strings(xxext_item *it)
{
    if (!it->s_type) it->s_type = xxext_strdup(xx_format_file_type_to_string(it->pub.type));
    it->pub.type_name = it->s_type ? it->s_type : "";
    it->pub.info = it->s_info ? it->s_info : "";
    it->pub.version = it->s_version ? it->s_version : "";
    it->pub.ext = it->s_ext ? it->s_ext : "";
    it->pub.name = it->s_name ? it->s_name : "";
    it->pub.method = it->s_method ? it->s_method : "Store";
}

static int compare_canonical(const void *pa, const void *pb)
{
    const xxext_record *a = &((const xxext_item *)pa)->pub, *b = &((const xxext_item *)pb)->pub;
    if (a->offset != b->offset) return a->offset < b->offset ? -1 : 1;
    if (a->type != b->type) return a->type < b->type ? -1 : 1;
    if (a->size != b->size) return a->size < b->size ? -1 : 1;
    return 0;
}

/* Members keep the order the container lists them in. */
static void set_nesting(xxext_result *r)
{
    size_t i, *stack, depth = 0;
    for (i = 0; i < r->count; ++i) {
        r->items[i].pub.parent = -1;
        r->items[i].pub.overlaps = 0;
    }
    if (!r->raw_ranges_valid || r->count < 2) return;
    stack = (size_t *)malloc(r->count * sizeof(*stack));
    if (!stack) return;
    /* Records are in offset order. A stack of open ranges gives the smallest
     * enclosing record; a record of unknown size encloses nothing. */
    for (i = 0; i < r->count; ++i) {
        xxext_record *c = &r->items[i].pub;
        int64_t c_end = c->size > 0 ? c->offset + c->size : c->offset;
        while (depth) {
            const xxext_record *t = &r->items[stack[depth - 1]].pub;
            if (t->size > 0 && c->offset < t->offset + t->size) break;
            --depth;
        }
        if (depth) {
            const xxext_record *t = &r->items[stack[depth - 1]].pub;
            if (c_end <= t->offset + t->size) c->parent = (int64_t)stack[depth - 1];
            else c->overlaps = 1;
        }
        if (c->size > 0 && !c->overlaps) stack[depth++] = i;
    }
    free(stack);
}

void xxext_result_finish(xxext_result *r, bool sort_and_dedup)
{
    size_t i, o;
    if (sort_and_dedup && r->count > 1) {
        qsort(r->items, r->count, sizeof(r->items[0]), compare_canonical);
        for (i = 1, o = 1; i < r->count; ++i) {
            if (compare_canonical(&r->items[i], &r->items[o - 1]) == 0) {
                xxext_item_free_strings(&r->items[i]);
                continue;
            }
            if (o != i) r->items[o] = r->items[i];
            ++o;
        }
        r->count = o;
    }
    for (i = 0; i < r->count; ++i) {
        r->items[i].pub.number = i;
        bind_strings(&r->items[i]);
    }
    set_nesting(r);
    r->matched = r->count;
}

size_t xxext_result_count(const xxext_result *r)
{
    return r ? r->count : 0;
}
const xxext_record *xxext_result_at(const xxext_result *r, size_t i)
{
    return r && i < r->count ? &r->items[i].pub : NULL;
}
size_t xxext_result_matched(const xxext_result *r)
{
    return r ? r->matched : 0;
}
xxext_mode xxext_result_mode(const xxext_result *r)
{
    return r ? r->mode : XXEXT_MODE_RAW;
}
xx_file_type_t xxext_result_container(const xxext_result *r)
{
    return r ? r->container : XX_FILE_TYPE_UNKNOWN;
}
int64_t xxext_result_input_size(const xxext_result *r)
{
    return r ? r->input_size : 0;
}
const char *xxext_result_engine(const xxext_result *r)
{
    return r ? r->engine : "";
}

void xxext_result_limit(xxext_result *r, size_t count)
{
    size_t i;
    if (!r || count >= r->count) return;
    for (i = count; i < r->count; ++i) xxext_item_free_strings(&r->items[i]);
    r->count = count;
    for (i = 0; i < r->count; ++i)
        if (r->items[i].pub.parent >= (int64_t)count) r->items[i].pub.parent = -1;
}

void xxext_result_free(xxext_result *r)
{
    size_t i;
    if (!r) return;
    for (i = 0; i < r->count; ++i) xxext_item_free_strings(&r->items[i]);
    free(r->items);
    free(r);
}

/* ---------------------------------------------------------------- sort */

typedef struct sort_ctx {
    xxext_sort_key key;
    int descending;
} sort_ctx;

static int compare_key(const sort_ctx *k, const xxext_item *pa, const xxext_item *pb)
{
    const xxext_record *a = &pa->pub, *b = &pb->pub;
    int c = 0;
    switch (k->key) {
        case XXEXT_SORT_OFFSET: c = a->offset < b->offset ? -1 : a->offset > b->offset; break;
        case XXEXT_SORT_SIZE: c = a->size < b->size ? -1 : a->size > b->size; break;
        case XXEXT_SORT_TYPE: c = xxext_ascii_casecmp(a->type_name, b->type_name); break;
        case XXEXT_SORT_NAME: c = xxext_ascii_casecmp(a->name, b->name); break;
        default: break;
    }
    if (k->descending) c = -c;
    if (!c) c = a->number < b->number ? -1 : a->number > b->number;
    return c;
}

/* Stable merge sort with a context (qsort has none). */
static void merge_sort(const sort_ctx *k, xxext_item *v, xxext_item *tmp, size_t n)
{
    size_t m, i, j, o;
    if (n < 2) return;
    m = n / 2;
    merge_sort(k, v, tmp, m);
    merge_sort(k, v + m, tmp, n - m);
    for (i = 0, j = m, o = 0; i < m && j < n;) tmp[o++] = compare_key(k, &v[j], &v[i]) < 0 ? v[j++] : v[i++];
    while (i < m) tmp[o++] = v[i++];
    while (j < n) tmp[o++] = v[j++];
    memcpy(v, tmp, n * sizeof(*v));
}

xxext_status xxext_result_sort(xxext_result *r, xxext_sort_key key, int descending)
{
    size_t i, *where;
    xxext_item *tmp;
    sort_ctx k;
    if (!r || key < XXEXT_SORT_NUMBER || key > XXEXT_SORT_NAME) return XXEXT_INVALID;
    if (r->count < 2) return XXEXT_OK;
    tmp = (xxext_item *)malloc(r->count * sizeof(*tmp));
    where = (size_t *)malloc(r->count * sizeof(*where));
    if (!tmp || !where) {
        free(tmp);
        free(where);
        return XXEXT_NO_MEMORY;
    }
    /* parents are indices: carry them as scan numbers through the sort */
    for (i = 0; i < r->count; ++i) r->items[i].parent_number = r->items[i].pub.parent >= 0 ? r->items[(size_t)r->items[i].pub.parent].pub.number : UINT64_MAX;
    k.key = key;
    k.descending = descending;
    merge_sort(&k, r->items, tmp, r->count);
    for (i = 0; i < r->count; ++i)
        if (r->items[i].pub.number < r->count) where[r->items[i].pub.number] = i;
    for (i = 0; i < r->count; ++i) {
        uint64_t pn = r->items[i].parent_number;
        r->items[i].pub.parent = pn < r->count ? (int64_t)where[pn] : -1;
    }
    free(tmp);
    free(where);
    return XXEXT_OK;
}

xxext_status xxext_result_filter(const xxext_result *r, const xxext_filter *f, size_t **indices, size_t *count)
{
    size_t i, n = 0, *out;
    if (!r || !indices || !count) return XXEXT_INVALID;
    *indices = NULL;
    *count = 0;
    out = (size_t *)malloc((r->count ? r->count : 1) * sizeof(*out));
    if (!out) return XXEXT_NO_MEMORY;
    for (i = 0; i < r->count; ++i) {
        const xxext_record *c = &r->items[i].pub;
        if (f) {
            if (f->type && f->type[0] && !xxext_ascii_contains(c->type_name, f->type)) continue;
            if (f->text && f->text[0] && !xxext_ascii_contains(c->name, f->text) && !xxext_ascii_contains(c->info, f->text) &&
                !xxext_ascii_contains(c->method, f->text) && !xxext_ascii_contains(c->ext, f->text) && !xxext_ascii_contains(c->type_name, f->text))
                continue;
            if (f->min_size >= 0 && c->size < f->min_size) continue;
            if (f->max_size >= 0 && (c->size < 0 || c->size > f->max_size)) continue;
            if (f->top_level_only && c->parent >= 0) continue;
        }
        out[n++] = i;
    }
    *indices = out;
    *count = n;
    return XXEXT_OK;
}
