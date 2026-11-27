/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Carving: bounded copies of byte ranges, decoded members, staging and
 * publish-at-the-end, the overwrite policy and the manifest. */
#include "xxext_internal.h"

#include <inttypes.h>
#include <stdio.h>

void xxext_carve_options_init(xxext_carve_options *o)
{
    if (o) memset(o, 0, sizeof(*o));
}

void xxext_carve_report_free(xxext_carve_report *r)
{
    size_t i;
    if (!r) return;
    for (i = 0; i < r->count; ++i) free(r->items[i].path);
    free(r->items);
    memset(r, 0, sizeof(*r));
}

static bool is_member(const xxext_item *it)
{
    return it->pub.kind == XXEXT_KIND_MEMBER || it->pub.kind == XXEXT_KIND_ARCHIVE;
}

/* Byte range a record carves to under the policy; size -1 = skip. */
static int64_t range_of(const xxext_result *r, size_t index, xxext_unknown_size unknown, int64_t *offset)
{
    const xxext_item *it = &r->items[index];
    int64_t total = r->input_size;
    *offset = it->pub.offset;
    if (it->pub.offset < 0 || it->pub.offset > total) return -1;
    if (it->pub.size > 0) return it->pub.size <= total - it->pub.offset ? it->pub.size : -1;
    if (it->pub.size == 0) return -1;
    if (unknown == XXEXT_UNKNOWN_TO_END) return total - it->pub.offset > 0 ? total - it->pub.offset : -1;
    if (unknown == XXEXT_UNKNOWN_TO_NEXT) {
        size_t i;
        int64_t end = total;
        for (i = 0; i < r->count; ++i) {
            const xxext_record *c = &r->items[i].pub;
            if (c->offset > it->pub.offset && c->offset < end && c->parent < 0) end = c->offset;
        }
        return end - it->pub.offset > 0 ? end - it->pub.offset : -1;
    }
    return -1;
}

int64_t xxext_carve_size(const xxext_result *r, size_t index, xxext_unknown_size unknown, int raw_members)
{
    int64_t off;
    const xxext_item *it;
    if (!r || index >= r->count) return -1;
    it = &r->items[index];
    if (is_member(it) && !raw_members) return it->pub.unpacked_size;
    if (it->pub.kind == XXEXT_KIND_ARCHIVE && it->pub.size < 0) return -1;
    return range_of(r, index, unknown, &off);
}

static char *sanitize(const char *s, size_t max)
{
    size_t n = strlen(s), i, o = 0;
    char *p;
    if (n > max) s += n - max, n = max; /* keep the end: it holds the extension */
    p = (char *)malloc(n + 1);
    if (!p) return NULL;
    for (i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c >= 0x80) p[o++] = (char)c;
        else p[o++] = '_';
    }
    while (o && (p[o - 1] == '.' || p[o - 1] == ' ')) --o; /* Windows drops trailing dots */
    p[o] = 0;
    return p;
}

char *xxext_carve_file_name(const xxext_result *r, size_t index)
{
    const xxext_item *it;
    char *t, *name;
    size_t cap;
    if (!r || index >= r->count) return NULL;
    it = &r->items[index];
    if (is_member(it) || it->pub.kind == XXEXT_KIND_RESOURCE) {
        const char *base = it->pub.name, *slash;
        char *n;
        slash = strrchr(base, '/');
        if (slash) base = slash + 1;
        slash = strrchr(base, '\\');
        if (slash) base = slash + 1;
        n = sanitize(base[0] ? base : "member", 120);
        if (!n) return NULL;
        if (it->pub.kind == XXEXT_KIND_RESOURCE) {
            /* resource names are "TYPE/NAME/LANG (ids)": not file names */
            free(n);
            t = sanitize(it->pub.type_name, 60);
            if (!t) return NULL;
            cap = strlen(t) + 64;
            name = (char *)malloc(cap);
            if (name) snprintf(name, cap, "%06zu_0x%016" PRIX64 "_resource_%s.%s", index, (uint64_t)it->pub.offset, t, it->pub.ext[0] ? it->pub.ext : "bin");
            free(t);
            return name;
        }
        cap = strlen(n) + 16;
        name = (char *)malloc(cap);
        if (name) snprintf(name, cap, "%06zu_%s", index, n);
        free(n);
        return name;
    }
    /* RAW: the name the console has always used */
    t = sanitize(it->pub.type_name, 120);
    if (!t) return NULL;
    {
        size_t i;
        for (i = 0; t[i]; ++i)
            if (t[i] == '.' || (unsigned char)t[i] >= 0x80) t[i] = '_';
    }
    cap = strlen(t) + 64;
    name = (char *)malloc(cap);
    if (name) snprintf(name, cap, "%06zu_0x%016" PRIX64 "_%s.bin", index, (uint64_t)it->pub.offset, t);
    free(t);
    return name;
}

static bool copy_range(xx_io_device *in, int64_t offset, int64_t size, xx_io_device *out, xx_pd_struct *pd)
{
    unsigned char buffer[65536];
    xx_io_device *src = xx_io_sub_open_ro(in, offset, size);
    int64_t left = size;
    bool ok = src != NULL;
    while (ok && left > 0) {
        size_t want = left > (int64_t)sizeof(buffer) ? sizeof(buffer) : (size_t)left;
        if (xx_pd_is_stopped(pd) || xx_io_read(src, buffer, want) != (ssize_t)want || xx_io_write(out, buffer, want) != (ssize_t)want) ok = false;
        left -= (int64_t)want;
    }
    if (src) xx_io_close(src);
    return ok;
}

xxext_status xxext_carve_to_device(xx_io_device *input, const xxext_result *r, size_t index, xx_io_device *out, xxext_unknown_size unknown, int raw_members,
                                   xx_pd_struct *pd, const char **error)
{
    const xxext_item *it;
    const char *dummy;
    int64_t offset, size;
    if (!error) error = &dummy;
    *error = NULL;
    if (!input || !r || !out || index >= r->count) {
        *error = "invalid argument";
        return XXEXT_INVALID;
    }
    it = &r->items[index];
    if (is_member(it) && !raw_members) {
        if (it->pub.kind == XXEXT_KIND_MEMBER && it->has_classic) {
            xx_extractor_record x = it->classic;
            xx_extractor_status s;
            x.name = it->pub.name;
            x.info = it->pub.info;
            x.extension = it->pub.ext;
            s = xx_extractor_extract_device(input, &x, out, pd);
            if (s == XX_EXTRACTOR_OK) return XXEXT_OK;
            *error = xx_extractor_status_name(s);
            return s == XX_EXTRACTOR_CANCELLED ? XXEXT_CANCELLED : XXEXT_IO;
        }
        return xxext_generic_extract(input, r->container, it->pub.member_index, out, pd, error);
    }
    size = range_of(r, index, unknown, &offset);
    if (size <= 0) {
        *error = it->pub.size < 0 ? "size is unknown" : it->pub.size == 0 ? "size is not positive" : "range is outside the input";
        return XXEXT_INVALID;
    }
    if (!copy_range(input, offset, size, out, pd)) {
        *error = xx_pd_is_stopped(pd) ? "cancelled" : "cannot write output";
        return xx_pd_is_stopped(pd) ? XXEXT_CANCELLED : XXEXT_IO;
    }
    return XXEXT_OK;
}

/* Write to destination.part-N, publish by rename at the end. */
static xxext_status stage_and_publish(xx_io_device *input, const xxext_result *r, size_t index, const char *destination, int overwrite, xxext_unknown_size unknown,
                                      int raw_members, xx_pd_struct *pd, const char **error)
{
    size_t n = strlen(destination);
    char *temporary = (char *)malloc(n + 32);
    xx_io_device *out = NULL;
    unsigned attempt;
    xxext_status st;
    if (!temporary) {
        *error = "out of memory";
        return XXEXT_NO_MEMORY;
    }
    if (!overwrite && xx_io_file_exists_a(destination)) {
        free(temporary);
        *error = "output already exists";
        return XXEXT_IO;
    }
    for (attempt = 0; attempt < 1000; ++attempt) {
        snprintf(temporary, n + 32, "%s.part-%u", destination, attempt);
        out = xx_io_file_open(temporary, "wbx");
        if (out || !xx_io_file_exists_a(temporary)) break;
    }
    if (!out) {
        free(temporary);
        *error = "cannot write output";
        return XXEXT_IO;
    }
    st = xxext_carve_to_device(input, r, index, out, unknown, raw_members, pd, error);
    if (xx_io_close(out) != 0 && st == XXEXT_OK) {
        st = XXEXT_IO;
        *error = "cannot write output";
    }
    if (st == XXEXT_OK && !xx_io_file_replace_a(temporary, destination, overwrite != 0)) {
        st = XXEXT_IO;
        *error = xx_io_file_exists_a(destination) && !overwrite ? "output already exists" : "cannot write output";
    }
    if (st != XXEXT_OK) (void)xx_io_file_remove_a(temporary);
    free(temporary);
    return st;
}

xxext_status xxext_carve_to_file(xx_io_device *input, const xxext_result *r, size_t index, const char *path, int overwrite, xxext_unknown_size unknown, int raw_members,
                                 xx_pd_struct *pd, const char **error)
{
    const char *dummy;
    if (!error) error = &dummy;
    if (!input || !r || !path || index >= r->count) {
        *error = "invalid argument";
        return XXEXT_INVALID;
    }
    return stage_and_publish(input, r, index, path, overwrite, unknown, raw_members, pd, error);
}

static void json_string(FILE *f, const char *s)
{
    fputc('"', f);
    for (; *s; ++s) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') fprintf(f, "\\%c", c);
        else if (c < 0x20) fprintf(f, "\\u%04x", c);
        else fputc(c, f);
    }
    fputc('"', f);
}

static bool write_manifest(const xxext_result *r, const xxext_carve_report *rep, const char *dir)
{
    size_t n = strlen(dir) + 32, i, k = 0;
    char *path = (char *)malloc(n), *tmp = (char *)malloc(n + 8);
    FILE *f;
    bool ok;
    if (!path || !tmp) {
        free(path);
        free(tmp);
        return false;
    }
    snprintf(path, n, "%s/extract.json", dir);
    snprintf(tmp, n + 8, "%s.part", path);
    f = fopen(tmp, "wb");
    if (!f) {
        free(path);
        free(tmp);
        return false;
    }
    fputs("{\"schema_version\":1,\"files\":[", f);
    for (i = 0; i < rep->count; ++i) {
        const xxext_carve_item *c = &rep->items[i];
        const xxext_record *rec = &r->items[c->index].pub;
        const char *base;
        if (c->status != XXEXT_ITEM_EXTRACTED || !c->path) continue;
        base = strrchr(c->path, '/');
        base = base ? base + 1 : c->path;
        if (k++) fputc(',', f);
        fprintf(f, "{\"index\":%zu,\"file\":", c->index);
        json_string(f, base);
        fputs(",\"type\":", f);
        json_string(f, rec->type_name);
        fprintf(f, ",\"offset\":%" PRId64 ",\"size\":%" PRId64, rec->offset, rec->size);
        if (rec->has_crc32) fprintf(f, ",\"crc32\":\"%08X\"", (unsigned)rec->crc32);
        if (rec->name[0]) {
            fputs(",\"name\":", f);
            json_string(f, rec->name);
        }
        fputc('}', f);
    }
    fputs("]}\n", f);
    ok = !ferror(f);
    if (fclose(f) != 0) ok = false;
    if (ok) ok = xx_io_file_replace_a(tmp, path, true);
    if (!ok) (void)xx_io_file_remove_a(tmp);
    free(path);
    free(tmp);
    return ok;
}

xxext_status xxext_carve(xx_io_device *input, const xxext_result *r, const size_t *indices, size_t index_count, const xxext_carve_options *o, xx_pd_struct *pd,
                         xxext_carve_report *rep)
{
    xx_io_extract_scope scope;
    unsigned char *want = NULL;
    size_t i;
    bool all_ok = true, scope_ok;
    int level;
    if (!rep) return XXEXT_INVALID;
    memset(rep, 0, sizeof(*rep));
    if (!input || !r || !o || !o->directory || !o->directory[0]) return XXEXT_INVALID;
    rep->items = (xxext_carve_item *)calloc(r->count ? r->count : 1, sizeof(*rep->items));
    want = (unsigned char *)calloc(r->count ? r->count : 1, 1);
    if (!rep->items || !want) {
        free(want);
        xxext_carve_report_free(rep);
        return XXEXT_NO_MEMORY;
    }
    rep->count = r->count;
    for (i = 0; i < r->count; ++i) rep->items[i].index = i;
    if (indices && index_count) {
        for (i = 0; i < index_count; ++i)
            if (indices[i] < r->count) want[indices[i]] = 1;
    } else memset(want, 1, r->count);

    memset(&scope, 0, sizeof(scope));
    scope_ok = xx_io_extract_begin(&scope, o->directory);
    if (scope_ok && !xx_io_create_dirs_a(o->directory, true)) {
        (void)xx_io_extract_end(&scope);
        scope_ok = false;
    }
    level = xx_pd_enter_level(pd, (uint64_t)r->count, "Extracting");
    for (i = 0; i < r->count; ++i) {
        xxext_carve_item *c = &rep->items[i];
        const xxext_item *it = &r->items[i];
        int64_t size;
        char *name;
        size_t n;
        const char *error = NULL;
        if (!want[i]) continue;
        size = xxext_carve_size(r, i, o->unknown, o->raw_members);
        if (size <= 0 && !(is_member(it) && !o->raw_members && size < 0 && it->pub.unpacked_size < 0)) {
            c->status = XXEXT_ITEM_SKIPPED;
            c->error = it->pub.size < 0 ? "size is unknown" : it->pub.size == 0 ? "size is not positive" : "range is outside the input";
            if (is_member(it) && !o->raw_members && size == 0) c->error = "member is empty";
            ++rep->skipped;
            continue;
        }
        if (!scope_ok) {
            c->status = XXEXT_ITEM_FAILED;
            c->error = "cannot create output directory";
            ++rep->failed;
            all_ok = false;
            continue;
        }
        if (xx_pd_is_stopped(pd)) {
            c->status = XXEXT_ITEM_FAILED;
            c->error = "cancelled";
            ++rep->failed;
            all_ok = false;
            continue;
        }
        name = xxext_carve_file_name(r, i);
        n = name ? strlen(o->directory) + strlen(name) + 2 : 0;
        c->path = name ? (char *)malloc(n) : NULL;
        if (!c->path) {
            free(name);
            c->status = XXEXT_ITEM_FAILED;
            c->error = "cannot construct output path";
            ++rep->failed;
            all_ok = false;
            continue;
        }
        snprintf(c->path, n, "%s/%s", o->directory, name);
        free(name);
        xx_io_extract_clear();
        if (stage_and_publish(input, r, i, c->path, o->overwrite, o->unknown, o->raw_members, pd, &error) == XXEXT_OK) {
            c->status = XXEXT_ITEM_EXTRACTED;
            ++rep->extracted;
        } else {
            c->status = XXEXT_ITEM_FAILED;
            c->error = error ? error : "cannot write output";
            ++rep->failed;
            all_ok = false;
        }
        xx_pd_set_current(pd, level, (uint64_t)i + 1);
    }
    xx_pd_leave_level(pd, level);
    if (scope_ok && !xx_io_extract_end(&scope)) all_ok = false;
    if (scope_ok && o->manifest && !write_manifest(r, rep, o->directory)) all_ok = false;
    free(want);
    if (!scope_ok) return XXEXT_PARTIAL;
    return all_ok ? XXEXT_OK : XXEXT_PARTIAL;
}
