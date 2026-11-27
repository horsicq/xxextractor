/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Generic FORMAT engine: the members of any xxfclib archive reader that the
 * classic engine does not cover (7z, RAR, CAB, ARJ, disk images, installers
 * ...). Members are listed from the archive record stream. A member is decoded
 * by the reader itself into a private staging folder and copied out from
 * there, because readers write members to a path (XX_META_ID_OPT_UNPACK_PATH). */
#include "xxext_internal.h"

#include <xxfclib/strings/xx_string.h>
#include <xxfclib/var/xx_var.h>

#include <stdio.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

static Abstractformat *open_container(xx_io_device *d, xx_file_type_t *type, xx_pd_struct *pd)
{
    xx_file_type_t t = *type != XX_FILE_TYPE_UNKNOWN ? *type : xx_format_get_file_type_device(d);
    Abstractformat *f;
    if (t == XX_FILE_TYPE_UNKNOWN || t == XX_FILE_TYPE_BINARY) return NULL;
    f = xx_format_create_reader(t, d, 0);
    if (!f) return NULL;
    if (!f->is_archive || !xx_format_is_valid(f, pd) || !xx_format_handle_base_info(f, pd)) {
        xx_format_free_reader(f);
        return NULL;
    }
    *type = t;
    return f;
}

bool xxext_generic_available(xx_io_device *d, xx_file_type_t *type)
{
    xx_file_type_t t = XX_FILE_TYPE_UNKNOWN;
    Abstractformat *f;
    xx_archive_record_state *s;
    int64_t saved = xx_io_tell(d);
    bool ok = false;
    f = open_container(d, &t, NULL);
    if (f) {
        s = xx_format_create_archive_records_reading(f, NULL, NULL);
        if (s) {
            ok = true;
            xx_format_free_archive_records_reading(f, s);
        }
        xx_format_free_reader(f);
    }
    if (saved >= 0) (void)xx_io_seek64(d, saved, SEEK_SET);
    if (ok && type) *type = t;
    return ok;
}

static char *record_name(const xx_archive_record *rec)
{
    const xx_var *v = xx_archive_record_find_meta(rec, XX_META_ID_ORIGINAL_NAME);
    if (v) {
        const wchar_t *w = xx_var_get_wstr(v);
        const char *s;
        if (w) return xx_str_unicode_to_utf8(w);
        s = xx_var_get_str(v);
        if (s) return xxext_strdup(s);
    }
    return xxext_strdup("");
}

static char *record_method(const xx_archive_record *rec, int64_t packed, int64_t unpacked)
{
    const xx_var *v = xx_archive_record_find_meta(rec, XX_META_ID_COMPRESSION_METHOD);
    char text[64];
    if (v) {
        const char *s = xx_var_get_str(v);
        if (s && s[0]) return xxext_strdup(s);
        snprintf(text, sizeof(text), "Method %llu", (unsigned long long)xx_var_get_u64(v));
        if (xx_var_get_u64(v) != 0 || packed != unpacked) return xxext_strdup(text);
    }
    return xxext_strdup(packed >= 0 && packed == unpacked ? "Store" : "Packed");
}

static const char *name_ext(const char *name)
{
    const char *dot = strrchr(name, '.'), *slash = strrchr(name, '/'), *back = strrchr(name, '\\');
    if (!dot || (slash && dot < slash) || (back && dot < back)) return "";
    return dot + 1;
}

xxext_status xxext_scan_generic(xx_io_device *d, xx_file_type_t type, const xxext_options *o, xx_pd_struct *pd, xxext_result *r)
{
    Abstractformat *f;
    xx_archive_record_state *s;
    const xx_archive_record *rec;
    int64_t total = xx_io_total_size(d), saved = xx_io_tell(d);
    xxext_status st = XXEXT_OK;
    int level = xx_pd_enter_level(pd, 0, "Listing members");
    f = open_container(d, &type, pd);
    if (!f) {
        xx_pd_leave_level(pd, level);
        return XXEXT_UNSUPPORTED;
    }
    s = xx_format_create_archive_records_reading(f, NULL, pd);
    if (!s) {
        xx_format_free_reader(f);
        xx_pd_leave_level(pd, level);
        return XXEXT_UNSUPPORTED;
    }
    r->container = type;
    r->mode = XXEXT_MODE_FORMAT;
    r->engine = "generic";
    while ((rec = xx_format_get_current_archive_record(f, s)) != NULL) {
        xxext_item it;
        int64_t packed = rec->compressed_size, unpacked;
        uint64_t u = xx_archive_record_get_meta_u64(rec, XX_META_ID_UNCOMPRESSED_SIZE, UINT64_MAX);
        const xx_var *crc = xx_archive_record_find_meta(rec, XX_META_ID_CRC32);
        if (xx_pd_is_stopped(pd)) {
            st = XXEXT_CANCELLED;
            break;
        }
        if (xx_archive_record_get_meta_bool(rec, XX_META_ID_IS_FOLDER, false)) goto next;
        unpacked = u == UINT64_MAX || u > (uint64_t)INT64_MAX ? -1 : (int64_t)u;
        memset(&it, 0, sizeof(it));
        it.pub.kind = XXEXT_KIND_ARCHIVE;
        it.pub.member_index = (uint64_t)s->current_index;
        it.pub.offset = rec->data_offset;
        it.pub.size = (rec->data_offset >= 0 && packed >= 0 && rec->data_offset <= total && packed <= total - rec->data_offset) ? packed : -1;
        it.pub.unpacked_size = unpacked;
        it.s_name = record_name(rec);
        it.s_method = record_method(rec, packed, unpacked);
        if (crc && o->crc32) {
            it.pub.crc32 = (uint32_t)xx_var_get_u64(crc);
            it.pub.has_crc32 = 1;
        }
        /* Type: stored members are detected from their bytes, others by name. */
        it.pub.type = XX_FILE_TYPE_BINARY;
        if (it.pub.size > 0 && it.pub.size == unpacked) {
            xx_io_device *view = xx_io_sub_open_ro(d, it.pub.offset, it.pub.size);
            if (view) {
                xx_file_type_t t = xx_format_get_file_type_device(view);
                if (t != XX_FILE_TYPE_UNKNOWN) it.pub.type = t;
                xx_io_close(view);
            }
        }
        if (it.pub.type == XX_FILE_TYPE_BINARY && it.s_name && it.s_name[0]) {
            xx_file_type_t t = xx_format_get_file_type_extension(it.s_name);
            if (t != XX_FILE_TYPE_UNKNOWN) it.pub.type = t;
        }
        it.s_ext = xxext_strdup(it.s_name ? name_ext(it.s_name) : "");
        it.s_info = xxext_strdup(xx_format_file_type_to_string(it.pub.type));
        if (!it.s_name || !it.s_method || !it.s_ext || !it.s_info || !xxext_result_push(r, &it)) {
            xxext_item_free_strings(&it);
            st = XXEXT_NO_MEMORY;
            break;
        }
        if (o->per_type_limit > 0 && (int64_t)r->count >= o->per_type_limit) break;
    next:
        xx_pd_set_current(pd, level, (uint64_t)s->current_index + 1);
        if (!xx_format_archive_record_move_to_next(f, s, pd)) break;
    }
    xx_format_free_archive_records_reading(f, s);
    xx_format_free_reader(f);
    if (saved >= 0) (void)xx_io_seek64(d, saved, SEEK_SET);
    xx_pd_leave_level(pd, level);
    return st;
}

/* ------------------------------------------------------------- staging */

#ifdef _WIN32
static wchar_t *widen(const char *s)
{
    return xx_str_utf8_to_unicode(s);
}

static char *first_file(const char *dir)
{
    char pattern[2048];
    wchar_t *w;
    WIN32_FIND_DATAW fd;
    HANDLE h;
    char *found = NULL;
    snprintf(pattern, sizeof(pattern), "%s\\*", dir);
    w = widen(pattern);
    if (!w) return NULL;
    h = FindFirstFileW(w, &fd);
    xx_str_wfree(w);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    do {
        char *name, path[2048];
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        name = xx_str_unicode_to_utf8(fd.cFileName);
        if (!name) continue;
        snprintf(path, sizeof(path), "%s\\%s", dir, name);
        xx_str_free(name);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) found = first_file(path);
        else found = xxext_strdup(path);
    } while (!found && FindNextFileW(h, &fd));
    FindClose(h);
    return found;
}

static void remove_tree(const char *dir)
{
    char pattern[2048];
    wchar_t *w;
    WIN32_FIND_DATAW fd;
    HANDLE h;
    snprintf(pattern, sizeof(pattern), "%s\\*", dir);
    w = widen(pattern);
    if (!w) return;
    h = FindFirstFileW(w, &fd);
    xx_str_wfree(w);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            char *name, path[2048];
            wchar_t *wp;
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            name = xx_str_unicode_to_utf8(fd.cFileName);
            if (!name) continue;
            snprintf(path, sizeof(path), "%s\\%s", dir, name);
            xx_str_free(name);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) remove_tree(path);
            else if ((wp = widen(path)) != NULL) {
                SetFileAttributesW(wp, FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(wp);
                xx_str_wfree(wp);
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    w = widen(dir);
    if (w) {
        RemoveDirectoryW(w);
        xx_str_wfree(w);
    }
}

static bool make_stage(char *out, size_t cap)
{
    wchar_t tmp[MAX_PATH + 1];
    char *t;
    static volatile LONG counter = 0;
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    if (!n || n > MAX_PATH) return false;
    t = xx_str_unicode_to_utf8(tmp);
    if (!t) return false;
    snprintf(out, cap, "%sxxext-%lu-%ld", t, (unsigned long)GetCurrentProcessId(), (long)InterlockedIncrement(&counter));
    xx_str_free(t);
    return xx_io_create_dirs_a(out, true);
}
#else
static char *first_file(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    char *found = NULL;
    if (!d) return NULL;
    while (!found && (e = readdir(d)) != NULL) {
        char path[4096];
        struct stat st;
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
        if (lstat(path, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) found = first_file(path);
        else if (S_ISREG(st.st_mode)) found = xxext_strdup(path);
    }
    closedir(d);
    return found;
}

static void remove_tree(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    if (d) {
        while ((e = readdir(d)) != NULL) {
            char path[4096];
            struct stat st;
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
            if (lstat(path, &st) == 0 && S_ISDIR(st.st_mode)) remove_tree(path);
            else unlink(path);
        }
        closedir(d);
    }
    rmdir(dir);
}

static bool make_stage(char *out, size_t cap)
{
    static unsigned counter = 0;
    const char *t = getenv("TMPDIR");
    snprintf(out, cap, "%s/xxext-%ld-%u", t && t[0] ? t : "/tmp", (long)getpid(), ++counter);
    return xx_io_create_dirs_a(out, true);
}
#endif

static bool copy_file_to(const char *path, xx_io_device *out, xx_pd_struct *pd)
{
    unsigned char buffer[65536];
    xx_io_device *in = xx_io_file_open(path, "rb");
    bool ok = in != NULL;
    while (ok) {
        ssize_t n = xx_io_read(in, buffer, sizeof(buffer));
        if (n < 0) ok = false;
        else if (n == 0) break;
        else if (xx_io_write(out, buffer, (size_t)n) != n) ok = false;
        if (xx_pd_is_stopped(pd)) ok = false;
    }
    if (in) xx_io_close(in);
    return ok;
}

xxext_status xxext_generic_extract(xx_io_device *input, xx_file_type_t container, uint64_t member_index, xx_io_device *output, xx_pd_struct *pd, const char **error)
{
    Abstractformat *f;
    xx_archive_record_state *s = NULL;
    xx_archive_record opts;
    char stage[2048], *file = NULL;
    xxext_status st = XXEXT_INVALID;
    int64_t saved = xx_io_tell(input);
    *error = "cannot decode the member";
    if (!make_stage(stage, sizeof(stage))) {
        *error = "cannot create a staging folder";
        return XXEXT_IO;
    }
    xx_archive_record_init(&opts);
    f = open_container(input, &container, pd);
    if (!f || !xx_archive_record_set_meta_str(&opts, XX_META_ID_OPT_UNPACK_PATH, stage)) goto done;
    s = xx_format_create_archive_records_reading(f, &opts.list_meta, pd);
    if (!s) goto done;
    while (xx_format_get_current_archive_record(f, s) && (uint64_t)s->current_index < member_index)
        if (!xx_format_archive_record_move_to_next(f, s, pd)) break;
    if (!xx_format_get_current_archive_record(f, s) || (uint64_t)s->current_index != member_index) {
        *error = "member not found";
        goto done;
    }
    if (!xx_format_unpack_current_archive_record(f, s, pd)) goto done;
    file = first_file(stage);
    if (!file) goto done;
    if (!copy_file_to(file, output, pd)) {
        st = xx_pd_is_stopped(pd) ? XXEXT_CANCELLED : XXEXT_IO;
        *error = "cannot write output";
        goto done;
    }
    st = XXEXT_OK;
    *error = NULL;
done:
    if (s) xx_format_free_archive_records_reading(f, s);
    if (f) xx_format_free_reader(f);
    xx_archive_record_cleanup(&opts);
    free(file);
    remove_tree(stage);
    if (saved >= 0) (void)xx_io_seek64(input, saved, SEEK_SET);
    return st;
}
