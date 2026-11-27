/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Reports: text, JSON, XML (schema version 1, the console's documents; the
 * details fields are additions) and CSV. */
#include "xxext_internal.h"

#include <xxfclib/terminal/xx_terminal.h>

#include <inttypes.h>

void xxext_report_options_init(xxext_report_options *o)
{
    if (o) memset(o, 0, sizeof(*o));
}

static xxfc_status_t file_write(void *context, const char *data, size_t size)
{
    FILE *stream = (FILE *)context;
    if (!stream || (!data && size)) return XXFC_ERR_NULL_PARAM;
    return fwrite(data, 1, size, stream) == size ? XXFC_OK : XXFC_ERR_IO;
}

static const char *status_name(xxext_item_status s)
{
    switch (s) {
        case XXEXT_ITEM_EXTRACTED: return "extracted";
        case XXEXT_ITEM_SKIPPED: return "skipped";
        case XXEXT_ITEM_FAILED: return "failed";
        default: return "listed";
    }
}

static const char *kind_name(xxext_kind k)
{
    switch (k) {
        case XXEXT_KIND_RESOURCE: return "resource";
        case XXEXT_KIND_MEMBER: return "member";
        case XXEXT_KIND_ARCHIVE: return "member";
        default: return "raw";
    }
}

typedef struct row_state {
    xxext_item_status status;
    const char *path, *error;
} row_state;

static row_state state_of(const xxext_report_options *o, size_t i)
{
    row_state s;
    s.status = XXEXT_ITEM_LISTED;
    s.path = s.error = NULL;
    if (o->carve && i < o->carve->count) {
        s.status = o->carve->items[i].status;
        s.path = o->carve->items[i].path;
        s.error = o->carve->items[i].error;
    }
    return s;
}

static int extractable(const xxext_record *c)
{
    if (c->kind == XXEXT_KIND_MEMBER || c->kind == XXEXT_KIND_ARCHIVE) return c->unpacked_size != 0;
    return c->size > 0;
}

static void json_or_null(xx_terminal_writer *w, FILE *f, const char *v)
{
    if (v) (void)xx_terminal_writer_json_string(w, v);
    else fputs("null", f);
}

static bool write_text(const xxext_result *r, const xxext_report_options *o, FILE *f)
{
    size_t i;
    fprintf(f, "File: %s\n", o->input ? o->input : "");
    fprintf(f, "File size: %" PRId64 " bytes\n", r->input_size);
    fprintf(f, "Mode: %s\n", o->extract ? "extract" : "list");
    if (o->details) {
        fprintf(f, "Scan: %s (%s engine%s%s)\n", xxext_mode_name(r->mode), r->engine, o->preset ? ", preset " : "", o->preset ? o->preset : "");
        if (r->mode == XXEXT_MODE_FORMAT) fprintf(f, "Container: %s\n", xx_format_file_type_to_string(r->container));
    }
    if (o->output_directory) fprintf(f, "Output directory: %s\n", o->output_directory);
    fprintf(f, "Findings: %zu", r->count);
    if (r->matched != r->count) fprintf(f, " (limited from %zu)", r->matched);
    fputc('\n', f);
    for (i = 0; i < r->count; ++i) {
        const xxext_record *c = &r->items[i].pub;
        row_state s = state_of(o, i);
        fprintf(f, "  [%zu] type=%s offset=%" PRId64 " (0x%" PRIX64 ") size=", i, c->type_name, c->offset, (uint64_t)c->offset);
        if (c->size < 0) fputs("unknown", f);
        else fprintf(f, "%" PRId64, c->size);
        if (o->details) {
            if (c->kind != XXEXT_KIND_RAW) fprintf(f, " kind=%s", kind_name(c->kind));
            if (c->unpacked_size >= 0 && c->unpacked_size != c->size) fprintf(f, " unpacked=%" PRId64, c->unpacked_size);
            if (c->info[0]) fprintf(f, " info=\"%s\"", c->info);
            if (c->ext[0]) fprintf(f, " ext=%s", c->ext);
            if (c->has_crc32) fprintf(f, " crc32=%08X", (unsigned)c->crc32);
            if (c->name[0]) fprintf(f, " name=\"%s\"", c->name);
            if (c->kind != XXEXT_KIND_RAW || strcmp(c->method, "Store")) fprintf(f, " method=%s", c->method);
            if (c->parent >= 0) fprintf(f, " parent=%" PRId64, c->parent);
            if (c->overlaps) fputs(" overlaps", f);
        }
        fprintf(f, " status=%s", status_name(s.status));
        if (s.path) fprintf(f, " output=%s", s.path);
        if (s.error) fprintf(f, " error=%s", s.error);
        fputc('\n', f);
    }
    if (o->extract && o->carve) fprintf(f, "Extracted: %zu\nSkipped: %zu\n", o->carve->extracted, o->carve->skipped);
    else if (o->extract) fputs("Extracted: 0\nSkipped: 0\n", f);
    return !ferror(f);
}

static bool write_json(const xxext_result *r, const xxext_report_options *o, FILE *f)
{
    xx_terminal_writer w;
    size_t i, ex = o->carve ? o->carve->extracted : 0, sk = o->carve ? o->carve->skipped : 0;
    xx_terminal_writer_init(&w, file_write, f);
    fputs("{\"schema_version\":1,\"command\":", f);
    (void)xx_terminal_writer_json_string(&w, o->extract ? "extract" : "list");
    fputs(",\"input\":", f);
    (void)xx_terminal_writer_json_string(&w, o->input ? o->input : "");
    fprintf(f, ",\"file_size\":%" PRId64 ",\"output_directory\":", r->input_size);
    json_or_null(&w, f, o->output_directory);
    if (o->details) {
        fputs(",\"scan\":{\"mode\":", f);
        (void)xx_terminal_writer_json_string(&w, xxext_mode_name(r->mode));
        fputs(",\"engine\":", f);
        (void)xx_terminal_writer_json_string(&w, r->engine);
        fputs(",\"preset\":", f);
        json_or_null(&w, f, o->preset);
        fputs(",\"container\":", f);
        json_or_null(&w, f, r->mode == XXEXT_MODE_FORMAT ? xx_format_file_type_to_string(r->container) : NULL);
        fputc('}', f);
    }
    fprintf(f, ",\"matched_count\":%zu,\"count\":%zu,\"extracted_count\":%zu,\"skipped_count\":%zu,\"items\":[", r->matched, r->count, ex, sk);
    for (i = 0; i < r->count; ++i) {
        const xxext_record *c = &r->items[i].pub;
        row_state s = state_of(o, i);
        if (i) fputc(',', f);
        fprintf(f, "{\"index\":%zu,\"type\":", i);
        (void)xx_terminal_writer_json_string(&w, c->type_name);
        fprintf(f, ",\"type_id\":%d,\"offset\":%" PRId64 ",\"size\":", (int)c->type, c->offset);
        if (c->size < 0) fputs("null", f);
        else fprintf(f, "%" PRId64, c->size);
        fputs(",\"extractable\":", f);
        fputs(extractable(c) ? "true" : "false", f);
        if (o->details) {
            fputs(",\"kind\":", f);
            (void)xx_terminal_writer_json_string(&w, kind_name(c->kind));
            fputs(",\"unpacked_size\":", f);
            if (c->unpacked_size < 0) fputs("null", f);
            else fprintf(f, "%" PRId64, c->unpacked_size);
            fputs(",\"info\":", f);
            (void)xx_terminal_writer_json_string(&w, c->info);
            fputs(",\"version\":", f);
            (void)xx_terminal_writer_json_string(&w, c->version);
            fputs(",\"ext\":", f);
            (void)xx_terminal_writer_json_string(&w, c->ext);
            fputs(",\"name\":", f);
            (void)xx_terminal_writer_json_string(&w, c->name);
            fputs(",\"method\":", f);
            (void)xx_terminal_writer_json_string(&w, c->method);
            if (c->has_crc32) fprintf(f, ",\"crc32\":\"%08X\"", (unsigned)c->crc32);
            else fputs(",\"crc32\":null", f);
            if (c->parent >= 0) fprintf(f, ",\"parent\":%" PRId64, c->parent);
            else fputs(",\"parent\":null", f);
            fputs(c->overlaps ? ",\"overlaps\":true" : ",\"overlaps\":false", f);
        }
        fputs(",\"status\":", f);
        (void)xx_terminal_writer_json_string(&w, status_name(s.status));
        fputs(",\"output\":", f);
        json_or_null(&w, f, s.path);
        fputs(",\"error\":", f);
        json_or_null(&w, f, s.error);
        fputc('}', f);
    }
    fputs("]}\n", f);
    return xx_terminal_writer_status(&w) == XXFC_OK && !ferror(f);
}

static void xml_attr(xx_terminal_writer *w, FILE *f, const char *name, const char *value)
{
    fprintf(f, " %s=\"", name);
    (void)xx_terminal_writer_xml_attribute(w, value);
    fputc('"', f);
}

static bool write_xml(const xxext_result *r, const xxext_report_options *o, FILE *f)
{
    xx_terminal_writer w;
    size_t i, ex = o->carve ? o->carve->extracted : 0, sk = o->carve ? o->carve->skipped : 0;
    xx_terminal_writer_init(&w, file_write, f);
    fputs("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<extractor schema_version=\"1\" command=\"", f);
    (void)xx_terminal_writer_xml_attribute(&w, o->extract ? "extract" : "list");
    fputs("\" input=\"", f);
    (void)xx_terminal_writer_xml_attribute(&w, o->input ? o->input : "");
    fprintf(f, "\" file_size=\"%" PRId64 "\" matched_count=\"%zu\" count=\"%zu\" extracted_count=\"%zu\" skipped_count=\"%zu\"", r->input_size, r->matched, r->count, ex,
            sk);
    if (o->output_directory) xml_attr(&w, f, "output_directory", o->output_directory);
    if (o->details) {
        xml_attr(&w, f, "mode", xxext_mode_name(r->mode));
        xml_attr(&w, f, "engine", r->engine);
        if (o->preset) xml_attr(&w, f, "preset", o->preset);
        if (r->mode == XXEXT_MODE_FORMAT) xml_attr(&w, f, "container", xx_format_file_type_to_string(r->container));
    }
    fputs(">\n  <items>\n", f);
    for (i = 0; i < r->count; ++i) {
        const xxext_record *c = &r->items[i].pub;
        row_state s = state_of(o, i);
        fprintf(f, "    <item index=\"%zu\" type=\"", i);
        (void)xx_terminal_writer_xml_attribute(&w, c->type_name);
        fprintf(f, "\" type_id=\"%d\" offset=\"%" PRId64 "\"", (int)c->type, c->offset);
        if (c->size >= 0) fprintf(f, " size=\"%" PRId64 "\"", c->size);
        fprintf(f, " extractable=\"%s\" status=\"%s\"", extractable(c) ? "true" : "false", status_name(s.status));
        if (s.path) xml_attr(&w, f, "output", s.path);
        if (s.error) xml_attr(&w, f, "error", s.error);
        if (o->details) {
            xml_attr(&w, f, "kind", kind_name(c->kind));
            if (c->unpacked_size >= 0) fprintf(f, " unpacked_size=\"%" PRId64 "\"", c->unpacked_size);
            if (c->info[0]) xml_attr(&w, f, "info", c->info);
            if (c->version[0]) xml_attr(&w, f, "version", c->version);
            if (c->ext[0]) xml_attr(&w, f, "ext", c->ext);
            if (c->name[0]) xml_attr(&w, f, "name", c->name);
            xml_attr(&w, f, "method", c->method);
            if (c->has_crc32) fprintf(f, " crc32=\"%08X\"", (unsigned)c->crc32);
            if (c->parent >= 0) fprintf(f, " parent=\"%" PRId64 "\"", c->parent);
            if (c->overlaps) fputs(" overlaps=\"true\"", f);
        }
        fputs("/>\n", f);
    }
    fputs("  </items>\n</extractor>\n", f);
    return xx_terminal_writer_status(&w) == XXFC_OK && !ferror(f);
}

static void csv_cell(FILE *f, const char *s)
{
    bool quote = strpbrk(s, ",\"\r\n") != NULL;
    if (!quote) {
        fputs(s, f);
        return;
    }
    fputc('"', f);
    for (; *s; ++s) {
        if (*s == '"') fputc('"', f);
        fputc(*s, f);
    }
    fputc('"', f);
}

static bool write_csv(const xxext_result *r, const xxext_report_options *o, FILE *f)
{
    size_t i;
    fputs("index,offset,size,unpacked_size,type,type_id,kind,info,ext,name,method,crc32,parent,status,output,error\n", f);
    for (i = 0; i < r->count; ++i) {
        const xxext_record *c = &r->items[i].pub;
        row_state s = state_of(o, i);
        fprintf(f, "%zu,%" PRId64 ",", i, c->offset);
        if (c->size >= 0) fprintf(f, "%" PRId64, c->size);
        fputc(',', f);
        if (c->unpacked_size >= 0) fprintf(f, "%" PRId64, c->unpacked_size);
        fputc(',', f);
        csv_cell(f, c->type_name);
        fprintf(f, ",%d,%s,", (int)c->type, kind_name(c->kind));
        csv_cell(f, c->info);
        fputc(',', f);
        csv_cell(f, c->ext);
        fputc(',', f);
        csv_cell(f, c->name);
        fputc(',', f);
        csv_cell(f, c->method);
        fputc(',', f);
        if (c->has_crc32) fprintf(f, "%08X", (unsigned)c->crc32);
        fputc(',', f);
        if (c->parent >= 0) fprintf(f, "%" PRId64, c->parent);
        fprintf(f, ",%s,", status_name(s.status));
        csv_cell(f, s.path ? s.path : "");
        fputc(',', f);
        csv_cell(f, s.error ? s.error : "");
        fputc('\n', f);
    }
    return !ferror(f);
}

xxext_status xxext_report_write(const xxext_result *r, const xxext_report_options *o, FILE *f)
{
    xxext_report_options local;
    bool ok;
    if (!r || !f) return XXEXT_INVALID;
    if (!o) {
        xxext_report_options_init(&local);
        o = &local;
    }
    switch (o->format) {
        case XXEXT_REPORT_JSON: ok = write_json(r, o, f); break;
        case XXEXT_REPORT_XML: ok = write_xml(r, o, f); break;
        case XXEXT_REPORT_CSV: ok = write_csv(r, o, f); break;
        default: ok = write_text(r, o, f); break;
    }
    return ok ? XXEXT_OK : XXEXT_IO;
}

xxext_status xxext_report_write_file(const xxext_result *r, const xxext_report_options *o, const char *path)
{
    size_t n;
    char *tmp;
    FILE *f;
    xxext_status st;
    if (!path) return XXEXT_INVALID;
    n = strlen(path) + 8;
    tmp = (char *)malloc(n);
    if (!tmp) return XXEXT_NO_MEMORY;
    snprintf(tmp, n, "%s.part", path);
    f = fopen(tmp, "wb");
    if (!f) {
        free(tmp);
        return XXEXT_IO;
    }
    st = xxext_report_write(r, o, f);
    if (fclose(f) != 0 && st == XXEXT_OK) st = XXEXT_IO;
    if (st == XXEXT_OK && !xx_io_file_replace_a(tmp, path, true)) st = XXEXT_IO;
    if (st != XXEXT_OK) (void)xx_io_file_remove_a(tmp);
    free(tmp);
    return st;
}

static bool in_preset(const xxext_type_entry *e, int preset)
{
    switch (preset) {
        case XXEXT_PRESET_DEFAULT: return (e->flags & XXEXT_TYPE_DEFAULT) != 0;
        case XXEXT_PRESET_CLASSIC: return (e->flags & XXEXT_TYPE_CLASSIC) != 0;
        case XXEXT_PRESET_STRONG: return (e->flags & XXEXT_TYPE_STRONG) != 0;
        case XXEXT_PRESET_ALL: return (e->flags & XXEXT_TYPE_REGISTRY) != 0;
        default: return (e->flags & XXEXT_TYPE_REGISTRY) != 0;
    }
}

/* --list-types without a preset: the registry (the console's list); with
 * --details the reader-only types too. */
static bool listed(const xxext_type_entry *e, int preset, int details)
{
    if (preset < 0 && details) return (e->flags & (XXEXT_TYPE_REGISTRY | XXEXT_TYPE_READER_ONLY)) != 0;
    return in_preset(e, preset);
}

static void preset_list(char *out, size_t cap, unsigned flags)
{
    out[0] = 0;
    if (flags & XXEXT_TYPE_DEFAULT) strncat(out, "default ", cap - strlen(out) - 1);
    if (flags & XXEXT_TYPE_CLASSIC) strncat(out, (flags & XXEXT_TYPE_CLASSIC_DEFAULT) ? "classic " : "classic(off) ", cap - strlen(out) - 1);
    if (flags & XXEXT_TYPE_STRONG) strncat(out, "strong ", cap - strlen(out) - 1);
    if (flags & XXEXT_TYPE_READER_ONLY) strncat(out, "reader-only ", cap - strlen(out) - 1);
    if (strlen(out)) out[strlen(out) - 1] = 0;
}

xxext_status xxext_report_types(FILE *f, xxext_report_format format, int preset, int details)
{
    size_t n = xxext_catalog_count(), i, count = 0;
    xx_terminal_writer w;
    char presets[64];
    for (i = 0; i < n; ++i)
        if (listed(xxext_catalog_at(i), preset, details)) ++count;
    if (format == XXEXT_REPORT_TEXT) {
        fprintf(f, "Available format types: %zu\n", count);
        for (i = 0; i < n; ++i) {
            const xxext_type_entry *e = xxext_catalog_at(i);
            if (!listed(e, preset, details)) continue;
            if (details) {
                preset_list(presets, sizeof(presets), e->flags);
                fprintf(f, "  %d\t%s\t%s\t%s\n", (int)e->type, e->name, e->category, presets);
            } else fprintf(f, "  %d\t%s\n", (int)e->type, e->name);
        }
        return ferror(f) ? XXEXT_IO : XXEXT_OK;
    }
    if (format == XXEXT_REPORT_CSV) {
        fputs("id,name,category,anchored,min_anchor,presets\n", f);
        for (i = 0; i < n; ++i) {
            const xxext_type_entry *e = xxext_catalog_at(i);
            if (!listed(e, preset, details)) continue;
            preset_list(presets, sizeof(presets), e->flags);
            fprintf(f, "%d,", (int)e->type);
            csv_cell(f, e->name);
            fprintf(f, ",%s,%d,%u,%s\n", e->category, (e->flags & XXEXT_TYPE_ANCHORED) != 0, e->min_anchor, presets);
        }
        return ferror(f) ? XXEXT_IO : XXEXT_OK;
    }
    xx_terminal_writer_init(&w, file_write, f);
    if (format == XXEXT_REPORT_JSON) {
        fprintf(f, "{\"schema_version\":1,\"command\":\"list-types\",\"count\":%zu,\"types\":[", count);
        for (i = 0, count = 0; i < n; ++i) {
            const xxext_type_entry *e = xxext_catalog_at(i);
            if (!listed(e, preset, details)) continue;
            if (count++) fputc(',', f);
            fprintf(f, "{\"id\":%d,\"name\":", (int)e->type);
            (void)xx_terminal_writer_json_string(&w, e->name);
            if (details) {
                preset_list(presets, sizeof(presets), e->flags);
                fputs(",\"category\":", f);
                (void)xx_terminal_writer_json_string(&w, e->category);
                fprintf(f, ",\"anchored\":%s,\"min_anchor\":%u,\"presets\":", (e->flags & XXEXT_TYPE_ANCHORED) ? "true" : "false", e->min_anchor);
                (void)xx_terminal_writer_json_string(&w, presets);
            }
            fputc('}', f);
        }
        fputs("]}\n", f);
    } else {
        fprintf(f, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<extractor schema_version=\"1\" command=\"list-types\" count=\"%zu\">\n  <types>\n", count);
        for (i = 0; i < n; ++i) {
            const xxext_type_entry *e = xxext_catalog_at(i);
            if (!listed(e, preset, details)) continue;
            fprintf(f, "    <type id=\"%d\" name=\"", (int)e->type);
            (void)xx_terminal_writer_xml_attribute(&w, e->name);
            fputc('"', f);
            if (details) {
                preset_list(presets, sizeof(presets), e->flags);
                xml_attr(&w, f, "category", e->category);
                xml_attr(&w, f, "presets", presets);
            }
            fputs("/>\n", f);
        }
        fputs("  </types>\n</extractor>\n", f);
    }
    return xx_terminal_writer_status(&w) == XXFC_OK && !ferror(f) ? XXEXT_OK : XXEXT_IO;
}
