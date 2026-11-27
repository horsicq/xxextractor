/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Scan entry points: options, mode dispatch, range window. */
#include "xxext_internal.h"

void xxext_options_init(xxext_options *o)
{
    if (!o) return;
    memset(o, 0, sizeof(*o));
    o->mode = XXEXT_MODE_RAW;
    o->preset = XXEXT_PRESET_DEFAULT;
    o->range_size = -1;
    o->crc32 = 1;
    o->details = 1;
}

static bool valid(const xxext_options *o)
{
    return o && o->mode >= XXEXT_MODE_RAW && o->mode <= XXEXT_MODE_HEURISTIC && o->preset >= XXEXT_PRESET_DEFAULT && o->preset <= XXEXT_PRESET_ALL &&
           (o->types || !o->type_count) && o->range_offset >= 0 && o->range_size >= -1 && o->per_type_limit >= 0;
}

static xxext_status raw(xx_io_device *view, const char *path, int64_t base, const xxext_options *o, xx_pd_struct *pd, xxext_result *r)
{
    xxext_status st;
    r->mode = XXEXT_MODE_RAW;
    if (o->preset == XXEXT_PRESET_CLASSIC) {
        /* the classic engine takes the window itself */
        return XXEXT_INVALID; /* handled by the caller */
    }
    r->engine = "registry";
    st = xxext_scan_registry(view, path, base, o, pd, r);
    return st;
}

static xxext_status scan_impl(xx_io_device *device, const char *path, const xxext_options *in, xx_pd_struct *pd, xxext_result **out)
{
    xxext_options o;
    xxext_result *r;
    xx_io_device *view = NULL;
    int64_t total, saved, size;
    xxext_status st = XXEXT_OK;
    xx_file_type_t container = XX_FILE_TYPE_UNKNOWN;
    if (out) *out = NULL;
    if (!device || !out) return XXEXT_INVALID;
    if (in) o = *in;
    else xxext_options_init(&o);
    if (!valid(&o)) return XXEXT_INVALID;
    (void)xxext_catalog_count();
    total = xx_io_total_size(device);
    saved = xx_io_tell(device);
    if (total < 0 || saved < 0) return XXEXT_IO;
    if (o.range_offset > total) return XXEXT_INVALID;
    size = o.range_size < 0 ? total - o.range_offset : o.range_size;
    if (size > total - o.range_offset) return XXEXT_INVALID;
    r = xxext_result_new();
    if (!r) return XXEXT_NO_MEMORY;
    r->input_size = total;
    r->raw_ranges_valid = 1;
    view = (o.range_offset == 0 && size == total) ? device : xx_io_sub_open_ro(device, o.range_offset, size);
    if (!view) {
        xxext_result_free(r);
        return XXEXT_NO_MEMORY;
    }
    if (o.mode == XXEXT_MODE_RAW) {
        if (o.preset == XXEXT_PRESET_CLASSIC) st = xxext_scan_classic(device, &o, XX_EXTRACTOR_RAW, pd, r);
        else st = raw(view, view == device ? path : NULL, o.range_offset, &o, pd, r);
        if (st == XXEXT_OK && view != device) {
            /* threads need their own handles, which only a whole-file scan has */
        }
        xxext_result_finish(r, true);
    } else {
        /* FORMAT / HEURISTIC: the classic engine first (Detect It Easy
         * containers), then any other archive reader. */
        xx_file_type_t outer = xx_extractor_detect_device(view, pd);
        if (xx_extractor_format_available(outer)) {
            xxext_options c = o;
            c.range_offset = o.range_offset;
            c.range_size = size;
            st = xxext_scan_classic(device, &c, XX_EXTRACTOR_FORMAT, pd, r);
            r->container = outer;
            r->raw_ranges_valid = 1;
            xxext_result_finish(r, false);
        } else if (xxext_generic_available(view, &container)) {
            st = xxext_scan_generic(view, container, &o, pd, r);
            if (o.range_offset) {
                size_t i;
                for (i = 0; i < r->count; ++i)
                    if (r->items[i].pub.offset >= 0) r->items[i].pub.offset += o.range_offset;
            }
            r->raw_ranges_valid = 0;
            xxext_result_finish(r, false);
        } else if (o.mode == XXEXT_MODE_HEURISTIC) {
            if (o.preset == XXEXT_PRESET_CLASSIC) st = xxext_scan_classic(device, &o, XX_EXTRACTOR_RAW, pd, r);
            else st = raw(view, view == device ? path : NULL, o.range_offset, &o, pd, r);
            r->mode = XXEXT_MODE_RAW;
            xxext_result_finish(r, true);
        } else st = XXEXT_UNSUPPORTED;
    }
    if (view != device) xx_io_close(view);
    (void)xx_io_seek64(device, saved, SEEK_SET);
    if (st != XXEXT_OK) {
        xxext_result_free(r);
        return st;
    }
    *out = r;
    return XXEXT_OK;
}

xxext_status xxext_scan(xx_io_device *device, const xxext_options *o, xx_pd_struct *pd, xxext_result **out)
{
    return scan_impl(device, NULL, o, pd, out);
}

xxext_status xxext_scan_file(const char *path, const xxext_options *o, xx_pd_struct *pd, xxext_result **out)
{
    xx_io_device *d;
    xxext_status st;
    if (out) *out = NULL;
    if (!path || !out) return XXEXT_INVALID;
    d = xx_io_file_open(path, "rb");
    if (!d) return XXEXT_IO;
    (void)xx_io_set_buffer_enabled(d, true);
    st = scan_impl(d, path, o, pd, out);
    xx_io_close(d);
    return st;
}
