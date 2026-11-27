/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Classic engine: xxfclib's xx_extractor, the C port of XExtractor that
 * Detect It Easy's "Extract" button runs (RAW catalog, PE resources, ZIP /
 * TAR / PDF members). Records keep a copy of the xx_extractor_record so a
 * member can be decoded later. */
#include "xxext_internal.h"

typedef struct sink_ctx {
    xxext_result *r;
    const xxext_options *o;
    int64_t base;
    bool failed;
} sink_ctx;

static bool sink(const xx_extractor_record *x, void *user)
{
    sink_ctx *c = (sink_ctx *)user;
    xxext_item it;
    memset(&it, 0, sizeof(it));
    it.classic = *x;
    it.classic.name = it.classic.info = it.classic.extension = NULL;
    it.has_classic = 1;
    it.pub.offset = (int64_t)x->offset;
    it.pub.size = (int64_t)x->size;
    it.pub.unpacked_size = (int64_t)x->unpacked_size;
    it.pub.type = x->file_type;
    it.pub.has_crc32 = x->has_crc32 && c->o->crc32;
    it.pub.crc32 = x->crc32;
    it.pub.member_index = x->archive_index;
    if (x->method == XX_EXTRACTOR_STORE) it.pub.kind = x->container_type != XX_FILE_TYPE_UNKNOWN ? XXEXT_KIND_RESOURCE : XXEXT_KIND_RAW;
    else it.pub.kind = XXEXT_KIND_MEMBER;
    it.s_name = xxext_strdup(x->name);
    it.s_info = xxext_strdup(x->info);
    it.s_ext = xxext_strdup(x->extension);
    it.s_method = xxext_strdup(x->compression[0] ? x->compression : "Store");
    if (!it.s_name || !it.s_info || !it.s_ext || !it.s_method || !xxext_result_push(c->r, &it)) {
        xxext_item_free_strings(&it);
        c->failed = true;
        return false;
    }
    return true;
}

static xxext_status map_status(xx_extractor_status s)
{
    switch (s) {
        case XX_EXTRACTOR_OK: return XXEXT_OK;
        case XX_EXTRACTOR_CANCELLED: return XXEXT_CANCELLED;
        case XX_EXTRACTOR_IO: return XXEXT_IO;
        case XX_EXTRACTOR_NO_MEMORY:
        case XX_EXTRACTOR_SINK: return XXEXT_NO_MEMORY;
        case XX_EXTRACTOR_UNSUPPORTED: return XXEXT_UNSUPPORTED;
        default: return XXEXT_INVALID;
    }
}

xxext_status xxext_scan_classic(xx_io_device *device, const xxext_options *o, xx_extractor_mode mode, xx_pd_struct *pd, xxext_result *r)
{
    xx_extractor_options x = xx_extractor_defaults();
    xx_extractor_stats stats;
    sink_ctx c;
    xx_extractor_status s;
    int64_t total = xx_io_total_size(device);
    x.mode = mode;
    x.types = o->types && o->type_count ? o->types : NULL;
    x.type_count = o->types ? o->type_count : 0;
    /* FORMAT lists every part, as XExtractor does with "All"; RAW keeps the
     * classic defaults unless types are given. */
    x.all_types = mode == XX_EXTRACTOR_FORMAT && !x.types;
    x.deep_scan = o->deep_scan != 0;
    x.offset = (uint64_t)(o->range_offset > 0 ? o->range_offset : 0);
    x.length = o->range_size >= 0 ? (uint64_t)o->range_size : UINT64_MAX;
    if (o->range_size < 0 && x.offset > (uint64_t)total) return XXEXT_INVALID;
    memset(&c, 0, sizeof(c));
    c.r = r;
    c.o = o;
    s = xx_extractor_scan_device(device, &x, pd, sink, &c, &stats);
    if (c.failed) return XXEXT_NO_MEMORY;
    r->mode = stats.resolved_mode == XX_EXTRACTOR_FORMAT ? XXEXT_MODE_FORMAT : XXEXT_MODE_RAW;
    r->engine = "classic";
    /* Per-type limit, applied here: the classic engine has only a total one. */
    if (o->per_type_limit > 0 && r->count) {
        size_t i, k = 0;
        for (i = 0; i < r->count; ++i) {
            size_t j, same = 0;
            for (j = 0; j < k; ++j)
                if (r->items[j].pub.type == r->items[i].pub.type) ++same;
            if ((int64_t)same >= o->per_type_limit) {
                xxext_item_free_strings(&r->items[i]);
                continue;
            }
            r->items[k++] = r->items[i];
        }
        r->count = k;
    }
    return map_status(s);
}
