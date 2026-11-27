/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* xxextractor unit tests on generated carriers: known files at known offsets
 * inside junk, checked through scan, nesting, presets, threads, carving,
 * FORMAT mode and the reports.
 * Usage: xxextractor_unit WORK_DIR */
#include <xxextractor/xxextractor.h>

#include <xxfclib/algo/crc/xx_crc.h>

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures;
#define CHECK(x)                                                         \
    do {                                                                 \
        if (!(x)) {                                                      \
            fprintf(stderr, "unit.c:%d: CHECK failed: %s\n", __LINE__, #x); \
            ++g_failures;                                                \
        }                                                                \
    } while (0)

typedef struct buf {
    unsigned char *p;
    size_t n, cap;
} buf;

static void put(buf *b, const void *d, size_t n)
{
    if (b->n + n > b->cap) {
        b->cap = (b->n + n) * 2 + 64;
        b->p = (unsigned char *)realloc(b->p, b->cap);
        if (!b->p) exit(3);
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void u8(buf *b, unsigned v) { unsigned char c = (unsigned char)v; put(b, &c, 1); }
static void le16(buf *b, unsigned v) { u8(b, v & 255); u8(b, (v >> 8) & 255); }
static void le32(buf *b, uint32_t v) { le16(b, v & 0xffff); le16(b, v >> 16); }
static void be32(buf *b, uint32_t v) { u8(b, v >> 24); u8(b, (v >> 16) & 255); u8(b, (v >> 8) & 255); u8(b, v & 255); }
static uint32_t crc(const unsigned char *p, size_t n) { return xx_crc32_calc(0, p, n); }

/* deterministic junk without accidental magic: bytes from 0xA0..0xAF */
static void junk(buf *b, size_t n, unsigned seed)
{
    size_t i;
    for (i = 0; i < n; ++i) u8(b, 0xA0 + ((seed + i * 7) & 15));
}

static uint32_t adler(const unsigned char *p, size_t n)
{
    uint32_t a = 1, c = 0;
    size_t i;
    for (i = 0; i < n; ++i) {
        a = (a + p[i]) % 65521;
        c = (c + a) % 65521;
    }
    return (c << 16) | a;
}

static void chunk(buf *b, const char *type, const unsigned char *data, size_t n)
{
    buf t = {0};
    be32(b, (uint32_t)n);
    put(&t, type, 4);
    if (n) put(&t, data, n);
    put(b, t.p, t.n);
    be32(b, crc(t.p, t.n));
    free(t.p);
}

/* 1x1 RGB PNG */
static buf make_png(void)
{
    buf b = {0}, ihdr = {0}, z = {0};
    static const unsigned char raw[4] = {0, 0x11, 0x22, 0x33};
    put(&b, "\x89PNG\r\n\x1a\n", 8);
    be32(&ihdr, 1);
    be32(&ihdr, 1);
    u8(&ihdr, 8);
    u8(&ihdr, 2);
    u8(&ihdr, 0);
    u8(&ihdr, 0);
    u8(&ihdr, 0);
    chunk(&b, "IHDR", ihdr.p, ihdr.n);
    u8(&z, 0x78);
    u8(&z, 0x01);
    u8(&z, 0x01); /* final stored block */
    le16(&z, 4);
    le16(&z, 0xfffb);
    put(&z, raw, 4);
    be32(&z, adler(raw, 4));
    chunk(&b, "IDAT", z.p, z.n);
    chunk(&b, "IEND", NULL, 0);
    free(ihdr.p);
    free(z.p);
    return b;
}

/* 1x1 24-bit BMP (58 bytes) */
static buf make_bmp(void)
{
    buf b = {0};
    put(&b, "BM", 2);
    le32(&b, 58);
    le32(&b, 0);
    le32(&b, 54);
    le32(&b, 40);
    le32(&b, 1);
    le32(&b, 1);
    le16(&b, 1);
    le16(&b, 24);
    le32(&b, 0);
    le32(&b, 4);
    le32(&b, 0);
    le32(&b, 0);
    le32(&b, 0);
    le32(&b, 0);
    le32(&b, 0x00332211);
    return b;
}

/* gzip of "hello" with a stored deflate block */
static buf make_gz(void)
{
    buf b = {0};
    static const unsigned char text[] = "hello";
    put(&b, "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff", 10);
    u8(&b, 0x01);
    le16(&b, 5);
    le16(&b, 0xfffa);
    put(&b, text, 5);
    le32(&b, crc(text, 5));
    le32(&b, 5);
    return b;
}

/* stored ZIP with one member */
static buf make_zip(const char *name, const buf *member)
{
    buf b = {0};
    uint32_t c = crc(member->p, member->n), cd;
    size_t nl = strlen(name);
    le32(&b, 0x04034b50);
    le16(&b, 10);
    le16(&b, 0);
    le16(&b, 0);
    le16(&b, 0);
    le16(&b, 0x21);
    le32(&b, c);
    le32(&b, (uint32_t)member->n);
    le32(&b, (uint32_t)member->n);
    le16(&b, (unsigned)nl);
    le16(&b, 0);
    put(&b, name, nl);
    put(&b, member->p, member->n);
    cd = (uint32_t)b.n;
    le32(&b, 0x02014b50);
    le16(&b, 20);
    le16(&b, 10);
    le16(&b, 0);
    le16(&b, 0);
    le16(&b, 0);
    le16(&b, 0x21);
    le32(&b, c);
    le32(&b, (uint32_t)member->n);
    le32(&b, (uint32_t)member->n);
    le16(&b, (unsigned)nl);
    le16(&b, 0);
    le16(&b, 0);
    le16(&b, 0);
    le16(&b, 0);
    le32(&b, 0);
    le32(&b, 0);
    put(&b, name, nl);
    le32(&b, 0x06054b50);
    le16(&b, 0);
    le16(&b, 0);
    le16(&b, 1);
    le16(&b, 1);
    le32(&b, (uint32_t)(b.n - cd - 0));
    le32(&b, cd);
    le16(&b, 0);
    /* fix the central directory size (written before the EOCD fields) */
    {
        uint32_t size = (uint32_t)(b.n - 22 - cd);
        b.p[b.n - 10] = (unsigned char)size;
        b.p[b.n - 9] = (unsigned char)(size >> 8);
        b.p[b.n - 8] = (unsigned char)(size >> 16);
        b.p[b.n - 7] = (unsigned char)(size >> 24);
    }
    return b;
}

static int write_file(const char *path, const buf *b)
{
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    fwrite(b->p, 1, b->n, f);
    return fclose(f) == 0;
}

static buf read_file(const char *path)
{
    buf b = {0};
    unsigned char tmp[4096];
    size_t n;
    FILE *f = fopen(path, "rb");
    if (!f) return b;
    while ((n = fread(tmp, 1, sizeof(tmp), f)) != 0) put(&b, tmp, n);
    fclose(f);
    return b;
}

static int contains_ci(const char *h, const char *n)
{
    size_t i, j, hn = strlen(h), nn = strlen(n);
    for (i = 0; i + nn <= hn; ++i) {
        for (j = 0; j < nn; ++j) {
            int a = (unsigned char)h[i + j], b = (unsigned char)n[j];
            if (a >= 'A' && a <= 'Z') a += 32;
            if (b >= 'A' && b <= 'Z') b += 32;
            if (a != b) break;
        }
        if (j == nn) return 1;
    }
    return 0;
}

static const xxext_record *find(const xxext_result *r, const char *type, int64_t offset)
{
    size_t i;
    for (i = 0; i < xxext_result_count(r); ++i) {
        const xxext_record *c = xxext_result_at(r, i);
        if (c->offset == offset && (!type || contains_ci(c->type_name, type))) return c;
    }
    return NULL;
}

static void dump(const xxext_result *r)
{
    size_t i;
    for (i = 0; i < xxext_result_count(r); ++i) {
        const xxext_record *c = xxext_result_at(r, i);
        fprintf(stderr, "  [%zu] %s off=%" PRId64 " size=%" PRId64 " parent=%" PRId64 " name=%s\n", i, c->type_name, c->offset, c->size, c->parent,
                c->name);
    }
}

int main(int argc, char **argv)
{
    char work[1024], carrier[1100], zip_path[1100], out_dir[1100], report[1100];
    buf png = make_png(), bmp = make_bmp(), gz = make_gz(), zip, c = {0};
    int64_t off_png, off_zip, off_bmp, off_gz, off_inner;
    xxext_options o;
    xxext_result *r = NULL, *r2 = NULL;
    xxext_status st;
    const xxext_record *rec;
    size_t i;

    snprintf(work, sizeof(work), "%s", argc > 1 ? argv[1] : "unit_work");
    (void)xx_io_create_dirs_a(work, true);
    zip = make_zip("pic.png", &png);
    junk(&c, 100, 1);
    off_png = (int64_t)c.n;
    put(&c, png.p, png.n);
    junk(&c, 77, 2);
    off_zip = (int64_t)c.n;
    off_inner = off_zip + 30 + 7; /* local header + name */
    put(&c, zip.p, zip.n);
    junk(&c, 51, 3);
    off_bmp = (int64_t)c.n;
    put(&c, bmp.p, bmp.n);
    junk(&c, 33, 4);
    off_gz = (int64_t)c.n;
    put(&c, gz.p, gz.n);
    junk(&c, 64, 5);
    snprintf(carrier, sizeof(carrier), "%s/carrier.bin", work);
    snprintf(zip_path, sizeof(zip_path), "%s/sample.zip", work);
    CHECK(write_file(carrier, &c));
    CHECK(write_file(zip_path, &zip));

    /* catalog */
    CHECK(xxext_catalog_count() > 100);
    CHECK(xxext_catalog_find("png") && xxext_catalog_find("PNG")->type == XX_FILE_TYPE_PNG);
    CHECK(xxext_catalog_find("GZIP") != NULL); /* classic label */
    CHECK(xxext_catalog_find("no-such-type") == NULL);
    rec = NULL;

    /* default preset: every top-level file at its offset, nested PNG not (no deep scan) */
    xxext_options_init(&o);
    o.threads = 1;
    st = xxext_scan_file(carrier, &o, NULL, &r);
    CHECK(st == XXEXT_OK);
    if (r) {
        const xxext_record *p = find(r, "PNG", off_png), *z = find(r, "ZIP", off_zip), *b = find(r, "BMP", off_bmp), *g = find(r, NULL, off_gz);
        CHECK(p && p->size == (int64_t)png.n);
        CHECK(z && z->size == (int64_t)zip.n);
        CHECK(b && b->size == 58);
        CHECK(g && g->size == (int64_t)gz.n);
        /* every type is searched on its own: the PNG stored in the ZIP is found too, nested */
        CHECK(find(r, "PNG", off_inner) && find(r, "PNG", off_inner)->parent >= 0);
        CHECK(p && p->has_crc32 && p->crc32 == crc(png.p, png.n));
        CHECK(p && contains_ci(p->info, "png"));
        if (g_failures) dump(r);
    }

    fprintf(stderr, "step: deep\n");
    /* deep scan: the PNG inside the stored ZIP, nested under it */
    o.deep_scan = 1;
    st = xxext_scan_file(carrier, &o, NULL, &r2);
    CHECK(st == XXEXT_OK);
    if (r2) {
        const xxext_record *inner = find(r2, "PNG", off_inner);
        CHECK(inner != NULL);
        if (inner) {
            const xxext_record *parent = inner->parent >= 0 ? xxext_result_at(r2, (size_t)inner->parent) : NULL;
            CHECK(parent && parent->offset == off_zip);
        }
    }
    xxext_result_free(r2);
    r2 = NULL;

    fprintf(stderr, "step: threads\n");
    /* threads give the same records */
    o.deep_scan = 0;
    o.threads = 4;
    o.preset = XXEXT_PRESET_STRONG;
    st = xxext_scan_file(carrier, &o, NULL, &r2);
    CHECK(st == XXEXT_OK);
    {
        xxext_result *single = NULL;
        o.threads = 1;
        CHECK(xxext_scan_file(carrier, &o, NULL, &single) == XXEXT_OK);
        CHECK(single && r2 && xxext_result_count(single) == xxext_result_count(r2));
        for (i = 0; single && r2 && i < xxext_result_count(single) && i < xxext_result_count(r2); ++i) {
            CHECK(xxext_result_at(single, i)->offset == xxext_result_at(r2, i)->offset);
            CHECK(xxext_result_at(single, i)->type == xxext_result_at(r2, i)->type);
        }
        xxext_result_free(single);
    }
    xxext_result_free(r2);
    r2 = NULL;

    fprintf(stderr, "step: window\n");
    /* window: only the BMP */
    xxext_options_init(&o);
    o.range_offset = off_bmp - 10;
    o.range_size = 80;
    st = xxext_scan_file(carrier, &o, NULL, &r2);
    CHECK(st == XXEXT_OK && r2 && xxext_result_count(r2) == 1 && find(r2, "BMP", off_bmp));
    xxext_result_free(r2);
    r2 = NULL;

    fprintf(stderr, "step: classic\n");
    /* classic engine (Detect It Easy catalog) finds the same top-level files */
    xxext_options_init(&o);
    o.preset = XXEXT_PRESET_CLASSIC;
    o.deep_scan = 0;
    st = xxext_scan_file(carrier, &o, NULL, &r2);
    CHECK(st == XXEXT_OK);
    if (r2) {
        CHECK(find(r2, "PNG", off_png) && find(r2, "ZIP", off_zip) && find(r2, "BMP", off_bmp) && find(r2, NULL, off_gz));
        CHECK(!strcmp(xxext_result_engine(r2), "classic"));
        if (g_failures) dump(r2);
    }
    xxext_result_free(r2);
    r2 = NULL;

    fprintf(stderr, "step: carve\n");
    /* carving: exact bytes */
    if (r) {
        xxext_carve_options co;
        xxext_carve_report rep;
        xx_io_device *in = xx_io_file_open(carrier, "rb");
        snprintf(out_dir, sizeof(out_dir), "%s/carved", work);
        xxext_carve_options_init(&co);
        co.directory = out_dir;
        co.overwrite = 1;
        co.manifest = 1;
        CHECK(in != NULL);
        st = xxext_carve(in, r, NULL, 0, &co, NULL, &rep);
        CHECK(st == XXEXT_OK);
        for (i = 0; i < rep.count; ++i) {
            const xxext_record *x = xxext_result_at(r, i);
            if (rep.items[i].status == XXEXT_ITEM_EXTRACTED) {
                buf got = read_file(rep.items[i].path);
                CHECK((int64_t)got.n == x->size && !memcmp(got.p, c.p + x->offset, got.n));
                free(got.p);
            }
        }
        CHECK(rep.extracted >= 4);
        {
            char m[1200];
            buf man;
            snprintf(m, sizeof(m), "%s/extract.json", out_dir);
            man = read_file(m);
            u8(&man, 0);
            CHECK(man.n > 10 && strstr((const char *)man.p, "\"files\":[{") != NULL);
            free(man.p);
        }
        /* no overwrite: the second carve fails */
        co.overwrite = 0;
        co.manifest = 0;
        xxext_carve_report_free(&rep);
        CHECK(xxext_carve(in, r, NULL, 0, &co, NULL, &rep) == XXEXT_PARTIAL);
        xxext_carve_report_free(&rep);
        xx_io_close(in);

        /* reports */
        snprintf(report, sizeof(report), "%s/report.json", work);
        {
            xxext_report_options ro;
            buf j;
            xxext_report_options_init(&ro);
            ro.format = XXEXT_REPORT_JSON;
            ro.details = 1;
            ro.input = carrier;
            CHECK(xxext_report_write_file(r, &ro, report) == XXEXT_OK);
            j = read_file(report);
            u8(&j, 0);
            CHECK(j.p && strstr((const char *)j.p, "\"schema_version\":1") && strstr((const char *)j.p, "\"crc32\":"));
            free(j.p);
            ro.format = XXEXT_REPORT_CSV;
            snprintf(report, sizeof(report), "%s/report.csv", work);
            CHECK(xxext_report_write_file(r, &ro, report) == XXEXT_OK);
        }
        /* filter and sort */
        {
            xxext_filter f;
            size_t *idx = NULL, n = 0;
            memset(&f, 0, sizeof(f));
            f.type = "bmp";
            f.min_size = f.max_size = -1;
            CHECK(xxext_result_filter(r, &f, &idx, &n) == XXEXT_OK && n == 1);
            free(idx);
            CHECK(xxext_result_sort(r, XXEXT_SORT_SIZE, 1) == XXEXT_OK);
            CHECK(xxext_result_count(r) < 2 || xxext_result_at(r, 0)->size >= xxext_result_at(r, 1)->size);
        }
    }
    xxext_result_free(r);
    r = NULL;

    fprintf(stderr, "step: format\n");
    /* FORMAT: the ZIP member, decoded */
    xxext_options_init(&o);
    o.mode = XXEXT_MODE_FORMAT;
    st = xxext_scan_file(zip_path, &o, NULL, &r);
    CHECK(st == XXEXT_OK && r && xxext_result_mode(r) == XXEXT_MODE_FORMAT);
    if (r && xxext_result_count(r) == 1) {
        xx_io_device *in = xx_io_file_open(zip_path, "rb");
        char path[1200];
        const char *error = NULL;
        buf got;
        CHECK(strstr(xxext_result_at(r, 0)->name, "pic.png") != NULL);
        CHECK(xxext_result_at(r, 0)->type == XX_FILE_TYPE_PNG);
        snprintf(path, sizeof(path), "%s/member.png", work);
        CHECK(xxext_carve_to_file(in, r, 0, path, 1, XXEXT_UNKNOWN_SKIP, 0, NULL, &error) == XXEXT_OK);
        got = read_file(path);
        CHECK(got.n == png.n && !memcmp(got.p, png.p, png.n));
        free(got.p);
        xx_io_close(in);
    } else {
        CHECK(!"one ZIP member");
        if (r) dump(r);
    }
    xxext_result_free(r);
    r = NULL;

    /* HEURISTIC on the carrier falls back to RAW; FORMAT is unsupported */
    xxext_options_init(&o);
    o.mode = XXEXT_MODE_HEURISTIC;
    CHECK(xxext_scan_file(carrier, &o, NULL, &r) == XXEXT_OK && r && xxext_result_mode(r) == XXEXT_MODE_RAW);
    xxext_result_free(r);
    r = NULL;
    o.mode = XXEXT_MODE_FORMAT;
    CHECK(xxext_scan_file(carrier, &o, NULL, &r) == XXEXT_UNSUPPORTED && !r);

    /* invalid options */
    xxext_options_init(&o);
    o.range_offset = (int64_t)c.n + 1;
    CHECK(xxext_scan_file(carrier, &o, NULL, &r) == XXEXT_INVALID);

    free(png.p);
    free(bmp.p);
    free(gz.p);
    free(zip.p);
    free(c.p);
    if (g_failures) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("xxextractor unit: all checks passed\n");
    return 0;
}
