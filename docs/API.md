# xxextractor API

All declarations are in `include/xxextractor/xxextractor.h`. Strings are UTF-8;
every long call takes an `xx_pd_struct *` for progress and cancellation (NULL
is allowed). Nothing keeps global state except the type catalog, which is built
on first use (build it once on the main thread: `xxext_catalog_count()`).

## Scan

```c
xxext_options o;
xxext_result *r = NULL;
xxext_options_init(&o);           /* RAW, default preset, CRC32 + details on */
o.preset = XXEXT_PRESET_STRONG;
o.deep_scan = 1;
if (xxext_scan_file("firmware.bin", &o, NULL, &r) == XXEXT_OK) {
    for (size_t i = 0; i < xxext_result_count(r); ++i) {
        const xxext_record *c = xxext_result_at(r, i);
        printf("%s at %lld, %lld bytes, parent %lld\n", c->type_name, (long long)c->offset, (long long)c->size, (long long)c->parent);
    }
    xxext_result_free(r);
}
```

| Option | Meaning |
|---|---|
| `mode` | `XXEXT_MODE_RAW`, `_FORMAT`, `_HEURISTIC` |
| `preset` | `XXEXT_PRESET_DEFAULT`, `_CLASSIC`, `_STRONG`, `_ALL` |
| `types`, `type_count` | explicit selection; keeps the preset's engine (classic for CLASSIC, registry otherwise) |
| `deep_scan` | resume one byte after a find (nested files); LHA always resumes after its end |
| `per_type_limit` | at most N finds per type |
| `range_offset`, `range_size` | scan only this window (`-1` = to the end) |
| `crc32`, `details` | CRC32 per record; info / version / extension (one reader open per find) |
| `threads` | reserved: one worker runs (xxfclib readers are not thread-safe); `XXEXT_EXPERIMENTAL_THREADS=1` enables the multi-worker path for testing |

Results are in canonical order (offset, type, size) for RAW scans, container
order for FORMAT scans. `parent` is the index of the smallest record that
contains this one; `overlaps` marks a record that starts inside another and
ends past it. `xxext_result_sort` keeps parents valid; `xxext_result_filter`
returns index views; `xxext_result_limit` keeps the first N (`matched` keeps
the count before the limit).

Record kinds: `RAW` (a byte range), `RESOURCE` (a PE resource range),
`MEMBER` (a ZIP/PDF member decoded by the classic engine), `ARCHIVE` (a member
of another archive reader, decoded by the reader through a staging folder).

## Carve

```c
xxext_carve_options co;
xxext_carve_report rep;
xxext_carve_options_init(&co);
co.directory = "out";
co.unknown = XXEXT_UNKNOWN_TO_NEXT;  /* or SKIP (default) / TO_END */
co.manifest = 1;                     /* out/extract.json */
xxext_carve(input_device, r, NULL, 0, &co, NULL, &rep);   /* NULL/0 = all records */
xxext_carve_report_free(&rep);
```

Every output is written to `NAME.part-N` and renamed at the end; an existing
file is kept unless `overwrite`. RAW names are `NNNNNN_0xOFFSET_TYPE.bin`
(the console's names), members `NNNNNN_<sanitised name>`, resources
`NNNNNN_0xOFFSET_resource_TYPE.EXT`. Members are decoded unless `raw_members`.
`xxext_carve_to_file` / `xxext_carve_to_device` write one record.

## Reports

`xxext_report_write(result, &options, FILE*)` / `_write_file(path)`: text,
JSON, XML (schema version 1: the console's documents; with `details` the
fields `kind, unpacked_size, info, version, ext, name, method, crc32, parent,
overlaps` and the scan's mode / engine / preset are added) and CSV.
`xxext_report_types` lists the catalog (`--list-types`).

## Catalog

`xxext_catalog_count/at/find/find_type`: one entry per type with its name,
category (the xxfclib folder), flags (`DEFAULT`, `STRONG`, `CLASSIC`,
`CLASSIC_DEFAULT`, `ANCHORED`, `REGISTRY`) and its shortest anchor.
`xxext_catalog_find` accepts registry names and the classic labels ("GZIP",
"7-Zip", "Mach-O Fat", ...), ASCII case-insensitive.

## Speed

One pass reads the input once for all types; the remaining cost is the
readers' validation of each candidate. On 258 MB of random data with 16
embedded samples (default preset) the old per-type console took 24.8 min;
`xx_zlib` re-inflated the whole rest of the file for every rejected `78 xx`
pair. With the xxfclib fix below the same scan gives the identical report in
32 s. On the 978-file sample set the default preset takes 214 s against 696 s.

## xxfclib additions it relies on

`Abstractextractor.anchors` and `Abstractextractor.probe` (added 2026-11-21 in
`xx_format.h` / `xx_format_abstract_extractor_adapter.h`): a search's anchor
bytes and its exact candidate test. Searches without them run as they are.

Also changed in xxfclib on 2026-11-21/22: `xx_zlib.c` decodes a stream that
does not fit its 256 KB probe from the device instead of reading the whole rest
of the input (same decoder and flags; ZLIB finds identical on 978 files), and
the stale `src/formats/xx_corpus_extra_extractors.c` (superseded by the
per-format fss / mlb_ft / sfx_localzip / thebat_msb files) is excluded from the
source globs (it broke every fresh full build with LNK2005).
