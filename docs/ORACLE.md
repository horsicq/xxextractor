# Oracle: Detect It Easy "Extract"

DIE's Extract button runs Qt `XExtractor` (`_mylibs/XExtractor`). It has no
console switch, so the oracle is a small Qt console, `xextractor_probe`
(`F:\ownCloud_build\CXExtractor\oracle`), built from the same sources with
Qt 5.15.2 msvc2019_64, calling `XExtractor::scanDevice` with DIE's defaults
(`getDefaultOptions()`: deep scan on). `gates/oracle_diff.py` runs it and
`cxextractorc --preset classic --deep --details --json --mode M` on every file
of a list and matches records on (offset, size).

Run of 2026-11-21/22, 978 files (one per format folder of `F:\xxfc_samples`,
files under 24 MB):

## RAW (`--preset classic --deep --mode raw`)

| | records |
|---|---:|
| same offset and size | 2,120 |
| Qt zlib "Binary" records (see 1) | 18,084 |
| same offset, size differs | 27 |
| only in DIE | 83 |
| only in CXExtractor | 420 |
| files with identical results | 936 of 978 |

1. **Qt zlib "Binary" records.** XExtractor accepts any `78 01 / 5E / 9C / DA`
   pair that its two-byte header check passes, finds no file type for it and
   reports it as `Binary` running to the end of the file (in 3,006 cases it is
   a real zlib stream that xxfclib reports as `ZLIB` with its true size). The
   classic engine decodes the stream and keeps only real ones. These records
   are counted apart and are not defects.
2. **ELF sizes (14).** Checked on `ROMFS/...rescuecd_ramdisk.dat.initrd` at
   775,840: the last section ends at 10,724 bytes, which xxfclib reports; DIE
   reports 14,368 (past the ELF). xxfclib is right.
3. **JPEG only in CXExtractor (380).** Checked on `SECONDNATURE/...SPLASH.BMX`
   at 370: a complete JFIF stream (`FF D8 FF E0 ... FF D9`, 12,598 bytes) that
   the Qt JPEG reader rejects. xxfclib is right.
4. **Only in DIE (83):** UTF-16 "Unicode" text (30), WAV (20), ZIP (13),
   RIFF (3), text (2), MP3 (2), PE32 (1), other Binary (12). These are reader
   differences in xxfclib (Unicode text and plain text are not in the classic
   catalog; WAV/RIFF and ZIP variants are rejected by the xxfclib readers).
   Worklist for xxfclib, not xxextractor.
5. **ZIP / GZIP / CAB size differences (12)** and **ZIP / ZLIB only in
   CXExtractor (40):** reader extent differences of the same kind.

## HEURISTIC (`--mode heuristic`)

62 of 978 files are identical. The difference is by design: Qt XExtractor's
FORMAT mode exists only for ZIP/JAR/APK, PDF, TAR and PE (resources); for every
other container it falls back to RAW. xxextractor's generic engine lists the
members of any xxfclib archive reader, so in 911 files CXExtractor reports the
members (20,947 records only in CXExtractor) where DIE shows a RAW scan. For
the containers both handle, the counts above apply.

## By hand

Not done yet: the DIE GUI itself was not opened (no desktop automation was
used). The probe compiles the same `XExtractor` sources the button runs; on
`embedded-bmp.bin` both the probe and `cxextractorc --details` report the BMP
at 8, 58 bytes, CRC32 `2A5942F9`. A spot check of a few files in the DIE GUI
against the `cxextractor` table is still open.
