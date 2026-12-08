# AFL skip_scanlines – ASan crash groups

- Logs analyzed: 186
- Distinct groups: 2
- Grouping: version + sanitizer signature + source location
- CVE mapping is intentionally not guessed automatically.

## G001 — v1590 — 93 crash(es)

- Signature: `UBSAN: member access within null pointer of type 'struct jpeg_color_deconverter'`
- Location: `/workspace/targets/libjpeg-turbo-1.5.90/jdapistd.c:325:36`
- Representative: `id:000000,sig:11,src:002316,time:72640,execs:392068,op:trim,rep:4_v1590.log`
- Logs with timeout indication: 0

## G002 — v2151 — 93 crash(es)

- Signature: `NO_SANITIZER_SIGNATURE`
- Location: `not identified`
- Representative: `id:000000,sig:11,src:002316,time:72640,execs:392068,op:trim,rep:4_v2151.log`
- Logs with timeout indication: 0

