# AFL++ – skip_scanlines

## Results
| Metric | v1.5.90 | v2.1.5.1 |
|---|---:|---:|
| Inputs | 93 | 93 |
| Sanitizer errors | 93 | 0 |
| Clean | 0 | 77 |
| Invalid JPEG rejected | 0 | 16 |

## CVE Analysis
- CVE-2020-35538
- CWE-476: NULL Pointer Dereference
- Function: read_and_discard_scanlines()
- Location: jdapistd.c:325:36
- Root cause: NULL cinfo->cconvert dereference.
- Upstream fix: 9120a247436e84c0b4eea828cb11e8f665fcde30

All 93 inputs share one sanitizer signature and represent one crash class, not 93 vulnerabilities. The issue reproduced on v1.5.90 but not v2.1.5.1. The 16 remaining inputs were rejected as malformed JPEG files.

## Artifacts
- crash_replay.csv
- crash_groups.csv
- crash_groups.md
- logs/
