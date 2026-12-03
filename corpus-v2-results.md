# govulnmin corpus v2 — differential + shapes — 2026-12-03 04:31 UTC

| case | exit | expected | got | notes |
|---|---|---|---|---|
| websocket-v153 | 1 | GO-2026-6278 finding, plan->pseudo-version | GO-2026  | exit 1 expected [log](/rool-drive/projects/govulnmin/corpus-logs/websocket-v153.log) |
| jwt-v510 | 2 | GO-2024-2948 finding (fixed 5.2.2) | GO-2026  | exit 1 expected [log](/rool-drive/projects/govulnmin/corpus-logs/jwt-v510.log) |
| shape-vendor | 0 | exit 0 or clean vendor error |  | vendor/ present (known limitation) [log](/rool-drive/projects/govulnmin/corpus-logs/shape-vendor.log) |
| shape-replace-downgrade | 2 | reports replaced module, not a bogus bump |  | regression test for 6e0d880 [log](/rool-drive/projects/govulnmin/corpus-logs/shape-replace-downgrade.log) |
| shape-gowork | 2 | exit 2 with clear message (go.work unsupported) |  | workspace shape [log](/rool-drive/projects/govulnmin/corpus-logs/shape-gowork.log) |

## Summary
- finished: 2026-12-03 04:32:06Z
- met expectations: 3 / 5
