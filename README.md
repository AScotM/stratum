# Stratum

Read-only Linux physical memory intelligence engine. GPL-3.0-only. Go 1.27, standard library only.

## Build

```sh
go build -o stratum .
./stratum --dashboard
```

Root is not normally required for buddyinfo; some kernels restrict pagetypeinfo. Missing optional sources are reported as warnings.

```sh
./stratum --fragmentation --order 9
./stratum --numa
./stratum --compaction
./stratum --dashboard --watch 2s
./stratum --baseline baseline.json
./stratum --compare baseline.json
./stratum --format json
./stratum --format csv
```

JSON watch emits one object per line. CSV exports allocator order counts. Baselines are atomically replaced with mode 0600. Comparison requires matching boot ID, page size and target order. It reports zone free-page changes, not causal findings.

## Interpretation

Order n represents 2^n base pages. The fragmentation estimate is 100 × (1 − pages in free blocks of target order or higher / all free buddy pages). Empty zones have no estimate. This is not the kernel fragmentation index or an allocation failure probability. Watermarks, migration restrictions, reserves and concurrent activity affect allocation. Sources are sampled sequentially, not atomically. VM counters are cumulative; no rates are inferred. Migration rows containing capped counts are omitted. Alternate proc/sys roots are supported, but page size is taken from the running host, so use matching captures only.

## Tests

```sh
go test ./...
go vet ./...
```

Tested with Go 1.23.2 in module-disabled mode; target Go 1.27 was not available in the build environment.
