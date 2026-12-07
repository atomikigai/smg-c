# Kernel benches (ASM vs C17)

```bash
make bench                          # check + throughput
./scripts/bench/bench-kernels.sh    # check + bench + codec stress
./build/release/bench_kernels check|bench|stress
```

## Measured (32 MiB, x86_64 SHA-NI/AVX2 host, 2026-12)

| Kernel | C17 / scalar | Dispatch (ASM) | Ratio |
|---|---|---|---|
| SHA-1 blocks | 0.20 GB/s | 1.81 GB/s (SHA-NI) | **~9×** — kept |
| SHA-256 | — | 1.65 GB/s (SHA-NI) | already ASM |
| MD5 | — | 0.75 GB/s | already ASM |
| CRC-32 IEEE | — | ~24 GB/s (PCLMUL) | already ASM |
| copy_overlap | — | ~30 GB/s | already ASM |
| GDeflate lvl9 64 KiB tiles | 0.03 GB/s | `-mavx2` unchanged | **no ASM** |

GDeflate hotspot is `deflate_compress_near_optimal` (~74% cycles). Matchfinder init AVX2 / `-mavx2` does not move the needle; custom matchfinder ASM would not clear the ≥1.5× E2E bar without an algorithmic rewrite — deferred.
