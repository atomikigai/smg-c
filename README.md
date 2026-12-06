# smg-c

Reescritura completa de `smg` y `smg-gui` ([secure-my-games](../secure-my-games)) en **C17 + ASM x86_64** + **`gpui-c`** enfocada en alto rendimiento, baja latencia y seguridad en memoria.

## Arquitectura

- **`src/common/`**: buffers con aritmética comprobada, E/S POSIX atómica (`flock`, `statvfs`, `rename`), subprocesos con timeouts, detección CPUID en tiempo de ejecución (`SMG_DISABLE_SIMD=1` fuerza respaldo escalar), JSON con `yyjson`, detección de recursos cgroup v2 y tablas CRC-32 con inicialización diferida (`pthread_once`).
- **`src/asm/`** (sintaxis GAS Intel, `.note.GNU-stack` no ejecutable):
  - `crc32_x86_64.S`: plegado **VPCLMULQDQ (128 B/iter)** con `prefetcht0` y **PCLMULQDQ (64 B/iter)** para CRC-32 IEEE (`0xEDB88320`) y FitGirl (`0x0895171B`) + combinación paralela GF(2).
  - `sha256_x86_64.S`: compresión por hardware **SHA-NI** (`sha256rnds2`, `sha256msg1`, `sha256msg2`).
  - `md5_x86_64.S`: MD5 escalar desenrollado x86_64 + **AVX2 4-way XMM (`smg_md5_x4_avx`) y 8-way YMM (`smg_md5_x8_avx2`)** con transposición matricial 4×4 in-register fusionada y `prefetcht0`, usados en `inspect --verify` y en `verify_installed_md5`.
  - `memscan_x86_64.S`: búsqueda SIMD **AVX2** (`smg_memmem_avx2`), escáner de instrucciones `0xE8`/`0xE9` para filtros BCJ Inno (`smg_find_e8e9_avx2`) y copia solapada LZ (`smg_copy_overlap_avx2`).
  - `embedded_bins.S`: incrusta `smg-unarc.exe` y `xinput-test.exe` (MinGW 32 bits) con `.incbin`.
- **`src/codecs/`**: FreeArc (`storing` + `lzma` vía `liblzma` con `fallocate` y buffers de 1 MiB, verificación CRC en streaming L2-resident), SREP v3 Future-LZ (heap 4-ario empaquetado), XTool XTL0 (**Zstandard 1.4.4** exacto con `DYNAMIC_BMI2`, `ZSTD_CCtx`/`ZSTD_DCtx` reutilizables y pool diferido), Magic2 v22c4b.
- **`src/inno/`**: parser nativo PE32/PE32+ (recursos `RT_RCDATA`, iconos `.ico` → PNG sin `libpng`), Inno Setup 4.x–7.0.x con extracción en streaming O(1) RAM y desensamblador PascalScript IFPS de una sola pasada.
- **`src/app/`**: todos los 21 subcomandos de `smg` sin dependencia de `libzip` (lector ZIP + raw DEFLATE integrado sobre `zlib`, reduciendo el CLI a **5 bibliotecas compartidas**). `audit` usa `d_type` + lectura paralela de apertura única (sniffing `"MZ"` + SHA-NI).
- **`gui/`**: instalador y panel de ajustes **`smg-gui`** en C17 sobre [**`gpui-c`**](../gpui-c) (`gui_state.c`, `gui_views.c`, `main.c`, `tests/test_gui.c`): las 8 pantallas completas (`Choose`, `Loading`, `Prepare`, `Installing`, `Red`, `Done`, `Settings`, `Failed`), paleta clara original, iconos PNG vía `gpui_surface_t`, progreso NDJSON asíncrono con velocidad/ETA en ventana móvil de 20 s y pruebas headless con auditoría a11y limpia (`gpui/test.h`).

## Compilación y verificación

```sh
make release          # Compila smg + smg-gui (GCC -O3 -flto=auto + _FORTIFY_SOURCE=3 + PIE + RELRO)
make gui              # Compila solo smg-gui (requiere GPUI_C_DIR=../gpui-c)
make test-gui         # Ejecuta la suite headless gpui/test.h (42 aserciones + auditoría a11y)
make pgo              # Compilación guiada por perfil (PGO) para smg
make asan             # AddressSanitizer + UndefinedBehaviorSanitizer
make tsan             # ThreadSanitizer
make clang            # Compilación cruzada con Clang
make check-hardening  # Verifica GNU_STACK (sin E) y GNU_RELRO en smg y smg-gui
```

## Pruebas E2E y rendimiento (`cortana perf`, 2 P-cores / 4 GB RAM, 7 corridas)

Las **8 suites E2E reales** (`archive-magic2`, `archive-native`, `archive-srep`, `archive-xtool`, `inspect-md5`, `install-inno-native`, `cli-subcommands` bajo ASan+UBSan, y `gui-gpui` headless + Xvfb) pasan en verde.

| Carga (2 P-cores / 4 GB RAM) | Rust (`smg`) | C17 + ASM (`smg-c`) | Mejora |
| --- | ---: | ---: | ---: |
| FitGirl CRC-32 verify (128 MiB) | 41.95 ms | **7.65 ms** | **5.48× más rápido** (−93.8% insns, −48% PSS) |
| FitGirl MD5 verify (8 × 16 MiB) | 117.5 ms | **47.65 ms** | **2.47× más rápido** (−65.3% insns, −33% RSS) |
| `inspect setup.exe --json` | 2.69 ms | **1.03 ms** | **2.61× más rápido** (−92.2% insns, −51% RSS) |
| FreeArc LZMA1 extract (16 MiB binario) | 173.0 ms | **128.5 ms** | **1.35× más rápido** (−33.2% insns, −12% RSS) |
| `plan setup.exe` (Inno 6.7 + SHA-NI + PNG) | 3.83 ms | **3.02 ms** | **1.27× más rápido** (−22.2% insns, −27% RSS) |
| SREP v3 decode (10 MiB) | 3.09 ms | **3.25 ms** | Paridad (límite E/S kernel; **−52% ciclos, −17% RSS**) |
| Tamaño binario `smg` (release) | 5.26 MiB | **1.27 MiB** | **4.15× más pequeño** (5 `.so`) |
| Tamaño binario `smg-gui` (release) | 44.0 MiB | **583 KiB** | **77× más pequeño** (`gpui-c`) |
