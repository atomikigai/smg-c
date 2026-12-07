#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Build + differential check + throughput benches for ASM kernels.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
PROFILE="${PROFILE:-release}"
make -j"$(nproc)" PROFILE="$PROFILE" bench
BIN="build/$PROFILE/bench_kernels"
"$BIN" check
"$BIN" bench --bytes "$((32 * 1024 * 1024))" --iters 6
"$BIN" stress --loops 50
