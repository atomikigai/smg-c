#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Agentic emitter for wyrm tune --agent-cmd: reads prompt on stdin, writes .S on stdout.
set -euo pipefail
cat >/dev/null
ROOT="$(cd "$(dirname "$0")" && pwd)"
cat "$ROOT/swar_e8e9_agent.S"
