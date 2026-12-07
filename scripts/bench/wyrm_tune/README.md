# Wyrm agentic superopt (`wyrm tune`)

Flujo M4.9 para kernels C17 → ASM verificado en silicio y persistido en `~/.cache/wyrm/v1/superopt/` (hit ~0 ms en compiles siguientes).

```bash
# 1) Brief agéntico (IR -O2 + objdump + ISA)
wyrm tune scripts/bench/wyrm_tune/swar_e8e9.c --fn swar_e8e9 --export-prompt

# 2a) Candidato ASM a mano
wyrm tune scripts/bench/wyrm_tune/swar_e8e9.c --fn swar_e8e9 \
  --asm scripts/bench/wyrm_tune/swar_e8e9_agent.S --runs 11 --json

# 2b) O agente por comando (stdin=prompt → stdout=.S)
wyrm tune scripts/bench/wyrm_tune/swar_e8e9.c --fn swar_e8e9 \
  --agent-cmd scripts/bench/wyrm_tune/agent_emit_swar.sh --runs 21 --json

# 3) Registro
wyrm tune --list
```

Aduana (obligatoria): equivalencia 64 casos + canario ABI System V + `.note.GNU-stack` NX + ganancia A/B > 2× ruido A/A.

## Resultados en este repo

| Función | Variante | Speedup | Estado |
|---|---|---|---|
| `swar_e8e9` | `agent_asm` (tzcnt) | ~1.03× | persistido CAS |
| `ntz64` | `custom_asm` (`tzcnt`) | ~1.46× | persistido CAS |

Notas:
- El harness de `wyrm tune` mide ABI entera (hasta 4 `i64`); no sirve directo para firmas con `ptr` (p. ej. `find_e8e9(buf,len)`). Extrae el núcleo SWAR/`u64` como aquí.
- `swar_e8e9` es el corazón del escaneo E8/E9 de Inno; el path de producción sigue en `smg_find_e8e9` (AVX2 ASM + fallback).
