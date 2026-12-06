// SPDX-License-Identifier: GPL-3.0-only
// Prints which XInput slots have a controller and its state, as a game sees
// it. Used by `smg pad-check` to verify controllers inside the box.
#include <stdio.h>
#include <windows.h>

typedef struct { WORD buttons; BYTE lt, rt; SHORT lx, ly, rx, ry; } PAD;
typedef struct { DWORD packet; PAD pad; } STATE;
typedef DWORD (WINAPI *get_state_t)(DWORD, STATE *);

int main(void) {
    const char *dlls[] = { "xinput1_4.dll", "xinput1_3.dll", "xinput9_1_0.dll" };
    get_state_t get = NULL;
    for (int i = 0; i < 3 && !get; i++) {
        HMODULE m = LoadLibraryA(dlls[i]);
        if (m) get = (get_state_t)GetProcAddress(m, "XInputGetState");
    }
    if (!get) { printf("xinput: no disponible\n"); return 2; }
    Sleep(1500); /* let winebus enumerate devices */
    int found = 0;
    for (DWORD slot = 0; slot < 4; slot++) {
        STATE s = {0};
        DWORD rc = get(slot, &s);
        if (rc == 0) {
            found++;
            printf("mando %lu: conectado botones=0x%04x stick_izq=(%d,%d) gatillos=(%u,%u)\n",
                   slot, s.pad.buttons, s.pad.lx, s.pad.ly, s.pad.lt, s.pad.rt);
        } else {
            printf("mando %lu: vacío\n", slot);
        }
    }
    printf("xinput: %d mando(s)\n", found);
    fflush(stdout);
    return found ? 0 : 1;
}
