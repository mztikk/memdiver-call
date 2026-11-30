/* Fixture host process: the injection target. The main thread announces a
 * safe point (the tick function's address) on stdout and then spins in a
 * tight single-threaded loop, calling the tick function every iteration so
 * the safe-point instruction is reached regularly (the wine32 call
 * mechanism redirects the thread at the safe point). The loop is a sound
 * thread-hijack target too: no locks or shared state. It exits after two
 * minutes as a safety net. GetTickCount is a kernel32 call (a
 * KUSER_SHARED_DATA fast path), so EIP makes brief excursions outside the
 * image. */
#include <stdio.h>
#include <windows.h>

volatile DWORD g_spin = 1;
static volatile DWORD g_tick_sink;

__attribute__((noinline)) void fixture_tick(void) {
    g_tick_sink = GetTickCount();
}

int main(void) {
    printf("READY spin=%p\n", (void *)fixture_tick);
    fflush(stdout);
    DWORD start = GetTickCount();
    while (g_spin && GetTickCount() - start < 120000) {
        fixture_tick();
    }
    return 0;
}
