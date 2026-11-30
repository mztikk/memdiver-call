/* Fixture host process: the injection target. The main thread spins in a
 * tight single-threaded loop (a sound thread-hijack target: no locks or
 * shared state) and exits after two minutes as a safety net. The loop
 * reads the tick count, which is a kernel32 call (a KUSER_SHARED_DATA fast
 * path), so EIP makes brief excursions outside the image. */
#include <windows.h>

volatile DWORD g_spin = 1;

int main(void) {
    DWORD start = GetTickCount();
    while (g_spin && GetTickCount() - start < 120000) {
        /* Spin. */
    }
    return 0;
}
