/* Fixture DLL: exports a marker, runs work in DllMain and in a TLS
 * callback, and carries real imports (kernel32) plus base relocations. */
#include <windows.h>

/* Exported so the wine32 suite can resolve the marker RVAs from the PE
 * export table (the Windows e2e suite uses the nm-derived env vars). */
__declspec(dllexport) volatile DWORD g_marker = 0;
__declspec(dllexport) volatile DWORD g_tls_marker = 0;
/* Forces creation of the TLS directory (native TLS on both MinGW arches). */
static __thread int tls_anchor = 1;

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_marker = 0xC0FFEE01;
        DisableThreadLibraryCalls(instance);
    }
    return TRUE;
}

static void NTAPI tls_callback(PVOID instance, DWORD reason, PVOID reserved) {
    (void)instance;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_tls_marker = 0xC0FFEE02;
    }
}

/* MinGW picks TLS callbacks up from .CRT$XLB. */
__attribute__((section(".CRT$XLB"))) PIMAGE_TLS_CALLBACK fixture_tls_cb = tls_callback;

__declspec(dllexport) DWORD fixture_marker(void) {
    return g_marker ^ g_tls_marker ^ (DWORD)tls_anchor;
}
