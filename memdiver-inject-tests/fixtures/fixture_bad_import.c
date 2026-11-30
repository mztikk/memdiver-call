/* Fixture DLL whose import table references a DLL that does not exist:
 * manual map must fail at dependency load with manual_import. */
#include <windows.h>

__declspec(dllimport) DWORD missing_fn(void);

/* Image-scale data: a leaked map allocation is unmistakable in the leak
 * checks (the image is ~4 MiB while loader bookkeeping churns pages). */
static volatile char big_blob[1 << 22];

__declspec(dllexport) DWORD fixture_bad_import(void) {
    big_blob[0] = 1;
    return missing_fn();
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    (void)instance;
    (void)reason;
    (void)reserved;
    return TRUE;
}
