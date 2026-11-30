/* Fixture DLL with a write-without-read section (.wcopy): the manual map
 * must fail closed at the protection change with manual_section_protect
 * (GAPS-005). The build patches the section characteristics. */
#include <windows.h>

__attribute__((section(".wcopy"))) volatile char wcopy_data[64] = {1};
/* Image-scale data: a leaked map allocation is unmistakable in the leak
 * checks (the image is ~4 MiB while loader bookkeeping churns pages). */
static volatile char big_blob[1 << 22];

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    (void)instance;
    (void)reason;
    (void)reserved;
    wcopy_data[0] = 2;
    big_blob[0] = 1;
    return TRUE;
}
