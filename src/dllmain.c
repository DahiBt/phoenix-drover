#include "drover.h"
#include "version.h"

#include <windows.h>

BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
        drover_start(module);
    }
    return TRUE;
}

__declspec(dllexport) const char *PhoenixDroverVersion(void) {
    return PHOENIX_DROVER_VERSION;
}
