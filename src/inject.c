#include "inject.h"

#include <string.h>

int drover_queue_dll(HANDLE process, HANDLE thread, const wchar_t *dll_path) {
    size_t bytes;
    void *remote;
    SIZE_T wrote = 0;
    HMODULE kernel;
    FARPROC load;

    if (process == NULL || thread == NULL || dll_path == NULL || dll_path[0] == L'\0') {
        return 0;
    }
    bytes = (wcslen(dll_path) + 1) * sizeof(wchar_t);
    remote = VirtualAllocEx(process, NULL, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (remote == NULL) {
        return 0;
    }
    if (!WriteProcessMemory(process, remote, dll_path, bytes, &wrote) || wrote != bytes) {
        return 0;
    }
    kernel = GetModuleHandleW(L"kernel32.dll");
    if (kernel == NULL) {
        return 0;
    }
    load = GetProcAddress(kernel, "LoadLibraryW");
    if (load == NULL) {
        return 0;
    }
    {
        /* LoadLibraryW takes one pointer argument, which matches an APC on x64. */
        PAPCFUNC apc = NULL;
        memcpy(&apc, &load, sizeof apc);
        if (QueueUserAPC(apc, thread, (ULONG_PTR)remote) == 0) {
            return 0;
        }
    }
    return 1;
}
