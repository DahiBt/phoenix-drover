#ifndef PHOENIX_DROVER_INJECT_H
#define PHOENIX_DROVER_INJECT_H

#include <windows.h>

/* Queue LoadLibraryW(dll_path) as an APC on a suspended thread.
   Returns 1 on success. The remote allocation is left for the child to read. */
int drover_queue_dll(HANDLE process, HANDLE thread, const wchar_t *dll_path);

#endif
