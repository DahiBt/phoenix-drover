#ifndef PHOENIX_DROVER_DROVER_H
#define PHOENIX_DROVER_DROVER_H

#include <windows.h>

/* Called from DllMain. Spawns the thread that reads drover.ini and installs hooks. */
void drover_start(HMODULE module);

#endif
