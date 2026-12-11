#!/bin/bash
# Build the host unit tests and the Windows x64 launcher and DLL.
set -euo pipefail
cd "$(dirname "$0")"

mkdir -p build dist

echo "unit tests"
gcc -std=c11 -Wall -Wextra -Werror -O2 -o build/tests \
    tests/test_main.c \
    src/config.c \
    src/handshake.c \
    src/discover.c \
    src/cmdline.c
./build/tests

CC=x86_64-w64-mingw32-gcc
MINGW_FLAGS=(-std=c11 -O2 -Wall -Wextra -Isrc -Ithird_party/minhook/include)
OUR_WARN=(-Werror)
DLL_SRC=(
    src/dllmain.c
    src/drover.c
    src/inject.c
    src/config.c
    src/handshake.c
    src/discover.c
    src/cmdline.c
    third_party/minhook/src/buffer.c
    third_party/minhook/src/hook.c
    third_party/minhook/src/trampoline.c
    third_party/minhook/src/hde/hde64.c
)

echo "phoenix-drover.dll"
"$CC" "${MINGW_FLAGS[@]}" "${OUR_WARN[@]}" -shared -static -static-libgcc \
    -o dist/phoenix-drover.dll \
    "${DLL_SRC[@]}" \
    -lws2_32 -lwinhttp -ladvapi32 \
    -Wl,-s -Wl,--nxcompat -Wl,--dynamicbase

echo "phoenix-drover.exe"
"$CC" "${MINGW_FLAGS[@]}" "${OUR_WARN[@]}" -mwindows -static -static-libgcc \
    -o dist/phoenix-drover.exe \
    src/launcher.c src/inject.c \
    -lshell32 -lws2_32 \
    -Wl,-s -Wl,--nxcompat -Wl,--dynamicbase

echo "import check"
python3 - << 'PY'
import subprocess, sys
bad = []
for path in ("dist/phoenix-drover.dll", "dist/phoenix-drover.exe"):
    out = subprocess.check_output(["x86_64-w64-mingw32-objdump", "-p", path], text=True, errors="replace")
    names = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("DLL Name:"):
            names.append(line.split(":", 1)[1].strip().lower())
    print(path + ": " + ", ".join(names))
    for n in names:
        if n.startswith("libgcc") or n.startswith("libwinpthread") or n.startswith("libstdc"):
            bad.append(f"{path} imports {n}")
if bad:
    print("\n".join(bad))
    sys.exit(1)
PY

cp installer/install.ps1 installer/uninstall.ps1 drover.ini.example README.md dist/
(
    cd dist
    sha256sum phoenix-drover.dll phoenix-drover.exe install.ps1 uninstall.ps1 drover.ini.example README.md > SHA256SUMS
)
echo "SHA-256"
cat dist/SHA256SUMS
