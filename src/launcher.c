#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0601

#include "inject.h"
#include "version.h"

#include <windows.h>
#include <shlobj.h>
#include <shellapi.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    wchar_t exe[1024];
    int ver[4];
    int nver;
    unsigned long long mtime;
} cand;

static cand g_best_dev;
static cand g_best_any;
static int g_have_dev;
static int g_have_any;

static void wide_to_utf8(const wchar_t *w, char *out, size_t cap) {
    if (cap == 0) {
        return;
    }
    out[0] = '\0';
    if (w != NULL) {
        WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)cap, NULL, NULL);
        out[cap - 1] = '\0';
    }
}

static void fail(const wchar_t *text) {
    MessageBoxW(NULL, text, L"Phoenix Drover", MB_OK | MB_ICONERROR);
}

static int file_exists(const wchar_t *path) {
    DWORD attr = GetFileAttributesW(path);
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

static unsigned long long file_mtime(const wchar_t *path) {
    WIN32_FILE_ATTRIBUTE_DATA info;
    ULARGE_INTEGER u;
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &info)) {
        return 0;
    }
    u.LowPart = info.ftLastWriteTime.dwLowDateTime;
    u.HighPart = info.ftLastWriteTime.dwHighDateTime;
    return u.QuadPart;
}

static const wchar_t *path_base(const wchar_t *path) {
    const wchar_t *base = path;
    const wchar_t *p;
    for (p = path; p != NULL && *p != L'\0'; p++) {
        if (*p == L'\\' || *p == L'/') {
            base = p + 1;
        }
    }
    return base != NULL ? base : L"";
}

static void parse_version(const wchar_t *path, int ver[4], int *nver) {
    const wchar_t *p = path;
    const wchar_t *mark = NULL;
    int acc = 0;
    int any = 0;
    int idx = 0;
    *nver = 0;
    memset(ver, 0, sizeof(int) * 4);
    if (path == NULL) {
        return;
    }
    while (*p != L'\0') {
        if (_wcsnicmp(p, L"phoenix-", 8) == 0) {
            mark = p + 8;
        } else if (_wcsnicmp(p, L"app-", 4) == 0) {
            mark = p + 4;
        }
        p++;
    }
    if (mark == NULL) {
        return;
    }
    for (; *mark != L'\0' && idx < 4; mark++) {
        if (*mark >= L'0' && *mark <= L'9') {
            any = 1;
            if (acc < 100000000) {
                acc = acc * 10 + (int)(*mark - L'0');
            }
        } else if (*mark == L'.' && any) {
            ver[idx++] = acc;
            acc = 0;
            any = 0;
        } else {
            break;
        }
    }
    if (any && idx < 4) {
        ver[idx++] = acc;
    }
    *nver = idx;
}

static int cmp_ver(const cand *a, const cand *b) {
    int n = a->nver > b->nver ? a->nver : b->nver;
    int i;
    for (i = 0; i < n; i++) {
        int av = i < a->nver ? a->ver[i] : 0;
        int bv = i < b->nver ? b->ver[i] : 0;
        if (av != bv) {
            return av > bv ? 1 : -1;
        }
    }
    return 0;
}

static int better(const cand *n, const cand *o) {
    int c = cmp_ver(n, o);
    if (c != 0) {
        return c > 0;
    }
    return n->mtime > o->mtime;
}

static void offer(const wchar_t *exe) {
    cand c;
    const wchar_t *base;
    if (!file_exists(exe)) {
        return;
    }
    memset(&c, 0, sizeof c);
    _snwprintf(c.exe, sizeof c.exe / sizeof c.exe[0], L"%s", exe);
    parse_version(exe, c.ver, &c.nver);
    c.mtime = file_mtime(exe);
    base = path_base(exe);
    if (_wcsicmp(base, L"DiscordDevelopment.exe") == 0) {
        if (!g_have_dev || better(&c, &g_best_dev)) {
            g_best_dev = c;
            g_have_dev = 1;
        }
    }
    if (!g_have_any || better(&c, &g_best_any)) {
        g_best_any = c;
        g_have_any = 1;
    }
}

static int read_runtime_name(const wchar_t *json_path, wchar_t *name, size_t cap) {
    HANDLE file;
    char buf[8192];
    DWORD got = 0;
    char *key;
    char *q1;
    char *q2;
    int n;
    if (cap == 0) {
        return 0;
    }
    name[0] = L'\0';
    file = CreateFileW(json_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        return 0;
    }
    if (!ReadFile(file, buf, sizeof buf - 1, &got, NULL)) {
        CloseHandle(file);
        return 0;
    }
    CloseHandle(file);
    buf[got] = '\0';
    key = strstr(buf, "\"runtime_executable\"");
    if (key == NULL) {
        return 0;
    }
    q1 = strchr(key + 20, '"');
    if (q1 == NULL) {
        return 0;
    }
    q1++;
    q2 = strchr(q1, '"');
    if (q2 == NULL || q2 == q1) {
        return 0;
    }
    *q2 = '\0';
    if (strchr(q1, '\\') != NULL || strchr(q1, '/') != NULL) {
        return 0;
    }
    n = MultiByteToWideChar(CP_UTF8, 0, q1, -1, name, (int)cap);
    return n > 0;
}

static void consider_dir(const wchar_t *dir) {
    wchar_t json[1100];
    wchar_t name[260];
    wchar_t exe[1100];
    static const wchar_t *fallback[] = {L"DiscordDevelopment.exe", L"DiscordCanary.exe", L"DiscordPTB.exe", L"Discord.exe", NULL};
    int i;
    _snwprintf(json, sizeof json / sizeof json[0], L"%s\\discord-packaging.json", dir);
    if (read_runtime_name(json, name, sizeof name / sizeof name[0])) {
        _snwprintf(exe, sizeof exe / sizeof exe[0], L"%s\\%s", dir, name);
        offer(exe);
        return;
    }
    _snwprintf(exe, sizeof exe / sizeof exe[0], L"%s\\discord_media_core.dll", dir);
    if (!file_exists(exe)) {
        return;
    }
    for (i = 0; fallback[i] != NULL; i++) {
        _snwprintf(exe, sizeof exe / sizeof exe[0], L"%s\\%s", dir, fallback[i]);
        if (file_exists(exe)) {
            offer(exe);
            return;
        }
    }
}

static void walk(const wchar_t *dir, int depth) {
    wchar_t pattern[1100];
    wchar_t child[1100];
    WIN32_FIND_DATAW fd;
    HANDLE find;
    consider_dir(dir);
    if (depth <= 0) {
        return;
    }
    _snwprintf(pattern, sizeof pattern / sizeof pattern[0], L"%s\\*", dir);
    find = FindFirstFileW(pattern, &fd);
    if (find == INVALID_HANDLE_VALUE) {
        return;
    }
    do {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            continue;
        }
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) {
            continue;
        }
        _snwprintf(child, sizeof child / sizeof child[0], L"%s\\%s", dir, fd.cFileName);
        walk(child, depth - 1);
    } while (FindNextFileW(find, &fd));
    FindClose(find);
}

static int find_phoenix(wchar_t *exe, size_t cap) {
    wchar_t local[MAX_PATH];
    static const wchar_t *roots[] = {L"DiscordPhoenix", L"DiscordDevelopment", L"DiscordCanary", L"DiscordPTB", L"Discord", L"Programs", NULL};
    DWORD n;
    int i;
    const cand *pick;
    n = GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        return 0;
    }
    for (i = 0; roots[i] != NULL; i++) {
        wchar_t root[MAX_PATH + 64];
        _snwprintf(root, sizeof root / sizeof root[0], L"%s\\%s", local, roots[i]);
        if (GetFileAttributesW(root) == INVALID_FILE_ATTRIBUTES) {
            continue;
        }
        walk(root, 3);
    }
    if (g_have_dev) {
        pick = &g_best_dev;
    } else if (g_have_any) {
        pick = &g_best_any;
    } else {
        return 0;
    }
    if (wcslen(pick->exe) + 1 > cap) {
        return 0;
    }
    wcscpy(exe, pick->exe);
    return 1;
}

static void append_arg(wchar_t *cmd, size_t cap, const wchar_t *arg) {
    size_t used = wcslen(cmd);
    size_t i;
    int quote = 0;
    if (used + 1 >= cap) {
        return;
    }
    cmd[used++] = L' ';
    cmd[used] = L'\0';
    for (i = 0; arg[i] != L'\0'; i++) {
        if (arg[i] == L' ' || arg[i] == L'\t' || arg[i] == L'"') {
            quote = 1;
            break;
        }
    }
    if (!quote) {
        _snwprintf(cmd + used, cap - used, L"%s", arg);
        return;
    }
    if (used + 1 >= cap) {
        return;
    }
    cmd[used++] = L'"';
    for (i = 0; arg[i] != L'\0' && used + 2 < cap; i++) {
        if (arg[i] == L'"') {
            cmd[used++] = L'\\';
        }
        cmd[used++] = arg[i];
    }
    if (used + 1 < cap) {
        cmd[used++] = L'"';
    }
    cmd[used] = L'\0';
}

static void launcher_log(const wchar_t *dir, const char *line) {
    wchar_t path[1100];
    HANDLE file;
    DWORD wrote = 0;
    _snwprintf(path, sizeof path / sizeof path[0], L"%s\\phoenix-drover.log", dir);
    file = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        return;
    }
    WriteFile(file, line, (DWORD)strlen(line), &wrote, NULL);
    CloseHandle(file);
}

static int launch(const wchar_t *exe, const wchar_t *dll, int argc, wchar_t **argv, int argi) {
    wchar_t cmd[32768];
    wchar_t dir[1024];
    wchar_t dll_dir[1024];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    const wchar_t *slash;
    char note[1600];
    char exe_utf[1200];
    int i;

    _snwprintf(cmd, sizeof cmd / sizeof cmd[0], L"\"%s\"", exe);
    for (i = argi; i < argc; i++) {
        append_arg(cmd, sizeof cmd / sizeof cmd[0], argv[i]);
    }
    _snwprintf(dir, sizeof dir / sizeof dir[0], L"%s", exe);
    slash = wcsrchr(dir, L'\\');
    if (slash == NULL) {
        fail(L"The Discord path has no directory.");
        return 1;
    }
    dir[slash - dir] = L'\0';
    _snwprintf(dll_dir, sizeof dll_dir / sizeof dll_dir[0], L"%s", dll);
    slash = wcsrchr(dll_dir, L'\\');
    if (slash != NULL) {
        dll_dir[slash - dll_dir] = L'\0';
    }
    wide_to_utf8(exe, exe_utf, sizeof exe_utf);
    snprintf(note, sizeof note, "launcher: phoenix-drover %s starting %s\r\n", PHOENIX_DROVER_VERSION, exe_utf);
    launcher_log(dll_dir, note);

    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessW(exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, dir, &si, &pi)) {
        wchar_t msg[512];
        _snwprintf(msg, sizeof msg / sizeof msg[0], L"CreateProcess failed (%lu).\n%s", GetLastError(), exe);
        fail(msg);
        return 1;
    }
    if (!drover_queue_dll(pi.hProcess, pi.hThread, dll)) {
        DWORD err = GetLastError();
        ResumeThread(pi.hThread);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        {
            wchar_t msg[256];
            _snwprintf(msg, sizeof msg / sizeof msg[0], L"Discord started, but Phoenix Drover could not be loaded (%lu).", err);
            fail(msg);
        }
        return 1;
    }
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE prev, LPSTR cmdline, int show) {
    wchar_t dll[1024];
    wchar_t exe[1024];
    int argc = 0;
    int argi = 1;
    LPWSTR *argv;
    DWORD n;
    (void)instance;
    (void)prev;
    (void)cmdline;
    (void)show;

    n = GetModuleFileNameW(NULL, dll, (DWORD)(sizeof dll / sizeof dll[0]));
    if (n == 0 || n >= sizeof dll / sizeof dll[0]) {
        fail(L"Could not locate the launcher path.");
        return 1;
    }
    {
        wchar_t *slash = wcsrchr(dll, L'\\');
        if (slash == NULL) {
            fail(L"Could not locate the launcher directory.");
            return 1;
        }
        wcscpy(slash + 1, L"phoenix-drover.dll");
    }
    if (!file_exists(dll)) {
        fail(L"phoenix-drover.dll is missing next to the launcher.");
        return 1;
    }
    argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv == NULL) {
        fail(L"Could not read the command line.");
        return 1;
    }
    if (argc >= 3 && _wcsicmp(argv[1], L"--drover-exe") == 0) {
        _snwprintf(exe, sizeof exe / sizeof exe[0], L"%s", argv[2]);
        argi = 3;
        if (!file_exists(exe)) {
            fail(L"--drover-exe does not point at a file.");
            LocalFree(argv);
            return 1;
        }
    } else if (!find_phoenix(exe, sizeof exe / sizeof exe[0])) {
        fail(L"No Discord Phoenix install was found under %LOCALAPPDATA% "
             L"(DiscordPhoenix, DiscordDevelopment, DiscordCanary, DiscordPTB, Discord, or Programs).");
        LocalFree(argv);
        return 1;
    }
    {
        int rc = launch(exe, dll, argc, argv, argi);
        LocalFree(argv);
        return rc;
    }
}
