// somguard: test-copy guard for Middle-earth: Shadow of Mordor (Steam build 7348332).
// Loaded as bink2w64.dll in a COPIED install; forwards all 83 Bink exports to bink2w64_.dll.
//
// Game mode (somguard.ini next to this DLL, mode=game):
//   * refuses to run outside allowed_root, inside a steamapps folder, on another exe build,
//     or without steam_appid.txt = 241930;
//   * patches the exe's own imports:
//       SteamRemoteStorage()            -> sandboxed proxy (cloud files live in <sandbox>\cloud)
//       SteamAPI_RestartAppIfNecessary  -> false (never relaunch the real install through Steam)
//       SHGetFolderPathA                -> Documents / AppData / LocalAppData redirected to sandbox
//       ws2_32 connect/sendto/getaddrinfo/gethostbyname -> fail for anything but loopback
//   * hooks ntdll NtCreateFile/NtOpenFile/NtDeleteFile/NtSetInformationFile for the whole
//     process: any write-intent access to a protected path terminates the game (0xC0DE0010).
//   * optional read-only probe (probe=1) and spawn log (spawnlog=1: logs CPlayerObj/NPC creation stacks).
//   * optional ONE-SHOT behaviour test (spawntest=1): spawns one extra NPC next to the player (see below);
//     with movetest=1 it also moves that NPC on a circle around the player for 80 s.
// Test mode (env SOMGUARD_TEST=1, SOMGUARD_INI=<ini>, mode=test): ntdll hooks with the ini's
//   protected paths only; no exe checks, no import patches; test entry points exported.
//
// Exit codes: 0xC0DE0001 config, 0002 location, 0003 exe build, 0004 steam_appid.txt,
// 0005 ntdll layout, 0006 import missing, 0007 real paths not derivable, 0008 sandbox placement,
// 0010 protected write, 0021 unexpected ISteamRemoteStorage slot.

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WINSOCK_DEPRECATED_NO_WARNINGS  // the game itself imports gethostbyname; we must wrap it
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdarg.h>
#include <math.h>
#include <intrin.h>
#pragma intrinsic(_ReturnAddress)
#include <wchar.h>
#include <string>
#include <vector>
#include <utility>
#include <algorithm>

#include "forwarders.h"

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "shell32.lib")

#define EXPORT_C extern "C" __declspec(dllexport)

namespace {

constexpr DWORD kExitConfig = 0xC0DE0001, kExitLocation = 0xC0DE0002, kExitExe = 0xC0DE0003,
                kExitAppId = 0xC0DE0004, kExitNtdll = 0xC0DE0005, kExitImport = 0xC0DE0006,
                kExitRealPaths = 0xC0DE0007, kExitSandbox = 0xC0DE0008, kExitProtected = 0xC0DE0010,
                kExitSlot = 0xC0DE0021;

// ---------------------------------------------------------------- state
bool g_testMode = false;
// Mod mode (mode=mod in the ini next to the dll, installed into the real game folder by install.ps1):
// the game's own folder is allowed; saves are a session copy in <x64>\somcoop\session (seeded from the
// player's real save, or for an invited player from the host's save); a different exe build turns the mod off.
bool g_modMode = false, g_modOff = false;
unsigned long long g_joinLobby = 0;      // from Steam's "+connect_lobby <id>" (this player was invited)
// Owner (2026-11-21): never reset or overwrite anyone's saves, settings or language. So in mod mode only an
// invited player's cloud save is redirected (to a separate co-op slot holding the host's world); everyone else
// plays their real save exactly as without the mod (with a dated backup per start), and Documents is never
// redirected.
bool g_modRedirect = false;
// Session window (session_ui=1, 2026-12-06; owner: "host game / join game with a room id"). Steam invites did not
// reach a friend's new account (its game never got an answer from Steam's lobby service), so a game started
// without an invite shows a small window first: Play alone / Host (shows a room code = the host's Steam account id
// with a check digit) / Join (type the code). Joining connects straight to the host over Steam P2P, no lobby.
unsigned long long g_joinRoom = 0;     // the host's SteamID64 from a room code
bool g_sessionUi = false, g_soloOnly = false, g_hostRoom = false, g_npcAuto = false;
HANDLE g_sessionEvt = nullptr;         // set once the player chose (manual reset)
std::wstring g_userdataLate;           // Steam userdata: protected only once this game joins someone
bool IsJoiner() { return g_joinLobby != 0 || g_joinRoom != 0; }
HANDLE g_log = INVALID_HANDLE_VALUE;
SRWLOCK g_logLock = SRWLOCK_INIT;
ULONGLONG g_t0 = 0;
LONG g_watchLines = 0;
std::wstring g_allowedRoot;              // normalized, lowercase, no trailing backslash
std::wstring g_sandbox;                  // as configured (case kept), no trailing backslash
std::wstring g_sandboxNorm;
std::vector<std::wstring> g_protected;   // normalized
std::vector<std::pair<std::wstring, std::wstring>> g_devices;  // "\device\harddiskvolume3" -> "d:"
thread_local int t_inHook = 0;

// ---------------------------------------------------------------- logging
void LogV(const wchar_t* fmt, va_list ap) {
    if (g_log == INVALID_HANDLE_VALUE) return;
    wchar_t w[2048];
    int n = _snwprintf_s(w, _TRUNCATE, L"[%8llu ms t%05lu] ", GetTickCount64() - g_t0, GetCurrentThreadId());
    if (n < 0) n = 0;
    _vsnwprintf_s(w + n, 2048 - n - 2, _TRUNCATE, fmt, ap);
    wcscat_s(w, L"\r\n");
    char u[6144];
    int len = WideCharToMultiByte(CP_UTF8, 0, w, -1, u, sizeof(u), nullptr, nullptr);
    if (len <= 1) return;
    AcquireSRWLockExclusive(&g_logLock);
    ++t_inHook;  // our own log writes must not be judged by the hooks
    DWORD wr = 0;
    WriteFile(g_log, u, (DWORD)(len - 1), &wr, nullptr);
    --t_inHook;
    ReleaseSRWLockExclusive(&g_logLock);
}
void Log(const wchar_t* fmt, ...) { va_list ap; va_start(ap, fmt); LogV(fmt, ap); va_end(ap); }

[[noreturn]] void Fatal(DWORD code, const wchar_t* fmt, ...) {
    va_list ap; va_start(ap, fmt);
    wchar_t buf[1600];
    _vsnwprintf_s(buf, _TRUNCATE, fmt, ap);
    va_end(ap);
    Log(L"FATAL 0x%08lX %s", code, buf);
    if (g_log != INVALID_HANDLE_VALUE) { ++t_inHook; FlushFileBuffers(g_log); --t_inHook; }
    TerminateProcess(GetCurrentProcess(), code);
    for (;;) Sleep(INFINITE);
}

// ---------------------------------------------------------------- paths
std::wstring Lower(std::wstring s) {
    for (auto& c : s) { if (c == L'/') c = L'\\'; c = (wchar_t)towlower(c); }
    while (s.size() > 3 && s.back() == L'\\') s.pop_back();
    return s;
}

// Turn any Win32 or NT path form into "x:\dir\file" lowercase (best effort).
std::wstring Normalize(std::wstring p) {
    for (auto& c : p) if (c == L'/') c = L'\\';
    auto starts = [&](const wchar_t* pre) { return _wcsnicmp(p.c_str(), pre, wcslen(pre)) == 0; };
    if (starts(L"\\??\\") || starts(L"\\\\?\\") || starts(L"\\\\.\\")) p.erase(0, 4);
    else if (starts(L"\\DosDevices\\")) p.erase(0, 12);
    else if (starts(L"\\GLOBAL??\\")) p.erase(0, 10);
    if (_wcsnicmp(p.c_str(), L"\\device\\", 8) == 0) {
        std::wstring low = Lower(p);
        for (auto& d : g_devices) {
            const auto& dev = d.first;
            if (low.compare(0, dev.size(), dev) == 0 && (low.size() == dev.size() || low[dev.size()] == L'\\')) {
                p = d.second + p.substr(dev.size());
                break;
            }
        }
    }
    if (p.size() >= 2 && p[1] == L':') {
        wchar_t full[MAX_PATH * 4];
        DWORD n = GetFullPathNameW(p.c_str(), (DWORD)_countof(full), full, nullptr);  // string-only: . and ..
        if (n > 0 && n < _countof(full)) p = full;
        if (p.find(L'~') != std::wstring::npos) {  // 8.3 short names: expand (queries pass through hooks)
            wchar_t lng[MAX_PATH * 4];
            ++t_inHook;
            DWORD m = GetLongPathNameW(p.c_str(), lng, (DWORD)_countof(lng));
            if (m == 0 || m >= _countof(lng)) {
                size_t cut = p.find_last_of(L'\\');
                if (cut != std::wstring::npos) {
                    std::wstring parent = p.substr(0, cut);
                    m = GetLongPathNameW(parent.c_str(), lng, (DWORD)_countof(lng));
                    if (m > 0 && m < _countof(lng)) p = std::wstring(lng) + p.substr(cut);
                }
            } else {
                p = lng;
            }
            --t_inHook;
        }
    }
    return Lower(p);
}

bool Under(const std::wstring& path, const std::wstring& root) {
    if (root.empty() || path.size() < root.size()) return false;
    if (path.compare(0, root.size(), root) != 0) return false;
    return path.size() == root.size() || path[root.size()] == L'\\' || root.back() == L'\\';
}

const std::wstring* ProtectedHit(const std::wstring& norm) {
    for (auto& p : g_protected) if (Under(norm, p)) return &p;
    if (g_modRedirect && !g_userdataLate.empty() && Under(norm, g_userdataLate)) return &g_userdataLate;
    return nullptr;
}

void BuildDeviceTable() {
    for (wchar_t d = L'A'; d <= L'Z'; ++d) {
        wchar_t drive[3] = {d, L':', 0}, target[512];
        if (QueryDosDeviceW(drive, target, 512)) {
            g_devices.emplace_back(Lower(target), std::wstring(1, (wchar_t)towlower(d)) + L":");
        }
    }
}

std::wstring PathFromHandle(HANDLE h) {
    wchar_t buf[MAX_PATH * 4];
    ++t_inHook;
    DWORD n = GetFinalPathNameByHandleW(h, buf, (DWORD)_countof(buf), FILE_NAME_NORMALIZED | VOLUME_NAME_NT);
    --t_inHook;
    if (n == 0 || n >= _countof(buf)) return L"";
    return buf;
}

std::wstring PathFromOA(POBJECT_ATTRIBUTES oa) {
    if (!oa || !oa->ObjectName || !oa->ObjectName->Buffer) return L"";
    std::wstring name(oa->ObjectName->Buffer, oa->ObjectName->Length / sizeof(wchar_t));
    if (oa->RootDirectory) {
        std::wstring root = PathFromHandle(oa->RootDirectory);
        if (root.empty()) return L"<unresolved-root>\\" + name;
        if (!name.empty()) root += L"\\" + name;
        return root;
    }
    return name;
}

// ---------------------------------------------------------------- ntdll hooks
typedef NTSTATUS(NTAPI* NtCreateFile_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PLARGE_INTEGER,
                                        ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS(NTAPI* NtOpenFile_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, ULONG, ULONG);
typedef NTSTATUS(NTAPI* NtDeleteFile_t)(POBJECT_ATTRIBUTES);
typedef NTSTATUS(NTAPI* NtSetInformationFile_t)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);

NtCreateFile_t o_NtCreateFile;
NtOpenFile_t o_NtOpenFile;
NtDeleteFile_t o_NtDeleteFile;
NtSetInformationFile_t o_NtSetInformationFile;

constexpr ACCESS_MASK kWriteMask = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
                                   DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL | MAXIMUM_ALLOWED;
constexpr ULONG kFileOpen = 1, kDeleteOnClose = 0x00001000;

void Judge(const wchar_t* api, const std::wstring& raw, ACCESS_MASK access, ULONG disposition, ULONG options) {
#ifdef SOMGUARD_NO_PROTECT
    (void)api; (void)raw; (void)access; (void)disposition; (void)options;
    return;
#else
    bool write = (access & kWriteMask) || disposition != kFileOpen || (options & kDeleteOnClose);
    if (!write) return;
    std::wstring norm = Normalize(raw);
    if (const std::wstring* hit = ProtectedHit(norm))
        Fatal(kExitProtected, L"%s write-intent on protected path \"%s\" (rule \"%s\", access 0x%08lX, disposition %lu, options 0x%08lX)",
              api, raw.c_str(), hit->c_str(), access, disposition, options);
    if (!Under(norm, g_sandboxNorm) && !Under(norm, g_allowedRoot) && InterlockedIncrement(&g_watchLines) <= 500)
        Log(L"WATCH %s write-intent outside lab: %s", api, raw.c_str());
#endif
}

NTSTATUS NTAPI Hk_NtCreateFile(PHANDLE h, ACCESS_MASK a, POBJECT_ATTRIBUTES oa, PIO_STATUS_BLOCK io, PLARGE_INTEGER al,
                               ULONG attr, ULONG share, ULONG disp, ULONG opt, PVOID ea, ULONG eal) {
    if (t_inHook == 0) {
        ++t_inHook;
        Judge(L"NtCreateFile", PathFromOA(oa), a, disp, opt);
        --t_inHook;
    }
    return o_NtCreateFile(h, a, oa, io, al, attr, share, disp, opt, ea, eal);
}

NTSTATUS NTAPI Hk_NtOpenFile(PHANDLE h, ACCESS_MASK a, POBJECT_ATTRIBUTES oa, PIO_STATUS_BLOCK io, ULONG share, ULONG opt) {
    if (t_inHook == 0) {
        ++t_inHook;
        Judge(L"NtOpenFile", PathFromOA(oa), a, kFileOpen, opt);
        --t_inHook;
    }
    return o_NtOpenFile(h, a, oa, io, share, opt);
}

NTSTATUS NTAPI Hk_NtDeleteFile(POBJECT_ATTRIBUTES oa) {
    if (t_inHook == 0) {
        ++t_inHook;
        Judge(L"NtDeleteFile", PathFromOA(oa), DELETE, kFileOpen, 0);
        --t_inHook;
    }
    return o_NtDeleteFile(oa);
}

NTSTATUS NTAPI Hk_NtSetInformationFile(HANDLE h, PIO_STATUS_BLOCK io, PVOID info, ULONG len, ULONG cls) {
    // 10 FileRenameInformation, 11 FileLinkInformation, 65 RenameEx, 72 LinkEx, 13/64 disposition
    if (t_inHook == 0 && info && (cls == 10 || cls == 11 || cls == 65 || cls == 72 || cls == 13 || cls == 64)) {
        ++t_inHook;
        Judge(L"NtSetInformationFile(source)", PathFromHandle(h), DELETE, kFileOpen, 0);
        if ((cls == 10 || cls == 11 || cls == 65 || cls == 72) && len >= 24) {
            auto* p = (BYTE*)info;
            HANDLE root = *(HANDLE*)(p + 8);
            ULONG nameLen = *(ULONG*)(p + 16);
            if (nameLen <= len - 20) {
                std::wstring name((wchar_t*)(p + 20), nameLen / sizeof(wchar_t));
                if (root) {
                    std::wstring r = PathFromHandle(root);
                    name = (r.empty() ? L"<unresolved-root>" : r) + L"\\" + name;
                }
                Judge(L"NtSetInformationFile(target)", name, FILE_WRITE_DATA, 2 /*FILE_CREATE*/, 0);
            }
        }
        --t_inHook;
    }
    return o_NtSetInformationFile(h, io, info, len, cls);
}

// x64 syscall stub (Windows 10/11): mov r10,rcx; mov eax,id; test byte ptr [7FFE0308],1; jne +3; syscall; ret; int 2e; ret
const int kStubPattern[24] = {0x4C, 0x8B, 0xD1, 0xB8, -1, -1, -1, -1, 0xF6, 0x04, 0x25, 0x08,
                              0x03, 0xFE, 0x7F, 0x01, 0x75, 0x03, 0x0F, 0x05, 0xC3, 0xCD, 0x2E, 0xC3};

BYTE* g_tramp = nullptr;
int g_trampUsed = 0;

void* HookStub(const char* name, void* hook) {
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    auto* fn = (BYTE*)GetProcAddress(nt, name);
    if (!fn) Fatal(kExitNtdll, L"ntdll!%S not found", name);
    for (int i = 0; i < 24; ++i)
        if (kStubPattern[i] >= 0 && fn[i] != (BYTE)kStubPattern[i])
            Fatal(kExitNtdll, L"ntdll!%S is not a plain syscall stub (byte %d = %02X); refusing to guess", name, i, fn[i]);
    if (!g_tramp) {
        g_tramp = (BYTE*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!g_tramp) Fatal(kExitNtdll, L"VirtualAlloc for trampolines failed");
    }
    BYTE* t = g_tramp + g_trampUsed;
    memcpy(t, fn, 24);
    g_trampUsed += 32;
    BYTE patch[12] = {0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0};  // mov rax, imm64; jmp rax
    memcpy(patch + 2, &hook, 8);
    DWORD old = 0;
    if (!VirtualProtect(fn, sizeof(patch), PAGE_EXECUTE_READWRITE, &old)) Fatal(kExitNtdll, L"VirtualProtect %S", name);
    memcpy(fn, patch, sizeof(patch));
    VirtualProtect(fn, sizeof(patch), old, &old);
    FlushInstructionCache(GetCurrentProcess(), fn, sizeof(patch));
    return t;
}

void InstallNtHooks() {
    o_NtCreateFile = (NtCreateFile_t)HookStub("NtCreateFile", (void*)&Hk_NtCreateFile);
    o_NtOpenFile = (NtOpenFile_t)HookStub("NtOpenFile", (void*)&Hk_NtOpenFile);
    o_NtDeleteFile = (NtDeleteFile_t)HookStub("NtDeleteFile", (void*)&Hk_NtDeleteFile);
    o_NtSetInformationFile = (NtSetInformationFile_t)HookStub("NtSetInformationFile", (void*)&Hk_NtSetInformationFile);
    Log(L"ntdll hooks installed (4)");
}

// ---------------------------------------------------------------- sandboxed ISteamRemoteStorage (v012)
// Verified game usage (decompiled callers DF93F0/DF94D0/DF9450/DF9490): slot 0 FileWrite(name,data,size),
// slot 1 FileRead(name,buf,size), slot 3 FileDelete(name), slot 12 GetFileSize(name). Every other slot is fatal.
struct ProxyRS { void** vtbl; void* real; };
ProxyRS g_proxy{};
void* (*o_SteamRemoteStorage)() = nullptr;

std::wstring CloudPath(const char* name) {
    std::wstring s;
    const char* c0 = name ? name : "";
    while (*c0 == '\\' || *c0 == '/') ++c0;  // the game asks for "\GameData.sav"; Steam stores "GameData.sav"
    for (const char* c = c0; *c; ++c) {
        char ch = *c;
        bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-';
        s += ok ? (wchar_t)ch : L'_';
    }
    if (s.empty() || s == L"." || s == L"..") s = L"_";
    return g_sandbox + L"\\cloud\\" + s;
}

volatile LONG g_cloudWrites = 0;  // the probe waits for the first save (the game entering a world)

bool RS_FileWrite(ProxyRS*, const char* name, const void* data, int size) {
    InterlockedIncrement(&g_cloudWrites);
    if (size < 0 || (!data && size > 0)) return false;
    std::wstring p = CloudPath(name), tmp = p + L".tmp";
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { Log(L"CLOUD FileWrite \"%S\" open failed %lu", name, GetLastError()); return false; }
    DWORD wr = 0;
    BOOL ok = WriteFile(h, data, (DWORD)size, &wr, nullptr) && wr == (DWORD)size;
    CloseHandle(h);
    ok = ok && MoveFileExW(tmp.c_str(), p.c_str(), MOVEFILE_REPLACE_EXISTING);
    Log(L"CLOUD FileWrite \"%S\" %d bytes -> sandbox (%s)", name, size, ok ? L"ok" : L"FAILED");
    return ok != FALSE;
}

bool WaitForHostSave();   // lobby section: invited player waits for the host's save (pumping Steam)
// Mod mode: make sure the session save exists before the game reads it. Invited player: the host's save
// (sent over Steam P2P). Otherwise, or if that fails: a copy of this player's own real save, read once through
// the real ISteamRemoteStorage (slot 12 GetFileSize, slot 1 FileRead); the real save is never written.
typedef int (*RealSize_t)(void*, const char*);
typedef int (*RealRead_t)(void*, const char*, void*, int);
void EnsureSessionSave(const char* name) {
    if (!g_modMode) return;
    std::wstring p = CloudPath(name);
    if (GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES) return;
    if (IsJoiner() && WaitForHostSave() && GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES) return;
    if (!g_proxy.real) return;
    void** vt = *(void***)g_proxy.real;
    int size = ((RealSize_t)vt[12])(g_proxy.real, name);
    if (size <= 0 || size > (64 << 20)) { Log(L"SESSION no real \"%S\" to seed from (size %d)", name, size); return; }
    std::vector<char> buf((size_t)size);
    int got = ((RealRead_t)vt[1])(g_proxy.real, name, buf.data(), size);
    if (got != size) { Log(L"SESSION reading the real \"%S\" failed (%d of %d)", name, got, size); return; }
    HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD wr = 0;
    bool ok = h != INVALID_HANDLE_VALUE && WriteFile(h, buf.data(), (DWORD)size, &wr, nullptr) && wr == (DWORD)size;
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    Log(L"SESSION seeded \"%S\" from this player's real save (%d bytes, %s); the real save is not written", name, size, ok ? L"ok" : L"FAILED");
}

int RS_FileRead(ProxyRS*, const char* name, void* buf, int size) {
    if (size <= 0 || !buf) return 0;
    EnsureSessionSave(name);
    HANDLE h = CreateFileW(CloudPath(name).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { Log(L"CLOUD FileRead \"%S\" missing", name); return 0; }
    DWORD rd = 0;
    ReadFile(h, buf, (DWORD)size, &rd, nullptr);
    CloseHandle(h);
    Log(L"CLOUD FileRead \"%S\" %lu bytes <- sandbox", name, rd);
    return (int)rd;
}

bool RS_FileDelete(ProxyRS*, const char* name) {
    BOOL ok = DeleteFileW(CloudPath(name).c_str());
    Log(L"CLOUD FileDelete \"%S\" (%s)", name, ok ? L"deleted" : L"not present");
    return ok != FALSE;
}

int RS_GetFileSize(ProxyRS*, const char* name) {
    EnsureSessionSave(name);
    WIN32_FILE_ATTRIBUTE_DATA fa;
    int sz = GetFileAttributesExW(CloudPath(name).c_str(), GetFileExInfoStandard, &fa) ? (int)fa.nFileSizeLow : 0;
    Log(L"CLOUD GetFileSize \"%S\" = %d", name, sz);
    return sz;
}

template <int N> void* RS_Unexpected(ProxyRS*) {
    Fatal(kExitSlot, L"game called ISteamRemoteStorage slot %d, which the guard does not implement", N);
}

template <int... I> constexpr auto MakeSlots(std::integer_sequence<int, I...>) {
    struct T { void* v[sizeof...(I)]; };
    return T{{(void*)&RS_Unexpected<I>...}};
}
auto g_slotTable = MakeSlots(std::make_integer_sequence<int, 64>{});

void InitProxy(void* real) {
    g_slotTable.v[0] = (void*)&RS_FileWrite;
    g_slotTable.v[1] = (void*)&RS_FileRead;
    g_slotTable.v[3] = (void*)&RS_FileDelete;
    g_slotTable.v[12] = (void*)&RS_GetFileSize;
    g_proxy.vtbl = g_slotTable.v;
    g_proxy.real = real;
}

// Mod mode, real save (not invited): read the player's real save through the real interface (the game asks
// for "\GameData.sav"). Used for the per-start backup and for sending the host's world to the friend.
bool ReadRealSave(void* real, std::vector<BYTE>& out) {
    if (!real) return false;
    void** vt = *(void***)real;
    const char* name = "\\GameData.sav";
    int size = ((int (*)(void*, const char*))vt[12])(real, name);
    if (size <= 0 || size > (64 << 20)) return false;
    out.resize((size_t)size);
    return ((int (*)(void*, const char*, void*, int))vt[1])(real, name, out.data(), size) == size;
}
// Once per start: a dated copy of the real save in <x64>\somcoop\backups (newest 10 kept).
void BackupRealSaveOnce(void* real) {
    static bool done = false;
    if (done) return;
    done = true;
    std::vector<BYTE> buf;
    if (!ReadRealSave(real, buf)) { Log(L"BACKUP no real save to back up yet"); return; }
    std::wstring dir = g_sandbox.substr(0, g_sandbox.find_last_of(L'\\')) + L"\\backups";
    CreateDirectoryW(dir.c_str(), nullptr);
    SYSTEMTIME t; GetLocalTime(&t);
    wchar_t name[64];
    swprintf_s(name, L"GameData-%04u%02u%02u-%02u%02u%02u.sav", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
    std::wstring p = dir + L"\\" + name;
    HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD wr = 0;
    bool ok = h != INVALID_HANDLE_VALUE && WriteFile(h, buf.data(), (DWORD)buf.size(), &wr, nullptr) && wr == buf.size();
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    Log(L"BACKUP real save copied to %s (%zu bytes, %s)", p.c_str(), buf.size(), ok ? L"ok" : L"FAILED");
    std::vector<std::wstring> files;   // keep the newest 10 (names sort by date)
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW((dir + L"\\GameData-*.sav").c_str(), &fd);
    if (f != INVALID_HANDLE_VALUE) { do { files.push_back(fd.cFileName); } while (FindNextFileW(f, &fd)); FindClose(f); }
    std::sort(files.begin(), files.end());
    for (size_t i = 0; i + 10 < files.size(); ++i) DeleteFileW((dir + L"\\" + files[i]).c_str());
}

// ---------------------------------------------------------------- session window (session_ui=1)
// Room code: Steam account id (32 bits) + 3-bit check, 7 characters of Crockford base32 shown as "XXX-XXXX".
// Typing is forgiving: case, spaces and dashes ignored, O read as 0, I and L as 1.
const char kRoomAlpha[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
unsigned RoomChk(unsigned id) { return ((id * 2654435761u) >> 29) & 7u; }
void RoomEncode(unsigned id, wchar_t out[9]) {
    unsigned long long v = ((unsigned long long)id << 3) | RoomChk(id);
    wchar_t c[7];
    for (int i = 6; i >= 0; --i) { c[i] = (wchar_t)kRoomAlpha[v & 31]; v >>= 5; }
    out[0] = c[0]; out[1] = c[1]; out[2] = c[2]; out[3] = L'-';
    out[4] = c[3]; out[5] = c[4]; out[6] = c[5]; out[7] = c[6]; out[8] = 0;
}
bool RoomDecode(const wchar_t* s, unsigned* id) {
    unsigned long long v = 0;
    int n = 0;
    for (; s && *s; ++s) {
        wchar_t ch = *s;
        if (ch == L'-' || ch == L' ' || ch == L'\t') continue;
        if (ch >= L'a' && ch <= L'z') ch = (wchar_t)(ch - 32);
        if (ch == L'O') ch = L'0';
        if (ch == L'I' || ch == L'L') ch = L'1';
        int k = -1;
        for (int i = 0; i < 32; ++i) if ((wchar_t)kRoomAlpha[i] == ch) k = i;
        if (k < 0 || ++n > 7) return false;
        v = v * 32 + (unsigned)k;
    }
    if (n != 7) return false;
    unsigned i = (unsigned)(v >> 3);
    if (i == 0 || (unsigned)(v & 7) != RoomChk(i)) return false;
    *id = i;
    return true;
}
unsigned long long RoomSteamId(unsigned account) { return 0x0110000100000000ull | account; }
// This PC's Steam account id (Steam writes it to the registry while it runs).
unsigned RoomOwnAccount() {
    DWORD v = 0, sz = sizeof(v);
    if (RegGetValueW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", L"ActiveUser", RRF_RT_REG_DWORD, nullptr, &v, &sz) == ERROR_SUCCESS) return v;
    return 0;
}
extern int g_npcRole;
extern bool g_npcNoSpawn;
void NpcInputsHookInstall();
bool InstallEntryHook(ULONG_PTR fn, const BYTE* prologue, int len, void* hook, void** tramp);
enum { kSessPending = 0, kSessAlone = 1, kSessHost = 2, kSessJoin = 3 };
volatile LONG g_sessionChoice = kSessPending;
HWND g_sessWnd = nullptr, g_sessText = nullptr, g_sessEdit = nullptr, g_sessStatus = nullptr;
HWND g_sessBtn[6] = {};   // 0 alone, 1 host, 2 join, 3 copy, 4 continue, 5 ok
wchar_t g_sessCode[9] = {};
int g_sessMode = 0;   // what the window shows (Enter picks the matching action)
enum { kIdAlone = 101, kIdHost, kIdJoin, kIdCopy, kIdContinue, kIdOk, kIdEdit };
constexpr UINT kSessMsgStatus = WM_APP + 1, kSessMsgDone = WM_APP + 2;
// The choice; applied before the event lets the game's thread go on.
void SessionChoose(LONG c, unsigned long long host) {
    if (InterlockedCompareExchange(&g_sessionChoice, c, kSessPending) != kSessPending) return;
    if (c == kSessJoin) {
        g_joinRoom = host;
        g_modRedirect = true;   // the host's world in the co-op slot; this player's real save is never written
        if (g_npcAuto) { g_npcRole = 2; g_npcNoSpawn = true; }   // kNpcRoleJoin
        NpcInputsHookInstall();
    } else if (c == kSessAlone) g_soloOnly = true;
    else g_hostRoom = true;
    Log(L"SESSION window: %s", c == kSessJoin ? L"JOIN with a room code" : c == kSessHost ? L"HOST (room code shown)" : L"PLAY ALONE (no co-op this time)");
    if (c == kSessJoin) Log(L"ROOM host SteamID %llu", host);
    SetEvent(g_sessionEvt);
}
void SessCopyCode(HWND w) {
    if (!OpenClipboard(w)) return;
    EmptyClipboard();
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, sizeof(g_sessCode));
    if (h) { void* q = GlobalLock(h); memcpy(q, g_sessCode, sizeof(g_sessCode)); GlobalUnlock(h); if (!SetClipboardData(CF_UNICODETEXT, h)) GlobalFree(h); }
    CloseClipboard();
}
void SessShow(int mode) {   // 0 choose, 1 host code, 2 joining, 3 finished (ok button)
    g_sessMode = mode;
    int show[6] = {mode == 0, mode == 0, mode == 0, mode == 1, mode == 1, mode == 3};
    for (int i = 0; i < 6; ++i) ShowWindow(g_sessBtn[i], show[i] ? SW_SHOW : SW_HIDE);
    ShowWindow(g_sessEdit, mode == 0 ? SW_SHOW : SW_HIDE);
}
LRESULT CALLBACK SessWndProc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_COMMAND:
        // Enter (IDOK): no default button (lab run 81: Enter after typing a code pressed "Host"); act on what is shown.
        if (LOWORD(wp) == IDOK) {
            if (g_sessMode == 0) { if (GetWindowTextLengthW(g_sessEdit) > 0) SendMessageW(w, WM_COMMAND, kIdJoin, 0); return 0; }
            if (g_sessMode == 1) { SendMessageW(w, WM_COMMAND, kIdContinue, 0); return 0; }
            if (g_sessMode == 3) { SendMessageW(w, WM_COMMAND, kIdOk, 0); return 0; }
            return 0;
        }
        if (LOWORD(wp) == IDCANCEL) return 0;   // Esc does not choose anything
        switch (LOWORD(wp)) {
        case kIdAlone: SessionChoose(kSessAlone, 0); DestroyWindow(w); return 0;
        case kIdHost: {
            unsigned acc = RoomOwnAccount();
            if (!acc) { SetWindowTextW(g_sessStatus, L"Steam is not running or not signed in: hosting needs Steam."); return 0; }
            RoomEncode(acc, g_sessCode);
            wchar_t t[256];
            swprintf_s(t, L"Your room code:   %s\r\n\r\nLoad into the world, then send this code to your friend. They start the game, choose Join and type it.", g_sessCode);
            SetWindowTextW(g_sessText, t);
            SessCopyCode(w);
            SetWindowTextW(g_sessStatus, L"The code is copied to the clipboard.");
            SessShow(1);
            return 0;
        }
        case kIdCopy: SessCopyCode(w); SetWindowTextW(g_sessStatus, L"Copied again."); return 0;
        case kIdContinue: SessionChoose(kSessHost, 0); DestroyWindow(w); return 0;
        case kIdJoin: {
            wchar_t code[32] = {};
            GetWindowTextW(g_sessEdit, code, 31);
            unsigned acc = 0;
            if (!RoomDecode(code, &acc)) { SetWindowTextW(g_sessStatus, L"That room code is not valid. It looks like ABC-1234 (8 characters)."); return 0; }
            if (acc == RoomOwnAccount()) { SetWindowTextW(g_sessStatus, L"That is your own room code: your friend needs to send you theirs."); return 0; }
            SetWindowTextW(g_sessText, L"Joining your friend's game...");
            SetWindowTextW(g_sessStatus, L"Connecting to the host. Their game must be in the world. This can take up to 2 minutes.");
            SessShow(2);
            SessionChoose(kSessJoin, RoomSteamId(acc));
            return 0;
        }
        case kIdOk: DestroyWindow(w); return 0;
        }
        break;
    case kSessMsgStatus: {
        wchar_t* t = (wchar_t*)lp;
        SetWindowTextW(g_sessStatus, t);
        free(t);
        return 0;
    }
    case kSessMsgDone:
        if (wp) { DestroyWindow(w); return 0; }
        SetWindowTextW(g_sessText, L"Could not join.");
        SessShow(3);
        return 0;
    case WM_CLOSE:
        if (g_sessionChoice == kSessPending) SessionChoose(kSessAlone, 0);
        DestroyWindow(w);
        return 0;
    case WM_DESTROY:
        g_sessWnd = nullptr;
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}
DWORD WINAPI SessionThread(void* mod) {
    HINSTANCE hi = (HINSTANCE)mod;
    WNDCLASSW wc{};
    wc.lpfnWndProc = SessWndProc; wc.hInstance = hi; wc.lpszClassName = L"SomCoopSession";
    wc.hCursor = LoadCursorW(nullptr, (LPCWSTR)IDC_ARROW); wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    RegisterClassW(&wc);
    int W = 520, H = 250;
    HWND w = CreateWindowExW(WS_EX_TOPMOST | WS_EX_DLGMODALFRAME, wc.lpszClassName, L"Shadow of Mordor co-op",
                             WS_CAPTION | WS_SYSMENU | WS_VISIBLE, (GetSystemMetrics(SM_CXSCREEN) - W) / 2, (GetSystemMetrics(SM_CYSCREEN) - H) / 2, W, H, nullptr, nullptr, hi, nullptr);
    if (!w) { SessionChoose(kSessAlone, 0); return 0; }
    g_sessWnd = w;
    HFONT f = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    auto mk = [&](const wchar_t* cls, const wchar_t* t, DWORD st, int x, int y, int cx, int cy, int id) {
        HWND c = CreateWindowExW(cls[0] == L'E' ? WS_EX_CLIENTEDGE : 0, cls, t, WS_CHILD | WS_VISIBLE | st, x, y, cx, cy, w, (HMENU)(INT_PTR)id, hi, nullptr);
        SendMessageW(c, WM_SETFONT, (WPARAM)f, TRUE);
        return c;
    };
    g_sessText = mk(L"STATIC", L"Play together? Host a game, or join a friend with their room code.", 0, 16, 14, 480, 60, 0);
    g_sessBtn[0] = mk(L"BUTTON", L"Play alone", BS_PUSHBUTTON, 16, 84, 150, 30, kIdAlone);
    g_sessBtn[1] = mk(L"BUTTON", L"Host a game", BS_PUSHBUTTON, 180, 84, 150, 30, kIdHost);
    g_sessEdit = mk(L"EDIT", L"", ES_AUTOHSCROLL | ES_UPPERCASE | WS_TABSTOP, 16, 130, 150, 26, kIdEdit);
    g_sessBtn[2] = mk(L"BUTTON", L"Join with room code", BS_PUSHBUTTON, 180, 128, 150, 30, kIdJoin);
    g_sessBtn[3] = mk(L"BUTTON", L"Copy code", BS_PUSHBUTTON, 16, 128, 150, 30, kIdCopy);
    g_sessBtn[4] = mk(L"BUTTON", L"Continue", BS_PUSHBUTTON, 180, 128, 150, 30, kIdContinue);
    g_sessBtn[5] = mk(L"BUTTON", L"OK", BS_PUSHBUTTON, 180, 128, 150, 30, kIdOk);
    g_sessStatus = mk(L"STATIC", L"", 0, 16, 170, 480, 40, 0);
    SessShow(0);
    SetForegroundWindow(w);
    SetFocus(g_sessEdit);
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(w, &msg)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    }
    if (g_sessionChoice == kSessPending) SessionChoose(kSessAlone, 0);
    return 0;
}
void SessionStatus(const wchar_t* t) {
    if (!g_sessWnd) return;
    wchar_t* c = _wcsdup(t);
    if (c && !PostMessageW(g_sessWnd, kSessMsgStatus, 0, (LPARAM)c)) free(c);
}
void SessionDone(bool ok, const wchar_t* t) {
    if (!g_sessWnd) return;
    if (t) SessionStatus(t);
    PostMessageW(g_sessWnd, kSessMsgDone, ok ? 1 : 0, 0);
}
// The game's thread waits here (first SteamRemoteStorage call) until the player chose.
void SessionWait() {
    if (!g_sessionUi || !g_sessionEvt) return;
    WaitForSingleObject(g_sessionEvt, INFINITE);
}

void* Hk_SteamRemoteStorage() {
    void* real = o_SteamRemoteStorage ? o_SteamRemoteStorage() : nullptr;
    if (!real) return nullptr;
    SessionWait();
    if (g_modMode && !g_modRedirect) { BackupRealSaveOnce(real); return real; }   // real save, as without the mod
    if (!g_proxy.vtbl) { InitProxy(real); Log(L"SteamRemoteStorage() -> sandbox proxy (real interface %p never called)", real); }
    return &g_proxy;
}

// ---------------------------------------------------------------- other import hooks
bool (*o_RestartApp)(unsigned) = nullptr;
bool Hk_RestartApp(unsigned appid) {
    Log(L"SteamAPI_RestartAppIfNecessary(%u) -> false (never relaunch through Steam)", appid);
    return false;
}

typedef HRESULT(WINAPI* SHGetFolderPathA_t)(HWND, int, HANDLE, DWORD, LPSTR);
SHGetFolderPathA_t o_SHGetFolderPathA = nullptr;
HRESULT WINAPI Hk_SHGetFolderPathA(HWND hwnd, int csidl, HANDLE tok, DWORD flags, LPSTR out) {
    if (g_modMode) return o_SHGetFolderPathA ? o_SHGetFolderPathA(hwnd, csidl, tok, flags, out) : E_FAIL;   // settings and language stay the player's own
    const wchar_t* sub = nullptr;
    switch (csidl & 0xFF) {
        case CSIDL_PERSONAL: sub = L"Documents"; break;
        case CSIDL_APPDATA: sub = L"AppData"; break;
        case CSIDL_LOCAL_APPDATA: sub = L"LocalAppData"; break;
        default: break;
    }
    if (!sub) {
        HRESULT hr = o_SHGetFolderPathA ? o_SHGetFolderPathA(hwnd, csidl, tok, flags, out) : E_FAIL;
        Log(L"SHGetFolderPathA(csidl 0x%X) passed through", csidl);
        return hr;
    }
    std::wstring p = g_sandbox + L"\\" + sub;
    CreateDirectoryW(p.c_str(), nullptr);
    if (!out) return E_INVALIDARG;
    int n = WideCharToMultiByte(CP_ACP, 0, p.c_str(), -1, out, MAX_PATH, nullptr, nullptr);
    Log(L"SHGetFolderPathA(csidl 0x%X) -> %s", csidl, p.c_str());
    return n > 0 ? S_OK : E_FAIL;
}

bool IsLoopback(const sockaddr* sa, int len) {
    if (!sa) return false;
    if (sa->sa_family == AF_INET && len >= (int)sizeof(sockaddr_in))
        return (((const sockaddr_in*)sa)->sin_addr.s_addr & 0xFF) == 127;
    if (sa->sa_family == AF_INET6 && len >= (int)sizeof(sockaddr_in6)) {
        static const IN6_ADDR lo = IN6ADDR_LOOPBACK_INIT;
        return memcmp(&((const sockaddr_in6*)sa)->sin6_addr, &lo, sizeof(lo)) == 0;
    }
    return false;
}

LONG g_netLines = 0;
typedef int(WSAAPI* connect_t)(SOCKET, const sockaddr*, int);
typedef int(WSAAPI* sendto_t)(SOCKET, const char*, int, int, const sockaddr*, int);
typedef INT(WSAAPI* getaddrinfo_t)(PCSTR, PCSTR, const ADDRINFOA*, PADDRINFOA*);
typedef hostent*(WSAAPI* gethostbyname_t)(const char*);
connect_t o_connect = &::connect;
sendto_t o_sendto = &::sendto;
getaddrinfo_t o_getaddrinfo = &::getaddrinfo;
gethostbyname_t o_gethostbyname = &::gethostbyname;

int WSAAPI Hk_connect(SOCKET s, const sockaddr* sa, int len) {
    if (IsLoopback(sa, len)) return o_connect(s, sa, len);
    if (InterlockedIncrement(&g_netLines) <= 200) Log(L"NET connect to non-loopback address refused (network unreachable)");
    WSASetLastError(WSAENETUNREACH);
    return SOCKET_ERROR;
}
int WSAAPI Hk_sendto(SOCKET s, const char* b, int n, int f, const sockaddr* sa, int len) {
    if (!sa || IsLoopback(sa, len)) return o_sendto(s, b, n, f, sa, len);
    if (InterlockedIncrement(&g_netLines) <= 200) Log(L"NET sendto non-loopback refused (%d bytes)", n);
    WSASetLastError(WSAENETUNREACH);
    return SOCKET_ERROR;
}
bool LocalName(const char* n) {
    return !n || !*n || _stricmp(n, "localhost") == 0 || strncmp(n, "127.", 4) == 0 || strcmp(n, "::1") == 0;
}
INT WSAAPI Hk_getaddrinfo(PCSTR node, PCSTR svc, const ADDRINFOA* hints, PADDRINFOA* res) {
    if (LocalName(node)) return o_getaddrinfo(node, svc, hints, res);
    if (InterlockedIncrement(&g_netLines) <= 200) Log(L"NET getaddrinfo(\"%S\") refused", node);
    if (res) *res = nullptr;
    WSASetLastError(WSAHOST_NOT_FOUND);
    return WSAHOST_NOT_FOUND;
}
hostent* WSAAPI Hk_gethostbyname(const char* name) {
    if (LocalName(name)) return o_gethostbyname(name);
    if (InterlockedIncrement(&g_netLines) <= 200) Log(L"NET gethostbyname(\"%S\") refused", name);
    WSASetLastError(WSAHOST_NOT_FOUND);
    return nullptr;
}

// Second copy (profile set): the engine main (e043e0) quits with exit 0 if the named mutex below already
// exists, i.e. if another copy runs. For a profile the guard renames only that mutex to "<name>_coop<profile>",
// so each profile has its own single-instance lock. Every other CreateMutexW passes through unchanged.
std::wstring g_profileStore;  // set from g_profile in Startup (g_profile is declared later in the file)
typedef HANDLE(WINAPI* CreateMutexW_t)(LPSECURITY_ATTRIBUTES, BOOL, LPCWSTR);
CreateMutexW_t o_CreateMutexW = &::CreateMutexW;
const wchar_t kGameMutex[] = L"Global\\{43570706-DA86-477B-9C2D-2F3D4F95FDE4}";
HANDLE WINAPI Hk_CreateMutexW(LPSECURITY_ATTRIBUTES sa, BOOL owner, LPCWSTR name) {
    if (name && !g_profileStore.empty() && _wcsicmp(name, kGameMutex) == 0) {
        std::wstring renamed = std::wstring(kGameMutex) + L"_coop" + g_profileStore;
        Log(L"PROFILE single-instance mutex renamed to %s", renamed.c_str());
        return o_CreateMutexW(sa, owner, renamed.c_str());
    }
    return o_CreateMutexW(sa, owner, name);
}

// Patch one entry of a module's import address table. ordinal != 0 matches by ordinal.
bool PatchIat(HMODULE mod, const char* dll, const char* name, WORD ordinal, void* hook, void** orig) {
    auto* base = (BYTE*)mod;
    auto* dos = (IMAGE_DOS_HEADER*)base;
    auto* nth = (IMAGE_NT_HEADERS64*)(base + dos->e_lfanew);
    auto& dir = nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.Size) return false;
    for (auto* imp = (IMAGE_IMPORT_DESCRIPTOR*)(base + dir.VirtualAddress); imp->Name; ++imp) {
        if (_stricmp((const char*)(base + imp->Name), dll) != 0) continue;
        auto* look = (IMAGE_THUNK_DATA64*)(base + (imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk));
        auto* iat = (IMAGE_THUNK_DATA64*)(base + imp->FirstThunk);
        for (; look->u1.AddressOfData; ++look, ++iat) {
            bool match;
            if (IMAGE_SNAP_BY_ORDINAL64(look->u1.Ordinal)) match = ordinal && IMAGE_ORDINAL64(look->u1.Ordinal) == ordinal;
            else match = name && strcmp(((IMAGE_IMPORT_BY_NAME*)(base + look->u1.AddressOfData))->Name, name) == 0;
            if (!match) continue;
            DWORD old = 0;
            VirtualProtect(&iat->u1.Function, 8, PAGE_READWRITE, &old);
            if (orig) *orig = (void*)iat->u1.Function;
            iat->u1.Function = (ULONGLONG)hook;
            VirtualProtect(&iat->u1.Function, 8, old, &old);
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------- read-only runtime probe
// RVAs for Steam build 7348332 (exe hash checked at start-up before the probe can run).
constexpr ULONG_PTR kRvaEngine = 0x19E4940;         // static app object (FUN_140E02BD0 param); +0xA94 = Steam initialised
constexpr ULONG_PTR kRvaEnginePtr = 0x19D80E8;      // pointer to the engine object FUN_140E05E40 fills (+0xBA0 shell, +0xCA0 ClientMgr, +0xC58 server)
constexpr ULONG_PTR kRvaOnlineHolder = 0x19E7830;   // FUN_140E384F0 singleton; +0x38 = INetOnlineService*
constexpr ULONG_PTR kRvaOnlineVtbl = 0x148F050;

// Only touch committed, readable, non-guard pages. Touching a PAGE_GUARD page (a thread's stack growth
// page) consumes the guard even when the fault is caught, which can break that thread later: the
// suspected cause of the probe-on loading stalls (launches 3 and 4).
// Readable-region cache (2026-11-22, launch 76: the lab game stalled ~180 ms once a second; every Rd asked VirtualQuery,
// and a 40-character name cost 40 calls, so one pass over the NPC table made thousands of system calls). The last
// kReadCacheN committed readable regions VirtualQuery reported are remembered and forgotten every second
// (ReadCacheTick). Reads stay SEH-guarded (SafeCopy), so a region released in the meantime still cannot crash; races
// between threads only cost an extra VirtualQuery or a caught exception.
constexpr int kReadCacheN = 32;
struct ReadRegion { ULONG_PTR base, end; };
ReadRegion g_readCache[kReadCacheN] = {};
volatile LONG g_readCacheNext = 0;
LONG g_readQueries = 0;
void ReadCacheTick() {   // once a second (the memory map can change)
    static ULONGLONG next = 0;
    ULONGLONG now = GetTickCount64();
    if (now < next) return;
    next = now + 1000;
    memset(g_readCache, 0, sizeof(g_readCache));
}
bool Readable(ULONG_PTR addr, size_t n) {
    for (const ReadRegion& r : g_readCache)
        if (addr >= r.base && addr + n <= r.end && addr + n >= addr) return true;
    while (n) {
        MEMORY_BASIC_INFORMATION mbi{};
        InterlockedIncrement(&g_readQueries);
        if (!VirtualQuery((const void*)addr, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT) return false;
        DWORD pr = mbi.Protect;
        if (pr & (PAGE_GUARD | PAGE_NOACCESS)) return false;
        if (!(pr & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) return false;
        ULONG_PTR end = (ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
        int slot = (int)((ULONG)InterlockedIncrement(&g_readCacheNext) % kReadCacheN);
        g_readCache[slot].base = (ULONG_PTR)mbi.BaseAddress;
        g_readCache[slot].end = end;
        size_t chunk = (size_t)(end - addr) < n ? (size_t)(end - addr) : n;
        addr += chunk;
        n -= chunk;
    }
    return true;
}
// SEH-guarded reads; no C++ objects in these functions.
bool SafeCopy(void* dst, const void* src, size_t n) {
    if (!Readable((ULONG_PTR)src, n)) return false;
    __try { memcpy(dst, src, n); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
template <class T> bool Rd(ULONG_PTR addr, T* out) { return addr > 0x10000 && SafeCopy(out, (const void*)addr, sizeof(T)); }

typedef void (*ReplList_t)(void* shell, void** list, unsigned* count);
bool SafeGetReplList(void* shell, ReplList_t fn, void** list, unsigned* count) {
    __try { fn(shell, list, count); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

ULONG_PTR g_exeBase = 0;
std::wstring VtRva(ULONG_PTR obj) {
    ULONG_PTR vt = 0;
    if (!obj || !Rd(obj, &vt)) return L"?";
    wchar_t b[32];
    if (vt >= g_exeBase && vt < g_exeBase + 0x2000000) swprintf_s(b, L"vt=exe+%llX", (unsigned long long)(vt - g_exeBase));
    else swprintf_s(b, L"vt=%p", (void*)vt);
    return b;
}

void DumpReplicationOnce(ULONG_PTR shell) {
    ULONG_PTR vt = 0, fn = 0;
    if (!Rd(shell, &vt) || !Rd(vt + 0x80, &fn) || fn < g_exeBase || fn >= g_exeBase + 0x2000000) {
        Log(L"PROBE replication: shell getter not readable");
        return;
    }
    void* list = nullptr;
    unsigned count = 0;
    if (!SafeGetReplList((void*)shell, (ReplList_t)fn, &list, &count) || !list) {
        Log(L"PROBE replication: getter failed");
        return;
    }
    Log(L"PROBE replication: %u classes (getter exe+%llX)", count, (unsigned long long)(fn - g_exeBase));
    for (unsigned i = 0; i < count && i < 400; ++i) {
        ULONG_PTR desc = 0, namePtr = 0;
        int f3c = 0, f4c = 0;
        char name[96] = {};
        if (!Rd((ULONG_PTR)list + i * 8, &desc) || !Rd(desc, &namePtr)) continue;
        SafeCopy(name, (const void*)namePtr, sizeof(name) - 1);
        name[sizeof(name) - 1] = 0;
        Rd(desc + 0x3C, &f3c);
        Rd(desc + 0x4C, &f4c);
        Log(L"PROBE repl[%3u] %-40S +3c=%d proxyhash=%08X", i, name, f3c, f4c);
    }
}

// Logs an object's vtable as exe RVAs (memory reads only; nothing is called).
constexpr ULONG_PTR kRvaWBEngine = 0x19D80C8;      // IWBEngine* (server uses +0x160 send-to-client, +0x168 create message)
constexpr ULONG_PTR kRvaEngineIface2 = 0x19D80D0;  // second engine interface (remove object +0x50)
constexpr ULONG_PTR kRvaPlayersBegin = 0x1988A90;  // player list (vector of player objects; client id byte at +0xB68)
void LogVtableOnce(const wchar_t* what, ULONG_PTR holderRva, unsigned slots) {
    ULONG_PTR obj = 0, vt = 0;
    if (!Rd(g_exeBase + holderRva, &obj) || !obj || !Rd(obj, &vt)) { Log(L"PROBE %s: not readable", what); return; }
    Log(L"PROBE %s obj=%p %s", what, (void*)obj, VtRva(obj).c_str());
    std::wstring row;
    for (unsigned i = 0; i < slots; ++i) {
        ULONG_PTR fn = 0;
        if (!Rd(vt + i * 8, &fn)) break;
        wchar_t b[40];
        if (fn >= g_exeBase && fn < g_exeBase + 0x2000000) swprintf_s(b, L" %03X:%llX", i * 8, (unsigned long long)(fn - g_exeBase));
        else swprintf_s(b, L" %03X:%p", i * 8, (void*)fn);
        row += b;
        if (i % 8 == 7) { Log(L"PROBE %s vt%s", what, row.c_str()); row.clear(); }
    }
    if (!row.empty()) Log(L"PROBE %s vt%s", what, row.c_str());
}

unsigned PlayerCount() {
    ULONG_PTR b = 0, e = 0;
    if (!Rd(g_exeBase + kRvaPlayersBegin, &b) || !Rd(g_exeBase + kRvaPlayersBegin + 8, &e) || e < b || e - b > 64 * 8) return 0;
    return (unsigned)((e - b) / 8);
}
bool g_spawnLeftover = false;   // a failed create left a player behind (then creating is not retried)
std::wstring Players() {
    ULONG_PTR b = 0, e = 0;
    if (!Rd(g_exeBase + kRvaPlayersBegin, &b) || !Rd(g_exeBase + kRvaPlayersBegin + 8, &e) || e < b || e - b > 64 * 8) return L"players=?";
    unsigned n = (unsigned)((e - b) / 8);
    wchar_t s[64];
    swprintf_s(s, L"players=%u", n);
    std::wstring out = s;
    for (unsigned i = 0; i < n && i < 8; ++i) {
        ULONG_PTR p = 0;
        BYTE id = 0xEE;
        if (!Rd(b + i * 8, &p)) continue;
        Rd(p + 0xB68, &id);
        swprintf_s(s, L" [%u]%p id=%u %s", i, (void*)p, id, VtRva(p).c_str());
        out += s;
    }
    return out;
}

DWORD g_probeDelayMs = 60000;   // after the first cloud write
bool g_probeRepl = false;        // calling the game's getter is opt-in (probe_repl=1)

DWORD WINAPI ProbeThread(LPVOID) {
    // Touch nothing until the game has saved once (it saves when entering a world), then wait more.
    while (InterlockedCompareExchange(&g_cloudWrites, 0, 0) == 0) Sleep(1000);
    Log(L"PROBE armed: first cloud write seen; sampling in %lu s", g_probeDelayMs / 1000);
    Sleep(g_probeDelayMs);
    LogVtableOnce(L"IWBEngine", kRvaWBEngine, 64);
    LogVtableOnce(L"engineIface2", kRvaEngineIface2, 32);
    const ULONG_PTR eng = g_exeBase + kRvaEngine;
    std::wstring last;
    bool replDone = !g_probeRepl;
    ULONGLONG lastBeat = 0;
    for (bool first = true;; first = false) {
        if (!first) Sleep(5000);
        BYTE steamOk = 0;
        ULONG_PTR shell = 0, clientMgr = 0, server = 0, online = 0, session = 0, onlineVt = 0;
        Rd(eng + 0xA94, &steamOk);
        ULONG_PTR eng2 = 0;
        Rd(g_exeBase + kRvaEnginePtr, &eng2);
        if (eng2) {
            Rd(eng2 + 0xBA0, &shell);
            Rd(eng2 + 0xCA0, &clientMgr);
            Rd(eng2 + 0xC58, &server);
        }
        Rd(g_exeBase + kRvaOnlineHolder + 0x38, &online);
        if (online) { Rd(online, &onlineVt); Rd(online + 0x30, &session); }
        wchar_t line[1024];
        swprintf_s(line, L"steamInit=%u gameShell=%p(%s) clientMgr=%p(%s) serverShell=%p(%s) onlineSvc=%p(%s) session=%p %s",
                   steamOk, (void*)shell, VtRva(shell).c_str(), (void*)clientMgr, VtRva(clientMgr).c_str(), (void*)server,
                   VtRva(server).c_str(), (void*)online, onlineVt == g_exeBase + kRvaOnlineVtbl ? L"vtable ok" : VtRva(online).c_str(),
                   (void*)session, Players().c_str());
        ULONGLONG now = GetTickCount64();
        if (last != line || now - lastBeat > 30000) {
            Log(L"PROBE %s%s", last != line ? L"" : L"(heartbeat) ", line);
            last = line;
            lastBeat = now;
        }
        if (!replDone && shell && clientMgr) { replDone = true; DumpReplicationOnce(shell); }
    }
}

// ---------------------------------------------------------------- spawn log (logging only)
// Class descriptors (in the exe's .data) are {name, parent, flags, create(void* mem), destroy, ...}.
// The engine creates objects through descriptor+0x18 (the create functions have no direct callers).
// With spawnlog=1 the guard swaps that one pointer, for the classes below only, for a wrapper that calls
// the original create function with the same arguments and returns its result, then logs the call stack.
// The wrapper changes no game state; installation is refused unless name and pointer match this build.
typedef void* (*CreateFn_t)(void*, void*, void*, void*);
struct SpawnHook {
    const char* name;
    ULONG_PTR descRva, createRva;
    LONG maxLogs;
    CreateFn_t orig;
    volatile LONG seen;
};
SpawnHook g_spawn[2] = {{"CPlayerObj", 0x185E240, 0xBE1800, 50, nullptr, 0}, {"NPC", 0x1859710, 0xABFEE0, 8, nullptr, 0}};

std::wstring Players();
std::wstring Frame(ULONG_PTR a) {
    wchar_t b[40];
    if (g_exeBase && a >= g_exeBase && a < g_exeBase + 0x2000000) swprintf_s(b, L" exe+%llX", (unsigned long long)(a - g_exeBase));
    else swprintf_s(b, L" %p", (void*)a);
    return b;
}

// ---------------------------------------------------------------- crash log (logging only; crashlog=1)
// Vectored handler: for the first 5 access violations whose RIP is in the exe, log RIP, the accessed address,
// rcx/rdx and the call stack (unwound from the exception context with RtlVirtualUnwind). The engine's asserts
// are a deliberate write to address 0, so this names the code that asserted. Never handles the exception.
volatile LONG g_crashLogs = 0;
bool SafeUnwindStep(DWORD64 imageBase, PRUNTIME_FUNCTION fn, CONTEXT* ctx) {
    PVOID handlerData = nullptr;
    DWORD64 establisher = 0;
    __try { RtlVirtualUnwind(UNW_FLAG_NHANDLER, imageBase, ctx->Rip, fn, ctx, &handlerData, &establisher, nullptr); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
std::wstring UnwindFrom(CONTEXT ctx, int maxFrames) {
    std::wstring st;
    for (int i = 0; i < maxFrames && ctx.Rip; ++i) {
        st += Frame(ctx.Rip);
        DWORD64 imageBase = 0;
        PRUNTIME_FUNCTION fn = RtlLookupFunctionEntry(ctx.Rip, &imageBase, nullptr);
        if (!fn) {  // leaf function: return address is at [rsp]
            if (!Rd(ctx.Rsp, &ctx.Rip)) break;
            ctx.Rsp += 8;
            continue;
        }
        if (!SafeUnwindStep(imageBase, fn, &ctx)) { st += L" <unwind failed>"; break; }
    }
    return st;
}
LONG CALLBACK CrashLogHandler(PEXCEPTION_POINTERS ep) {
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || !g_exeBase) return EXCEPTION_CONTINUE_SEARCH;
    ULONG_PTR rip = ep->ContextRecord->Rip;
    if (rip < g_exeBase || rip >= g_exeBase + 0x2000000) return EXCEPTION_CONTINUE_SEARCH;
    if (InterlockedIncrement(&g_crashLogs) > 5) return EXCEPTION_CONTINUE_SEARCH;
    ULONG_PTR kind = ep->ExceptionRecord->NumberParameters >= 2 ? ep->ExceptionRecord->ExceptionInformation[0] : 9;
    ULONG_PTR addr = ep->ExceptionRecord->NumberParameters >= 2 ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
    std::wstring st = UnwindFrom(*ep->ContextRecord, 24);
    Log(L"CRASHLOG access violation (%s %p) at%s rcx %p rdx %p rbx %p rdi %p rsi %p; stack:%s", kind == 1 ? L"write" : kind == 0 ? L"read" : L"exec",
        (void*)addr, Frame(rip).c_str(), (void*)ep->ContextRecord->Rcx, (void*)ep->ContextRecord->Rdx, (void*)ep->ContextRecord->Rbx,
        (void*)ep->ContextRecord->Rdi, (void*)ep->ContextRecord->Rsi, st.c_str());
    return EXCEPTION_CONTINUE_SEARCH;
}

// ---------------------------------------------------------------- data watch (logging only; dwatch=1)
// Hardware write breakpoints (debug registers DR0-DR3, 4 bytes each, write-only) on up to 4 addresses, set on
// every thread of the process by a helper thread (each thread: suspend, set DR0-3/DR7, resume immediately; no
// allocation while a thread is suspended). A write traps after it happened (EXCEPTION_SINGLE_STEP with the
// DR6 bit of the slot); the handler unwinds the writer's stack, logs each distinct stack once (by the first 8
// frames) and counts it, clears DR6 and continues execution: the write itself is untouched. After the hit
// limit a thread's own DR7 is cleared in its context; DwatchStop() clears all threads again.
struct WatchStack { ULONG_PTR frames[8]; int slot; LONG count; };
ULONG_PTR g_watchAddr[4] = {};
const wchar_t* g_watchName[4] = {};
WatchStack g_watchStacks[32] = {};
volatile LONG g_watchStackCount = 0, g_watchHits = 0, g_watchActive = 0, g_watchMax = 5000;
SRWLOCK g_watchLock = SRWLOCK_INIT;
PVOID g_watchHandler = nullptr;

int CaptureFrames(CONTEXT ctx, ULONG_PTR* out, int maxFrames) {
    int n = 0;
    for (; n < maxFrames && ctx.Rip; ++n) {
        out[n] = ctx.Rip;
        DWORD64 imageBase = 0;
        PRUNTIME_FUNCTION fn = RtlLookupFunctionEntry(ctx.Rip, &imageBase, nullptr);
        if (!fn) { if (!Rd(ctx.Rsp, &ctx.Rip)) { ++n; break; } ctx.Rsp += 8; continue; }
        if (!SafeUnwindStep(imageBase, fn, &ctx)) { ++n; break; }
    }
    return n;
}

DWORD64 WatchDr7() {
    DWORD64 dr7 = 0;
    for (int i = 0; i < 4; ++i)
        if (g_watchAddr[i]) dr7 |= (1ull << (i * 2)) | (1ull << (16 + i * 4)) | (3ull << (18 + i * 4));  // local enable, RW=01 write, LEN=11 (4 bytes)
    return dr7;
}

DWORD WINAPI WatchSetThread(LPVOID onParam) {
    bool on = onParam != nullptr;
    DWORD self = GetCurrentThreadId(), pid = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    THREADENTRY32 te{sizeof(te)};
    int done = 0, failed = 0;
    DWORD64 dr7 = on ? WatchDr7() : 0;
    for (BOOL ok = Thread32First(snap, &te); ok; ok = Thread32Next(snap, &te)) {
        if (te.th32OwnerProcessID != pid || te.th32ThreadID == self) continue;
        HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, te.th32ThreadID);
        if (!h) { ++failed; continue; }
        CONTEXT c{};
        c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        bool set = false;
        if (SuspendThread(h) != (DWORD)-1) {
            if (GetThreadContext(h, &c)) {
                c.Dr0 = on ? g_watchAddr[0] : 0; c.Dr1 = on ? g_watchAddr[1] : 0;
                c.Dr2 = on ? g_watchAddr[2] : 0; c.Dr3 = on ? g_watchAddr[3] : 0;
                c.Dr6 = 0; c.Dr7 = dr7;
                set = SetThreadContext(h, &c) != 0;
            }
            ResumeThread(h);
        }
        CloseHandle(h);
        set ? ++done : ++failed;
    }
    CloseHandle(snap);
    Log(L"DWATCH %s on %d threads (%d failed)", on ? L"armed" : L"cleared", done, failed);
    return 0;
}

LONG CALLBACK WatchHandler(PEXCEPTION_POINTERS ep) {
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT* c = ep->ContextRecord;
    DWORD64 hit = c->Dr6 & 0xF;
    if (!hit) return EXCEPTION_CONTINUE_SEARCH;
    int slot = (hit & 1) ? 0 : (hit & 2) ? 1 : (hit & 4) ? 2 : 3;
    c->Dr6 = 0;
    LONG n = InterlockedIncrement(&g_watchHits);
    if (n > g_watchMax || !g_watchActive) { c->Dr7 = 0; c->Dr0 = c->Dr1 = c->Dr2 = c->Dr3 = 0; return EXCEPTION_CONTINUE_EXECUTION; }
    ULONG_PTR fr[8] = {};
    CaptureFrames(*c, fr, 8);
    AcquireSRWLockExclusive(&g_watchLock);
    int k = 0, cnt = g_watchStackCount;
    while (k < cnt && !(g_watchStacks[k].slot == slot && memcmp(g_watchStacks[k].frames, fr, sizeof(fr)) == 0)) ++k;
    bool fresh = false;
    if (k < cnt) ++g_watchStacks[k].count;
    else if (cnt < (int)_countof(g_watchStacks)) { memcpy(g_watchStacks[cnt].frames, fr, sizeof(fr)); g_watchStacks[cnt].slot = slot; g_watchStacks[cnt].count = 1; g_watchStackCount = cnt + 1; fresh = true; }
    ReleaseSRWLockExclusive(&g_watchLock);
    if (fresh) {
        std::wstring st = UnwindFrom(*c, 24);
        Log(L"DWATCH new writer #%d of %s (thread %lu): rip%s; stack:%s", k, g_watchName[slot] ? g_watchName[slot] : L"?", GetCurrentThreadId(), Frame(c->Rip).c_str(), st.c_str());
    }
    return EXCEPTION_CONTINUE_EXECUTION;
}

// Arms the watch on all other threads (asynchronously unless wait is true).
void DwatchStart(const ULONG_PTR* addrs, const wchar_t* const* names, int n, bool wait) {
    for (int i = 0; i < 4; ++i) { g_watchAddr[i] = i < n ? (addrs[i] & ~(ULONG_PTR)3) : 0; g_watchName[i] = i < n ? names[i] : nullptr; }
    if (!g_watchHandler) g_watchHandler = AddVectoredExceptionHandler(1, &WatchHandler);
    g_watchActive = 1;
    for (int i = 0; i < n; ++i) Log(L"DWATCH slot %d: %s at %p", i, names[i], (void*)g_watchAddr[i]);
    HANDLE t = CreateThread(nullptr, 0, &WatchSetThread, (LPVOID)1, 0, nullptr);
    if (t) { if (wait) WaitForSingleObject(t, 10000); CloseHandle(t); }
}
void DwatchReport() {
    AcquireSRWLockShared(&g_watchLock);
    std::wstring s;
    for (int k = 0; k < g_watchStackCount; ++k) {
        wchar_t b[64];
        swprintf_s(b, L" [#%d %s x%ld]", k, g_watchName[g_watchStacks[k].slot] ? g_watchName[g_watchStacks[k].slot] : L"?", g_watchStacks[k].count);
        s += b;
    }
    ReleaseSRWLockShared(&g_watchLock);
    Log(L"DWATCH report: %ld hits, %ld distinct writer stacks;%s", g_watchHits, g_watchStackCount, s.c_str());
}
void DwatchStop(bool wait) {
    g_watchActive = 0;
    DwatchReport();
    HANDLE t = CreateThread(nullptr, 0, &WatchSetThread, nullptr, 0, nullptr);
    if (t) { if (wait) WaitForSingleObject(t, 10000); CloseHandle(t); }
}

template <int I> void* SpawnWrap(void* a, void* b, void* c, void* d) {
    void* r = g_spawn[I].orig(a, b, c, d);
    LONG n = InterlockedIncrement(&g_spawn[I].seen);
    if (n <= g_spawn[I].maxLogs) {
        void* frames[24] = {};
        USHORT got = RtlCaptureStackBackTrace(1, 24, frames, nullptr);
        std::wstring st;
        for (USHORT k = 0; k < got; ++k) st += Frame((ULONG_PTR)frames[k]);
        Log(L"SPAWN %S #%ld obj=%p %s stack:%s", g_spawn[I].name, n, a, Players().c_str(), st.c_str());
    } else if (n == g_spawn[I].maxLogs + 1) {
        Log(L"SPAWN %S: more than %ld created; further ones are not logged", g_spawn[I].name, g_spawn[I].maxLogs);
    }
    return r;
}
CreateFn_t const kSpawnWraps[2] = {&SpawnWrap<0>, &SpawnWrap<1>};

// desc: address of the descriptor; expectedCreate: the create function it must currently hold.
bool InstallSpawnHook(int i, ULONG_PTR desc, ULONG_PTR expectedCreate) {
    ULONG_PTR namePtr = 0, create = 0;
    char name[32] = {};
    if (!Rd(desc, &namePtr) || !Rd(desc + 0x18, &create) || !SafeCopy(name, (const void*)namePtr, sizeof(name) - 1) ||
        strcmp(name, g_spawn[i].name) != 0 || create != expectedCreate) {
        Log(L"SPAWN hook for %S NOT installed: descriptor does not match this build", g_spawn[i].name);
        return false;
    }
    g_spawn[i].orig = (CreateFn_t)create;
    auto* slot = (ULONG_PTR*)(desc + 0x18);
    DWORD old = 0;
    if (!VirtualProtect(slot, 8, PAGE_READWRITE, &old)) { Log(L"SPAWN hook for %S: VirtualProtect failed", g_spawn[i].name); return false; }
    InterlockedExchangePointer((void**)slot, (void*)kSpawnWraps[i]);
    VirtualProtect(slot, 8, old, &old);
    Log(L"SPAWN hook installed for %S (descriptor %p, create %s)", g_spawn[i].name, (void*)desc, Frame(create).c_str());
    return true;
}

// ---------------------------------------------------------------- spawn test (CHANGES GAME BEHAVIOUR; spawntest=1)
// One-shot experiment for the co-op puppet question. The AI spawner calls the NPC spawn helper
// b03640(anchor, name, transform[7], AI.Template, flagA, flagB, p7, p8, p9) from exe+AE2B53 (CALL rel32).
// The guard redirects that one call through a near trampoline to NpcSpawnWrap, which calls the original
// unchanged and returns its result. The FIRST time it returns an object, the wrapper also spawns ONE extra
// NPC named "CoopPuppet" with the same template, anchor and flags, 2 units from the local player, and logs
// it. Nothing else changes; the puppet is not removed (removing it later could touch a freed object).
typedef void* (*NpcSpawn_t)(void*, void*, void*, void*, void*, void*, void*, void*, void*);
NpcSpawn_t g_origNpcSpawn = nullptr;
volatile LONG g_puppetDone = 0;
constexpr ULONG_PTR kRvaNpcSpawnCall = 0xAE2B53, kRvaNpcSpawn = 0xB03640;
char g_puppetName[32] = "CoopPuppet";

bool ReadXf(ULONG_PTR engineObj, float* xf) { return engineObj > 0x10000 && SafeCopy(xf, (const void*)(engineObj + 8), 7 * sizeof(float)); }

// No C++ objects here (SEH). Returns false if the game's helper raised an exception.
bool SafeNpcSpawn(void* anchor, float* xf, void* tmpl, void* f5, void* f6, void** out) {
    __try { *out = g_origNpcSpawn(anchor, g_puppetName, xf, tmpl, f5, f6, nullptr, nullptr, nullptr); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { *out = nullptr; return false; }
}

// brandtest=1: right after the puppet spawns, brand it exactly as the game's own debug command
// AI.AddBrand (aac260) does: npc->vtable[0x170](npc) (NPC slot -> abfb10), then bf2820(npc, 0, 1).
// A branded orc is Talion's ally, so it should stop attacking him.
bool g_brandPuppet = false;
constexpr ULONG_PTR kNpcBrandSlot = 0x170, kRvaNpcBrandThunk = 0xAC3B90, kRvaBrandRefresh = 0xBF2820, kRvaNpcVtable = 0x14498B0;
typedef void (*Brand_t)(void*);
typedef void (*BrandRefresh_t)(void*, unsigned, int);
bool SafeBrand(Brand_t brand, BrandRefresh_t refresh, void* npc) {
    __try { brand(npc); refresh(npc, 0, 1); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
void BrandPuppet(void* npc) {
    ULONG_PTR vt = 0, fn = 0;
    if (!Rd((ULONG_PTR)npc, &vt) || vt != g_exeBase + kRvaNpcVtable || !Rd(vt + kNpcBrandSlot, &fn) || fn != g_exeBase + kRvaNpcBrandThunk) {
        Log(L"BRANDTEST skipped: puppet %p vtable/brand slot does not match this build", npc);
        return;
    }
    bool ok = SafeBrand((Brand_t)fn, (BrandRefresh_t)(g_exeBase + kRvaBrandRefresh), npc);
    Log(L"BRANDTEST puppet %p branded through vt+0x170 and bf2820: %s", npc, ok ? L"returned" : L"RAISED AN EXCEPTION");
}

ULONG_PTR g_puppetVtRva = 0x14498B0;   // expected vtable of the puppet (NPC; CPlayerObj with secondtalion)
void* g_puppetAnchor = nullptr;         // anchor the game's own spawn used (gives the object set)
// talionlook=1: give the puppet Talion's character model. Game data records are property tables:
// +0x00 byte field count, +0x08 field table (16-byte entries: +0x0A type (low 6 bits), +0x0C present,
// +0x0E value index), +0x10 value array (8-byte slots; bool fields use bit (idx & 31) of slot idx >> 5).
// The AI.Template "CharacterModel" field is described by *(RVA 184BCD0) (read exactly as 8b7b20 does).
// Self-check before changing anything: the game's own NPC just spawned from the template must hold that
// same CharacterModel record at +0x2A8 (the character's main record). Only then is the template cloned
// (header and value array copied, never freed) with CharacterModel = Talion's +0x2A8 record, and the
// puppet spawned from the clone. Otherwise the puppet is spawned normally and the mismatch is logged.
bool g_talionLook = false, g_lookKeep = false;  // talionlook_keep=1
ULONG_PTR g_lookSwapRec = 0, g_lookSwapValue = 0;  // pending in-place swap for the next puppet spawn
ULONG_PTR g_lookNpcRec = 0, g_lookTalionRec = 0;
bool g_lookModelActive = false;
unsigned g_lookSwapSlot = 0;
constexpr ULONG_PTR kRvaCharModelFieldDesc = 0x184BCD0, kCharRecordOffset = 0x2A8;

// Returns the CharacterModel field entry of `rec` (or 0), like 8b7b20; no game code is called.
ULONG_PTR g_charModelDescOverride = 0;  // offline tests only
ULONG_PTR FieldEntry(ULONG_PTR rec, ULONG_PTR desc);
ULONG_PTR CharModelEntry(ULONG_PTR rec) {
    ULONG_PTR desc = g_charModelDescOverride;
    if (!desc && !Rd(g_exeBase + kRvaCharModelFieldDesc, &desc)) return 0;
    return FieldEntry(rec, desc);
}
// Field entry of `rec` for field descriptor `desc` ({name, key u32 @+8, mode int @+0x18, index byte @+0x28}),
// exactly as the game's generated getters (8b7b20, aafcc0, ...) look it up.
ULONG_PTR FieldEntry(ULONG_PTR rec, ULONG_PTR desc) {
    ULONG_PTR table = 0;
    int mode = 0;
    BYTE count = 0, flags = 0;
    if (!rec || !desc || !Rd(desc + 0x18, &mode) || !Rd(rec + 8, &table) || !Rd(rec, &count) || !Rd(rec + 1, &flags) || !table) return 0;
    if (mode >= 2) {
        BYTE k = 0;
        if (!Rd(desc + 0x28, &k)) return 0;
        return table + (ULONG_PTR)k * 0x10;
    }
    unsigned id = 0;
    if (!Rd(desc + 8, &id)) return 0;
    for (unsigned i = 0; i < count; ++i) {  // same keys as 3f3800 (both layouts), linear instead of binary search
        unsigned a = 0, b2 = 0;
        Rd(table + i * 0x10, &a);
        Rd(table + i * 0x10 + 4, &b2);
        if ((flags & 1) ? a == id : b2 == id) {
            if (flags & 1) return table + i * 0x10;
            BYTE j = 0;
            Rd(table + i * 0x10 + 9, &j);
            return table + (ULONG_PTR)j * 0x10;
        }
    }
    return 0;
}
ULONG_PTR CharModelOf(ULONG_PTR rec) {
    ULONG_PTR e = CharModelEntry(rec), vals = 0, v = 0;
    BYTE type = 0;
    USHORT present = 0, idx = 0;
    if (!e || !Rd(e + 0xA, &type) || (type & 0x3F) != 10 || !Rd(e + 0xC, &present) || !present || !Rd(e + 0xE, &idx) || !Rd(rec + 0x10, &vals)) return 0;
    Rd(vals + (ULONG_PTR)idx * 8, &v);
    return v;
}
// Number of 8-byte value slots a record uses (from its field entries).
unsigned RecordSlots(ULONG_PTR rec) {
    BYTE count = 0;
    ULONG_PTR table = 0;
    if (!Rd(rec, &count) || !Rd(rec + 8, &table) || !table) return 0;
    unsigned slots = 0;
    for (unsigned i = 0; i < count; ++i) {
        BYTE ty = 0;
        USHORT ix = 0;
        Rd(table + i * 0x10 + 0xA, &ty);
        Rd(table + i * 0x10 + 0xE, &ix);
        unsigned s = ((ty & 0x3F) == 1 ? (unsigned)(ix >> 5) : ix) + 1u;
        if (s > slots) slots = s;
    }
    return slots;
}
// Clone `rec` (header 0x80 bytes and value array; never freed) with value slot `slot` = `value`.
ULONG_PTR CloneRecordSlot(ULONG_PTR rec, unsigned slot, ULONG_PTR value) {
    ULONG_PTR vals = 0;
    unsigned slots = RecordSlots(rec);
    if (slot >= slots || !Rd(rec + 0x10, &vals) || !vals) return 0;
    BYTE* hdr = (BYTE*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 0x80);
    ULONG_PTR* nv = (ULONG_PTR*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, slots * 8);
    if (!hdr || !nv || !SafeCopy(hdr, (const void*)rec, 0x80) || !SafeCopy(nv, (const void*)vals, slots * 8)) return 0;
    nv[slot] = value;
    *(ULONG_PTR**)(hdr + 0x10) = nv;
    Log(L"TALIONLOOK cloned record %p -> %p (%u value slots), slot %u = %p", (void*)rec, hdr, slots, slot, (void*)value);
    return (ULONG_PTR)hdr;
}
// Clone `tmpl` with CharacterModel = `model`. Returns the clone or 0.
ULONG_PTR CloneTemplateWithModel(ULONG_PTR tmpl, ULONG_PTR model) {
    ULONG_PTR e = CharModelEntry(tmpl);
    USHORT idx = 0;
    if (!e || !Rd(e + 0xE, &idx)) return 0;
    return CloneRecordSlot(tmpl, idx, model);
}
// Value slot of the first present link field of `rec` whose value is `target`, or -1.
int FindLinkSlot(ULONG_PTR rec, ULONG_PTR target) {
    BYTE count = 0;
    ULONG_PTR table = 0, vals = 0;
    if (!target || !Rd(rec, &count) || !Rd(rec + 8, &table) || !Rd(rec + 0x10, &vals) || !table || !vals) return -1;
    for (unsigned i = 0; i < count; ++i) {
        BYTE ty = 0;
        USHORT present = 0, ix = 0;
        ULONG_PTR v = 0;
        Rd(table + i * 0x10 + 0xA, &ty);
        Rd(table + i * 0x10 + 0xC, &present);
        Rd(table + i * 0x10 + 0xE, &ix);
        if ((ty & 0x3F) == 10 && present && Rd(vals + (ULONG_PTR)ix * 8, &v) && v == target) return ix;
    }
    return -1;
}
// The character-record fields NPC set-up (ab1fa0) reads, as offsets of their descriptors in the table
// *(RVA 184C200) (getters aafba0, aafcc0 (required), aafd60, aafe00, aafea0, aac7b0, ab0240).
constexpr ULONG_PTR kRvaCharFieldTable = 0x184C200;
const unsigned kNpcFieldDescOffsets[] = {0x150, 0x1B0, 0x1E0, 0x210, 0x270, 0x3F0, 0x5A0};
bool g_lookHybrid = false;  // talionlook_hybrid=1
struct HybridPoke { ULONG_PTR rec; unsigned slot; ULONG_PTR old; };
HybridPoke g_hybrid[8];
int g_hybridCount = 0;

// Value (link) of field `desc` in `rec`, its slot, and whether it is present.
bool FieldLink(ULONG_PTR rec, ULONG_PTR desc, ULONG_PTR* value, unsigned* slot, bool* present) {
    ULONG_PTR e = FieldEntry(rec, desc), vals = 0;
    BYTE type = 0;
    USHORT pres = 0, idx = 0;
    *value = 0; *slot = 0; *present = false;
    if (!e || !Rd(e + 0xA, &type) || (type & 0x3F) != 10 || !Rd(e + 0xC, &pres) || !Rd(e + 0xE, &idx) || !Rd(rec + 0x10, &vals)) return false;
    *slot = idx;
    *present = pres != 0;
    Rd(vals + (ULONG_PTR)idx * 8, value);
    return true;
}

// Logs the NPC set-up fields for both records; with talionlook_hybrid=1, for each field that is empty in
// Talion's record but set in the NPC's, pokes the NPC's value into Talion's record (restored after the spawn).
void PrepareHybrid(ULONG_PTR talionRec, ULONG_PTR npcRec);
void RestoreHybrid();

// Writes `value` into value slot `slot` of `rec` in place and returns the previous value in `*old`.
// Refuses unless the 8 bytes are committed, writable memory. The caller restores the old value.
bool PokeSlot(ULONG_PTR rec, unsigned slot, ULONG_PTR value, ULONG_PTR* old) {
    ULONG_PTR vals = 0;
    if (slot >= RecordSlots(rec) || !Rd(rec + 0x10, &vals) || !vals) return false;
    ULONG_PTR addr = vals + (ULONG_PTR)slot * 8;
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery((void*)addr, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) ||
        !(mbi.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)) || addr + 8 > (ULONG_PTR)mbi.BaseAddress + mbi.RegionSize) return false;
    *old = *(volatile ULONG_PTR*)addr;
    *(volatile ULONG_PTR*)addr = value;
    return true;
}

void PrepareHybrid(ULONG_PTR talionRec, ULONG_PTR npcRec) {
    g_hybridCount = 0;
    ULONG_PTR table = 0;
    if (!Rd(g_exeBase + kRvaCharFieldTable, &table) || !table) { Log(L"TALIONLOOK field table not readable"); return; }
    for (unsigned off : kNpcFieldDescOffsets) {
        ULONG_PTR desc = table + off, namePtr = 0, tv = 0, nv = 0;
        char name[48] = {};
        if (Rd(desc, &namePtr) && namePtr) SafeCopy(name, (const void*)namePtr, sizeof(name) - 1);
        unsigned ts = 0, ns = 0;
        bool tp = false, np = false;
        bool th = FieldLink(talionRec, desc, &tv, &ts, &tp), nh = FieldLink(npcRec, desc, &nv, &ns, &np);
        Log(L"TALIONLOOK field +%03X \"%S\": Talion %s%s slot %u = %p; NPC %s%s slot %u = %p", off, name,
            th ? L"has" : L"NO ENTRY", tp ? L"" : L" (not present)", ts, (void*)tv, nh ? L"has" : L"NO ENTRY", np ? L"" : L" (not present)", ns, (void*)nv);
        if (g_lookHybrid && th && nh && !tv && nv && g_hybridCount < 8) {
            ULONG_PTR old = 0;
            if (PokeSlot(talionRec, ts, nv, &old)) {
                g_hybrid[g_hybridCount++] = {talionRec, ts, old};
                Log(L"TALIONLOOK hybrid: Talion \"%S\" slot %u: %p -> %p (the NPC's) for this spawn only", name, ts, (void*)old, (void*)nv);
            } else {
                Log(L"TALIONLOOK hybrid: Talion \"%S\" slot %u not writable; left as is", name, ts);
            }
        }
    }
}
void RestoreHybrid() {
    for (int i = g_hybridCount - 1; i >= 0; --i) {
        ULONG_PTR back = 0, vals = 0, now = 0;
        PokeSlot(g_hybrid[i].rec, g_hybrid[i].slot, g_hybrid[i].old, &back);
        Rd(g_hybrid[i].rec + 0x10, &vals);
        Rd(vals + (ULONG_PTR)g_hybrid[i].slot * 8, &now);
        Log(L"TALIONLOOK hybrid restored Talion slot %u = %p (%s)", g_hybrid[i].slot, (void*)now, now == g_hybrid[i].old ? L"ok" : L"MISMATCH");
    }
    g_hybridCount = 0;
}

// ---- talionlook_model=1: swap the whole CharacterModel (the look) to Talion's, borrowing empty links.
// Every in-place write goes through PokeKeep and is undone by RestorePokes (reverse order, read back).
struct Poke { ULONG_PTR rec; unsigned slot; ULONG_PTR old; };
Poke g_pokes[192];
int g_pokeCount = 0;
bool g_lookModel = false;
bool PokeKeep(ULONG_PTR rec, unsigned slot, ULONG_PTR value) {
    ULONG_PTR old = 0;
    if (g_pokeCount >= (int)_countof(g_pokes) || !PokeSlot(rec, slot, value, &old)) return false;
    g_pokes[g_pokeCount++] = {rec, slot, old};
    return true;
}
int RestorePokes() {
    int bad = 0, n = g_pokeCount;
    for (int i = g_pokeCount - 1; i >= 0; --i) {
        ULONG_PTR back = 0, vals = 0, now = 1;
        PokeSlot(g_pokes[i].rec, g_pokes[i].slot, g_pokes[i].old, &back);
        Rd(g_pokes[i].rec + 0x10, &vals);
        Rd(vals + (ULONG_PTR)g_pokes[i].slot * 8, &now);
        if (now != g_pokes[i].old) ++bad;
    }
    g_pokeCount = 0;
    if (n) Log(L"TALIONLOOK restored %d in-place writes (%d mismatches)", n, bad);
    return bad;
}
// Same record type: same field count and the same keys in the first four entries.
bool SameLayout(ULONG_PTR a, ULONG_PTR b) {
    BYTE ca = 0, cb = 0;
    ULONG_PTR ta = 0, tb = 0;
    if (!a || !b || !Rd(a, &ca) || !Rd(b, &cb) || ca != cb || ca < 4 || !Rd(a + 8, &ta) || !Rd(b + 8, &tb) || !ta || !tb) return false;
    for (unsigned i = 0; i < 4; ++i) {
        ULONG_PTR ka = 0, kb = 0;
        if (!Rd(ta + i * 0x10, &ka) || !Rd(tb + i * 0x10, &kb) || ka != kb) return false;
    }
    return true;
}
// Entry of `rec` with the same 8 key bytes as `key` (raw entry +0..+7).
ULONG_PTR EntryByKey(ULONG_PTR rec, ULONG_PTR key) {
    BYTE count = 0;
    ULONG_PTR table = 0;
    if (!Rd(rec, &count) || !Rd(rec + 8, &table) || !table) return 0;
    for (unsigned i = 0; i < count; ++i) {
        ULONG_PTR k = 0;
        if (Rd(table + i * 0x10, &k) && k == key) return table + i * 0x10;
    }
    return 0;
}
bool EntryLink(ULONG_PTR rec, ULONG_PTR e, unsigned* slot, ULONG_PTR* value) {
    BYTE type = 0;
    USHORT idx = 0;
    ULONG_PTR vals = 0;
    *value = 0;
    if (!e || !Rd(e + 0xA, &type) || (type & 0x3F) != 10 || !Rd(e + 0xE, &idx) || !Rd(rec + 0x10, &vals)) return false;
    *slot = idx;
    Rd(vals + (ULONG_PTR)idx * 8, value);
    return true;
}
// For each link field empty in `dst` but set in `src` (same key), write src's value into dst (kept for restore).
int FillEmptyLinks(ULONG_PTR dst, ULONG_PTR src, const wchar_t* label) {
    BYTE count = 0;
    ULONG_PTR table = 0;
    int filled = 0;
    if (!Rd(dst, &count) || !Rd(dst + 8, &table) || !table) return 0;
    for (unsigned i = 0; i < count; ++i) {
        ULONG_PTR e = table + i * 0x10, key = 0, dv = 0, sv = 0;
        unsigned ds = 0, ss = 0;
        if (!Rd(e, &key) || !EntryLink(dst, e, &ds, &dv) || dv) continue;
        if (!EntryLink(src, EntryByKey(src, key), &ss, &sv) || !sv) continue;
        if (PokeKeep(dst, ds, sv)) {
            ++filled;
            Log(L"TALIONLOOK %s: borrowed link %016llX slot %u = %p", label, (unsigned long long)key, ds, (void*)sv);
        }
    }
    return filled;
}
// First pointer in [obj, obj+size) to a record of the same type as `like` (but not `like` itself).
ULONG_PTR ScanForLike(ULONG_PTR obj, size_t size, ULONG_PTR like, const wchar_t* label) {
    ULONG_PTR found = 0;
    int n = 0;
    for (size_t off = 0; off + 8 <= size; off += 8) {
        ULONG_PTR p = 0;
        if (!Rd(obj + off, &p) || p < 0x10000 || p == like || !SameLayout(p, like)) continue;
        if (n++ < 8) Log(L"TALIONLOOK %s +0x%llX -> %p (same record type)", label, (unsigned long long)off, (void*)p);
        if (!found) found = p;
    }
    if (!n) Log(L"TALIONLOOK %s: no record of that type found", label);
    return found;
}

// Logs a record's fields (keys, type, value slot, value for links), at most 64.
void DumpRecord(const wchar_t* label, ULONG_PTR rec) {
    BYTE count = 0, flags = 0;
    ULONG_PTR table = 0, vals = 0;
    if (!rec || !Rd(rec, &count) || !Rd(rec + 1, &flags) || !Rd(rec + 8, &table) || !Rd(rec + 0x10, &vals)) { Log(L"TALIONLOOK %s %p: not readable", label, (void*)rec); return; }
    Log(L"TALIONLOOK %s %p: %u fields, flags %u, %u slots", label, (void*)rec, count, flags, RecordSlots(rec));
    std::wstring row;
    for (unsigned i = 0; i < count && i < 64; ++i) {
        unsigned k0 = 0, k1 = 0;
        BYTE ty = 0;
        USHORT ix = 0;
        ULONG_PTR v = 0;
        Rd(table + i * 0x10, &k0);
        Rd(table + i * 0x10 + 4, &k1);
        Rd(table + i * 0x10 + 0xA, &ty);
        Rd(table + i * 0x10 + 0xE, &ix);
        wchar_t b[96];
        if ((ty & 0x3F) == 10 && Rd(vals + (ULONG_PTR)ix * 8, &v)) swprintf_s(b, L" [%08X/%08X t10 s%u=%p]", k0, k1, ix, (void*)v);
        else swprintf_s(b, L" [%08X/%08X t%u s%u]", k0, k1, ty & 0x3F, ix);
        row += b;
        if (i % 4 == 3) { Log(L"TALIONLOOK   %s", row.c_str()); row.clear(); }
    }
    if (!row.empty()) Log(L"TALIONLOOK   %s", row.c_str());
}

void* volatile g_puppetObj = nullptr;   // game object returned by the spawn helper
ULONG_PTR g_puppetEng = 0;               // its engine object
ULONGLONG g_puppetT0 = 0;

// secondtalion=1: instead of an NPC, create a second CPlayerObj (Talion's real model) the way the player
// spawner 50aa00 does, but ONLY its create call: no client/controller/camera binding (dff0a0, 418ad0, ...).
// Create block as filled by 50aa00: flags 0x20, position/rotation, scale 1.0, +0x28 -> {0, character data, 0}
// with character data = 405600(client shell, 474dc0(bundle) ("Default" for null), *RVA 18F99C8),
// class GetClass("CPlayerObj"), name, object set = *(g_pGameServerShell + 0x9A8).
bool g_secondTalion = false;
constexpr ULONG_PTR kRvaBundleFind = 0x474DC0, kRvaCharData = 0x405600, kRvaClientShellPtr = 0x18F1228, kRvaCharDataArg = 0x18F99C8,
                    kRvaServerShellPtr = 0x1989318, kRvaPlayerVtbl = 0x1460160;
typedef void* (*BundleFind_t)(const char*);
typedef void* (*CharData_t)(void*, void*, void*);
typedef void* (*ApiGetClass_t)(void*, const char*);
typedef void* (*ApiCreate_t)(void*, void*);
bool SafeCharData(void** out) {
    __try {
        void* bundle = ((BundleFind_t)(g_exeBase + kRvaBundleFind))(nullptr);
        void* shell = *(void**)(g_exeBase + kRvaClientShellPtr);
        void* arg = *(void**)(g_exeBase + kRvaCharDataArg);
        *out = shell ? ((CharData_t)(g_exeBase + kRvaCharData))(shell, bundle, arg) : nullptr;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { *out = nullptr; return false; }
}
bool SafeCreatePlayer(void* api, ULONG_PTR apiVt, BYTE* params, void** out, void** cls) {
    __try {
        *cls = (*(ApiGetClass_t*)(apiVt + 0x70))(api, "CPlayerObj");
        if (!*cls) { *out = nullptr; return true; }
        *(void**)(params + 0x40) = *cls;
        *out = (*(ApiCreate_t*)(apiVt + 0x48))(api, params);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { *out = nullptr; return false; }
}
// secondtalion_anim=1: after the create, run only the animation part of the player spawner's post-create
// (50aa00): comp = player->vt[0xF0]() (= *(player+0xB60), allocated by the CPlayerObj constructor);
// 79f950(comp) (reset and register), then 784dc0(comp, engine object, *(*(player+0x10)+0x70)) (animation
// instance from the character model). Skipped on purpose: dff0a0/418ad0 (client, proxy local-player link,
// camera focus) and the two engine calls after them.
bool g_secondTalionAnim = false;
constexpr ULONG_PTR kRvaAnimReset = 0x79F950, kRvaAnimSetup = 0x784DC0, kPlayerAnimComp = 0xB60;
typedef void (*AnimReset_t)(void*);
typedef void (*AnimSetup_t)(void*, void*, void*);
bool SafeAnimSetup(void* comp, void* eng, void* model, int* stage) {
    __try {
        *stage = 1;
        ((AnimReset_t)(g_exeBase + kRvaAnimReset))(comp);
        *stage = 2;
        ((AnimSetup_t)(g_exeBase + kRvaAnimSetup))(comp, eng, model);
        *stage = 3;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
void AnimateSecondTalion(ULONG_PTR obj, ULONG_PTR eng, ULONG_PTR realPlayer) {
    ULONG_PTR comp = 0, sub = 0, model = 0, realSub = 0, realModel = 0;
    Rd(obj + kPlayerAnimComp, &comp);
    if (Rd(obj + 0x10, &sub) && sub) Rd(sub + 0x70, &model);
    if (Rd(realPlayer + 0x10, &realSub) && realSub) Rd(realSub + 0x70, &realModel);
    if (!model) model = realModel;
    Log(L"SECONDTALION anim: component %p, character model %p (real Talion's %p)", (void*)comp, (void*)model, (void*)realModel);
    if (!comp || !model) { Log(L"SECONDTALION anim skipped: component or model missing"); return; }
    int stage = 0;
    bool ok = SafeAnimSetup((void*)comp, (void*)eng, (void*)model, &stage);
    Log(L"SECONDTALION anim set-up %s (reached stage %d of 3)", ok ? L"returned" : L"RAISED AN EXCEPTION", stage);
}

// ---------------------------------------------------------------- animation probe (logging only; animprobe=1)
// Needs secondtalion=1. Question: which methods does the game call on the REAL Talion's objects that it never
// calls on the second Talion's (who stays in the A-pose)? For the CPlayerObj vtable, the animation component's
// vtable (*(player+0xB60)) and, if it has one, the embedded animator at component+0x518, every slot that points
// into the exe's code is replaced by a 64-byte stub:
//   mov rax,<slot record>; cmp rcx,[rax]; jne +16; lock inc qword [rax+16];
//   push rdx; mov rdx,[rsp+8]; mov [rax+40],rdx; pop rdx       (return address of the last real call)
//   cmp rcx,[rax+8]; jne +5; lock inc qword [rax+24]; jmp qword [rax+32]
// It counts calls whose `this` (rcx) is the real or the second object, then jumps to the original method. Only
// rax and flags change (rax carries no argument on x64 Windows; rdx is pushed and popped back), and rsp is back
// to its entry value at the jmp, so arguments, floats and return values pass through untouched. Every 10 s the
// log lists slots called on one object but not the other, with the last caller of each real call; after 120 s
// all slots are restored (stubs stay allocated, so a thread still inside one is safe).
struct ProbeSlot { ULONG_PTR real, second; volatile LONG64 cReal, cSecond; ULONG_PTR orig, callerReal; };
static_assert(sizeof(ProbeSlot) == 48, "stub offsets");
constexpr SIZE_T kStubSize = 64;
struct ProbeTable { wchar_t name[24]; ULONG_PTR vt; int n; ProbeSlot* slots; BYTE* stubs; };
constexpr int kProbeMaxTables = 6, kProbeMaxSlots = 400;
constexpr ULONG_PTR kAnimatorOffset = 0x518;
ProbeTable g_probe[kProbeMaxTables] = {};
int g_probeTables = 0;
bool g_animProbe = false, g_probeRestored = false;
ULONGLONG g_probeT0 = 0, g_probeNextLog = 0;

bool CodeRange(ULONG_PTR base, ULONG_PTR* lo, ULONG_PTR* hi) {
    __try {
        auto* dos = (IMAGE_DOS_HEADER*)base;
        auto* nth = (IMAGE_NT_HEADERS64*)(base + dos->e_lfanew);
        auto* sec = IMAGE_FIRST_SECTION(nth);
        for (int i = 0; i < nth->FileHeader.NumberOfSections; ++i, ++sec) {
            if (sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) {
                *lo = base + sec->VirtualAddress;
                *hi = *lo + sec->Misc.VirtualSize;
                return true;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return false;
}

void WriteProbeStub(BYTE* s, ProbeSlot* rec) {
    static const BYTE tail[] = {0x48, 0x3B, 0x08, 0x75, 0x10,                    // cmp rcx,[rax]; jne +16
                                0xF0, 0x48, 0xFF, 0x40, 0x10,                    // lock inc qword [rax+16]
                                0x52, 0x48, 0x8B, 0x54, 0x24, 0x08,              // push rdx; mov rdx,[rsp+8]
                                0x48, 0x89, 0x50, 0x28, 0x5A,                    // mov [rax+40],rdx; pop rdx
                                0x48, 0x3B, 0x48, 0x08, 0x75, 0x05,              // cmp rcx,[rax+8]; jne +5
                                0xF0, 0x48, 0xFF, 0x40, 0x18,                    // lock inc qword [rax+24]
                                0xFF, 0x60, 0x20};                               // jmp qword [rax+32]
    static_assert(10 + sizeof(tail) <= kStubSize, "stub size");
    memset(s, 0xCC, kStubSize);
    s[0] = 0x48; s[1] = 0xB8;
    memcpy(s + 2, &rec, 8);
    memcpy(s + 10, tail, sizeof(tail));
}

// Patches the vtable at `vt` (slots while they point into [lo,hi), at most kProbeMaxSlots). Returns slot count.
int ProbeVtable(const wchar_t* name, ULONG_PTR vt, ULONG_PTR realThis, ULONG_PTR secondThis, ULONG_PTR lo, ULONG_PTR hi) {
    if (g_probeTables >= kProbeMaxTables || !vt) return 0;
    for (int t = 0; t < g_probeTables; ++t)
        if (g_probe[t].vt == vt) { Log(L"ANIMPROBE %s: vtable %s already probed as %s", name, Frame(vt).c_str(), g_probe[t].name); return 0; }
    int n = 0;
    ULONG_PTR f = 0;
    while (n < kProbeMaxSlots && Rd(vt + (ULONG_PTR)n * 8, &f) && f >= lo && f < hi) ++n;
    if (!n) { Log(L"ANIMPROBE %s: %s has no code slots", name, Frame(vt).c_str()); return 0; }
    auto* slots = (ProbeSlot*)VirtualAlloc(nullptr, sizeof(ProbeSlot) * n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    auto* stubs = (BYTE*)VirtualAlloc(nullptr, kStubSize * (SIZE_T)n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!slots || !stubs) { Log(L"ANIMPROBE %s: out of memory", name); return 0; }
    for (int i = 0; i < n; ++i) {
        Rd(vt + (ULONG_PTR)i * 8, &slots[i].orig);
        slots[i].real = realThis ? realThis : ~(ULONG_PTR)0;
        slots[i].second = secondThis ? secondThis : ~(ULONG_PTR)0;
        WriteProbeStub(stubs + kStubSize * i, &slots[i]);
    }
    DWORD old = 0;
    if (!VirtualProtect(stubs, kStubSize * (SIZE_T)n, PAGE_EXECUTE_READ, &old)) { Log(L"ANIMPROBE %s: stub page not executable", name); return 0; }
    FlushInstructionCache(GetCurrentProcess(), stubs, kStubSize * (SIZE_T)n);
    if (!VirtualProtect((void*)vt, 8 * (SIZE_T)n, PAGE_READWRITE, &old)) { Log(L"ANIMPROBE %s: vtable not writable", name); return 0; }
    for (int i = 0; i < n; ++i) InterlockedExchangePointer((void**)(vt + (ULONG_PTR)i * 8), stubs + kStubSize * i);
    VirtualProtect((void*)vt, 8 * (SIZE_T)n, old, &old);
    ProbeTable& t = g_probe[g_probeTables++];
    wcsncpy_s(t.name, name, _TRUNCATE);
    t.vt = vt; t.n = n; t.slots = slots; t.stubs = stubs;
    Log(L"ANIMPROBE %s: vtable %s, %d slots wrapped (real this %p, second this %p)", name, Frame(vt).c_str(), n, (void*)realThis, (void*)secondThis);
    return n;
}

void RestoreProbes() {
    for (int t = 0; t < g_probeTables; ++t) {
        ProbeTable& p = g_probe[t];
        DWORD old = 0;
        if (!VirtualProtect((void*)p.vt, 8 * (SIZE_T)p.n, PAGE_READWRITE, &old)) { Log(L"ANIMPROBE %s: restore FAILED (not writable)", p.name); continue; }
        for (int i = 0; i < p.n; ++i) InterlockedExchangePointer((void**)(p.vt + (ULONG_PTR)i * 8), (void*)p.slots[i].orig);
        VirtualProtect((void*)p.vt, 8 * (SIZE_T)p.n, old, &old);
        int bad = 0;
        for (int i = 0; i < p.n; ++i) { ULONG_PTR v = 0; if (!Rd(p.vt + (ULONG_PTR)i * 8, &v) || v != p.slots[i].orig) ++bad; }
        Log(L"ANIMPROBE %s: %d slots restored, %d mismatches", p.name, p.n, bad);
    }
}

void ReportProbes(const wchar_t* when) {
    for (int t = 0; t < g_probeTables; ++t) {
        ProbeTable& p = g_probe[t];
        int both = 0, onlyReal = 0, onlySecond = 0;
        std::wstring diff;
        for (int i = 0; i < p.n; ++i) {
            LONG64 r = p.slots[i].cReal, s = p.slots[i].cSecond;
            if (r && s) ++both;
            if ((r != 0) == (s != 0)) continue;
            (r ? onlyReal : onlySecond)++;
            wchar_t b[128];
            if (r) swprintf_s(b, L" [%d %s r=%lld s=%lld from%s]", i, Frame(p.slots[i].orig).c_str() + 1, r, s, Frame(p.slots[i].callerReal).c_str());
            else swprintf_s(b, L" [%d %s r=%lld s=%lld]", i, Frame(p.slots[i].orig).c_str() + 1, r, s);
            if (diff.size() < 3000) diff += b;
        }
        Log(L"ANIMPROBE %s %s: both %d, only real %d, only second %d;%s", when, p.name, both, onlyReal, onlySecond, diff.c_str());
    }
}

void StartAnimProbe(ULONG_PTR second, ULONG_PTR real) {
    ULONG_PTR lo = 0, hi = 0;
    if (!CodeRange(g_exeBase, &lo, &hi)) { Log(L"ANIMPROBE skipped: exe code range unknown"); return; }
    ULONG_PTR vtR = 0, vtS = 0, compR = 0, compS = 0, cvR = 0, cvS = 0, avR = 0, avS = 0, a0 = 0;
    Rd(real, &vtR); Rd(second, &vtS);
    ProbeVtable(L"CPlayerObj", vtR, real, second, lo, hi);
    if (vtS != vtR) ProbeVtable(L"CPlayerObj(2nd)", vtS, real, second, lo, hi);
    Rd(real + kPlayerAnimComp, &compR); Rd(second + kPlayerAnimComp, &compS);
    if (compR) Rd(compR, &cvR);
    if (compS) Rd(compS, &cvS);
    Log(L"ANIMPROBE anim components: real %p %s, second %p %s", (void*)compR, VtRva(compR).c_str(), (void*)compS, VtRva(compS).c_str());
    ProbeVtable(L"AnimComp", cvR, compR, compS, lo, hi);
    if (cvS != cvR) ProbeVtable(L"AnimComp(2nd)", cvS, compR, compS, lo, hi);
    // Embedded animator: probe only if its first qword is a pointer into the image whose first entry is code.
    if (compR && Rd(compR + kAnimatorOffset, &avR) && avR >= g_exeBase && avR < g_exeBase + 0x2000000 && Rd(avR, &a0) && a0 >= lo && a0 < hi) {
        if (compS) Rd(compS + kAnimatorOffset, &avS);
        ProbeVtable(L"Animator", avR, compR + kAnimatorOffset, compS ? compS + kAnimatorOffset : 0, lo, hi);
        if (avS && avS != avR) ProbeVtable(L"Animator(2nd)", avS, compR + kAnimatorOffset, compS + kAnimatorOffset, lo, hi);
    } else {
        Log(L"ANIMPROBE animator at component+0x518: first qword %p is not a vtable; not probed", (void*)avR);
    }
    // Client-side CCharacterProxy (engine object +0x40): its update (4274d0) is the suspected animation driver.
    ULONG_PTR engR = 0, engS = 0, pxR = 0, pxS = 0, pvR = 0, pvS = 0;
    if (Rd(real + 8, &engR) && engR) Rd(engR + 0x40, &pxR);
    if (Rd(second + 8, &engS) && engS) Rd(engS + 0x40, &pxS);
    if (pxR) Rd(pxR, &pvR);
    if (pxS) Rd(pxS, &pvS);
    Log(L"ANIMPROBE proxies: real %p %s, second %p %s", (void*)pxR, VtRva(pxR).c_str(), (void*)pxS, VtRva(pxS).c_str());
    ProbeVtable(L"Proxy", pvR, pxR, pxS, lo, hi);
    if (pvS && pvS != pvR) ProbeVtable(L"Proxy(2nd)", pvS, pxR, pxS, lo, hi);
    g_probeT0 = GetTickCount64();
    g_probeNextLog = g_probeT0 + 10000;
}

void AnimProbeTick() {
    if (!g_probeTables || g_probeRestored) return;
    ULONGLONG now = GetTickCount64();
    if (now < g_probeNextLog) return;
    g_probeNextLog = now + 10000;
    if (now - g_probeT0 >= 120000) {
        ReportProbes(L"final");
        RestoreProbes();
        g_probeRestored = true;
    } else {
        ReportProbes(L"so far");
    }
}

// ---------------------------------------------------------------- controller info (logging only; ctrlinfo=1)
// Needs secondtalion=1. Before giving the second Talion a client controller in local-player slot 1, log what
// the slot machinery looks like at runtime (reads only):
//  - local-player list at client shell +0x10 {u32 current (6 = none); +0x08 begin; +0x10 end} (dff0a0, 4e8770),
//    and the first 0x100 bytes of each entry (the controller copies entry byte 0 as its slot, keeps the pointer);
//  - controller slot table at client shell +0x70 {byte count; +0x08 four controller pointers} (3f0080);
//  - for both Talions: engine object +0x40 (CCharacterProxy), proxy +0x118 (controller, set by 418ad0), and
//    the controller's +0x420 client object, +0x428 server character, +0x431 slot, +0x720 device state, +0xD48 entry.
// Logged at the second Talion's spawn and again 20 s later.
bool g_ctrlInfo = false;
ULONGLONG g_ctrlInfoAt = 0;
ULONG_PTR g_ctrlSecond = 0;

void DumpQwords(const wchar_t* label, ULONG_PTR addr, int n) {
    for (int row = 0; row < n; row += 8) {
        std::wstring line;
        for (int i = row; i < row + 8 && i < n; ++i) {
            ULONG_PTR v = 0;
            wchar_t b[40];
            if (!Rd(addr + (ULONG_PTR)i * 8, &v)) swprintf_s(b, L" ?");
            else if (g_exeBase && v >= g_exeBase && v < g_exeBase + 0x2000000) swprintf_s(b, L" exe+%llX", (unsigned long long)(v - g_exeBase));
            else swprintf_s(b, L" %llX", (unsigned long long)v);
            line += b;
        }
        Log(L"CTRLINFO %s +%03X:%s", label, row * 8, line.c_str());
    }
}

void LogPlayerCtrl(const wchar_t* who, ULONG_PTR player) {
    ULONG_PTR eng = 0, proxy = 0, ctrl = 0, cli = 0, chr = 0, entry = 0;
    BYTE slot = 0xEE, id = 0xEE;
    DWORD dev = 0xEEEEEEEE;
    Rd(player + 8, &eng);
    Rd(player + 0xB68, &id);
    if (eng) Rd(eng + 0x40, &proxy);
    if (proxy) Rd(proxy + 0x118, &ctrl);
    if (ctrl) { Rd(ctrl + 0x420, &cli); Rd(ctrl + 0x428, &chr); Rd(ctrl + 0x431, &slot); Rd(ctrl + 0x720, &dev); Rd(ctrl + 0xD48, &entry); }
    Log(L"CTRLINFO %s player %p id %u engine %p proxy %p %s controller %p %s: client %p character %p slot %u device %u entry %p",
        who, (void*)player, (unsigned)id, (void*)eng, (void*)proxy, VtRva(proxy).c_str(), (void*)ctrl, VtRva(ctrl).c_str(),
        (void*)cli, (void*)chr, (unsigned)slot, (unsigned)dev, (void*)entry);
    // Animation manager registration (902140): list link at comp+0x08/+0x10 (points to itself when not listed),
    // bucket key = *(u32*)(comp+0x18) & 0x3F, engine handle at comp+0x438 (from DAT_19D80C8 vt+0x18 -> vt+0x70
    // on comp+0x28), animation instance owner at comp+0x3258 (compared in 77b1c0).
    ULONG_PTR comp = 0, l1 = 0, l2 = 0, handle = 0, inst = 0;
    DWORD key = 0xEEEEEEEE;
    Rd(player + kPlayerAnimComp, &comp);
    if (comp) { Rd(comp + 8, &l1); Rd(comp + 0x10, &l2); Rd(comp + 0x18, &key); Rd(comp + 0x438, &handle); Rd(comp + 0x3258, &inst); }
    Log(L"CTRLINFO %s anim component %p %s: link %p/%p (%s), key %08X (bucket %u), engine handle %p, +0x3258 %p",
        who, (void*)comp, VtRva(comp).c_str(), (void*)l1, (void*)l2, l1 == comp + 8 ? L"NOT listed" : L"listed", (unsigned)key, (unsigned)(key & 0x3F),
        (void*)handle, (void*)inst);
    if (comp) {
        wchar_t lab[48];
        swprintf_s(lab, L"%s anim component head", who);
        DumpQwords(lab, comp, 16);
    }
}

void LogCtrlInfo(const wchar_t* when) {
    ULONG_PTR cs = 0, b = 0, real = 0;
    if (!Rd(g_exeBase + kRvaClientShellPtr, &cs) || !cs) { Log(L"CTRLINFO %s: client shell not readable", when); return; }
    DWORD cur = 0;
    ULONG_PTR lb = 0, le = 0, cap = 0;
    Rd(cs + 0x10, &cur); Rd(cs + 0x18, &lb); Rd(cs + 0x20, &le); Rd(cs + 0x28, &cap);
    unsigned n = (le >= lb && le - lb <= 64 * 8) ? (unsigned)((le - lb) / 8) : 999;
    Log(L"CTRLINFO %s: client shell %p, local-player list current %u, begin %p end %p (+0x28 %p), %u entries", when, (void*)cs, (unsigned)cur, (void*)lb, (void*)le, (void*)cap, n);
    for (unsigned i = 0; i < n && i < 8; ++i) {
        ULONG_PTR e = 0;
        Rd(lb + (ULONG_PTR)i * 8, &e);
        wchar_t lab[32];
        swprintf_s(lab, L"entry[%u] %p", i, (void*)e);
        if (e) DumpQwords(lab, e, 32); else Log(L"CTRLINFO %s is null", lab);
    }
    DumpQwords(L"slot table (client shell +0x70)", cs + 0x70, 8);
    if (Rd(g_exeBase + kRvaPlayersBegin, &b)) Rd(b, &real);
    if (real) LogPlayerCtrl(L"real", real);
    if (g_ctrlSecond) LogPlayerCtrl(L"second", g_ctrlSecond);
    ULONG_PTR rctrl = 0, reng = 0, rproxy = 0;
    if (real && Rd(real + 8, &reng) && reng && Rd(reng + 0x40, &rproxy) && rproxy && Rd(rproxy + 0x118, &rctrl) && rctrl) DumpQwords(L"real controller", rctrl, 16);
}

// ---------------------------------------------------------------- slot controller (CHANGES GAME BEHAVIOUR; ctrlslot=1)
// Needs secondtalion=1. Gives the second Talion the client controller the real spawner gives the player, but
// in local-player slot 1: ctrl = 3f0080(clientShell+0x70 slot table, entry, proxy, player) and
// proxy+0x118 = ctrl, exactly as 418ad0 does, WITHOUT 418ad0's camera call (DAT_19D80C8 vt+0x10 -> vt+0x1E8).
// Launch 35: the local-player list holds 6 entries whose byte 0 is their index; entry 1 is idle (no device or
// user pointers). Refused unless: slot < 4, the entry's byte 0 equals the slot, the slot table has the slot
// empty, and the proxy's +0x118 is still 0. Done before the animation set-up, in the spawner's order.
bool g_ctrlSlot = false;
constexpr ULONG_PTR kRvaCtrlCreate = 0x3F0080, kProxyCtrl = 0x118;
constexpr unsigned kCtrlSlot = 1;
typedef void* (*CtrlCreate_t)(void*, void*, void*, void*);
bool SafeCtrlCreate(CtrlCreate_t fn, void* table, void* entry, void* proxy, void* player, void** out) {
    __try { *out = fn(table, entry, proxy, player); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { *out = nullptr; return false; }
}
// ctrlbind=1 (with ctrlslot=1): the controller's 0x5F0-byte sub-component (ctrl+0x2D8) binds itself to the
// character's animation component in 42ead0 (sub+0x3B8 = component, component+0x8D8 = sub+0x28 = the pose
// output that 786740 needs, three listeners on component+0x488/+0x4A0/+0x4D0). The game calls it from the
// sub-component's own update inside the controller update, which never runs for an unlisted controller, so
// call it once here. SEH-guarded; logs what it linked.
bool g_ctrlBind = false;
ULONG_PTR g_slotCtrl = 0;   // the second Talion's controller once created and unlisted
typedef void (*SubBind_t)(void*);
SubBind_t g_subBind = nullptr;   // 42ead0 (tests swap in a fake)
constexpr ULONG_PTR kRvaSubBind = 0x42EAD0, kCtrlSub = 0x2D8, kSubComp = 0x3B8, kCompPoseOut = 0x8D8, kSubPoseSink = 0x28;
bool SafeSubBind(ULONG_PTR sub) {
    __try { g_subBind((void*)sub); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
void BindController(ULONG_PTR ctrl) {
    ULONG_PTR sub = 0, comp = 0, out = 0;
    if (!g_subBind && g_exeBase) g_subBind = (SubBind_t)(g_exeBase + kRvaSubBind);
    if (!Rd(ctrl + kCtrlSub, &sub) || !sub || !g_subBind) { Log(L"CTRLBIND skipped: controller sub-component %p not readable", (void*)sub); return; }
    bool ok = SafeSubBind(sub);
    if (Rd(sub + kSubComp, &comp) && comp) Rd(comp + kCompPoseOut, &out);
    Log(L"CTRLBIND bind %s: sub %p -> component %p, component+0x8D8 %p (%s)", ok ? L"returned" : L"RAISED AN EXCEPTION", (void*)sub, (void*)comp,
        (void*)out, out == sub + kSubPoseSink ? L"= sub+0x28, linked" : L"NOT linked");
}

// Returns the controller, or 0 if refused / failed (reason logged).
ULONG_PTR CreateSlotController(ULONG_PTR cs, unsigned slot, ULONG_PTR proxy, ULONG_PTR player, CtrlCreate_t fn) {
    ULONG_PTR lb = 0, le = 0, entry = 0, inSlot = 0, cur = 0;
    BYTE entrySlot = 0xFF;
    if (slot > 3) { Log(L"CTRLSLOT refused: slot %u > 3", slot); return 0; }
    if (!Rd(cs + 0x18, &lb) || !Rd(cs + 0x20, &le) || le < lb || (le - lb) / 8 <= slot || !Rd(lb + (ULONG_PTR)slot * 8, &entry) || !entry) {
        Log(L"CTRLSLOT refused: no local-player entry %u", slot); return 0;
    }
    if (!Rd(entry, &entrySlot) || entrySlot != slot) { Log(L"CTRLSLOT refused: entry %u has byte 0 = %u", slot, (unsigned)entrySlot); return 0; }
    if (!Rd(cs + 0x70 + 8 + (ULONG_PTR)slot * 8, &inSlot) || inSlot) { Log(L"CTRLSLOT refused: slot %u already holds %p", slot, (void*)inSlot); return 0; }
    if (!proxy || !Rd(proxy + kProxyCtrl, &cur) || cur) { Log(L"CTRLSLOT refused: proxy %p controller field holds %p", (void*)proxy, (void*)cur); return 0; }
    void* ctrl = nullptr;
    bool ok = SafeCtrlCreate(fn, (void*)(cs + 0x70), (void*)entry, (void*)proxy, (void*)player, &ctrl);
    ULONG_PTR stored = 0;
    Rd(cs + 0x70 + 8 + (ULONG_PTR)slot * 8, &stored);
    Log(L"CTRLSLOT create %s: entry %p slot %u -> controller %p (slot table now %p)", ok ? L"returned" : L"RAISED AN EXCEPTION", (void*)entry, slot, ctrl, (void*)stored);
    if (!ok || !ctrl) return 0;
    *(void**)(proxy + kProxyCtrl) = ctrl;
    Log(L"CTRLSLOT proxy %p +0x118 = controller %p (camera call skipped)", (void*)proxy, ctrl);
    // Launch 36 crashed 4 s later in 50ce20: the client game mode walks every controller in the slot table and
    // reads its camera (*(ctrl+0x2D0)+0x338); ours has none (engine assert = write to address 0), and the
    // table's count is passed to the renderer as the viewport count. The second Talion's per-frame controller
    // update is reached through proxy+0x118 (be19d0 -> bde360/bdaa60), not through the table, so take the
    // controller back out of the table: slot -> 0, count -> count-1. The proxy link stays.
    BYTE count = 0;
    if (stored == (ULONG_PTR)ctrl && Rd(cs + 0x70, &count) && count > 0) {
        *(ULONG_PTR*)(cs + 0x70 + 8 + (ULONG_PTR)slot * 8) = 0;
        *(BYTE*)(cs + 0x70) = (BYTE)(count - 1);
        Log(L"CTRLSLOT unlisted from slot table: slot %u -> 0, count %u -> %u", slot, (unsigned)count, (unsigned)(count - 1));
        g_slotCtrl = (ULONG_PTR)ctrl;
    } else {
        Log(L"CTRLSLOT NOT unlisted (slot holds %p, count %u): undoing the proxy link", (void*)stored, (unsigned)count);
        *(void**)(proxy + kProxyCtrl) = nullptr;
        return 0;
    }
    return (ULONG_PTR)ctrl;
}

// ---------------------------------------------------------------- component diff (logging only; compdiff=1)
// Needs secondtalion=1. Which fields of the animation component (*(player+0xB60), 0x4000 bytes covering the
// offsets seen in code up to +0x3968) and of the CPlayerObj itself (0xE00 bytes) change over time on the real
// Talion but never on the second? Snapshot both every 5 s, 7 times; count changes per 4-byte field; then log
// the fields changed in >= 3 intervals on one object and never on the other (with the last value as float and
// hex). Reads only.
struct DiffTarget {
    wchar_t name[16]; ULONG_PTR obj[2]; SIZE_T size; bool ok[2];
    BYTE* prev[2]; BYTE* cur[2]; USHORT* cnt[2];
};
DiffTarget g_diff[2] = {};
int g_diffTargets = 0, g_diffSteps = 0;
bool g_compDiff = false;
ULONGLONG g_diffNext = 0;
constexpr int kDiffSteps = 6, kDiffMinChanges = 3;

void DiffStart(const wchar_t* name, ULONG_PTR real, ULONG_PTR second, SIZE_T size) {
    if (g_diffTargets >= 2 || !real || !second) return;
    DiffTarget& t = g_diff[g_diffTargets];
    wcsncpy_s(t.name, name, _TRUNCATE);
    t.obj[0] = real; t.obj[1] = second; t.size = size;
    for (int k = 0; k < 2; ++k) {
        t.prev[k] = (BYTE*)VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        t.cur[k] = (BYTE*)VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        t.cnt[k] = (USHORT*)VirtualAlloc(nullptr, size / 4 * sizeof(USHORT), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        t.ok[k] = t.prev[k] && t.cur[k] && t.cnt[k] && SafeCopy(t.prev[k], (const void*)t.obj[k], size);
    }
    Log(L"COMPDIFF %s: real %p (%s), second %p (%s), %llu bytes", t.name, (void*)real, t.ok[0] ? L"readable" : L"NOT readable",
        (void*)second, t.ok[1] ? L"readable" : L"NOT readable", (unsigned long long)size);
    ++g_diffTargets;
}

void DiffStep() {
    for (int i = 0; i < g_diffTargets; ++i) {
        DiffTarget& t = g_diff[i];
        for (int k = 0; k < 2; ++k) {
            if (!t.ok[k]) continue;
            if (!SafeCopy(t.cur[k], (const void*)t.obj[k], t.size)) { t.ok[k] = false; Log(L"COMPDIFF %s: object %d no longer readable", t.name, k); continue; }
            for (SIZE_T f = 0; f < t.size / 4; ++f)
                if (((DWORD*)t.cur[k])[f] != ((DWORD*)t.prev[k])[f]) ++t.cnt[k][f];
            memcpy(t.prev[k], t.cur[k], t.size);
        }
    }
    ++g_diffSteps;
}

void DiffReport() {
    for (int i = 0; i < g_diffTargets; ++i) {
        DiffTarget& t = g_diff[i];
        int onlyReal = 0, onlySecond = 0, both = 0;
        std::wstring r, s;
        for (SIZE_T f = 0; f < t.size / 4; ++f) {
            USHORT a = t.cnt[0][f], b = t.cnt[1][f];
            if (a && b) { ++both; continue; }
            if (a >= kDiffMinChanges && !b && r.size() < 6000) {
                DWORD v = ((DWORD*)t.prev[0])[f];
                float fv; memcpy(&fv, &v, 4);
                wchar_t w[64]; swprintf_s(w, L" +%llX(%u:%g/%X)", (unsigned long long)f * 4, (unsigned)a, fv, (unsigned)v);
                r += w; ++onlyReal;
            } else if (b >= kDiffMinChanges && !a && s.size() < 3000) {
                DWORD v = ((DWORD*)t.prev[1])[f];
                float fv; memcpy(&fv, &v, 4);
                wchar_t w[64]; swprintf_s(w, L" +%llX(%u:%g/%X)", (unsigned long long)f * 4, (unsigned)b, fv, (unsigned)v);
                s += w; ++onlySecond;
            }
        }
        Log(L"COMPDIFF %s after %d intervals: changed on both %d fields; only real %d:%s", t.name, g_diffSteps, both, onlyReal, r.c_str());
        Log(L"COMPDIFF %s only second %d:%s", t.name, onlySecond, s.c_str());
    }
}

void CompDiffTick() {
    if (!g_diffTargets || g_diffSteps >= kDiffSteps || GetTickCount64() < g_diffNext) return;
    g_diffNext = GetTickCount64() + 5000;
    DiffStep();
    if (g_diffSteps >= kDiffSteps) DiffReport();
}

void StartCompDiff(ULONG_PTR second, ULONG_PTR real) {
    ULONG_PTR cr = 0, cs2 = 0;
    Rd(real + kPlayerAnimComp, &cr); Rd(second + kPlayerAnimComp, &cs2);
    DiffStart(L"AnimComp", cr, cs2, 0x4000);
    DiffStart(L"CPlayerObj", real, second, 0xE00);
    g_diffNext = GetTickCount64() + 5000;
}

void CtrlInfoTick() {
    if (!g_ctrlInfoAt || GetTickCount64() < g_ctrlInfoAt) return;
    g_ctrlInfoAt = 0;
    LogCtrlInfo(L"+20 s");
}

// ---------------------------------------------------------------- post-spawn engine calls (CHANGES BEHAVIOUR; postspawn=1)
// Needs secondtalion_anim=1. The player spawner 50aa00 ends with two argument-less engine calls after the
// animation set-up: e = *(exe+19D80C8); e->vt[0x18]() -> r1->vt[0x50](r1); e->vt[0xD0]() -> r2->vt[0xD8](r2).
// vt[0x18] is the interface 902140/902210 register behaviour handles with. Launch 39: the second Talion's
// component is registered (same key and handle as the real one) but its state words at +0x48..+0x78 stay 0
// (real: state hashes) -> graph never started. Each call is logged with its target and SEH-guarded.
bool g_postSpawn = false;
constexpr ULONG_PTR kRvaEngineIface = 0x19D80C8;
typedef void* (*Getter_t)(void*);
typedef void (*Action_t)(void*);
bool SafeEngineCall(ULONG_PTR getterOff, ULONG_PTR actionOff, ULONG_PTR* getterFn, ULONG_PTR* obj, ULONG_PTR* actionFn) {
    __try {
        void* e = *(void**)(g_exeBase + kRvaEngineIface);
        if (!e) return false;
        *getterFn = *(ULONG_PTR*)(*(ULONG_PTR*)e + getterOff);
        void* r = ((Getter_t)*getterFn)(e);
        *obj = (ULONG_PTR)r;
        if (!r) return true;
        *actionFn = *(ULONG_PTR*)(*(ULONG_PTR*)r + actionOff);
        ((Action_t)*actionFn)(r);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
void PostSpawnCalls() {
    static const ULONG_PTR calls[2][2] = {{0x18, 0x50}, {0xD0, 0xD8}};
    for (auto& c : calls) {
        ULONG_PTR g = 0, o = 0, a = 0;
        bool ok = SafeEngineCall(c[0], c[1], &g, &o, &a);
        Log(L"POSTSPAWN engine vt+0x%llX%s -> %p %s, vt+0x%llX%s: %s", (unsigned long long)c[0], Frame(g).c_str(), (void*)o, VtRva(o).c_str(),
            (unsigned long long)c[1], Frame(a).c_str(), ok ? (o ? L"returned" : L"getter returned null, skipped") : L"RAISED AN EXCEPTION");
    }
}

// ---------------------------------------------------------------- message log (logging only; msglog=1)
// Needs secondtalion=1; not together with animprobe (same vtable slots). The engine's message queue (e55000 ->
// e53fd0) delivers each record through vt+0x68 (slot 13): direction 0 to the server object (CPlayerObj, slot
// holds bf67c0), direction 1 to the client proxy (CCharacterProxy, slot holds 427940). Arguments as e53fd0
// passes them: (object, msg, flag byte) with msg[0] = data pointer, *(u32*)(msg+8) = a length (427940 hands
// both to the bit reader 53cc50). The wrapper only reads: for the real Talion's two objects (and, for
// comparison, the second Talion's) it counts messages by (first data u16, length), logs the first 3 samples of
// each key with 32 data bytes, and reports every 10 s; after 60 s it restores both slots.
constexpr ULONG_PTR kRvaPlayerMsg = 0xBF67C0, kRvaProxyMsg = 0x427940, kRvaProxyVtbl = 0x13BDEA0, kMsgSlot = 13;
typedef ULONG_PTR (*MsgFn_t)(void*, void*, ULONG_PTR, ULONG_PTR);
struct MsgKey { USHORT id; DWORD len; LONG count; };
struct MsgSide {
    const wchar_t* name; ULONG_PTR slot; MsgFn_t orig; ULONG_PTR real, second;
    MsgKey keys[96]; int nKeys; LONG total, secondTotal, overflow;
};
MsgSide g_msg[2] = {{L"server CPlayerObj (dir 0)"}, {L"client proxy (dir 1)"}};
SRWLOCK g_msgLock = SRWLOCK_INIT;
bool g_msgLog = false, g_msgRestored = false;
ULONGLONG g_msgT0 = 0, g_msgNext = 0;

void MsgRecord(MsgSide& s, void* self, void* msg, ULONG_PTR flag) {
    bool isReal = (ULONG_PTR)self == s.real, isSecond = (ULONG_PTR)self == s.second;
    if (!isReal && !isSecond) return;
    if (isSecond) { InterlockedIncrement(&s.secondTotal); return; }
    // Launch 42: msg[0] points to an iterator whose first two qwords are a byte range [begin, end) (11-12 bytes);
    // *(u32*)(msg+8) is 1 or 2 (probably the message type). Key = (type, payload size); sample = payload bytes.
    ULONG_PTR it = 0, pb = 0, pe = 0;
    DWORD len = 0;
    BYTE head[32] = {};
    if (msg) { Rd((ULONG_PTR)msg, &it); Rd((ULONG_PTR)msg + 8, &len); }
    if (it) { Rd(it, &pb); Rd(it + 8, &pe); }
    SIZE_T size = (pb && pe > pb && pe - pb <= 4096) ? (SIZE_T)(pe - pb) : 0;
    bool haveData = size && SafeCopy(head, (const void*)pb, size < sizeof(head) ? size : sizeof(head));
    USHORT id = (USHORT)(size > 0xFFFE ? 0xFFFE : size);
    ULONG_PTR data = pb;
    AcquireSRWLockExclusive(&g_msgLock);
    ++s.total;
    int k = 0;
    while (k < s.nKeys && !(s.keys[k].id == id && s.keys[k].len == len)) ++k;
    LONG c = 0;
    if (k < s.nKeys) c = ++s.keys[k].count;
    else if (s.nKeys < (int)_countof(s.keys)) { s.keys[s.nKeys] = {id, len, 1}; ++s.nKeys; c = 1; }
    else ++s.overflow;
    ReleaseSRWLockExclusive(&g_msgLock);
    if ((c >= 1 && c <= 3) || c % 200 == 0) {
        wchar_t hex[100] = {};
        int shown = (int)(size < sizeof(head) ? size : sizeof(head));
        for (int i = 0; i < shown && haveData; ++i) swprintf_s(hex + i * 3, 4, L"%02X ", head[i]);
        Log(L"MSGLOG %s sample #%ld: type %u, %u payload bytes at %p (flag %u): %s", s.name, c, (unsigned)len, (unsigned)size, (void*)data,
            (unsigned)(flag & 0xFF), haveData ? hex : L"(no readable range)");
    }
}
ULONG_PTR MsgWrapPlayer(void* self, void* msg, ULONG_PTR flag, ULONG_PTR d) { MsgRecord(g_msg[0], self, msg, flag); return g_msg[0].orig(self, msg, flag, d); }
ULONG_PTR MsgWrapProxy(void* self, void* msg, ULONG_PTR flag, ULONG_PTR d) { MsgRecord(g_msg[1], self, msg, flag); return g_msg[1].orig(self, msg, flag, d); }

bool InstallMsgSlot(MsgSide& s, ULONG_PTR slot, ULONG_PTR expected, void* wrap, ULONG_PTR real, ULONG_PTR second) {
    ULONG_PTR cur = 0;
    if (!Rd(slot, &cur) || cur != expected) { Log(L"MSGLOG %s NOT installed: slot %p holds %p, expected %p", s.name, (void*)slot, (void*)cur, (void*)expected); return false; }
    s.real = real; s.second = second; s.slot = slot; s.orig = (MsgFn_t)cur;
    DWORD old = 0;
    if (!VirtualProtect((void*)slot, 8, PAGE_READWRITE, &old)) { Log(L"MSGLOG %s NOT installed: VirtualProtect", s.name); return false; }
    InterlockedExchangePointer((void**)slot, wrap);
    VirtualProtect((void*)slot, 8, old, &old);
    Log(L"MSGLOG %s installed at%s (original%s), real %p, second %p", s.name, Frame(slot).c_str(), Frame(cur).c_str(), (void*)real, (void*)second);
    return true;
}
void RestoreMsgSlots() {
    for (auto& s : g_msg) {
        if (!s.slot || !s.orig) continue;
        DWORD old = 0;
        if (!VirtualProtect((void*)s.slot, 8, PAGE_READWRITE, &old)) { Log(L"MSGLOG %s restore FAILED", s.name); continue; }
        InterlockedExchangePointer((void**)s.slot, (void*)s.orig);
        VirtualProtect((void*)s.slot, 8, old, &old);
        ULONG_PTR now = 0;
        Rd(s.slot, &now);
        Log(L"MSGLOG %s restored (%s)", s.name, now == (ULONG_PTR)s.orig ? L"ok" : L"MISMATCH");
    }
}
void ReportMsgs(const wchar_t* when) {
    for (auto& s : g_msg) {
        if (!s.slot) continue;
        std::wstring keys;
        AcquireSRWLockShared(&g_msgLock);
        for (int k = 0; k < s.nKeys && keys.size() < 4000; ++k) {
            wchar_t b[48];
            swprintf_s(b, L" [type %u, %u B x%ld]", (unsigned)s.keys[k].len, (unsigned)s.keys[k].id, s.keys[k].count);
            keys += b;
        }
        LONG total = s.total, ov = s.overflow;
        int n = s.nKeys;
        ReleaseSRWLockShared(&g_msgLock);
        Log(L"MSGLOG %s %s: real %ld messages in %d kinds (%ld beyond the key table), second %ld;%s", when, s.name, total, n, ov, s.secondTotal, keys.c_str());
    }
}
void MsgLogTick() {
    if (!g_msgT0 || g_msgRestored || GetTickCount64() < g_msgNext) return;
    g_msgNext = GetTickCount64() + 10000;
    if (GetTickCount64() - g_msgT0 >= 60000) { ReportMsgs(L"final"); RestoreMsgSlots(); g_msgRestored = true; }
    else ReportMsgs(L"so far");
}
void StartMsgLog(ULONG_PTR second, ULONG_PTR real) {
    ULONG_PTR engR = 0, engS = 0, pxR = 0, pxS = 0;
    if (Rd(real + 8, &engR) && engR) Rd(engR + 0x40, &pxR);
    if (Rd(second + 8, &engS) && engS) Rd(engS + 0x40, &pxS);
    InstallMsgSlot(g_msg[0], g_exeBase + kRvaPlayerVtbl + kMsgSlot * 8, g_exeBase + kRvaPlayerMsg, (void*)&MsgWrapPlayer, real, second);
    InstallMsgSlot(g_msg[1], g_exeBase + kRvaProxyVtbl + kMsgSlot * 8, g_exeBase + kRvaProxyMsg, (void*)&MsgWrapProxy, pxR, pxS);
    g_msgT0 = GetTickCount64();
    g_msgNext = g_msgT0 + 10000;
}

// ---------------------------------------------------------------- graph node mirror (CHANGES BEHAVIOUR; animmirror=1)
// Needs animtick=1. Launch 52 + static: layers are added by animation-graph nodes; a node is activated with
// 7933c0(component, entry, 0) (the player-event handler does exactly that for event 0x17 after 7864a0 looked the
// node up by name). Node entries are 0x30 bytes with the name hash (u32) at +0x28, in two tables sorted by hash:
// *(component+0x3210) and *(component+0x3218), each {+0x28 int count; +0x38 entry array}. The component keeps
// its active nodes in 7 slots at +0x34A0. animmirror: every server frame, read the REAL Talion's active hashes;
// for each one the second Talion's slots do not hold, look it up in his tables and activate it (the first
// exception stops it). Logs the real set whenever it changes (and dumps each new entry once).
bool g_animMirror = false, g_mirrorStopped = false;
typedef void (*NodeActivate_t)(void*, void*, char);
NodeActivate_t g_nodeActivate = nullptr;   // 7933c0 (tests swap in a fake)
constexpr ULONG_PTR kRvaNodeActivate = 0x7933C0, kCompNodeTabA = 0x3210, kCompNodeTabB = 0x3218, kCompActive = 0x34A0;
constexpr int kActiveSlots = 7;
DWORD g_mirrorLastSig = 0;
LONG g_mirrorActivations = 0;
int g_mirrorLogs = 0;
ULONG_PTR g_mirrorSeen[128] = {};
int g_mirrorSeenN = 0;

// Active node hashes of a component (0 for empty slots); returns how many slots were readable.
int ActiveHashes(ULONG_PTR comp, DWORD* hashes, ULONG_PTR* entries) {
    int ok = 0;
    for (int i = 0; i < kActiveSlots; ++i) {
        ULONG_PTR e = 0;
        DWORD h = 0;
        hashes[i] = 0; if (entries) entries[i] = 0;
        if (!Rd(comp + kCompActive + (ULONG_PTR)i * 8, &e)) continue;
        ++ok;
        if (e && Rd(e + 0x28, &h)) { hashes[i] = h; if (entries) entries[i] = e; }
    }
    return ok;
}
// Same lookup as 7864a0, by hash.
ULONG_PTR FindNodeByHash(ULONG_PTR comp, DWORD hash) {
    const ULONG_PTR offs[2] = {kCompNodeTabA, kCompNodeTabB};
    for (ULONG_PTR off : offs) {
        ULONG_PTR tab = 0, arr = 0;
        int count = 0;
        if (!Rd(comp + off, &tab) || !tab || !Rd(tab + 0x28, &count) || !Rd(tab + 0x38, &arr) || !arr || count <= 0 || count > 100000) continue;
        int lo = 0, hi = count - 1;
        while (lo <= hi) {
            int mid = (lo + hi) / 2;
            DWORD h = 0;
            if (!Rd(arr + (ULONG_PTR)mid * 0x30 + 0x28, &h)) break;
            if (h == hash) return arr + (ULONG_PTR)mid * 0x30;
            if (hash < h) hi = mid - 1; else lo = mid + 1;
        }
    }
    return 0;
}
bool SafeNodeActivate(ULONG_PTR comp, ULONG_PTR entry) {
    __try { g_nodeActivate((void*)comp, (void*)entry, 0); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// Apply a set of node hashes (from the real Talion locally, or later from the network) to a component.
void ApplyNodeHashes(ULONG_PTR comp, const DWORD* want) {
    if (g_mirrorStopped || !g_nodeActivate) return;
    DWORD have[kActiveSlots];
    ActiveHashes(comp, have, nullptr);
    for (int i = 0; i < kActiveSlots; ++i) {
        DWORD h = want[i];
        if (!h) continue;
        bool present = false;
        for (int k = 0; k < kActiveSlots; ++k) if (have[k] == h) { present = true; break; }
        if (present) continue;
        ULONG_PTR e = FindNodeByHash(comp, h);
        if (!e) continue;
        if (!SafeNodeActivate(comp, e)) { g_mirrorStopped = true; Log(L"ANIMMIRROR activate RAISED AN EXCEPTION (hash %08X); stopped", h); return; }
        ++g_mirrorActivations;
        ActiveHashes(comp, have, nullptr);
    }
}
void MirrorTick(ULONG_PTR realComp, ULONG_PTR secondComp) {
    if (!g_animMirror || !realComp) return;
    DWORD hashes[kActiveSlots];
    ULONG_PTR entries[kActiveSlots];
    ActiveHashes(realComp, hashes, entries);
    DWORD sig = 2166136261u;
    for (DWORD h : hashes) sig = (sig ^ h) * 16777619u;
    if (sig != g_mirrorLastSig && g_mirrorLogs < 3000) {
        g_mirrorLastSig = sig;
        ++g_mirrorLogs;
        Log(L"ANIMNODES real: %08X %08X %08X %08X %08X %08X %08X (activations on second so far %ld)", hashes[0], hashes[1], hashes[2], hashes[3],
            hashes[4], hashes[5], hashes[6], g_mirrorActivations);
        for (int i = 0; i < kActiveSlots; ++i) {
            if (!entries[i]) continue;
            bool seen = false;
            for (int k = 0; k < g_mirrorSeenN; ++k) if (g_mirrorSeen[k] == entries[i]) { seen = true; break; }
            if (seen || g_mirrorSeenN >= 128) continue;
            g_mirrorSeen[g_mirrorSeenN++] = entries[i];
            wchar_t lab[48]; swprintf_s(lab, L"node %08X", hashes[i]);
            DumpQwords(lab, entries[i], 6);
        }
    }
    if (secondComp) ApplyNodeHashes(secondComp, hashes);
}

// ---------------------------------------------------------------- animation tick (CHANGES BEHAVIOUR; animtick=1)
// Needs secondtalion_anim=1. Launch 44 (dwatch): every write to the real component comes from the controller
// slot loop 3f0380 -> controller update 4009a0, which (when *(*(ctrl+0x318)+0x30) == 3) runs
// 81b950(comp+0x3968) and then 428970(sub) = { sub+0x5E0 = 0; 7a0940(*(sub+0x3B8)); sub+0x5E0 = 1 } with
// sub = *(ctrl+0x2D8) and *(sub+0x3B8) = the animation component. The second Talion's controller (if any) is not
// in the slot table, so nobody runs those two calls for him. animtick runs exactly those two on his component
// once per server frame; the first exception stops it for good.
bool g_animTick = false;
ULONG_PTR g_animTickComp = 0;
LONG g_animTickCount = 0;
bool g_animTickStopped = false;
typedef void (*CompFn_t)(void*);
CompFn_t g_animPre = nullptr, g_animUpdate = nullptr;   // 81b950, 7a0940 (tests swap in fakes)
constexpr ULONG_PTR kRvaAnimPre = 0x81B950, kRvaAnimUpdate = 0x7A0940, kCompPreOffset = 0x3968;
bool SafeAnimTick(ULONG_PTR comp, int* stage) {
    __try {
        *stage = 1; g_animPre((void*)(comp + kCompPreOffset));
        *stage = 2; g_animUpdate((void*)comp);
        *stage = 3; return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// ---------------------------------------------------------------- locomotion parameters (CHANGES BEHAVIOUR; animparams=1)
// Needs animtick=1. 3f9410 (controller update) sets the animation graph's locomotion inputs by name with
// 785bc0(comp, name) -> handle and 77b1c0(comp, handle, value, 1): RawMoveMag = stick magnitude 0..1 from the
// slot's input (none for slot 1), Game_Velocity = |position change| / dt, Game_SmoothedVelocity = |movement
// component velocity|. animparams derives the second Talion's speed from his engine position per tick
// (QueryPerformanceCounter), smooths it, and sets those three on his component before and after each update;
// RawMoveMag = speed / anim_runspeed (default 600 units/s), clamped to 0..1. Every 2 s it logs the real
// Talion's values (77b250 getter) and speed next to the ones it set.
bool g_animParams = false;
float g_animRunSpeed = 600.0f;
typedef void* (*ParamFind_t)(void*, const char*);
typedef void (*ParamSet_t)(void*, void*, float, int);
typedef float (*ParamGet_t)(void*, void*);
ParamFind_t g_paramFind = nullptr; ParamSet_t g_paramSet = nullptr; ParamGet_t g_paramGet = nullptr;  // 785bc0, 77b1c0, 77b250
constexpr ULONG_PTR kRvaParamFind = 0x785BC0, kRvaParamSet = 0x77B1C0, kRvaParamGet = 0x77B250;
// Launch 48: the player graph has no Game_Velocity; DeltaYaw (radians, facing vs. desired direction) instead.
static const char* const kLocoNames[3] = {"RawMoveMag", "DeltaYaw", "Game_SmoothedVelocity"};
float g_locoVals[3] = {}, g_locoSmooth = 0.0f, g_lastPos[3] = {}, g_lastRealPos[3] = {}, g_realSpeed = 0.0f;
LARGE_INTEGER g_lastQpc = {}, g_lastRealQpc = {};
ULONG_PTR g_locoEng = 0, g_locoRealEng = 0, g_locoRealComp = 0;
ULONGLONG g_locoNextLog = 0;
bool g_locoHavePos = false, g_locoHaveReal = false, g_locoFromNet = false;
bool NetAnim(float* out);   // netlink: the remote player's own graph inputs if fresh (defined there)

bool SafeParamSetAll(ULONG_PTR comp, const float* vals) {
    __try {
        for (int i = 0; i < 3; ++i) {
            void* h = g_paramFind((void*)comp, kLocoNames[i]);
            if (h) g_paramSet((void*)comp, h, vals[i], 1);
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
bool SafeParamGetAll(ULONG_PTR comp, float* out) {
    __try {
        for (int i = 0; i < 3; ++i) {
            void* h = g_paramFind((void*)comp, kLocoNames[i]);
            out[i] = h ? g_paramGet((void*)comp, h) : -1.0f;
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// Speed in units/s from successive positions; returns false until two samples exist.
bool SpeedFrom(const float* pos, float* last, LARGE_INTEGER* lastQpc, bool* have, float* speed) {
    LARGE_INTEGER now, freq;
    QueryPerformanceCounter(&now); QueryPerformanceFrequency(&freq);
    bool ok = false;
    if (*have) {
        double dt = (double)(now.QuadPart - lastQpc->QuadPart) / (double)freq.QuadPart;
        if (dt > 0.0005) {
            float dx = pos[0] - last[0], dy = pos[1] - last[1], dz = pos[2] - last[2];
            *speed = (float)(sqrt(dx * dx + dy * dy + dz * dz) / dt);
            ok = true;
        }
    }
    memcpy(last, pos, 12); *lastQpc = now; *have = true;
    return ok;
}
constexpr float kLocoDeadZone = 25.0f;
// Computes the values from a position sample and applies them (test entry point uses this directly).
void LocoUpdate(ULONG_PTR comp, const float* pos) {
    float speed = 0.0f;
    if (SpeedFrom(pos, g_lastPos, &g_lastQpc, &g_locoHavePos, &speed)) {
        if (speed > 5000.0f) speed = 0.0f;   // a jump (respawn, first placement), not movement
        g_locoSmooth += 0.2f * (speed - g_locoSmooth);
        // Dead zone: below 25 units/s (slowest real walk ~100) the inputs are 0. Launch 62: after the sheathe replay
        // his own animation moved him ~9-13 units/s, which these inputs fed back as walking, and he kept drifting.
        float eff = g_locoSmooth < kLocoDeadZone ? 0.0f : g_locoSmooth;
        float mag = g_animRunSpeed > 0 ? eff / g_animRunSpeed : 0.0f;
        g_locoVals[0] = mag < 0 ? 0 : mag > 1 ? 1 : mag;
        // Packets arrive at 30/s and frames at ~80-100/s, so the per-frame speed jumps between 0 and several
        // hundred; both velocity inputs get the smoothed value.
        g_locoVals[1] = 0.0f;   // DeltaYaw: no turn input when derived from position
        g_locoVals[2] = eff;
    }
    if (!SafeParamSetAll(comp, g_locoVals)) { g_animParams = false; Log(L"ANIMPARAMS RAISED AN EXCEPTION while setting; stopped"); }
}
void LocoLog() {
    if (GetTickCount64() < g_locoNextLog) return;
    g_locoNextLog = GetTickCount64() + 2000;
    float real[3] = {-2, -2, -2}, rpos[7] = {};
    if (g_locoRealEng && ReadXf(g_locoRealEng, rpos)) SpeedFrom(rpos, g_lastRealPos, &g_lastRealQpc, &g_locoHaveReal, &g_realSpeed);
    if (g_locoRealComp) SafeParamGetAll(g_locoRealComp, real);
    Log(L"ANIMPARAMS real: speed %.0f, RawMoveMag %.3f, DeltaYaw %.3f, Game_SmoothedVelocity %.1f | second set (%s): RawMoveMag %.3f, DeltaYaw %.3f, Game_SmoothedVelocity %.1f",
        g_realSpeed, real[0], real[1], real[2], g_locoFromNet ? L"from network" : L"derived", g_locoVals[0], g_locoVals[1], g_locoVals[2]);
}

// ---------------------------------------------------------------- calibration (logging only; animcal=1)
// Needs animparams=1 (for the getter). Every server frame: the real Talion's speed (units/s) and yaw rate
// (deg/s) from his engine transform, and every locomotion input of his animation graph read with 77b250.
// One line per second with average and maximum (absolute), 90 lines. First, which input names exist.
static const char* const kCalNames[11] = {"RawMoveMag", "Game_Velocity", "Game_SmoothedVelocity", "Game_VelocityX", "Game_VelocityY",
                                          "Game_VelocityZ", "Game_FallingTime", "CameraYawMinusPlayerYaw", "DeltaYaw", "CameraDeltaYaw", "LastSpike"};
bool g_animCal = false, g_calListed = false, g_calHave = false;
bool g_calExists[11] = {};
double g_calSum[11] = {}, g_calSpeedSum = 0, g_calYawSum = 0;
float g_calMax[11] = {}, g_calSpeedMax = 0, g_calYawMax = 0, g_calLastPos[3] = {}, g_calLastYaw = 0;
int g_calN = 0, g_calMoveN = 0, g_calLines = 0;
LARGE_INTEGER g_calLastQpc = {};
ULONGLONG g_calNextLog = 0;

bool SafeCalRead(ULONG_PTR comp, float* out, bool* exists) {
    __try {
        for (int i = 0; i < 11; ++i) {
            void* h = g_paramFind((void*)comp, kCalNames[i]);
            exists[i] = h != nullptr;
            out[i] = h ? g_paramGet((void*)comp, h) : 0.0f;
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
float YawDeg(const float* q) {  // q = x, y, z, w; yaw about the up (Y) axis
    return (float)(atan2(2.0 * (q[3] * q[1] + q[0] * q[2]), 1.0 - 2.0 * (q[1] * q[1] + q[0] * q[0])) * 57.29577951308232);
}
void CalFlush(int seconds) {
    if (!g_calN) return;
    std::wstring s;
    for (int i = 0; i < 11; ++i) {
        if (!g_calExists[i]) continue;
        wchar_t b[96];
        swprintf_s(b, L" | %S %.3f/%.3f", kCalNames[i], g_calSum[i] / g_calN, g_calMax[i]);
        s += b;
    }
    Log(L"ANIMCAL t=%d frames %d: speed %.0f/%.0f units/s, yaw rate %.0f/%.0f deg/s (avg/max)%s", seconds, g_calN,
        g_calMoveN ? g_calSpeedSum / g_calMoveN : 0.0, g_calSpeedMax, g_calMoveN ? g_calYawSum / g_calMoveN : 0.0, g_calYawMax, s.c_str());
    memset(g_calSum, 0, sizeof(g_calSum)); memset(g_calMax, 0, sizeof(g_calMax));
    g_calSpeedSum = g_calYawSum = 0; g_calSpeedMax = g_calYawMax = 0; g_calN = g_calMoveN = 0;
}
// One sample: xf = the real Talion's transform (pos[3], quat[4]).
void CalSample(ULONG_PTR comp, const float* xf) {
    float v[11] = {};
    bool ex[11] = {};
    if (!SafeCalRead(comp, v, ex)) { g_animCal = false; Log(L"ANIMCAL RAISED AN EXCEPTION while reading; stopped"); return; }
    if (!g_calListed) {
        g_calListed = true;
        std::wstring s;
        for (int i = 0; i < 11; ++i) { s += L" "; s += ex[i] ? L"+" : L"-"; wchar_t b[40]; swprintf_s(b, L"%S", kCalNames[i]); s += b; }
        Log(L"ANIMCAL inputs in the player graph (+ exists, - not found):%s", s.c_str());
    }
    memcpy(g_calExists, ex, sizeof(ex));
    for (int i = 0; i < 11; ++i) { g_calSum[i] += v[i]; float a = fabsf(v[i]); if (a > g_calMax[i]) g_calMax[i] = a; }
    ++g_calN;
    LARGE_INTEGER now, freq;
    QueryPerformanceCounter(&now); QueryPerformanceFrequency(&freq);
    float yaw = YawDeg(xf + 3);
    if (g_calHave) {
        double dt = (double)(now.QuadPart - g_calLastQpc.QuadPart) / (double)freq.QuadPart;
        if (dt > 0.0005) {
            float dx = xf[0] - g_calLastPos[0], dz = xf[2] - g_calLastPos[2];
            float sp = (float)(sqrt(dx * dx + dz * dz) / dt);   // horizontal speed
            float dy = yaw - g_calLastYaw;
            while (dy > 180) dy -= 360;
            while (dy < -180) dy += 360;
            float yr = (float)(fabs(dy) / dt);
            if (sp < 5000) { g_calSpeedSum += sp; if (sp > g_calSpeedMax) g_calSpeedMax = sp; g_calYawSum += yr; if (yr > g_calYawMax) g_calYawMax = yr; ++g_calMoveN; }
        }
    }
    memcpy(g_calLastPos, xf, 12); g_calLastYaw = yaw; g_calLastQpc = now; g_calHave = true;
}
void CalTick() {
    if (!g_animCal || !g_locoRealComp || !g_locoRealEng || g_calLines >= 90) return;
    float xf[7] = {};
    if (!ReadXf(g_locoRealEng, xf)) return;
    CalSample(g_locoRealComp, xf);
    ULONGLONG now = GetTickCount64();
    if (!g_calNextLog) g_calNextLog = now + 1000;
    if (now >= g_calNextLog) { g_calNextLog = now + 1000; CalFlush(++g_calLines); }
}

// Freeze detector (with animparams): once a second, hash the second Talion's pose blocks
// (component +0x3970..+0x3B80) and log when they go from changing to frozen or back, with his position and
// the inputs set; plus a line every 10 s. Launch 48: after the owner dropped from a tower, the second Talion's
// engine position followed but he was seen sliding in a frozen pose.
DWORD g_poseHash = 0;
int g_poseState = -1;   // -1 unknown, 0 frozen, 1 changing
ULONGLONG g_poseNext = 0;
int g_poseBeat = 0;
DWORD PoseHash(ULONG_PTR comp) {
    BYTE buf[0x210];
    if (!SafeCopy(buf, (const void*)(comp + 0x3970), sizeof(buf))) return 0;
    DWORD h = 2166136261u;
    for (BYTE b : buf) h = (h ^ b) * 16777619u;
    return h;
}
void PoseWatch() {
    if (!g_animParams || !g_animTickComp || GetTickCount64() < g_poseNext) return;
    g_poseNext = GetTickCount64() + 1000;
    DWORD h = PoseHash(g_animTickComp);
    int state = (g_poseHash && h == g_poseHash) ? 0 : 1;
    g_poseHash = h;
    float xf[7] = {};
    if (g_locoEng) ReadXf(g_locoEng, xf);
    if (state != g_poseState || ++g_poseBeat >= 10) {
        g_poseBeat = 0;
        Log(L"POSEWATCH second Talion pose %s at (%.0f %.0f %.0f); inputs set: RawMoveMag %.2f, smoothed speed %.0f", state ? L"CHANGING" : L"FROZEN",
            xf[0], xf[1], xf[2], g_locoVals[0], g_locoVals[2]);
        g_poseState = state;
    }
}

void AnimTick() {
    CalTick();
    PoseWatch();
    if (!g_animTickComp || g_animTickStopped || !g_animPre || !g_animUpdate) return;
    if (g_animMirror) MirrorTick(g_locoRealComp, g_animTickComp);
    if (g_animParams && g_locoEng) {
        float xf[7] = {}, net[3] = {};
        if (NetAnim(net)) {
            // The sender read these from its own Talion's graph: use them as they are.
            memcpy(g_locoVals, net, sizeof(net));
            g_locoFromNet = true;
            if (!SafeParamSetAll(g_animTickComp, g_locoVals)) { g_animParams = false; Log(L"ANIMPARAMS RAISED AN EXCEPTION while setting; stopped"); }
        } else if (ReadXf(g_locoEng, xf)) {
            g_locoFromNet = false;
            LocoUpdate(g_animTickComp, xf);
        }
    }
    int stage = 0;
    bool tickOk = SafeAnimTick(g_animTickComp, &stage);
    if (tickOk && g_animParams && g_locoEng) {
        if (!SafeParamSetAll(g_animTickComp, g_locoVals)) { g_animParams = false; Log(L"ANIMPARAMS RAISED AN EXCEPTION while setting; stopped"); }
        LocoLog();
    }
    if (!tickOk) {
        g_animTickStopped = true;
        Log(L"ANIMTICK RAISED AN EXCEPTION in call %d after %ld ticks; stopped", stage, g_animTickCount);
        return;
    }
    LONG n = ++g_animTickCount;
    if (n == 1 || n == 100 || n % 2000 == 0) Log(L"ANIMTICK %ld ticks on component %p", n, (void*)g_animTickComp);
}
void StartAnimTick(ULONG_PTR second, ULONG_PTR real) {
    ULONG_PTR comp2 = 0, compR = 0, eng = 0, proxy = 0, ctrl = 0, sub = 0, viaCtrl = 0;
    Rd(second + kPlayerAnimComp, &comp2);
    Rd(real + kPlayerAnimComp, &compR);
    if (Rd(real + 8, &eng) && eng && Rd(eng + 0x40, &proxy) && proxy && Rd(proxy + 0x118, &ctrl) && ctrl && Rd(ctrl + 0x2D8, &sub) && sub) Rd(sub + 0x3B8, &viaCtrl);
    Log(L"ANIMTICK check: real player+0xB60 %p, real controller+0x2D8 %p -> +0x3B8 %p (%s); second component %p", (void*)compR, (void*)sub,
        (void*)viaCtrl, viaCtrl == compR ? L"same" : L"DIFFERENT", (void*)comp2);
    if (!comp2 || viaCtrl != compR) { Log(L"ANIMTICK not started: component missing or the chain does not match"); return; }
    g_animPre = (CompFn_t)(g_exeBase + kRvaAnimPre);
    g_animUpdate = (CompFn_t)(g_exeBase + kRvaAnimUpdate);
    if (g_animParams) {
        g_paramFind = (ParamFind_t)(g_exeBase + kRvaParamFind);
        g_paramSet = (ParamSet_t)(g_exeBase + kRvaParamSet);
        g_paramGet = (ParamGet_t)(g_exeBase + kRvaParamGet);
        Rd(second + 8, &g_locoEng); Rd(real + 8, &g_locoRealEng); g_locoRealComp = compR;
        Log(L"ANIMPARAMS on: second engine %p, real engine %p, run speed %.0f units/s", (void*)g_locoEng, (void*)g_locoRealEng, g_animRunSpeed);
    }
    if (g_animMirror) {
        g_nodeActivate = (NodeActivate_t)(g_exeBase + kRvaNodeActivate);
        if (!g_locoRealComp) g_locoRealComp = compR;
        Log(L"ANIMMIRROR on: the second Talion copies the real Talion's active graph nodes");
    }
    g_animTickComp = comp2;
}

// dwatch=1 (needs secondtalion=1): watch the real Talion's animation component at +0x65C (world transform x,
// changed every interval in launch 38) and +0x3B44, and the second Talion's +0x65C for comparison, for 20 s.
bool g_dwatch = false;
ULONGLONG g_dwatchStopAt = 0;
// dwatch_offsets=890+898 (hex, up to 4): watch those offsets of the REAL component instead; dwatch_seconds=N.
ULONG_PTR g_dwatchOffs[4] = {};
int g_dwatchNOffs = 0, g_dwatchSecs = 20;
void StartDwatch(ULONG_PTR second, ULONG_PTR real) {
    ULONG_PTR cr = 0, cs2 = 0;
    Rd(real + kPlayerAnimComp, &cr); Rd(second + kPlayerAnimComp, &cs2);
    if (!cr) { Log(L"DWATCH skipped: real animation component not readable"); return; }
    if (g_dwatchNOffs > 0) {
        static wchar_t nameBuf[4][40];
        static const wchar_t* names[4];
        ULONG_PTR addrs[4] = {};
        for (int i = 0; i < g_dwatchNOffs; ++i) {
            swprintf_s(nameBuf[i], L"real comp+0x%llX", (unsigned long long)g_dwatchOffs[i]);
            names[i] = nameBuf[i];
            addrs[i] = cr + g_dwatchOffs[i];
        }
        DwatchStart(addrs, names, g_dwatchNOffs, false);
    } else {
        static const wchar_t* const names[3] = {L"real comp+0x65C", L"real comp+0x3B44", L"second comp+0x65C"};
        ULONG_PTR addrs[3] = {cr + 0x65C, cr + 0x3B44, cs2 ? cs2 + 0x65C : 0};
        DwatchStart(addrs, names, cs2 ? 3 : 2, false);
    }
    g_dwatchStopAt = GetTickCount64() + (ULONGLONG)g_dwatchSecs * 1000;
}

// ---------------------------------------------------------------- layer log (logging only; layerlog=1)
// The pose step 786740 walks the animation layers of a component: list sentinel at component+0x890, first node
// at +0x898, node+8 = next, layer object = node-0x10 (vtable at +0; vt+0x38 update returns false when finished,
// then vt+0x40 and the deleting destructor run). Every server frame this walks the REAL Talion's list; when the
// set of layers changes it logs them (count, vtable of each), and dumps the first 0x60 bytes of each layer object
// not seen before (at most 80 dumps). Reads only.
bool g_layerLog = false;
DWORD g_layerSig = 0;
int g_layerChanges = 0, g_layerDumps = 0;
ULONG_PTR g_layerSeen[256] = {};
int g_layerSeenN = 0;
void LayerLogTick() {
    if (!g_layerLog || g_layerChanges >= 1500) return;
    ULONG_PTR b = 0, real = 0, comp = 0, node = 0;
    if (!Rd(g_exeBase + kRvaPlayersBegin, &b) || !Rd(b, &real) || !real || !Rd(real + kPlayerAnimComp, &comp) || !comp) return;
    ULONG_PTR sentinel = comp + 0x890;
    if (!Rd(comp + 0x898, &node)) return;
    ULONG_PTR objs[32] = {}, vts[32] = {};
    int n = 0;
    while (node && node != sentinel && n < 32) {
        ULONG_PTR obj = node - 0x10, vt = 0, next = 0;
        if (!Rd(obj, &vt) || !Rd(node + 8, &next)) break;
        objs[n] = obj; vts[n] = vt; ++n;
        node = next;
    }
    DWORD sig = 2166136261u;
    for (int i = 0; i < n; ++i) { sig = (sig ^ (DWORD)vts[i]) * 16777619u; sig = (sig ^ (DWORD)objs[i]) * 16777619u; }
    sig = (sig ^ (DWORD)n) * 16777619u;
    if (sig == g_layerSig) return;
    g_layerSig = sig;
    ++g_layerChanges;
    std::wstring s;
    for (int i = 0; i < n; ++i) { wchar_t w[48]; swprintf_s(w, L" [%s %p]", Frame(vts[i]).c_str() + 1, (void*)objs[i]); s += w; }
    Log(L"LAYERS %d:%s", n, s.c_str());
    for (int i = 0; i < n && g_layerDumps < 80; ++i) {
        bool seen = false;
        for (int k = 0; k < g_layerSeenN; ++k) if (g_layerSeen[k] == objs[i]) { seen = true; break; }
        if (seen) continue;
        if (g_layerSeenN < 256) g_layerSeen[g_layerSeenN++] = objs[i];
        wchar_t lab[48];
        swprintf_s(lab, L"layer %p", (void*)objs[i]);
        DumpQwords(lab, objs[i], 12);
        ++g_layerDumps;
    }
}
void DwatchTick() {
    if (!g_dwatchStopAt || GetTickCount64() < g_dwatchStopAt) return;
    g_dwatchStopAt = 0;
    DwatchStop(false);
}

void SpawnSecondTalion(const float* pxf) {
    ULONG_PTR api = 0, apiVt = 0, server = 0, objSet = 0;
    if (!Rd(g_exeBase + 0x19D80D0, &api) || !Rd(api, &apiVt) || !Rd(g_exeBase + kRvaServerShellPtr, &server) || !server || !Rd(server + 0x9A8, &objSet) || !objSet) {
        Log(L"SECONDTALION skipped: object API or object set not readable"); return;
    }
    void* charData = nullptr;
    bool cdOk = SafeCharData(&charData);
    Log(L"SECONDTALION character data %p (%s)", charData, cdOk ? L"ok" : L"RAISED AN EXCEPTION");
    if (!cdOk) return;
    // The create block's +0x28 points at this spawn record. bee2b0 (character init) reads 6 qwords: [0] [1] character
    // data [2], [3..4] a handle {pointer, int id} looked up through 74ba90 -> 74a860 unless id == -1 (868f90; empty =
    // {0, -1}, 868eb0), [5] low byte -> character+0x290 (1 when there is no record). Until 2026-11-22 only 3 were
    // filled: [3..5] were whatever followed in this DLL's data, which in newer builds was 10000000 -> exception in
    // 74a860 on every create (host log, sessions 5 and 7: "neither of us sees the other").
    static ULONG_PTR spawnData[8];
    memset(spawnData, 0, sizeof(spawnData));
    spawnData[1] = (ULONG_PTR)charData;
    spawnData[4] = 0xFFFFFFFFull;   // empty handle: id -1
    spawnData[5] = 1;
    BYTE p[0x198] = {};
    float pos[3] = {pxf[0] + 200.0f, pxf[1], pxf[2] + 200.0f}, scale = 1.0f;
    *(USHORT*)p = 0x20;
    memcpy(p + 0x04, pos, 12);
    memcpy(p + 0x10, &scale, 4);
    memcpy(p + 0x14, pxf + 3, 16);
    *(ULONG_PTR**)(p + 0x28) = spawnData;
    *(USHORT*)(p + 0x34) = 0xFFFF;
    strcpy_s((char*)p + 0x150, 32, "CoopTalion");
    *(USHORT*)(p + 0x188) = 0xFFFF;
    *(ULONG_PTR*)(p + 0x190) = objSet;
    void *obj = nullptr, *cls = nullptr;
    unsigned before = PlayerCount();
    bool ok = SafeCreatePlayer((void*)api, apiVt, p, &obj, &cls);
    if (!ok && PlayerCount() > before) g_spawnLeftover = true;   // a half-made player stayed in the list: do not retry
    ULONG_PTR eng = 0;
    float at[7] = {};
    if (obj) { Rd((ULONG_PTR)obj + 8, &eng); ReadXf(eng, at); }
    Log(L"SECONDTALION create %s: class %p object %p %s engine object %p at (%.2f %.2f %.2f); %s", ok ? L"returned" : L"RAISED AN EXCEPTION",
        cls, obj, VtRva((ULONG_PTR)obj).c_str(), (void*)eng, at[0], at[1], at[2], Players().c_str());
    if (obj && eng && g_ctrlSlot) {
        ULONG_PTR cs = 0, proxy = 0;
        if (Rd(g_exeBase + kRvaClientShellPtr, &cs) && cs && Rd(eng + 0x40, &proxy) && proxy)
            CreateSlotController(cs, kCtrlSlot, proxy, (ULONG_PTR)obj, (CtrlCreate_t)(g_exeBase + kRvaCtrlCreate));
        else
            Log(L"CTRLSLOT skipped: client shell %p or proxy %p not readable", (void*)cs, (void*)proxy);
    }
    if (obj && eng && g_secondTalionAnim) {
        ULONG_PTR b = 0, real = 0;
        if (Rd(g_exeBase + kRvaPlayersBegin, &b) && Rd(b, &real)) AnimateSecondTalion((ULONG_PTR)obj, eng, real);
        if (g_postSpawn) PostSpawnCalls();
    }
    // The game binds the controller's sub-component lazily, after its animation set-up; do the same.
    if (obj && eng && g_ctrlBind) {
        if (g_slotCtrl) BindController(g_slotCtrl);
        else Log(L"CTRLBIND skipped: no slot controller was created");
    }
    if (obj && eng && g_ctrlInfo) {
        g_ctrlSecond = (ULONG_PTR)obj;
        LogCtrlInfo(L"at spawn");
        g_ctrlInfoAt = GetTickCount64() + 20000;
    }
    if (obj && eng && g_compDiff) {
        ULONG_PTR b = 0, real = 0;
        if (Rd(g_exeBase + kRvaPlayersBegin, &b) && Rd(b, &real) && real && real != (ULONG_PTR)obj) StartCompDiff((ULONG_PTR)obj, real);
        else Log(L"COMPDIFF skipped: real player not readable");
    }
    if (obj && eng && g_animTick) {
        ULONG_PTR b = 0, real = 0;
        if (Rd(g_exeBase + kRvaPlayersBegin, &b) && Rd(b, &real) && real && real != (ULONG_PTR)obj) StartAnimTick((ULONG_PTR)obj, real);
        else Log(L"ANIMTICK skipped: real player not readable");
    }
    if (obj && eng && g_dwatch) {
        ULONG_PTR b = 0, real = 0;
        if (Rd(g_exeBase + kRvaPlayersBegin, &b) && Rd(b, &real) && real && real != (ULONG_PTR)obj) StartDwatch((ULONG_PTR)obj, real);
        else Log(L"DWATCH skipped: real player not readable");
    }
    if (obj && eng && g_msgLog) {
        ULONG_PTR b = 0, real = 0;
        if (Rd(g_exeBase + kRvaPlayersBegin, &b) && Rd(b, &real) && real && real != (ULONG_PTR)obj) StartMsgLog((ULONG_PTR)obj, real);
        else Log(L"MSGLOG skipped: real player not readable");
    }
    if (obj && eng && g_animProbe) {
        ULONG_PTR b = 0, real = 0;
        if (Rd(g_exeBase + kRvaPlayersBegin, &b) && Rd(b, &real) && real && real != (ULONG_PTR)obj) StartAnimProbe((ULONG_PTR)obj, real);
        else Log(L"ANIMPROBE skipped: real player not readable");
    }
    if (obj && eng) { g_puppetVtRva = kRvaPlayerVtbl; g_puppetEng = eng; g_puppetT0 = GetTickCount64(); g_puppetObj = obj; }
}

void SpawnPuppet(void* anchor, void* gameName, void* tmpl, void* f5, void* f6, void* gameNpc) {
    char nm[32] = {};
    SafeCopy(nm, gameName, sizeof(nm) - 1);
    ULONG_PTR b = 0, player = 0, peng = 0;
    float xf[7] = {};
    if (!g_exeBase || !Rd(g_exeBase + kRvaPlayersBegin, &b) || !Rd(b, &player) || !Rd(player + 8, &peng) || !ReadXf(peng, xf)) {
        Log(L"SPAWNTEST skipped: no local player transform readable (game spawn \"%S\", template %p)", nm, tmpl);
        return;
    }
    Log(L"SPAWNTEST game spawned \"%S\" with template %p anchor %p flags %u/%u; player %p at (%.2f %.2f %.2f) rot (%.3f %.3f %.3f %.3f)",
        nm, tmpl, anchor, (unsigned)((ULONG_PTR)f5 & 0xFF), (unsigned)((ULONG_PTR)f6 & 0xFF), (void*)player, xf[0], xf[1], xf[2], xf[3], xf[4], xf[5], xf[6]);
    if (g_secondTalion) { SpawnSecondTalion(xf); return; }
    xf[0] += 2.0f;
    xf[2] += 2.0f;
    if (g_talionLook) {
        ULONG_PTR tmplModel = CharModelOf((ULONG_PTR)tmpl), npcRec = 0, playerRec = 0;
        Rd((ULONG_PTR)gameNpc + kCharRecordOffset, &npcRec);
        Rd(player + kCharRecordOffset, &playerRec);
        Log(L"TALIONLOOK check: template CharacterModel %p, game NPC +0x2A8 %p, Talion +0x2A8 %p", (void*)tmplModel, (void*)npcRec, (void*)playerRec);
        if (g_lookModel) {
            // Find Talion's own CharacterModel record (same type as the orc's) in the player object or its
            // +0x10 object, and in the game NPC (to learn where an NPC keeps it).
            ULONG_PTR p10 = 0;
            ScanForLike((ULONG_PTR)gameNpc, 0xEF8, tmplModel, L"game NPC object");
            ULONG_PTR talModel = ScanForLike(player, 0xDD8, tmplModel, L"Talion object");
            if (!talModel && Rd(player + 0x10, &p10) && p10) talModel = ScanForLike(p10, 0x400, tmplModel, L"Talion +0x10 object");
            ULONG_PTR e = CharModelEntry((ULONG_PTR)tmpl);
            USHORT idx = 0;
            if (talModel && e && Rd(e + 0xE, &idx) && PokeKeep((ULONG_PTR)tmpl, idx, talModel)) {
                Log(L"TALIONLOOK template CharacterModel slot %u -> Talion's CharacterModel %p for this spawn only", idx, (void*)talModel);
                int a = FillEmptyLinks(talModel, tmplModel, L"CharacterModel");
                // Talion's character record as Talion's CharacterModel links it (the field that holds the
                // orc's +0x2A8 record in the orc's CharacterModel), then its empty links from the orc's.
                int s = FindLinkSlot(tmplModel, npcRec), borrowedChar = 0;
                ULONG_PTR talChar = 0, vals = 0;
                if (s >= 0 && Rd(talModel + 0x10, &vals)) Rd(vals + (ULONG_PTR)s * 8, &talChar);
                if (talChar) borrowedChar = FillEmptyLinks(talChar, npcRec, L"character record");
                Log(L"TALIONLOOK model swap ready: %d CharacterModel links and %d character-record links borrowed; Talion's character record %p", a, borrowedChar, (void*)talChar);
                g_lookModelActive = true;
            } else {
                RestorePokes();
                Log(L"TALIONLOOK model swap not possible (Talion's CharacterModel %p); spawning a normal puppet", (void*)talModel);
            }
            tmplModel = 0;  // skip the older paths below
        }
        if (!g_lookModel) {
            DumpRecord(L"template CharacterModel", tmplModel);
            DumpRecord(L"game NPC +0x2A8", npcRec);
            DumpRecord(L"Talion +0x2A8", playerRec);
        }
        int slot = tmplModel ? FindLinkSlot(tmplModel, npcRec) : -1;
        if (tmplModel && tmplModel == npcRec && playerRec && playerRec != tmplModel) {
            ULONG_PTR clone = CloneTemplateWithModel((ULONG_PTR)tmpl, playerRec);
            if (clone) tmpl = (void*)clone;
        } else if (slot >= 0 && playerRec && playerRec != npcRec) {
            // template -> CharacterModel -> (slot) -> character record. Heap copies spawn nothing (launch 26),
            // so the REAL CharacterModel's slot is pointed at Talion's record only for the duration of the
            // spawn call below (same thread, same call), then restored.
            Log(L"TALIONLOOK template CharacterModel links to the NPC record in slot %d", slot);
            g_lookNpcRec = npcRec;
            g_lookTalionRec = playerRec;
            g_lookSwapRec = tmplModel;
            g_lookSwapSlot = (unsigned)slot;
            g_lookSwapValue = playerRec;
        } else {
            if (!g_lookModel) Log(L"TALIONLOOK skipped: the NPC record is neither the template's CharacterModel nor directly linked from it; spawning a normal puppet");
        }
    }
    void* obj = nullptr;
    ULONG_PTR swapOld = 0;
    bool swapped = g_lookSwapRec && PokeSlot(g_lookSwapRec, g_lookSwapSlot, g_lookSwapValue, &swapOld);
    if (g_lookSwapRec && !swapped) Log(L"TALIONLOOK in-place swap refused (slot not writable); spawning a normal puppet");
    if (swapped) Log(L"TALIONLOOK CharacterModel %p slot %u: %p -> %p for this spawn only", (void*)g_lookSwapRec, g_lookSwapSlot, (void*)swapOld, (void*)g_lookSwapValue);
    if (swapped) PrepareHybrid(g_lookTalionRec, g_lookNpcRec);  // logs the NPC set-up fields; pokes only with talionlook_hybrid=1
    if ((swapped || g_lookModelActive) && g_lookKeep) {
        // b02bc0 deletes the new NPC again when flag A (spawn data +0x29) is set and be30f0 (its +0x9F0
        // object's vt+0x138) says "not valid". Launch 27: the Talion-record spawn returned null. Clear flag A
        // for this one spawn so the puppet is kept even if that check fails.
        Log(L"TALIONLOOK keep: flag A %u -> 0 for this spawn (skips the be30f0 removal)", (unsigned)((ULONG_PTR)f5 & 0xFF));
        f5 = nullptr;
    }
    bool ok = SafeNpcSpawn(anchor, xf, tmpl, f5, f6, &obj);
    RestoreHybrid();
    if (g_lookModelActive) { RestorePokes(); g_lookModelActive = false; }
    if (swapped) {
        ULONG_PTR back = 0, now = 0;
        PokeSlot(g_lookSwapRec, g_lookSwapSlot, swapOld, &back);
        ULONG_PTR vals = 0;
        Rd(g_lookSwapRec + 0x10, &vals);
        Rd(vals + (ULONG_PTR)g_lookSwapSlot * 8, &now);
        Log(L"TALIONLOOK restored slot %u = %p (%s)", g_lookSwapSlot, (void*)now, now == swapOld ? L"ok" : L"MISMATCH");
    }
    g_lookSwapRec = 0;
    ULONG_PTR eng = 0;
    float at[7] = {};
    if (obj) { Rd((ULONG_PTR)obj + 8, &eng); ReadXf(eng, at); }
    if (obj && eng) {
        if (g_brandPuppet) BrandPuppet(obj);
        g_puppetAnchor = anchor;
        g_puppetEng = eng; g_puppetT0 = GetTickCount64(); g_puppetObj = obj;
    }
    Log(L"SPAWNTEST puppet spawn %s: object %p %s engine object %p at (%.2f %.2f %.2f); %s",
        ok ? L"returned" : L"RAISED AN EXCEPTION", obj, VtRva((ULONG_PTR)obj).c_str(), (void*)eng, at[0], at[1], at[2], Players().c_str());
}

extern bool g_npcProbe, g_npcNoSpawn;
void NpcHostNoteSpawn(void* npc, void* tmpl);
extern char g_coopOrcName[32];
extern LONG g_npcSkipped;
void NpcProbeRecordSpawn(void* r, void* anchor, void* tmpl, void* f5, void* f6);
void* NpcSpawnWrap(void* anchor, void* name, void* xf, void* tmpl, void* f5, void* f6, void* p7, void* p8, void* p9) {
    // npc_nospawn (enemy sync: the joining player's game must not run its own roaming NPCs): skip the population spawn.
    // ae28e0 tests the result (JZ) and handles null like a failed spawn. The arguments are still recorded per type,
    // so this game can spawn host-driven puppets of that type later.
    if (g_npcNoSpawn && name != g_coopOrcName) {
        InterlockedIncrement(&g_npcSkipped);
        if (tmpl) NpcProbeRecordSpawn(nullptr, anchor, tmpl, f5, f6);
        // Lab (game mode): the second Talion is created with the first population spawn; launches 71/72: the joining
        // copy skipped them all and never had the host's Talion (mod mode creates it on the partner's first packet).
        if (tmpl && !g_modMode && g_secondTalion && InterlockedCompareExchange(&g_puppetDone, 1, 0) == 0) SpawnPuppet(anchor, name, tmpl, f5, f6, nullptr);
        return nullptr;
    }
    void* r = g_origNpcSpawn(anchor, name, xf, tmpl, f5, f6, p7, p8, p9);
    if (g_npcProbe && r && tmpl && name != g_coopOrcName) NpcProbeRecordSpawn(r, anchor, tmpl, f5, f6);
    if (r && tmpl && name != g_coopOrcName) NpcHostNoteSpawn(r, tmpl);
    // Mod mode: the second Talion appears only once the friend is connected (NetTick); solo play is unchanged.
    if (r && tmpl && !g_modMode && InterlockedCompareExchange(&g_puppetDone, 1, 0) == 0) SpawnPuppet(anchor, name, tmpl, f5, f6, r);
    return r;
}

// ---------------------------------------------------------------- move test (CHANGES GAME BEHAVIOUR; movetest=1)
// Needs spawntest=1. Wraps the game server shell's per-frame update (vtable exe+1462960 slot 9, c36720):
// the original runs unchanged, then, for 80 s after the puppet spawned, the wrapper teleports the puppet
// on a circle around the local player with the object API's set-position-and-rotation (*RVA 19D80D0,
// vt+0xB0 = e646f0). Radius 3 units for the first 40 s, 100 units for the next 40 s (the two radii tell
// the world unit). Each frame first checks the puppet is still the same live NPC; otherwise it stops.
typedef void* (*Generic4_t)(void*, void*, void*, void*);
Generic4_t g_origServerUpdate = nullptr;
constexpr ULONG_PTR kRvaServerVtbl = 0x1462960, kRvaServerUpdate = 0xC36720, kRvaNpcVtbl = 0x14498B0;
constexpr ULONG_PTR kObjApiSetPosRot = 0xB0;
bool g_moveDone = false;
ULONGLONG g_moveNextLog = 0;
int g_moveFrames = 0;

typedef int (*SetPosRot_t)(void*, void*, float*);
bool SafeSetPosRot(SetPosRot_t fn, void* api, void* eng, float* xf, int* rc) {
    __try { *rc = fn(api, eng, xf); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

bool g_moveEnabled = false;  // movetest=1

void MovePuppet() {
    void* obj = g_puppetObj;
    if (!g_moveEnabled || g_moveDone || !obj || !g_exeBase) return;
    ULONGLONG now = GetTickCount64();
    double t = (now - g_puppetT0) / 1000.0;
    ULONG_PTR vt = 0, eng = 0, back = 0, api = 0, apiVt = 0, fn = 0, b = 0, player = 0, peng = 0;
    float pxf[7] = {}, cur[7] = {};
    if (!Rd((ULONG_PTR)obj, &vt) || vt != g_exeBase + g_puppetVtRva || !Rd((ULONG_PTR)obj + 8, &eng) || eng != g_puppetEng ||
        !Rd(eng + 0x38, &back) || back != (ULONG_PTR)obj || !ReadXf(eng, cur)) {
        g_moveDone = true;
        Log(L"MOVETEST stopped after %d frames: puppet %p is no longer the same live NPC", g_moveFrames, obj);
        return;
    }
    if (t >= 80.0) {
        g_moveDone = true;
        Log(L"MOVETEST finished after %d frames (%.1f s); puppet left at (%.2f %.2f %.2f)", g_moveFrames, t, cur[0], cur[1], cur[2]);
        return;
    }
    if (!Rd(g_exeBase + kRvaPlayersBegin, &b) || !Rd(b, &player) || !Rd(player + 8, &peng) || !ReadXf(peng, pxf)) return;
    if (!Rd(g_exeBase + kRvaEngineIface2, &api) || !Rd(api, &apiVt) || !Rd(apiVt + kObjApiSetPosRot, &fn) ||
        fn < g_exeBase || fn >= g_exeBase + 0x2000000) {
        g_moveDone = true;
        Log(L"MOVETEST stopped: object API not readable");
        return;
    }
    float r = t < 40.0 ? 3.0f : 100.0f;
    double a = t * 6.283185307 / 8.0;  // one turn every 8 s
    float xf[7] = {pxf[0] + r * (float)cos(a), pxf[1], pxf[2] + r * (float)sin(a), cur[3], cur[4], cur[5], cur[6]};
    int rc = -1;
    bool ok = SafeSetPosRot((SetPosRot_t)fn, (void*)api, (void*)eng, xf, &rc);
    ++g_moveFrames;
    if (!ok) { g_moveDone = true; Log(L"MOVETEST stopped: set-position RAISED AN EXCEPTION"); return; }
    if (now >= g_moveNextLog) {
        g_moveNextLog = now + 1000;
        float after[7] = {};
        ReadXf(eng, after);
        Log(L"MOVETEST t=%.1f r=%.0f frames=%d player (%.2f %.2f %.2f) puppet was (%.2f %.2f %.2f) asked (%.2f %.2f %.2f) now (%.2f %.2f %.2f) rc=%d",
            t, r, g_moveFrames, pxf[0], pxf[1], pxf[2], cur[0], cur[1], cur[2], xf[0], xf[1], xf[2], after[0], after[1], after[2], rc);
    }
}

// ---------------------------------------------------------------- walk test (CHANGES GAME BEHAVIOUR; walktest=1)
// Needs spawntest=1 (brandtest=1 recommended). On the first server update after the puppet exists:
// turns the puppet's senses off (aaa650, = script NPC.SetSenses(false)), creates one "AINodeGoto" object
// through the object API's create call 5 m from the player, and sends the puppet to it with the native
// behind script NPC.GotoNode (abc040). Then every 2 s for 120 s: moves the node to 1.5 m beside the player
// (object API vt+0x98, set position) and issues GotoNode again. Logs puppet, node and player positions.
// Every tick first checks that both the puppet and the node are still the same live objects.
constexpr ULONG_PTR kObjApiCreate = 0x48, kObjApiGetClass = 0x70, kObjApiSetPos = 0x98, kObjApiObjectSet = 0x118;
constexpr ULONG_PTR kRvaSetSenses = 0xAAA650, kRvaGotoNode = 0xABC040, kRvaUnitScale = 0x14A7314;
bool g_walkEnabled = false, g_walkDone = false;
bool g_walkSensesOff = false;   // walk_senses_off=1 (launch 17 had it on; it probably stopped the NPC thinking)
void* g_node = nullptr;
ULONG_PTR g_nodeEng = 0, g_nodeVt = 0;
ULONGLONG g_walkNext = 0;
int g_walkGotos = 0;
ULONG_PTR g_spawnData[3] = {};  // the create block's +0x28 points here (all zero)

typedef void* (*GetClass_t)(void*, const char*);
typedef void* (*ObjectSet_t)(void*, void*);
typedef void* (*Create_t)(void*, void*);
typedef int (*SetPos_t)(void*, void*, float*);
typedef void (*SetSenses_t)(void*, char);
typedef void (*GotoNode_t)(void*, void*, const char*, char);
typedef void* (*GetAiNode_t)(void*);

// No C++ objects in these (SEH).
bool SafeCreateNode(void* api, ULONG_PTR apiVt, BYTE* params, void** out, void** cls, void** set) {
    __try {
        *cls = (*(GetClass_t*)(apiVt + kObjApiGetClass))(api, "AINodeGoto");
        if (!*cls) { *out = nullptr; return true; }
        *set = (*(ObjectSet_t*)(apiVt + kObjApiObjectSet))(api, g_puppetAnchor);
        if (!*set) { *out = nullptr; return true; }
        *(void**)(params + 0x40) = *cls;
        *(void**)(params + 0x190) = *set;
        *out = (*(Create_t*)(apiVt + kObjApiCreate))(api, params);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { *out = nullptr; return false; }
}
bool SafeAiNode(void* node, void** out) {
    __try { ULONG_PTR vt = *(ULONG_PTR*)node; *out = (*(GetAiNode_t*)(vt + 0xF0))(node); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { *out = nullptr; return false; }
}
bool SafeSenses(void* npc, char on) {
    __try { ((SetSenses_t)(g_exeBase + kRvaSetSenses))(npc, on); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
bool SafeGoto(void* npc, void* node) {
    __try { ((GotoNode_t)(g_exeBase + kRvaGotoNode))(npc, node, "", 0); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
bool SafeSetPos(void* api, ULONG_PTR apiVt, void* eng, float* pos, int* rc) {
    __try { *rc = (*(SetPos_t*)(apiVt + kObjApiSetPos))(api, eng, pos); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

bool SameLive(void* obj, ULONG_PTR wantVt, ULONG_PTR wantEng) {
    ULONG_PTR vt = 0, eng = 0, back = 0;
    return obj && Rd((ULONG_PTR)obj, &vt) && vt == wantVt && Rd((ULONG_PTR)obj + 8, &eng) && eng == wantEng && Rd(eng + 0x38, &back) && back == (ULONG_PTR)obj;
}

void WalkPuppet() {
    void* npc = g_puppetObj;
    if (!g_walkEnabled || g_walkDone || !npc || !g_exeBase) return;
    ULONGLONG now = GetTickCount64();
    if (now < g_walkNext) return;
    g_walkNext = now + 2000;
    double t = (now - g_puppetT0) / 1000.0;
    ULONG_PTR api = 0, apiVt = 0, b = 0, player = 0, peng = 0;
    float pxf[7] = {}, nxf[7] = {}, cur[7] = {};
    if (!SameLive(npc, g_exeBase + kRvaNpcVtbl, g_puppetEng)) { g_walkDone = true; Log(L"WALKTEST stopped: puppet %p is no longer the same live NPC", npc); return; }
    if (t >= 120.0) { g_walkDone = true; ReadXf(g_puppetEng, cur); Log(L"WALKTEST finished (%.0f s, %d gotos); puppet at (%.2f %.2f %.2f)", t, g_walkGotos, cur[0], cur[1], cur[2]); return; }
    if (!Rd(g_exeBase + kRvaEngineIface2, &api) || !Rd(api, &apiVt) || apiVt < g_exeBase || apiVt >= g_exeBase + 0x2000000) { g_walkDone = true; Log(L"WALKTEST stopped: object API not readable"); return; }
    if (!Rd(g_exeBase + kRvaPlayersBegin, &b) || !Rd(b, &player) || !Rd(player + 8, &peng) || !ReadXf(peng, pxf)) return;

    if (!g_node) {
        if (g_walkSensesOff && !SafeSenses(npc, 0)) { g_walkDone = true; Log(L"WALKTEST stopped: SetSenses RAISED AN EXCEPTION"); return; }
        BYTE params[0x198] = {};
        float scale = 1.0f;
        Rd(g_exeBase + kRvaUnitScale, &scale);
        float place[7] = {pxf[0] + 500.0f, pxf[1], pxf[2], 0.0f, 0.0f, 0.0f, 1.0f};
        *(USHORT*)params = 0x20 | 0x100;
        memcpy(params + 0x04, place, 12);
        memcpy(params + 0x10, &scale, 4);
        memcpy(params + 0x14, place + 3, 16);
        *(ULONG_PTR**)(params + 0x28) = g_spawnData;
        *(USHORT*)(params + 0x34) = 0xFFFF;
        strcpy_s((char*)params + 0x150, 32, "CoopNode");
        *(USHORT*)(params + 0x188) = 0xFFFF;
        void *node = nullptr, *cls = nullptr, *set = nullptr, *ai = nullptr;
        bool ok = SafeCreateNode((void*)api, apiVt, params, &node, &cls, &set);
        ULONG_PTR neng = 0;
        if (node) Rd((ULONG_PTR)node + 8, &neng);
        if (!ok || !node || !neng) {
            g_walkDone = true;
            Log(L"WALKTEST stopped: node create %s (class %p, object set %p, node %p)", ok ? L"returned nothing" : L"RAISED AN EXCEPTION", cls, set, node);
            return;
        }
        Rd((ULONG_PTR)node, &g_nodeVt);
        g_nodeEng = neng;
        g_node = node;
        bool aiOk = SafeAiNode(node, &ai);
        ReadXf(neng, nxf);
        Log(g_walkSensesOff ? L"WALKTEST senses off; node %p" : L"WALKTEST senses left on; node %p", node);
        Log(L"WALKTEST node %p %s (class %p, set %p) at (%.2f %.2f %.2f); its AI node %p%s",
            node, VtRva((ULONG_PTR)node).c_str(), cls, set, nxf[0], nxf[1], nxf[2], ai, aiOk ? L"" : L" (getter RAISED)");
    } else if (!SameLive(g_node, g_nodeVt, g_nodeEng)) {
        g_walkDone = true;
        Log(L"WALKTEST stopped: node %p is no longer the same live object", g_node);
        return;
    } else {
        float pos[3] = {pxf[0] + 150.0f, pxf[1], pxf[2]};
        int rc = -1;
        if (!SafeSetPos((void*)api, apiVt, (void*)g_nodeEng, pos, &rc)) { g_walkDone = true; Log(L"WALKTEST stopped: node set-position RAISED AN EXCEPTION"); return; }
    }
    if (!SafeGoto(npc, g_node)) { g_walkDone = true; Log(L"WALKTEST stopped: GotoNode RAISED AN EXCEPTION"); return; }
    ++g_walkGotos;
    ReadXf(g_puppetEng, cur);
    ReadXf(g_nodeEng, nxf);
    float dx = cur[0] - nxf[0], dz = cur[2] - nxf[2];
    Log(L"WALKTEST t=%.0f goto #%d player (%.2f %.2f %.2f) node (%.2f %.2f %.2f) puppet (%.2f %.2f %.2f) puppet-node %.0f",
        t, g_walkGotos, pxf[0], pxf[1], pxf[2], nxf[0], nxf[1], nxf[2], cur[0], cur[1], cur[2], sqrt(dx * dx + dz * dz));
}

// ---------------------------------------------------------------- network link (netlink=1; loopback only)
// Needs spawntest=1 and brandtest=1. Runs on the game's server-update thread:
//   * receives UDP datagrams on 127.0.0.1:<net_port> (default 47610): the remote player's transform;
//   * every frame, places the puppet at the newest received transform (object API vt+0xB0, like movetest);
//   * 20 times a second, sends the local Talion's transform to 127.0.0.1:<net_peer_port> (default 47611).
// Packet v1 (36 bytes, little-endian): "SOMC" | u32 sequence | f32 pos[3] | f32 rot[4] (x y z w).
// Packet v2 (48 bytes): "SOMD" | the same | f32 anim[3] = the sender's own Talion graph inputs RawMoveMag,
// DeltaYaw, Game_SmoothedVelocity (anim[0] == -1: not available yet). The guard sends v2 and accepts both.
// Packets that are not exactly 36/48 bytes, have the wrong magic, an old sequence, non-finite numbers, a
// position farther than 1e6 units, a rotation whose length is not ~1, or (v2) RawMoveMag outside 0..1 (or -1),
// |DeltaYaw| > 7 or a speed outside 0..5000 are dropped and counted.
// The socket is bound to 127.0.0.1 only; the guard sends nothing to any other address.
#pragma pack(push, 1)
struct NetPacket { char magic[4]; unsigned seq; float pos[3]; float rot[4]; float anim[3]; };
#pragma pack(pop)
static_assert(sizeof(NetPacket) == 48, "packet layout");
constexpr int kNetV1Size = 36;

// Returns true if `buf` is a valid packet newer than `lastSeq` (0 = none yet); copies it to `out`
// (a v1 packet gets anim[0] = -1).
bool ParseNetPacket(const void* buf, int len, unsigned lastSeq, NetPacket* out) {
    NetPacket p;
    if (len == kNetV1Size) {
        memcpy(&p, buf, kNetV1Size);
        if (memcmp(p.magic, "SOMC", 4) != 0) return false;
        p.anim[0] = -1.0f; p.anim[1] = 0.0f; p.anim[2] = 0.0f;
    } else if (len == (int)sizeof(NetPacket)) {
        memcpy(&p, buf, sizeof(p));
        if (memcmp(p.magic, "SOMD", 4) != 0) return false;
        for (int i = 0; i < 3; ++i) if (!isfinite(p.anim[i])) return false;
        if (!(p.anim[0] == -1.0f || (p.anim[0] >= 0.0f && p.anim[0] <= 1.0f))) return false;
        if (fabsf(p.anim[1]) > 7.0f || p.anim[2] < 0.0f || p.anim[2] > 5000.0f) return false;
    } else {
        return false;
    }
    if (p.seq == 0 || (lastSeq && p.seq <= lastSeq)) return false;
    float q = 0;
    for (int i = 0; i < 3; ++i) if (!isfinite(p.pos[i]) || fabsf(p.pos[i]) > 1e6f) return false;
    if (p.pos[0] == 0.0f && p.pos[1] == 0.0f && p.pos[2] == 0.0f) return false;  // a sender still loading (launch 24/25)
    for (int i = 0; i < 4; ++i) { if (!isfinite(p.rot[i])) return false; q += p.rot[i] * p.rot[i]; }
    if (q < 0.9f || q > 1.1f) return false;
    *out = p;
    return true;
}

bool g_netEnabled = false, g_netDone = false;
SOCKET g_netSock = INVALID_SOCKET;
USHORT g_netPort = 47610, g_netPeerPort = 47611;
NetPacket g_netLast = {};
bool g_netHave = false;
ULONGLONG g_netLastRecv = 0, g_netNextSend = 0, g_netNextLog = 0;
unsigned g_netSendSeq = 0;
LONG g_netGood = 0, g_netBad = 0, g_netPlaced = 0;
bool g_joinPlaced = false;
constexpr ULONG_PTR kRvaTeleportPlayer = 0x3F1050;   // Teleport console command (3f40b0) -> 3f1050(player, float xf[7])
typedef void (*TeleportPlayer_t)(ULONG_PTR, float*);
bool SafeTeleport(ULONG_PTR player, float* xf) {
    __try { ((TeleportPlayer_t)(g_exeBase + kRvaTeleportPlayer))(player, xf); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// Seeing each other (2026-11-22: "sometimes when my friend joins we cannot see each other, or only one of us sees the
// other"). (1) Creating the partner's Talion was tried once; session 5 of the host log: the create raised an exception
// (exe+74A870) and the host never saw the friend. Now: up to kSpawnMaxTries attempts, 5 s x attempt apart.
// (2) Every message kind is accepted only if its sequence number is newer than the last one; a partner who restarts
// the game starts again at 1, so everything they sent was dropped as old (they saw us, we did not see them). Now:
// after kNetRestartGapMs without a position packet, the next one of any number is accepted and all message kinds
// start over.
int g_spawnTries = 0;
ULONGLONG g_spawnNextTry = 0;
constexpr int kSpawnMaxTries = 6;
constexpr ULONGLONG kNetRestartGapMs = 2000;
bool g_netGapNoted = false;
bool SpawnDue(ULONGLONG now) { return !g_spawnLeftover && g_spawnTries < kSpawnMaxTries && now >= g_spawnNextTry; }
void SpawnFailed(ULONGLONG now) {
    ++g_spawnTries;
    g_spawnNextTry = now + 5000ull * (ULONGLONG)g_spawnTries;
    if (g_spawnLeftover) Log(L"NETLINK creating the friend's Talion failed and left a half-made player behind; not trying again this session");
    else if (g_spawnTries < kSpawnMaxTries) Log(L"NETLINK creating the friend's Talion failed; trying again in %llu s", 5ull * (ULONGLONG)g_spawnTries);
    else Log(L"NETLINK creating the friend's Talion failed %d times; giving up for this session (restart the game to try again)", g_spawnTries);
}
unsigned g_animRecvSeqReset();   // defined with the message handlers
// The sequence number a new position packet must exceed; 0 (accept any) after a silence of kNetRestartGapMs.
unsigned NetLastSeqFor(ULONGLONG now) {
    if (!g_netHave) return 0;
    if (now - g_netLastRecv < kNetRestartGapMs) { g_netGapNoted = false; return g_netLast.seq; }
    if (!g_netGapNoted) {
        g_netGapNoted = true;
        g_animRecvSeqReset();
        Log(L"NETLINK no packet from the friend for %llu s: their next packets are accepted from any number (a restarted game counts from 1)", (now - g_netLastRecv) / 1000);
    }
    return 0;
}
// Smoothing (second co-op session, 2026-11-22: the partner "teleports" while walking/running). Positions arrived ~16
// times a second (a 50 ms send timer on a 15.6 ms tick) and the puppet was set to the newest one every frame (~90/s),
// so he moved in steps. Now the sender sends ~30/s on the precise clock, and the receiver keeps the last 16 samples
// with their arrival times and shows the partner kNetInterpDelay seconds in the past, blending between the two
// samples around that moment (position linear, rotation normalised-linear). A jump over kNetSnapDist (respawn, fast
// travel) clears the buffer, so he snaps instead of sliding across the map.
struct NetSample { double t; float pos[3]; float rot[4]; };
NetSample g_netRing[16] = {};
int g_netRingN = 0;
double g_netNextSendQ = 0;
constexpr double kNetInterpDelay = 0.1, kNetSendInterval = 1.0 / 30.0;
constexpr float kNetSnapDist = 600.0f;
double QpcNow() {
    static LARGE_INTEGER f = {};
    if (!f.QuadPart) QueryPerformanceFrequency(&f);
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart / (double)f.QuadPart;
}
void NetPushSample(double t, const float* pos, const float* rot) {
    if (g_netRingN) {
        const NetSample& l = g_netRing[g_netRingN - 1];
        float dx = pos[0] - l.pos[0], dy = pos[1] - l.pos[1], dz = pos[2] - l.pos[2];
        if (dx * dx + dy * dy + dz * dz > kNetSnapDist * kNetSnapDist || t <= l.t) g_netRingN = 0;
    }
    if (g_netRingN == 16) { memmove(g_netRing, g_netRing + 1, 15 * sizeof(NetSample)); g_netRingN = 15; }
    NetSample& n = g_netRing[g_netRingN++];
    n.t = t;
    memcpy(n.pos, pos, 12);
    memcpy(n.rot, rot, 16);
}
// The partner's transform at time `rt` (pos[3], rot[4]); false if nothing was received yet.
bool NetInterp(double rt, float* xf) {
    if (!g_netRingN) return false;
    const NetSample* a = &g_netRing[0];
    const NetSample* b = a;
    if (rt > a->t) {
        int i = 1;
        while (i < g_netRingN && g_netRing[i].t < rt) ++i;
        if (i >= g_netRingN) a = b = &g_netRing[g_netRingN - 1];   // past the newest: hold it
        else { a = &g_netRing[i - 1]; b = &g_netRing[i]; }
    }
    float f = (b->t > a->t) ? (float)((rt - a->t) / (b->t - a->t)) : 0.0f;
    f = f < 0 ? 0 : f > 1 ? 1 : f;
    for (int k = 0; k < 3; ++k) xf[k] = a->pos[k] + (b->pos[k] - a->pos[k]) * f;
    float dot = 0;
    for (int k = 0; k < 4; ++k) dot += a->rot[k] * b->rot[k];
    float sgn = dot < 0 ? -1.0f : 1.0f, len = 0;
    for (int k = 0; k < 4; ++k) { xf[3 + k] = a->rot[k] + (sgn * b->rot[k] - a->rot[k]) * f; len += xf[3 + k] * xf[3 + k]; }
    len = sqrtf(len);
    if (len > 1e-6f) for (int k = 0; k < 4; ++k) xf[3 + k] /= len;
    return true;
}

void NetOpen() {
    WSADATA w;
    if (WSAStartup(MAKEWORD(2, 2), &w) != 0) { g_netDone = true; Log(L"NETLINK stopped: WSAStartup failed"); return; }
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) { g_netDone = true; Log(L"NETLINK stopped: socket() failed %d", WSAGetLastError()); return; }
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(g_netPort);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(s, (sockaddr*)&a, sizeof(a)) != 0) { closesocket(s); g_netDone = true; Log(L"NETLINK stopped: bind 127.0.0.1:%u failed %d", g_netPort, WSAGetLastError()); return; }
    g_netSock = s;
    Log(L"NETLINK listening on 127.0.0.1:%u, sending to 127.0.0.1:%u", g_netPort, g_netPeerPort);
}

// ---------------------------------------------------------------- Steam P2P transport (net_transport=steam)
// Owner-approved internet transport. Uses the game's own steam_api64.dll (ISteamNetworking "SteamNetworking005";
// the game itself never references it): SendP2PPacket (unreliable, channel net_steam_channel, default 7) to ONE
// peer, the SteamID64 in net_steam_peer; ReadP2PPacket on that channel, keeping only packets whose sender is that
// peer (others counted as foreign and dropped; then the usual packet checks). Sessions: AcceptP2PSessionWithUser
// for that peer only, once a second. Steam handles NAT traversal and may relay through Valve's servers. The
// game's own sockets stay limited to loopback. Our own SteamID (SteamUser017 GetSteamID) is logged locally so
// the owner can give it to the friend.
// ISteamNetworking005 vtable: 0 SendP2PPacket, 1 IsP2PPacketAvailable, 2 ReadP2PPacket, 3 AcceptP2PSessionWithUser,
// 4 CloseP2PSessionWithUser, 5 CloseP2PChannelWithUser, 6 GetP2PSessionState, 7 AllowP2PPacketRelay.
typedef bool (*P2PSend_t)(void*, unsigned long long, const void*, unsigned, int, int);
typedef bool (*P2PAvail_t)(void*, unsigned*, int);
typedef bool (*P2PRead_t)(void*, void*, unsigned, unsigned*, unsigned long long*, int);
typedef bool (*P2PAccept_t)(void*, unsigned long long);
typedef bool (*P2PState_t)(void*, unsigned long long, void*);
typedef bool (*P2PRelay_t)(void*, bool);
typedef void* (*SteamIface_t)();
typedef unsigned long long* (*GetSteamID_t)(void*, unsigned long long*);
#pragma pack(push, 1)
struct P2PSessionState { unsigned char active, connecting, error, usingRelay; int bytesQueued, packetsQueued; unsigned remoteIP; unsigned short remotePort; };
#pragma pack(pop)
bool g_netSteam = false;
void* g_steamNet = nullptr;
unsigned long long g_steamPeer = 0, g_steamSelf = 0;
int g_steamChannel = 7;
LONG g_netForeign = 0, g_steamSendFail = 0;
ULONGLONG g_steamNextAccept = 0;

template <class F> F SteamSlot(int i) { return g_steamNet ? (F)(*(void***)g_steamNet)[i] : nullptr; }
bool SafeSteamSend(const void* buf, unsigned len, bool* ok) {
    __try { *ok = SteamSlot<P2PSend_t>(0)(g_steamNet, g_steamPeer, buf, len, 0 /* unreliable */, g_steamChannel); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// Returns: >0 = bytes of a packet from the peer, 0 = none waiting, -1 = dropped (foreign or oversize), -2 = exception.
int SafeSteamRecv(void* buf, unsigned cap) {
    __try {
        unsigned size = 0, got = 0;
        unsigned long long from = 0;
        if (!SteamSlot<P2PAvail_t>(1)(g_steamNet, &size, g_steamChannel)) return 0;
        BYTE big[2048];
        void* dst = size <= cap ? buf : big;
        unsigned dcap = size <= cap ? cap : (unsigned)sizeof(big);
        if (!SteamSlot<P2PRead_t>(2)(g_steamNet, dst, dcap, &got, &from, g_steamChannel)) return 0;
        if (from != g_steamPeer) { InterlockedIncrement(&g_netForeign); return -1; }
        if (size > cap || got > cap) return -1;
        return (int)got;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return -2; }
}
bool SafeSteamAccept() {
    __try { SteamSlot<P2PAccept_t>(3)(g_steamNet, g_steamPeer); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
bool SafeSteamState(P2PSessionState* st) {
    __try { return SteamSlot<P2PState_t>(6)(g_steamNet, g_steamPeer, st); } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
bool SafeSteamSetup(void** net, unsigned long long* self) {
    __try {
        HMODULE sa = GetModuleHandleW(L"steam_api64.dll");
        if (!sa) return false;
        auto fnNet = (SteamIface_t)GetProcAddress(sa, "SteamNetworking");
        auto fnUser = (SteamIface_t)GetProcAddress(sa, "SteamUser");
        *net = fnNet ? fnNet() : nullptr;
        void* user = fnUser ? fnUser() : nullptr;
        if (user) { unsigned long long id = 0; (*(GetSteamID_t*)(*(void***)user + 2))(user, &id); *self = id; }
        if (*net) (*(P2PRelay_t*)(*(void***)*net + 7))(*net, true);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
void SteamOpen() {
    void* net = nullptr;
    unsigned long long self = 0;
    bool ok = SafeSteamSetup(&net, &self);
    if (!ok || !net) { g_netDone = true; Log(L"NETLINK stopped: Steam networking not available (%s)", ok ? L"no interface" : L"RAISED AN EXCEPTION"); return; }
    g_steamNet = net; g_steamSelf = self;
    Log(L"NETLINK Steam P2P: own SteamID %llu, peer %llu, channel %d (only the peer's packets are accepted)", self, g_steamPeer, g_steamChannel);
}
// Transport-neutral send/receive used by NetTick.
void NetSendRaw(const void* buf, int len) {
    if (g_netSteam) {
        bool ok = false;
        if (!SafeSteamSend(buf, (unsigned)len, &ok)) { g_netDone = true; Log(L"NETLINK stopped: SendP2PPacket RAISED AN EXCEPTION"); return; }
        if (!ok) ++g_steamSendFail;
        return;
    }
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(g_netPeerPort);
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sendto(g_netSock, (const char*)buf, len, 0, (sockaddr*)&to, sizeof(to));
}
// >0 bytes, 0 nothing waiting, -1 dropped (counted by the caller as bad unless foreign).
int NetRecvRaw(char* buf, int cap) {
    if (g_netSteam) {
        int r = SafeSteamRecv(buf, (unsigned)cap);
        if (r == -2) { g_netDone = true; Log(L"NETLINK stopped: ReadP2PPacket RAISED AN EXCEPTION"); return 0; }
        return r;
    }
    int n = recv(g_netSock, buf, cap, 0);
    return n == SOCKET_ERROR ? 0 : n;
}

// ---------------------------------------------------------------- Steam lobby, invite and save transfer (mod mode)
// Host: once in the world, CreateLobby(friends-only, 2) on ISteamMatchmaking009 (slot 13); Steam posts
// LobbyEnter_t (504) to the creator; the mod sets lobby data "somcoop"=1 and "host"=<own SteamID64> (slot 20).
// The owner invites with the Steam overlay (Shift+Tab > friend > Invite to game). Steam starts the friend's game
// with "+connect_lobby <id>" (or posts GameLobbyJoinRequested_t (333) if it already runs); the friend's mod joins
// (slot 14), reads "host" (slot 19) and uses it as the only P2P peer. The host learns the friend from
// LobbyChatUpdate_t (506). Save: the friend asks on channel 8 ("SVRQ"); the host sends its session save
// reliably: "SVHD" u32 size + SHA-256, then "SVCK" u32 offset + u16 length + up to 1024 bytes; the friend
// checks size and hash and writes it as its session save before its game reads the save.
// Callbacks: CCallbackBase {vtable; u8 flags; int id}; MSVC orders the two Run overloads in reverse, so both
// slot 0 and slot 1 point at one handler taking (this, param); slot 2 returns the struct size.
struct CallbackBase { void** vt; unsigned char flags; int id; };
typedef void (*RegCb_t)(CallbackBase*, int);
typedef void (*RunCbs_t)();
typedef unsigned long long (*CreateLobby_t)(void*, int, int);
typedef unsigned long long (*JoinLobby_t)(void*, unsigned long long);
typedef void (*LeaveLobby_t)(void*, unsigned long long);   // ISteamMatchmaking009 slot 15
typedef const char* (*GetLobbyData_t)(void*, unsigned long long, const char*);
typedef bool (*SetLobbyData_t)(void*, unsigned long long, const char*, const char*);
void* g_mm = nullptr;                          // ISteamMatchmaking009
RunCbs_t g_runCallbacks = nullptr;
bool g_lobbyReady = false, g_lobbyCreateSent = false, g_lobbyJoinSent = false;
int g_lobbyFails = 0;                  // failed lobby enters (joining or creating); retried 3 s apart, up to kLobbyMaxFails
ULONGLONG g_lobbyRetryAt = 0;
constexpr int kLobbyMaxFails = 10;
bool LobbyRetryDue() { return g_lobbyFails < kLobbyMaxFails && GetTickCount64() >= g_lobbyRetryAt; }
unsigned long long g_lobby = 0;
constexpr int kSaveChannel = 8;
// save transfer state
std::vector<BYTE> g_saveOut, g_saveIn;
size_t g_saveOutOff = 0;
bool g_saveSending = false, g_saveHaveHdr = false, g_saveDone = false;
BYTE g_saveInSha[32] = {};

bool Sha256Buf(const void* data, size_t n, BYTE out[32]) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hh = nullptr;
    bool ok = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 && BCryptCreateHash(alg, &hh, nullptr, 0, nullptr, 0, 0) == 0 &&
              BCryptHashData(hh, (PUCHAR)data, (ULONG)n, 0) == 0 && BCryptFinishHash(hh, out, 32, 0) == 0;
    if (hh) BCryptDestroyHash(hh);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}
bool SafeSteamSendOn(const void* buf, unsigned len, int type, int ch) {
    __try { return SteamSlot<P2PSend_t>(0)(g_steamNet, g_steamPeer, buf, len, type, ch); } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// Like SafeSteamRecv but on any channel; returns bytes, 0 none, -1 dropped.
int SafeSteamRecvOn(void* buf, unsigned cap, int ch) {
    int saved = g_steamChannel;
    g_steamChannel = ch;
    int r = SafeSteamRecv(buf, cap);
    g_steamChannel = saved;
    return r;
}
template <class F> F MmSlot(int i) { return g_mm ? (F)(*(void***)g_mm)[i] : nullptr; }

void HandleLobbyEnter(const BYTE* p) {
    unsigned long long lobby = 0;
    unsigned response = 0;
    memcpy(&lobby, p, 8); memcpy(&response, p + 16, 4);
    if (response != 1) {
        ++g_lobbyFails;
        g_lobbyRetryAt = GetTickCount64() + 3000;
        if (g_joinLobby) g_lobbyJoinSent = false; else g_lobbyCreateSent = false;
        Log(L"LOBBY %s failed (response %u, attempt %d); trying again in 3 s", g_joinLobby ? L"joining" : L"creating", response, g_lobbyFails);
        return;
    }
    g_lobby = lobby;
    if (!g_joinLobby) {
        char self[32];
        sprintf_s(self, "%llu", g_steamSelf);
        MmSlot<SetLobbyData_t>(20)(g_mm, lobby, "somcoop", "1");
        MmSlot<SetLobbyData_t>(20)(g_mm, lobby, "host", self);
        Log(L"LOBBY created (friends only, 2 players). Invite your friend: Shift+Tab > Friends > right-click > Invite to game");
    } else {
        const char* host = MmSlot<GetLobbyData_t>(19)(g_mm, lobby, "host");
        unsigned long long h = host ? _strtoui64(host, nullptr, 10) : 0;
        if ((h >> 32) != 0x01100001ull || h == g_steamSelf) { Log(L"LOBBY joined, but it has no valid host entry; co-op stays off"); return; }
        g_steamPeer = h;
        Log(L"LOBBY joined; host SteamID %llu is the only peer", h);
    }
}
void HandleLobbyChat(const BYTE* p) {
    unsigned long long lobby = 0, user = 0;
    unsigned state = 0;
    memcpy(&lobby, p, 8); memcpy(&user, p + 8, 8); memcpy(&state, p + 24, 4);
    if (g_joinLobby || lobby != g_lobby || user == g_steamSelf) return;
    if (state & 1) {
        if (!g_steamPeer) { g_steamPeer = user; Log(L"LOBBY friend %llu joined; they are the only peer", user); }
    } else if (user == g_steamPeer) {
        Log(L"LOBBY friend %llu left (state %u)", user, state);
    }
}
void HandleJoinRequested(const BYTE* p) {
    unsigned long long lobby = 0;
    memcpy(&lobby, p, 8);
    if (lobby == g_lobby) return;
    if (g_joinLobby && g_lobby) {   // invited before, and the host made a new lobby (restarted): follow it
        g_joinLobby = lobby; g_lobby = 0; g_lobbyJoinSent = true; g_lobbyFails = 0;
        MmSlot<JoinLobby_t>(14)(g_mm, lobby);
        Log(L"LOBBY new invite from the host: joining lobby %llu (same world as before; the host's new packets are accepted)", lobby);
        return;
    }
    if (g_lobbyJoinSent) return;
    if (g_joinRoom || g_soloOnly) { Log(L"LOBBY an invite to lobby %llu arrived, but this game %s; ignored", lobby, g_joinRoom ? L"joined with a room code" : L"plays alone"); return; }
    // 2026-12-05 session: the friend's game had been started without the invite, so it was hosting its own lobby,
    // and the invite accepted afterwards was dropped here WITHOUT A LOG LINE (both games played alone). Now: leave
    // our own lobby (if nobody is in it with us) and join the host's.
    if (g_lobby) {
        if (g_steamPeer) { Log(L"LOBBY an invite to lobby %llu arrived, but this game is already linked with %llu; ignored", lobby, g_steamPeer); return; }
        MmSlot<LeaveLobby_t>(15)(g_mm, g_lobby);
        Log(L"LOBBY invite accepted while this game was hosting its own lobby %llu: left it", g_lobby);
        g_lobby = 0;
    }
    g_joinLobby = lobby;   // accepted an invite while already playing: join, but this game already read its own save
    g_lobbyJoinSent = true;
    MmSlot<JoinLobby_t>(14)(g_mm, lobby);
    Log(L"LOBBY invite accepted while the game was running: joining, but you are in your own world. For the host's world, quit the game and accept the invite again.");
}
// P2PSessionRequest_t (1202): someone sends us P2P packets. A host accepts the first player who connects with the
// room code (no lobby needed); later strangers are ignored.
void HandleP2PRequest(const BYTE* p) {
    unsigned long long who = 0;
    memcpy(&who, p, 8);
    if (IsJoiner() || g_soloOnly || (who >> 32) != 0x01100001ull || who == g_steamSelf) return;
    if (!g_steamPeer) { g_steamPeer = who; Log(L"ROOM friend %llu connected; they are the only peer", who); }
    if (who == g_steamPeer) SafeSteamAccept();
    else Log(L"ROOM another player (%llu) tried to connect; ignored", who);
}
void CbRun(CallbackBase* self, void* param) {
    if (!param) return;
    switch (self->id) {
        case 1202: HandleP2PRequest((const BYTE*)param); break;
        case 504: HandleLobbyEnter((const BYTE*)param); break;
        case 506: HandleLobbyChat((const BYTE*)param); break;
        case 333: HandleJoinRequested((const BYTE*)param); break;
    }
}
int CbSize(CallbackBase* self) { return self->id == 504 ? 24 : self->id == 506 ? 32 : self->id == 1202 ? 8 : 16; }
void* g_cbVt[3] = {(void*)&CbRun, (void*)&CbRun, (void*)&CbSize};
CallbackBase g_cbs[4] = {{g_cbVt, 0, 504}, {g_cbVt, 0, 506}, {g_cbVt, 0, 333}, {g_cbVt, 0, 1202}};

bool SafeLobbySetup() {
    __try {
        HMODULE sa = GetModuleHandleW(L"steam_api64.dll");
        if (!sa) return false;
        auto reg = (RegCb_t)GetProcAddress(sa, "SteamAPI_RegisterCallback");
        auto mmFn = (SteamIface_t)GetProcAddress(sa, "SteamMatchmaking");
        g_runCallbacks = (RunCbs_t)GetProcAddress(sa, "SteamAPI_RunCallbacks");
        g_mm = mmFn ? mmFn() : nullptr;
        if (!reg || !g_mm || !g_runCallbacks) return false;
        for (auto& c : g_cbs) reg(&c, c.id);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// Steam networking + matchmaking + callbacks, once.
bool EnsureLobbySystem() {
    if (g_lobbyReady) return true;
    if (!g_steamNet) { SteamOpen(); if (!g_steamNet) return false; }
    if (!SafeLobbySetup()) { Log(L"LOBBY Steam matchmaking not available; co-op stays off"); return false; }
    g_lobbyReady = true;
    Log(L"LOBBY Steam matchmaking ready (own SteamID %llu)", g_steamSelf);
    return true;
}

// Host side of the save transfer: answer "SVRQ" from the peer with the session save.
void SaveHostPoll() {
    char buf[64];
    for (int i = 0; i < 8; ++i) {
        int n = SafeSteamRecvOn(buf, sizeof(buf), kSaveChannel);
        if (n <= 0) break;
        if (n == 4 && memcmp(buf, "SVRQ", 4) == 0 && !g_saveSending) {
            if (g_modMode && !g_modRedirect) {   // the host plays its real save: send that
                if (!ReadRealSave(o_SteamRemoteStorage ? o_SteamRemoteStorage() : nullptr, g_saveOut)) { Log(L"SAVE request from the friend, but the real save could not be read"); continue; }
            } else {
                EnsureSessionSave("GameData.sav");
                HANDLE h = CreateFileW(CloudPath("GameData.sav").c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
                LARGE_INTEGER sz{};
                if (h == INVALID_HANDLE_VALUE || !GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (64 << 20)) {
                    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
                    Log(L"SAVE request from the friend, but no session save to send"); continue;
                }
                g_saveOut.resize((size_t)sz.QuadPart);
                DWORD rd = 0;
                ReadFile(h, g_saveOut.data(), (DWORD)g_saveOut.size(), &rd, nullptr);
                CloseHandle(h);
            }
            BYTE hdr[40];
            memcpy(hdr, "SVHD", 4);
            unsigned size = (unsigned)g_saveOut.size();
            memcpy(hdr + 4, &size, 4);
            Sha256Buf(g_saveOut.data(), g_saveOut.size(), hdr + 8);
            SafeSteamSendOn(hdr, sizeof(hdr), 2 /* reliable */, kSaveChannel);
            g_saveOutOff = 0; g_saveSending = true;
            Log(L"SAVE sending the session save to the friend (%u bytes)", size);
        }
    }
    for (int k = 0; g_saveSending && k < 64; ++k) {
        if (g_saveOutOff >= g_saveOut.size()) { g_saveSending = false; Log(L"SAVE sent"); break; }
        BYTE chk[4 + 4 + 2 + 1024];
        unsigned off = (unsigned)g_saveOutOff;
        size_t left = g_saveOut.size() - g_saveOutOff;
        unsigned short len = (unsigned short)(left < 1024 ? left : 1024);
        memcpy(chk, "SVCK", 4); memcpy(chk + 4, &off, 4); memcpy(chk + 8, &len, 2);
        memcpy(chk + 10, g_saveOut.data() + off, len);
        if (!SafeSteamSendOn(chk, 10u + len, 2, kSaveChannel)) break;   // send buffer full: try again next tick
        g_saveOutOff += len;
    }
}
// Invited side: process one message on the save channel; returns true when the save is complete and stored.
bool SaveGuestHandle(const BYTE* m, int n) {
    if (n == 40 && memcmp(m, "SVHD", 4) == 0) {
        unsigned size = 0;
        memcpy(&size, m + 4, 4);
        if (size == 0 || size > (64u << 20)) { Log(L"SAVE header with an invalid size %u; ignored", size); return false; }
        g_saveIn.assign(size, 0);
        memcpy(g_saveInSha, m + 8, 32);
        g_saveHaveHdr = true;
        g_saveOutOff = 0;   // reused here as "bytes received in order"
        Log(L"SAVE receiving the host's save (%u bytes)", size);
        return false;
    }
    if (n >= 10 && memcmp(m, "SVCK", 4) == 0 && g_saveHaveHdr) {
        unsigned off = 0;
        unsigned short len = 0;
        memcpy(&off, m + 4, 4); memcpy(&len, m + 8, 2);
        if (n != 10 + len || off != g_saveOutOff || (size_t)off + len > g_saveIn.size()) { Log(L"SAVE chunk out of order or malformed (offset %u); ignored", off); return false; }
        memcpy(g_saveIn.data() + off, m + 10, len);
        g_saveOutOff += len;
        if (g_saveOutOff < g_saveIn.size()) return false;
        BYTE sha[32];
        if (!Sha256Buf(g_saveIn.data(), g_saveIn.size(), sha) || memcmp(sha, g_saveInSha, 32) != 0) { Log(L"SAVE hash mismatch; not used"); g_saveHaveHdr = false; return false; }
        std::wstring p = CloudPath("GameData.sav"), tmp = p + L".tmp";
        HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        DWORD wr = 0;
        bool ok = h != INVALID_HANDLE_VALUE && WriteFile(h, g_saveIn.data(), (DWORD)g_saveIn.size(), &wr, nullptr) && wr == g_saveIn.size();
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        ok = ok && MoveFileExW(tmp.c_str(), p.c_str(), MOVEFILE_REPLACE_EXISTING);
        Log(L"SAVE host's save received, hash ok, stored as this session's save (%s)", ok ? L"ok" : L"FAILED");
        g_saveDone = ok;
        return ok;
    }
    return false;
}
// Invited player, called when the game first asks for its save: join the lobby and fetch the host's save,
// pumping Steam callbacks meanwhile (the game thread is waiting here). Gives up after 120 s.
bool WaitForHostSave() {
    static bool tried = false;
    if (!IsJoiner() || tried) return g_saveDone;
    tried = true;
    if (g_joinRoom) {   // room code: straight to the host over P2P, no lobby
        if (!g_steamNet) SteamOpen();
        if (!g_steamNet) { SessionDone(false, L"Steam networking is not available, so co-op is off. The game continues with a copy of your own save."); return false; }
        g_steamPeer = g_joinRoom;
        HMODULE sa = GetModuleHandleW(L"steam_api64.dll");
        if (!g_runCallbacks && sa) g_runCallbacks = (RunCbs_t)GetProcAddress(sa, "SteamAPI_RunCallbacks");
        Log(L"ROOM connecting to host %llu over Steam P2P", g_joinRoom);
    } else {
        if (!EnsureLobbySystem()) return false;
        if (!g_lobbyJoinSent) { g_lobbyJoinSent = true; MmSlot<JoinLobby_t>(14)(g_mm, g_joinLobby); Log(L"LOBBY joining lobby %llu from the invite", g_joinLobby); }
    }
    ULONGLONG start = GetTickCount64(), nextReq = 0, nextAccept = 0;
    BYTE buf[4 + 4 + 2 + 1024 + 16];
    bool said = false;
    while (GetTickCount64() - start < 120000) {
        if (g_runCallbacks) g_runCallbacks();
        if (g_joinLobby && !g_lobbyJoinSent && LobbyRetryDue()) { g_lobbyJoinSent = true; MmSlot<JoinLobby_t>(14)(g_mm, g_joinLobby); Log(L"LOBBY joining lobby %llu again", g_joinLobby); }
        if (g_steamPeer) {
            ULONGLONG now = GetTickCount64();
            if (now >= nextAccept) { nextAccept = now + 1000; SafeSteamAccept(); }
            if (!g_saveHaveHdr && now >= nextReq) { nextReq = now + 2000; SafeSteamSendOn("SVRQ", 4, 2, kSaveChannel); }
            for (int i = 0; i < 256; ++i) {
                int n = SafeSteamRecvOn(buf, sizeof(buf), kSaveChannel);
                if (n <= 0) break;
                if (g_saveHaveHdr && !said) { said = true; SessionStatus(L"Connected. Receiving the host's save..."); }
                if (SaveGuestHandle(buf, n)) { SessionDone(true, nullptr); return true; }
            }
        }
        Sleep(20);
    }
    Log(L"SAVE no save from the host within 120 s; playing a copy of your own save instead");
    SessionDone(false, L"No answer from the host within 2 minutes. Check the room code and that the host is in the world, then restart the game. For now you play a copy of your own save (your real save is not changed).");
    return false;
}

// Mod mode, every server frame: lobby upkeep, the host's save sending, and the second Talion once the friend's
// first packet arrived (solo play with the mod installed stays unchanged).
void LobbyTick() {
    if (!g_modMode || g_soloOnly || !EnsureLobbySystem()) return;
    if (!IsJoiner() && !g_lobbyCreateSent && LobbyRetryDue()) {
        g_lobbyCreateSent = true;
        MmSlot<CreateLobby_t>(13)(g_mm, 1 /* friends only */, 2);
        Log(L"LOBBY creating a friends-only lobby");
    }
    if (g_joinLobby && !g_lobbyJoinSent && LobbyRetryDue()) { g_lobbyJoinSent = true; MmSlot<JoinLobby_t>(14)(g_mm, g_joinLobby); Log(L"LOBBY joining lobby %llu", g_joinLobby); }
    if (!IsJoiner() && g_steamPeer) SaveHostPoll();
}

// ---------------------------------------------------------------- attack messages (playnet=1)
// When this player's Talion starts a named animation (the 79f150 hook), send it to the partner; the partner plays
// it on their second Talion with the same replay as playmirror (launch 55). Message (128 bytes): "SANM" | u32 seq |
// char name[64] | char mask[32] | f32 speed, weight, time | u8 flags[4] | u8 A0 | pad[3] | i32 A8.
// Steam: channel 9, reliable. Loopback UDP: the netlink socket. Checks: exact size and magic, newer sequence,
// name and mask NUL-terminated with only letters, digits and '_', speed and weight 0..10, time -1..10000,
// |A8| <= 1000000. Anything else is dropped and counted.
#pragma pack(push, 1)
struct AnimMsg { char magic[4]; unsigned seq; char name[64]; char mask[32]; float speed, weight, time; BYTE flags[4]; BYTE bA0; BYTE pad[3]; int iA8; };
#pragma pack(pop)
static_assert(sizeof(AnimMsg) == 128, "attack message layout");
constexpr int kAnimChannel = 9;
struct PlayCapture;
void ReplayAnimNet(const char* name, const char* mask, float speed, float weight, float time, const BYTE* flags, BYTE bA0, int iA8);
bool g_playNet = false;
unsigned g_animSendSeq = 0, g_animRecvSeq = 0;
LONG g_animSent = 0, g_animGood = 0, g_animBad = 0;

bool NameOk(const char* s, size_t cap, bool allowEmpty) {
    size_t i = 0;
    for (; i < cap && s[i]; ++i) { char c = s[i]; if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')) return false; }
    return i < cap && (allowEmpty || i > 0);
}
// Returns true if `buf` is a valid attack message newer than `lastSeq`.
bool ParseAnimMsg(const void* buf, int len, unsigned lastSeq, AnimMsg* out) {
    if (len != (int)sizeof(AnimMsg)) return false;
    AnimMsg m;
    memcpy(&m, buf, sizeof(m));
    if (memcmp(m.magic, "SANM", 4) != 0 || m.seq == 0 || (lastSeq && m.seq <= lastSeq)) return false;
    if (!NameOk(m.name, sizeof(m.name), false) || !NameOk(m.mask, sizeof(m.mask), true)) return false;
    if (!isfinite(m.speed) || !isfinite(m.weight) || !isfinite(m.time)) return false;
    if (m.speed < 0 || m.speed > 10 || m.weight < 0 || m.weight > 10 || m.time < -1 || m.time > 10000) return false;
    if (m.iA8 < -1000000 || m.iA8 > 1000000) return false;
    *out = m;
    return true;
}
// Sword state (with playmirror or playnet): weapon component *(player+0x910), current item, sheathed byte
// item+0xA3 (launch 57: the real Talion draws on the first attack and sheathes ~8 s later; the second stayed
// sheathed). Applied with the game's own 7bdc70(weapons, sheathed). Message (12 bytes): "SSWD" | u32 seq | u8
// sheathed (0/1) | pad[3]; sent on change and every 2 s, same transport as attack messages.
#pragma pack(push, 1)
struct SwordMsg { char magic[4]; unsigned seq; BYTE sheathed; BYTE pad[3]; };
#pragma pack(pop)
static_assert(sizeof(SwordMsg) == 12, "sword message layout");
typedef void (*Sheath_t)(void*, char);
Sheath_t g_sheathFn = nullptr;   // 7bdc70 (tests swap in a fake)
constexpr ULONG_PTR kRvaSheath = 0x7BDC70;
unsigned g_swordSendSeq = 0, g_swordRecvSeq = 0;
int g_swordLastSent = -1;
ULONGLONG g_swordNextSend = 0;
bool g_swordStopped = false;
LONG g_swordApplied = 0;
extern bool g_playMirror;   // attack mirror section, below
int SheathState(ULONG_PTR player);   // state log section
bool ParseSwordMsg(const void* buf, int len, unsigned lastSeq, SwordMsg* out) {
    if (len != (int)sizeof(SwordMsg)) return false;
    SwordMsg m;
    memcpy(&m, buf, sizeof(m));
    if (memcmp(m.magic, "SSWD", 4) != 0 || m.seq == 0 || (lastSeq && m.seq <= lastSeq) || m.sheathed > 1) return false;
    *out = m;
    return true;
}
bool SafeSheath(ULONG_PTR weap, char sheathed) {
    __try { g_sheathFn((void*)weap, sheathed); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// Make the second Talion's sword match `want` (0 drawn, 1 sheathed).
ULONGLONG g_swordHoldDrawUntil = 0;   // set by a sheathe replay (asset mirror)
void ApplySword(ULONG_PTR second, int want) {
    if (g_swordStopped || !g_sheathFn || !second || want < 0) return;
    if (want == 1) g_swordHoldDrawUntil = 0;   // the partner's sword is away: the sheathe is over
    int have = SheathState(second);
    if (have < 0 || have == want) return;
    if (want == 0 && GetTickCount64() < g_swordHoldDrawUntil) return;   // his own sheathe animation finished first: no re-draw flicker
    ULONG_PTR weap = 0;
    if (!Rd(second + 0x910, &weap) || !weap) return;
    if (!SafeSheath(weap, (char)want)) { g_swordStopped = true; Log(L"SWORD sheath call RAISED AN EXCEPTION; stopped"); return; }
    LONG n = ++g_swordApplied;
    if (n <= 30 || n % 50 == 0) Log(L"SWORD second Talion %s (now %d)", want ? L"sheathes" : L"draws", SheathState(second));
}
void HandleSwordMsg(const void* buf, int len) {
    SwordMsg m;
    if (!ParseSwordMsg(buf, len, g_swordRecvSeq, &m)) { ++g_animBad; return; }
    g_swordRecvSeq = m.seq;
    ApplySword((ULONG_PTR)g_puppetObj, m.sheathed);
}
void SendSwordMsg(int sheathed) {
    if (!g_playNet || !g_netEnabled || g_netDone) return;
    if (g_netSteam ? (!g_steamNet || !g_steamPeer) : g_netSock == INVALID_SOCKET) return;
    SwordMsg m{};
    memcpy(m.magic, "SSWD", 4);
    m.seq = ++g_swordSendSeq;
    m.sheathed = (BYTE)sheathed;
    if (g_netSteam) SafeSteamSendOn(&m, sizeof(m), 2, kAnimChannel);
    else NetSendRaw(&m, (int)sizeof(m));
}
// Every server frame (playmirror: copy locally; playnet: send on change and every 2 s).
void SwordTick() {
    if (!(g_playMirror || g_playNet) || !g_exeBase) return;
    ULONG_PTR b = 0, real = 0;
    if (!Rd(g_exeBase + kRvaPlayersBegin, &b) || !Rd(b, &real) || !real) return;
    int st = SheathState(real);
    if (st < 0) return;
    if (g_playMirror) ApplySword((ULONG_PTR)g_puppetObj, st);
    ULONGLONG now = GetTickCount64();
    if (g_playNet && (st != g_swordLastSent || now >= g_swordNextSend)) { SendSwordMsg(st); g_swordLastSent = st; g_swordNextSend = now + 2000; }
}

// Graph switches (taglog / tagmirror / tagnet). 785bb0(animComp, name, on) sets a named true/false graph predicate
// (table comp+0x3250, slots comp+0x718 = {evaluator 77a130, value}); the weapon-mode component sets them on mode
// enter/exit (InCombat, Sheathed, SwordEquipped, InStealth, CanHide, InPresentation seen). They do NOT start the
// sheathe animation on their own (launch 59): that is an asset request, see the asset mirror. 785bb0 is a 16-byte thunk (movzx r9d,r8b; lea r8,[77a130]; jmp 785a70); it is
// replaced by a jump to TagWrap, which calls 785a70 itself (nothing is relocated).
// Message (76 bytes): "STAG" | u32 seq | char name[64] (NUL-terminated, [A-Za-z0-9_.:-]) | u8 on (0/1) | pad[3].
const BYTE kTagThunk[16] = {0x45, 0x0F, 0xB6, 0xC8, 0x4C, 0x8D, 0x05, 0x75, 0x45, 0xFF, 0xFF, 0xE9, 0xB0, 0xFE, 0xFF, 0xFF};
constexpr ULONG_PTR kRvaSetPredThunk = 0x785BB0, kRvaSetPred = 0x785A70, kRvaPredTrue = 0x77A130;
typedef void (*SetPred_t)(ULONG_PTR, const char*, void*, ULONG_PTR);
SetPred_t g_setPred = nullptr;
void* g_predTrue = nullptr;
bool g_tagLog = false, g_tagMirror = false, g_tagNet = false, g_tagStopped = false;
struct TagEntry { char name[64]; BYTE on; };
struct TagTable { TagEntry e[96]; int n; };
TagTable g_tagsReal = {}, g_tagsRemote = {};
LONG g_tagChanges = 0, g_tagSecondOwn = 0, g_tagBadNames = 0, g_tagApplied = 0;
unsigned g_tagSendSeq = 0, g_tagRecvSeq = 0;
ULONGLONG g_tagNextResync = 0, g_tagNextResend = 0;
#pragma pack(push, 1)
struct TagMsg { char magic[4]; unsigned seq; char name[64]; BYTE on; BYTE pad[3]; };
#pragma pack(pop)
static_assert(sizeof(TagMsg) == 76, "tag message layout");
bool TagNameOk(const char* n, size_t cap) {
    size_t i = 0;
    for (; i < cap && n[i]; ++i) {
        char c = n[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == ':' || c == '-')) return false;
    }
    return i > 0 && i < cap;
}
bool ParseTagMsg(const void* buf, int len, unsigned lastSeq, TagMsg* out) {
    if (len != (int)sizeof(TagMsg)) return false;
    TagMsg m;
    memcpy(&m, buf, sizeof(m));
    if (memcmp(m.magic, "STAG", 4) != 0 || m.seq == 0 || (lastSeq && m.seq <= lastSeq) || m.on > 1) return false;
    if (!TagNameOk(m.name, sizeof(m.name))) return false;
    *out = m;
    return true;
}
// Record name = on; true if new or changed. A full table keeps its entries (new names still pass through).
bool TagRemember(TagTable* t, const char* name, BYTE on) {
    for (int i = 0; i < t->n; ++i)
        if (strcmp(t->e[i].name, name) == 0) { bool ch = t->e[i].on != on; t->e[i].on = on; return ch; }
    if (t->n < (int)(sizeof(t->e) / sizeof(t->e[0]))) { strcpy_s(t->e[t->n].name, name); t->e[t->n].on = on; ++t->n; }
    return true;
}
ULONG_PTR AnimCompOf(ULONG_PTR player) { ULONG_PTR c = 0; return player && Rd(player + 0xB60, &c) ? c : 0; }
ULONG_PTR RealPlayer() {
    ULONG_PTR b = 0, real = 0;
    return g_exeBase && Rd(g_exeBase + kRvaPlayersBegin, &b) && b && Rd(b, &real) ? real : 0;
}
bool SafeSetPred(ULONG_PTR comp, const char* name, BYTE on) {
    __try { g_setPred(comp, name, g_predTrue, on); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// Set name = on on the second Talion's graph.
// tag_skip=a,b (2026-12-07): switches that are not set on the second Talion. MODECHECK showed the second Talion's
// graph stays in its pre-world node (D1AE0651) while the partner's is in the in-world one (C600ECE7); setting
// Stealth / Daggers there froze his locomotion until the session ended.
char g_tagSkip[8][32] = {};
int g_tagSkipN = 0;
bool TagSkipped(const char* name) { for (int i = 0; i < g_tagSkipN; ++i) if (strcmp(g_tagSkip[i], name) == 0) return true; return false; }
void TagApply(const char* name, BYTE on, bool quiet) {
    if (TagSkipped(name)) return;
    ULONG_PTR second = AnimCompOf((ULONG_PTR)g_puppetObj);
    if (g_tagStopped || !g_setPred || !second) return;
    if (!SafeSetPred(second, name, on)) { g_tagStopped = true; Log(L"TAG setting \"%S\" on the second Talion RAISED AN EXCEPTION; stopped", name); return; }
    ++g_tagApplied;
    if (quiet) return;   // the 2-second re-sync: not logged, and not counted against the log budget
    static LONG logged = 0;
    LONG n = ++logged;
    if (n <= 400 || n % 100 == 0) Log(L"TAG second Talion: %S = %u", name, on);
}
void TagSend(const char* name, BYTE on) {
    if (!g_tagNet || !g_netEnabled || g_netDone) return;
    if (g_netSteam ? (!g_steamNet || !g_steamPeer) : g_netSock == INVALID_SOCKET) return;
    TagMsg m{};
    memcpy(m.magic, "STAG", 4);
    m.seq = ++g_tagSendSeq;
    strcpy_s(m.name, name);
    m.on = on;
    if (g_netSteam) SafeSteamSendOn(&m, sizeof(m), 2, kAnimChannel);
    else NetSendRaw(&m, (int)sizeof(m));
}
void TagObserve(ULONG_PTR comp, const char* name, BYTE on) {
    if (!comp || !name) return;
    ULONG_PTR real = AnimCompOf(RealPlayer()), second = AnimCompOf((ULONG_PTR)g_puppetObj);
    if (comp == real) {
        if (!TagNameOk(name, 64)) { if (++g_tagBadNames <= 10) Log(L"TAG real: a name with unexpected characters was not mirrored"); return; }
        if (!TagRemember(&g_tagsReal, name, on)) return;
        LONG n = ++g_tagChanges;
        if (g_tagLog && (n <= 400 || n % 100 == 0)) Log(L"TAG real: %S = %u", name, on);
        if (g_tagMirror) TagApply(name, on, false);
        TagSend(name, on);
    } else if (second && comp == second) {
        LONG n = ++g_tagSecondOwn;
        if (n <= 50 || n % 200 == 0) Log(L"TAG second Talion's own: %S = %u", name, on);
    }
}
void SafeTagObserve(ULONG_PTR comp, const char* name, BYTE on) {
    __try { TagObserve(comp, name, on); } __except (EXCEPTION_EXECUTE_HANDLER) {}
}
// Replaces the 785bb0 thunk: the game's own set first, then observe.
void TagWrap(ULONG_PTR comp, const char* name, char on) {
    g_setPred(comp, name, g_predTrue, (BYTE)on);
    SafeTagObserve(comp, name, (BYTE)on);
}
void HandleTagMsg(const void* buf, int len) {
    TagMsg m;
    if (!ParseTagMsg(buf, len, g_tagRecvSeq, &m)) { ++g_animBad; return; }
    g_tagRecvSeq = m.seq;
    if (TagRemember(&g_tagsRemote, m.name, m.on)) TagApply(m.name, m.on, false);
}
// Every server frame: re-apply the known switches to the second Talion every 2 s (covers a late spawn);
// resend this player's switches every 5 s (covers a late joiner).
void TagTick() {
    if (!g_setPred) return;
    ULONGLONG now = GetTickCount64();
    if (now >= g_tagNextResync) {
        g_tagNextResync = now + 2000;
        const TagTable* t = g_tagMirror ? &g_tagsReal : (g_tagNet ? &g_tagsRemote : nullptr);
        if (t) for (int i = 0; i < t->n && !g_tagStopped; ++i) TagApply(t->e[i].name, t->e[i].on, true);
    }
    if (g_tagNet && now >= g_tagNextResend) {
        g_tagNextResend = now + 5000;
        for (int i = 0; i < g_tagsReal.n; ++i) TagSend(g_tagsReal.e[i].name, g_tagsReal.e[i].on);
    }
}

void HandleAssetMsg(const void* buf, int len);   // asset mirror section, below
void NpcHostNoteClip(ULONG_PTR comp);              // enemy sync section, below
void HandleNpcClip(const void* buf, int len);
void HandleModeMsg(const void* buf, int len);
void HandleNpcSnap(const void* buf, int len);    // enemy sync section, below
void HandleNpcType(const void* buf, int len);
void HandleNpcAnim(const void* buf, int len);
void HandleNpcKill(const void* buf, int len);
void HandleSessCheck(const void* buf, int len);
void HandleHitMsg(const void* buf, int len);
void HandleInputMsg(const void* buf, int len);
void HitStatLine();
void HandleAnimMsg(const void* buf, int len) {
    AnimMsg m;
    if (!ParseAnimMsg(buf, len, g_animRecvSeq, &m)) { ++g_animBad; return; }
    g_animRecvSeq = m.seq;
    ++g_animGood;
    ReplayAnimNet(m.name, m.mask, m.speed, m.weight, m.time, m.flags, m.bA0, m.iA8);
}
void SendAnimMsg(const char* name, const char* mask, float speed, float weight, float time, const BYTE* flags, BYTE bA0, int iA8) {
    if (!g_playNet || !g_netEnabled || g_netDone) return;
    if (g_netSteam ? (!g_steamNet || !g_steamPeer) : g_netSock == INVALID_SOCKET) return;
    AnimMsg m{};
    memcpy(m.magic, "SANM", 4);
    m.seq = ++g_animSendSeq;
    strncpy_s(m.name, name, _TRUNCATE); strncpy_s(m.mask, mask, _TRUNCATE);
    m.speed = speed; m.weight = weight; m.time = time;
    memcpy(m.flags, flags, 4); m.bA0 = bA0; m.iA8 = iA8;
    if (g_netSteam) SafeSteamSendOn(&m, sizeof(m), 2 /* reliable */, kAnimChannel);
    else NetSendRaw(&m, (int)sizeof(m));
    ++g_animSent;
}

void NetTick() {
    if (!g_netEnabled || g_netDone || !g_exeBase) return;
    LobbyTick();
    if (g_netSteam && !g_steamPeer) return;   // mod mode: no friend yet
    if (g_netSteam) { if (!g_steamNet) { SteamOpen(); if (!g_steamNet) return; } }
    else if (g_netSock == INVALID_SOCKET) { NetOpen(); if (g_netSock == INVALID_SOCKET) return; }
    if (g_netSteam && GetTickCount64() >= g_steamNextAccept) {
        g_steamNextAccept = GetTickCount64() + 1000;
        if (!SafeSteamAccept()) { g_netDone = true; Log(L"NETLINK stopped: AcceptP2PSessionWithUser RAISED AN EXCEPTION"); return; }
    }
    ULONGLONG now = GetTickCount64();
    char buf[1400];   // orc snapshots (SNPC) are up to 972 bytes
    for (int i = 0; i < 64; ++i) {  // drain, keep the newest valid packet
        int n = NetRecvRaw(buf, (int)sizeof(buf));
        if (g_netDone) return;
        if (n == 0) break;
        if (n < 0) { continue; }   // foreign sender (counted) or oversize: dropped
        if (n >= 12 && memcmp(buf, "SNPC", 4) == 0) { HandleNpcSnap(buf, n); continue; }                       // host's orc snapshot
        if (n == 64 && memcmp(buf, "SNTY", 4) == 0) { HandleNpcType(buf, n); continue; }                       // host's orc type name (UDP)
        if (n == 132 && memcmp(buf, "SNAN", 4) == 0) { HandleNpcAnim(buf, n); continue; }                      // host's orc animation (UDP)
        if (n == 12 && memcmp(buf, "SKIL", 4) == 0) { HandleNpcKill(buf, n); continue; }                       // the friend killed a puppet (UDP)
        if (n >= 40 && memcmp(buf, "SCHK", 4) == 0) { HandleSessCheck(buf, n); continue; }                     // session check (UDP)
        if (n == 80 && memcmp(buf, "SDMG", 4) == 0) { HandleHitMsg(buf, n); continue; }
        if (n >= 12 && memcmp(buf, "SINP", 4) == 0) { HandleInputMsg(buf, n); continue; }   // the partner's graph inputs (UDP)
        if (n == 64 && memcmp(buf, "SNAS", 4) == 0) { HandleNpcClip(buf, n); continue; }    // the host's orc clips (UDP)
        if (n == 36 && memcmp(buf, "SMOD", 4) == 0) { HandleModeMsg(buf, n); continue; }    // mode check (UDP)                        // the partner's hit (UDP)
        if (n == (int)sizeof(AnimMsg) && memcmp(buf, "SANM", 4) == 0) { HandleAnimMsg(buf, n); continue; }   // loopback attack message
        if (n == (int)sizeof(SwordMsg) && memcmp(buf, "SSWD", 4) == 0) { HandleSwordMsg(buf, n); continue; }   // loopback sword message
        if (n == (int)sizeof(TagMsg) && memcmp(buf, "STAG", 4) == 0) { HandleTagMsg(buf, n); continue; }       // loopback graph switch
        if (n == 72 && memcmp(buf, "SAST", 4) == 0) { HandleAssetMsg(buf, n); continue; }   // loopback asset
        NetPacket p;
        if (ParseNetPacket(buf, n, NetLastSeqFor(now), &p)) { g_netLast = p; g_netHave = true; g_netLastRecv = now; ++g_netGood; NetPushSample(QpcNow(), p.pos, p.rot); }
        else ++g_netBad;
    }
    if (g_netSteam && g_playNet) {   // attack messages arrive on their own reliable channel
        for (int i = 0; i < 16; ++i) {
            char ab[1400];   // session checks are up to 520 bytes
            int n = SafeSteamRecvOn(ab, sizeof(ab), kAnimChannel);
            if (n == 0) break;
            if (n < 0) continue;
            if (n == 64 && memcmp(ab, "SNTY", 4) == 0) { HandleNpcType(ab, n); continue; }
            if (n == 132 && memcmp(ab, "SNAN", 4) == 0) { HandleNpcAnim(ab, n); continue; }
            if (n == 12 && memcmp(ab, "SKIL", 4) == 0) { HandleNpcKill(ab, n); continue; }
            if (n >= 40 && memcmp(ab, "SCHK", 4) == 0) { HandleSessCheck(ab, n); continue; }
            if (n == 80 && memcmp(ab, "SDMG", 4) == 0) { HandleHitMsg(ab, n); continue; }
            if (n >= 12 && memcmp(ab, "SINP", 4) == 0) { HandleInputMsg(ab, n); continue; }
            if (n == 64 && memcmp(ab, "SNAS", 4) == 0) { HandleNpcClip(ab, n); continue; }
            if (n == 36 && memcmp(ab, "SMOD", 4) == 0) { HandleModeMsg(ab, n); continue; }
            if (n == (int)sizeof(SwordMsg)) HandleSwordMsg(ab, n); else if (n == (int)sizeof(TagMsg)) HandleTagMsg(ab, n);
            else if (n == 72) HandleAssetMsg(ab, n); else HandleAnimMsg(ab, n);
        }
    }
    ULONG_PTR b = 0, player = 0, peng = 0, api = 0, apiVt = 0, fn = 0;
    float pxf[7] = {};
    bool havePlayer = Rd(g_exeBase + kRvaPlayersBegin, &b) && Rd(b, &player) && Rd(player + 8, &peng) && ReadXf(peng, pxf) &&
                      !(pxf[0] == 0.0f && pxf[1] == 0.0f && pxf[2] == 0.0f);  // never send a not-yet-placed Talion
    double qnow = QpcNow();
    if (havePlayer && qnow >= g_netNextSendQ && (g_netSteam ? g_steamNet != nullptr : g_netSock != INVALID_SOCKET)) {
        g_netNextSendQ = qnow + kNetSendInterval;
        NetPacket o{};
        memcpy(o.magic, "SOMD", 4);
        o.seq = ++g_netSendSeq;
        memcpy(o.pos, pxf, 12);
        memcpy(o.rot, pxf + 3, 16);
        // Our own Talion's graph inputs, read with the game's getter (needs animparams; else "not available").
        float mine[3] = {-1.0f, 0.0f, 0.0f};
        if (!(g_locoRealComp && g_paramFind && g_paramGet && SafeParamGetAll(g_locoRealComp, mine))) { mine[0] = -1.0f; mine[1] = mine[2] = 0.0f; }
        if (mine[0] != -1.0f) {   // clamp to what the receiver accepts
            mine[0] = mine[0] < 0 ? 0 : mine[0] > 1 ? 1 : mine[0];
            mine[1] = mine[1] < -7 ? -7 : mine[1] > 7 ? 7 : mine[1];
            mine[2] = mine[2] < 0 ? 0 : mine[2] > 5000 ? 5000 : mine[2];
        }
        memcpy(o.anim, mine, sizeof(mine));
        NetSendRaw(&o, (int)sizeof(o));
        if (g_netDone) return;
    }
    // Join placement (2026-11-22, the owner: "the second Talion should spawn at max 3 meters away from me"): the
    // invited player's game loads the host's save at its save point; on the first host position it moves its own
    // Talion 1.5 m beside the host (same height) with the Teleport console command's native 3f1050(player, xf), if it
    // is more than 10 m away. Once per session.
    if (IsJoiner() && g_netHave && havePlayer && !g_joinPlaced && now - g_netLastRecv < 500) {
        g_joinPlaced = true;
        float dx = g_netLast.pos[0] - pxf[0], dy = g_netLast.pos[1] - pxf[1], dz = g_netLast.pos[2] - pxf[2];
        float d = sqrtf(dx * dx + dy * dy + dz * dz);
        if (d > 1000.0f) {
            float xf[7] = {g_netLast.pos[0] + 150.0f, g_netLast.pos[1], g_netLast.pos[2], pxf[3], pxf[4], pxf[5], pxf[6]};
            bool ok = SafeTeleport(player, xf);
            Log(L"NETLINK joined %.0f m from the host: moved this Talion next to the host (%s)", d / 100.0f, ok ? L"ok" : L"RAISED AN EXCEPTION");
        } else Log(L"NETLINK joined %.1f m from the host: no move needed", d / 100.0f);
    }
    if (g_modMode && g_secondTalion && g_netHave && !g_puppetObj && havePlayer && SpawnDue(now)) {
        Log(L"NETLINK %s: creating their Talion (attempt %d of %d)", g_spawnTries ? L"retrying" : L"first packet from the friend", g_spawnTries + 1, kSpawnMaxTries);
        // created at the partner's reported position (not next to this player: it then starts where it really is)
        float at[7];
        memcpy(at, pxf, sizeof(at));
        if (now - g_netLastRecv < 500) { at[0] = g_netLast.pos[0] - 200.0f; at[1] = g_netLast.pos[1]; at[2] = g_netLast.pos[2] - 200.0f; }
        SpawnSecondTalion(at);
        if (!g_puppetObj) SpawnFailed(now);
    }
    void* npc = g_puppetObj;
    if (g_netHave && npc && now - g_netLastRecv < 1000) {
        if (!SameLive(npc, g_exeBase + g_puppetVtRva, g_puppetEng)) { g_netDone = true; Log(L"NETLINK stopped: puppet no longer the same live object"); return; }
        if (!Rd(g_exeBase + kRvaEngineIface2, &api) || !Rd(api, &apiVt) || !Rd(apiVt + kObjApiSetPosRot, &fn) || fn < g_exeBase || fn >= g_exeBase + 0x2000000) {
            g_netDone = true; Log(L"NETLINK stopped: object API not readable"); return;
        }
        float xf[7];
        if (!NetInterp(QpcNow() - kNetInterpDelay, xf)) { memcpy(xf, g_netLast.pos, 12); memcpy(xf + 3, g_netLast.rot, 16); }
        int rc = -1;
        if (!SafeSetPosRot((SetPosRot_t)fn, (void*)api, (void*)g_puppetEng, xf, &rc)) { g_netDone = true; Log(L"NETLINK stopped: set-position RAISED AN EXCEPTION"); return; }
        ++g_netPlaced;
    }
    if (now >= g_netNextLog) {
        g_netNextLog = now + 1000;
        float cur[7] = {};
        if (g_puppetEng) ReadXf(g_puppetEng, cur);
        Log(L"NETLINK good=%ld bad=%ld placed=%ld sent=%u last seq %u pos (%.2f %.2f %.2f) age %llu ms; puppet (%.2f %.2f %.2f); player (%.2f %.2f %.2f)",
            g_netGood, g_netBad, g_netPlaced, g_netSendSeq, g_netHave ? g_netLast.seq : 0, g_netLast.pos[0], g_netLast.pos[1], g_netLast.pos[2],
            g_netHave ? now - g_netLastRecv : 0, cur[0], cur[1], cur[2], pxf[0], pxf[1], pxf[2]);
        if (g_netSteam) {
            P2PSessionState st{};
            bool have = SafeSteamState(&st);
            if (g_playNet) Log(L"PLAYNET attacks sent %ld, received %ld, rejected %ld", g_animSent, g_animGood, g_animBad);
            Log(L"NETLINK Steam: foreign=%ld send-failed=%ld session %s%s%s error %u", g_netForeign, g_steamSendFail,
                !have ? L"none" : st.active ? L"active" : L"inactive", have && st.connecting ? L", connecting" : L"", have && st.usingRelay ? L", relayed" : L"",
                have ? (unsigned)st.error : 0u);
        }
    }
}

// The remote player's graph inputs if the newest packet carried them and is under 0.5 s old.
bool NetAnim(float* out) {
    if (!g_netEnabled || !g_netHave || g_netLast.anim[0] < 0.0f || GetTickCount64() - g_netLastRecv >= 500) return false;
    memcpy(out, g_netLast.anim, 12);
    return true;
}

// ---------------------------------------------------------------- play-animation log (logging only; playlog=1)
// Combat (457120 "Player Starting animation '%s'") plays an attack with 79f150(component, request, 0) after building
// the request with 77af10(&request, name). Request layout (from 77af10 and 457120): +0x04 speed, +0x08 blend
// weight, +0x0C time (-1), +0x14 int, +0x18 skeleton target (0 = component+0x520), +0x20 animation index (-1 until
// resolved), +0x28 body-mask name ("Upper" for upper-body attacks), +0x60..+0x63 flag bytes, +0x80/+0x88 resolved
// resource, +0x98 animation NAME (char*), +0xA0 byte, +0xA8 int. The entry of 79f150 is hooked (14-byte prologue:
// push rbp; push rdi; push r12; push r15; sub rsp,88h; no RIP-relative operand; rax unused before written); the
// wrapper records calls on the REAL Talion's component (name, mask, numbers, caller) and calls the original.
// Logs the first 3 calls per name and every 50th, and a per-name count summary every 20 s.
constexpr ULONG_PTR kRvaPlayAnim = 0x79F150;
const BYTE kPlayPrologue[14] = {0x40, 0x55, 0x57, 0x41, 0x54, 0x41, 0x57, 0x48, 0x81, 0xEC, 0x88, 0x00, 0x00, 0x00};
typedef void* (*PlayAnim_t)(void*, void*, ULONG_PTR);
PlayAnim_t g_playTramp = nullptr;
volatile ULONG_PTR g_playRealComp = 0;
bool g_playLog = false;
struct PlayName { char name[64]; LONG count; };
PlayName g_playNames[256] = {};
int g_playNamesN = 0;
SRWLOCK g_playLock = SRWLOCK_INIT;
LONG g_playTotal = 0, g_playOther = 0;
ULONGLONG g_playNextSummary = 0;

// playmirror=1 (CHANGES BEHAVIOUR; needs playlog=1 and animtick=1): when the real Talion starts a NAMED animation,
// play the same one on the second Talion the way 457120 does: 7a16b0(comp2) (ends the previous combat move),
// 77af10(&req, name), copy the captured numbers (speed, weight, time, mask, flags, +0xA0, +0xA8), +0x14 = this
// game's clock (*(*(*(exe+198DDD0)+8)+0x18)), then 79f150(comp2, &req, 0) through the trampoline. Names and masks
// are kept in a ring of 32 so the pointers stay valid. The first exception stops it.
struct PlayCapture { char name[64], mask[32]; float speed, weight, time; BYTE flags[4], bA0; int iA8; };
typedef void* (*ReqInit_t)(void*, const char*);
typedef void (*PrePlay_t)(void*);
ReqInit_t g_reqInit = nullptr;   // 77af10
PrePlay_t g_prePlay = nullptr;   // 7a16b0
constexpr ULONG_PTR kRvaReqInit = 0x77AF10, kRvaPrePlay = 0x7A16B0, kRvaGameClock = 0x198DDD0;
bool g_playMirror = false, g_playMirrorStopped = false;
LONG g_playReplays = 0, g_syncEnds = 0;
ULONGLONG g_syncStart = 0, g_syncEndAt = 0;
ULONG_PTR g_syncComp = 0;
constexpr ULONGLONG kSyncMaxMs = 3500;
char g_replayNames[32][64], g_replayMasks[32][32];
int g_replayRing = 0;
bool SafeReplay(ULONG_PTR comp, BYTE* req, const char* name, const PlayCapture& c, const char* mask, void** res) {
    __try {
        g_prePlay((void*)comp);
        g_reqInit(req, name);
        memcpy(req + 0x04, &c.speed, 4); memcpy(req + 0x08, &c.weight, 4); memcpy(req + 0x0C, &c.time, 4);
        int now = 0;
        ULONG_PTR clk = 0, inner = 0;
        if (g_exeBase && Rd(g_exeBase + kRvaGameClock, &clk) && clk && Rd(clk + 8, &inner) && inner) Rd(inner + 0x18, &now);
        memcpy(req + 0x14, &now, 4);
        if (mask) memcpy(req + 0x28, &mask, 8);
        memcpy(req + 0x60, c.flags, 4);
        req[0xA0] = c.bA0;
        memcpy(req + 0xA8, &c.iA8, 4);
        *res = g_playTramp((void*)comp, req, 0);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
void ReplayAnim(ULONG_PTR comp, const PlayCapture& c) {
    if (!(g_playMirror || g_playNet) || g_playMirrorStopped || !comp || !g_reqInit || !g_prePlay || !g_playTramp || !c.name[0]) return;
    int slot = g_replayRing++ & 31;
    strcpy_s(g_replayNames[slot], c.name);
    strcpy_s(g_replayMasks[slot], c.mask);
    alignas(16) BYTE req[0xC0] = {};
    void* res = nullptr;
    if (!SafeReplay(comp, req, g_replayNames[slot], c, c.mask[0] ? g_replayMasks[slot] : nullptr, &res)) {
        g_playMirrorStopped = true;
        Log(L"PLAYMIRROR replay of \"%S\" RAISED AN EXCEPTION; stopped", c.name);
        return;
    }
    LONG n = ++g_playReplays;
    if (n <= 20 || n % 50 == 0) Log(L"PLAYMIRROR #%ld \"%S\" on the second Talion -> %p", n, c.name, res);
    // A paired move ("..._Sync_...", e.g. PL_Bip_Sync_StealthKill_B_StabNeckBreak) waits for its partner (the orc),
    // which does not take part here, so it never ends by itself: second co-op session, the partner's Talion stayed stuck
    // after a stealth kill. Counters recovered in the first session only because the next attack ended them.
    if (strstr(c.name, "_Sync_")) { g_syncStart = GetTickCount64(); g_syncEndAt = g_syncStart + kSyncMaxMs; g_syncComp = comp; }
    else g_syncEndAt = 0;
}
bool SafePrePlay(ULONG_PTR comp) {
    __try { g_prePlay((void*)comp); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// Every server frame: end a replayed paired move after kSyncMaxMs, or once the partner moves again (after 1.2 s).
void SyncEndTick() {
    if (!g_syncEndAt || !g_prePlay) return;
    ULONGLONG now = GetTickCount64();
    float net[3] = {};
    bool moving = now >= g_syncStart + 1200 && NetAnim(net) && net[0] > 0.3f;
    if (now < g_syncEndAt && !moving) return;
    g_syncEndAt = 0;
    if (!g_syncComp || g_syncComp != g_animTickComp) return;
    if (!SafePrePlay(g_syncComp)) { g_playMirrorStopped = true; Log(L"PLAYMIRROR ending the paired move RAISED AN EXCEPTION; stopped"); return; }
    LONG n = ++g_syncEnds;
    if (n <= 50 || n % 50 == 0) Log(L"PLAYMIRROR ended the paired move on the second Talion (%s)", moving ? L"partner moving again" : L"time limit");
}

// From an attack message: replay on the second Talion (if he exists yet).
void ReplayAnimNet(const char* name, const char* mask, float speed, float weight, float time, const BYTE* flags, BYTE bA0, int iA8) {
    if (!g_animTickComp) return;
    PlayCapture c{};
    strcpy_s(c.name, name); strcpy_s(c.mask, mask);
    c.speed = speed; c.weight = weight; c.time = time;
    memcpy(c.flags, flags, 4); c.bA0 = bA0; c.iA8 = iA8;
    ReplayAnim(g_animTickComp, c);
}

// Copies a NUL-terminated string (non-printable characters as '?'); reads page by page, not byte by byte (launch 76).
void ReadCString(ULONG_PTR p, char* out, size_t cap) {
    out[0] = 0;
    if (!p || p <= 0x10000 || cap < 2) return;
    size_t i = 0;
    while (i + 1 < cap) {
        ULONG_PTR a = p + i;
        size_t toPage = 0x1000 - (size_t)(a & 0xFFF), want = cap - 1 - i;
        size_t n = toPage < want ? toPage : want;
        char tmp[256];
        if (n > sizeof(tmp)) n = sizeof(tmp);
        if (!SafeCopy(tmp, (const void*)a, n)) break;
        size_t k = 0;
        for (; k < n && tmp[k]; ++k) out[i + k] = (tmp[k] >= 32 && tmp[k] < 127) ? tmp[k] : '?';
        i += k;
        if (k < n) break;   // NUL found
    }
    out[i] = 0;
}
LONG g_playUnnamed = 0;
extern bool g_npcAnim;
void NpcAnimNoteReq(ULONG_PTR comp, ULONG_PTR req, ULONG_PTR caller);   // NPC animation probe, below
void NpcAnimNoteAsset(ULONG_PTR comp);
extern int g_npcRole;
void NpcHostNoteAnim(ULONG_PTR comp, ULONG_PTR req);   // enemy sync, below
extern ULONGLONG g_joinSyncUntil;
void* PlayWrap(void* comp, void* req, ULONG_PTR flag) {
    ULONG_PTR caller = (ULONG_PTR)_ReturnAddress();
    bool mine = comp && (ULONG_PTR)comp == g_playRealComp;
    char name[64] = {}, mask[32] = {};
    float speed = 0, weight = 0, time = 0;
    int i14 = 0, iA8 = 0;
    BYTE fl[4] = {}, bA0 = 0;
    if (mine && req) {
        ULONG_PTR r = (ULONG_PTR)req, np = 0, mp = 0;
        Rd(r + 0x98, &np); Rd(r + 0x28, &mp);
        ReadCString(np, name, sizeof(name)); ReadCString(mp, mask, sizeof(mask));
        Rd(r + 0x04, &speed); Rd(r + 0x08, &weight); Rd(r + 0x0C, &time); Rd(r + 0x14, &i14);
        Rd(r + 0x60, &fl); Rd(r + 0xA0, &bA0); Rd(r + 0xA8, &iA8);
    }
    void* res = g_playTramp(comp, req, flag);
    if (!mine && g_npcAnim && comp && req) NpcAnimNoteReq((ULONG_PTR)comp, (ULONG_PTR)req, caller);
    if (!mine && g_npcRole == 1 /* kNpcRoleHost */ && comp && req) NpcHostNoteAnim((ULONG_PTR)comp, (ULONG_PTR)req);
    if (!mine) { InterlockedIncrement(&g_playOther); return res; }
    if (!name[0]) {   // play-by-asset (79f9b0): the asset's name is at comp+0x448
        char asset[64] = {};
        ReadCString((ULONG_PTR)comp + 0x448, asset, sizeof(asset));
        LONG u = InterlockedIncrement(&g_playUnnamed);
        if (u <= 400 || u % 100 == 0)
            Log(L"PLAYASSET #%ld \"%S\" mask \"%S\" weight %.2f flags %02X %02X %02X %02X A0 %u (from%s)",
                u, asset, mask, weight, fl[0], fl[1], fl[2], fl[3], bA0, Frame(caller).c_str());
    }
    InterlockedIncrement(&g_playTotal);
    LONG c = 0;
    AcquireSRWLockExclusive(&g_playLock);
    int k = 0;
    while (k < g_playNamesN && strcmp(g_playNames[k].name, name) != 0) ++k;
    if (k < g_playNamesN) c = ++g_playNames[k].count;
    else if (g_playNamesN < 256) { strcpy_s(g_playNames[k].name, name); g_playNames[k].count = 1; ++g_playNamesN; c = 1; }
    ReleaseSRWLockExclusive(&g_playLock);
    if (g_playNet && name[0]) SendAnimMsg(name, mask, speed, weight, time, fl, bA0, iA8);
    if (name[0] && strstr(name, "_Sync_")) g_joinSyncUntil = GetTickCount64() + 5000;
    if (g_playMirror && name[0] && g_animTickComp) {
        PlayCapture cap{};
        strcpy_s(cap.name, name); strcpy_s(cap.mask, mask);
        cap.speed = speed; cap.weight = weight; cap.time = time;
        memcpy(cap.flags, fl, 4); cap.bA0 = bA0; cap.iA8 = iA8;
        ReplayAnim(g_animTickComp, cap);
    }
    if (c <= 3 || c % 50 == 0)
        Log(L"PLAYANIM #%ld \"%S\" mask \"%S\" speed %.2f weight %.2f time %.2f i14 %d flags %02X %02X %02X %02X A0 %u A8 %d flag %u -> %p (from%s)",
            c, name, mask, speed, weight, time, i14, fl[0], fl[1], fl[2], fl[3], bA0, iA8, (unsigned)(flag & 0xFF), res, Frame(caller).c_str());
    return res;
}
// Asset mirror (assetmirror / assetnet, needs playlog). 79f9b0(animComp, action, flag, out) plays an animation
// asset from an action data object (asset at action+0x60; the asset's name is copied to comp+0x448; returns 1 when
// it played). The weapon-mode change plays the sheathe this way (457070 -> 456930 -> 79f9b0, asset
// "WeaponSheathe_Low", launch 60). For the real Talion's assets whose names start with one of the configured
// prefixes (default "WeaponSheathe"), the same action is played on the second Talion. Over the network only the name
// goes ("SAST" | u32 seq | char name[64]); the receiver replays the action it has seen under that name on its own side.
// First co-op session (2026-11-21): a remembered action can be freed later; replaying a stale one raised an exception
// inside 79f9b0 (exe+AA1CF5) and left the second Talion frozen. So before a network replay the action is checked (its
// asset still names the same animation, read with aa1cf0 under SEH), and one name plays at most once a second.
// "WeaponUnsheathe" is no longer mirrored: the partner's game requests it up to 10 times a second in stealth (daggers),
// and the draw is part of the replayed attacks.
const BYTE kAssetPrologue[19] = {0x4C, 0x89, 0x4C, 0x24, 0x20, 0x55, 0x57, 0x41, 0x56, 0x41, 0x57, 0x48, 0x8D, 0xAC, 0x24, 0x28, 0xFE, 0xFF, 0xFF};
constexpr ULONG_PTR kRvaPlayAsset = 0x79F9B0;
typedef ULONG_PTR (*PlayAsset_t)(void*, void*, char, void*);
PlayAsset_t g_assetTramp = nullptr;
bool g_assetMirror = false, g_assetNet = false, g_assetStopped = false;
constexpr int kAssetMaxPrefixes = 40;   // asset_prefixes=a,b,c (2026-11-22: "sync as many animations as possible")
char g_assetPrefixes[kAssetMaxPrefixes][32] = {"WeaponSheathe"};
int g_assetPrefixN = 1;
typedef const char* (*AssetName_t)(void*);
constexpr ULONG_PTR kRvaAssetName = 0xAA1CF0;   // asset -> its name (79f9b0 uses it on action+0x60)
AssetName_t g_assetNameFn = nullptr;
LONG g_assetStale = 0, g_assetThrottled = 0;
// Launch 65 (two copies): the remembered action pointer was stale by the time the partner sheathed, every time. So the
// action's data (kActionCopy bytes; 79f9b0 reads up to +0x68) is copied when this player's own Talion plays it, and the
// copy is what a network replay passes. +0x30 and +0x50 are copied into the game's request and may point at objects
// of that moment; they are cleared in the copy (the raw data is logged once per name). Before a replay the copy's asset
// (+0x60) must still name the animation (aa1cf0 under SEH).
constexpr size_t kActionCopy = 0x80;
struct AssetSeen { char name[64]; void* action; ULONGLONG lastPlayed; alignas(16) BYTE data[kActionCopy]; bool haveData, dumped; };
AssetSeen g_assetSeen[64] = {};
int g_assetSeenN = 0;
LONG g_assetReplays = 0, g_assetMissing = 0;
volatile LONG g_assetBusy = 0;
unsigned g_assetSendSeq = 0, g_assetRecvSeq = 0;
// Partner restarted (see NetLastSeqFor): every reliable message kind starts over.
unsigned g_animRecvSeqReset() { g_animRecvSeq = g_swordRecvSeq = g_tagRecvSeq = g_assetRecvSeq = 0; return 0; }
#pragma pack(push, 1)
struct AssetMsg { char magic[4]; unsigned seq; char name[64]; };
#pragma pack(pop)
static_assert(sizeof(AssetMsg) == 72, "asset message layout");
bool AssetWanted(const char* name) {
    for (int i = 0; i < g_assetPrefixN; ++i)
        if (g_assetPrefixes[i][0] && strncmp(name, g_assetPrefixes[i], strlen(g_assetPrefixes[i])) == 0) return true;
    return false;
}
bool ParseAssetMsg(const void* buf, int len, unsigned lastSeq, AssetMsg* out) {
    if (len != (int)sizeof(AssetMsg)) return false;
    AssetMsg m;
    memcpy(&m, buf, sizeof(m));
    if (memcmp(m.magic, "SAST", 4) != 0 || m.seq == 0 || (lastSeq && m.seq <= lastSeq)) return false;
    if (!TagNameOk(m.name, sizeof(m.name)) || !AssetWanted(m.name)) return false;
    *out = m;
    return true;
}
void AssetRemember(const char* name, void* action) {
    AssetSeen* e = nullptr;
    for (int i = 0; i < g_assetSeenN && !e; ++i)
        if (strcmp(g_assetSeen[i].name, name) == 0) e = &g_assetSeen[i];
    if (!e) {
        if (g_assetSeenN >= 64) return;
        e = &g_assetSeen[g_assetSeenN++];
        memset(e, 0, sizeof(*e));
        strcpy_s(e->name, name);
    }
    e->action = action;
    BYTE tmp[kActionCopy];
    if (!SafeCopy(tmp, action, sizeof(tmp))) return;   // keep the previous copy, if any
    if (!e->dumped) {
        e->dumped = true;
        wchar_t lab[96];
        swprintf_s(lab, L"ASSETMIRROR action data of \"%S\" (as seen)", name);
        DumpQwords(lab, (ULONG_PTR)tmp, (int)(kActionCopy / 8));
    }
    memset(tmp + 0x30, 0, 8);
    memset(tmp + 0x50, 0, 8);
    memcpy(e->data, tmp, sizeof(tmp));
    e->haveData = true;
}
AssetSeen* AssetLookup(const char* name) {
    for (int i = 0; i < g_assetSeenN; ++i)
        if (strcmp(g_assetSeen[i].name, name) == 0) return &g_assetSeen[i];
    return nullptr;
}
bool SafeAssetName(ULONG_PTR asset, const char** out) {
    __try { *out = g_assetNameFn((void*)asset); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// True if the remembered action still plays the asset `name` (read-only check; a freed action fails it).
bool ActionStillIs(void* action, const char* name) {
    ULONG_PTR asset = 0;
    const char* n = nullptr;
    if (!g_assetNameFn || !action || !Rd((ULONG_PTR)action + 0x60, &asset) || asset < 0x10000) return false;
    if (!SafeAssetName(asset, &n) || !n) return false;
    char buf[64] = {};
    ReadCString((ULONG_PTR)n, buf, sizeof(buf));
    return strcmp(buf, name) == 0;
}
bool SafePlayAsset(void* comp, void* action, char flag, ULONG_PTR* res) {
    __try { *res = g_assetTramp(comp, action, flag, nullptr); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
void AssetReplay(const char* name, void* action, char flag) {
    ULONG_PTR second = AnimCompOf((ULONG_PTR)g_puppetObj);
    if (g_assetStopped || !g_assetTramp || !second || !action) return;
    ULONG_PTR res = 0;
    InterlockedIncrement(&g_assetBusy);
    bool ok = SafePlayAsset((void*)second, action, flag, &res);
    InterlockedDecrement(&g_assetBusy);
    if (!ok) { g_assetStopped = true; Log(L"ASSETMIRROR playing \"%S\" on the second Talion RAISED AN EXCEPTION; stopped", name); return; }
    LONG n = ++g_assetReplays;
    if (strncmp(name, "WeaponSheathe", 13) == 0) g_swordHoldDrawUntil = GetTickCount64() + 2000;
    if (n <= 100 || n % 50 == 0) Log(L"ASSETMIRROR #%ld \"%S\" on the second Talion -> %Iu", n, name, res);
}
void AssetSend(const char* name) {
    if (!g_assetNet || !g_netEnabled || g_netDone) return;
    if (g_netSteam ? (!g_steamNet || !g_steamPeer) : g_netSock == INVALID_SOCKET) return;
    AssetMsg m{};
    memcpy(m.magic, "SAST", 4);
    m.seq = ++g_assetSendSeq;
    strcpy_s(m.name, name);
    if (g_netSteam) SafeSteamSendOn(&m, sizeof(m), 2, kAnimChannel);
    else NetSendRaw(&m, (int)sizeof(m));
}
void AssetObserve(void* comp, void* action, char flag) {
    char name[64] = {};
    ReadCString((ULONG_PTR)comp + 0x448, name, sizeof(name));
    if (!name[0] || !TagNameOk(name, sizeof(name)) || !AssetWanted(name)) return;
    AssetRemember(name, action);
    if (g_assetMirror) AssetReplay(name, action, flag);
    AssetSend(name);
}
void SafeAssetObserve(void* comp, void* action, char flag) {
    __try { AssetObserve(comp, action, flag); } __except (EXCEPTION_EXECUTE_HANDLER) {}
}
ULONG_PTR AssetWrap(void* comp, void* action, char flag, void* out) {
    ULONG_PTR r = g_assetTramp(comp, action, flag, out);
    if (r && comp && action && (ULONG_PTR)comp == g_playRealComp && g_assetBusy == 0) SafeAssetObserve(comp, action, flag);
    else if (r && comp && g_npcAnim) NpcAnimNoteAsset((ULONG_PTR)comp);
    else if (r && comp && g_npcRole == 1) NpcHostNoteClip((ULONG_PTR)comp);   // kNpcRoleHost: the host's orcs' clips
    return r;
}
// Clip by name (2026-12-07 session: the partner's climbs, jumps and landings came "not seen on this side yet" and
// were dropped, because a clip could only be replayed from a copy of the action this player's own Talion had
// played). The game builds a clip request by name itself (456930, weapon sheathe): 791d90(action, component, name)
// (vtable exe+13BAC20, +0x50 a reference-counted part; it looks the name up with 7864a0) then 79f9b0(component,
// action, 1, 0), then releases +0x50 (count at +8, vtable slot 1 at zero). Done the same way on the second Talion.
typedef void* (*ClipByName_t)(void*, void*, const char*);
typedef void* (*FindNode_t)(void*, const char*);
constexpr ULONG_PTR kRvaClipByName = 0x791D90, kRvaFindNode = 0x7864A0;
ClipByName_t g_clipByNameFn = nullptr;
FindNode_t g_findNodeFn = nullptr;
LONG g_assetByName = 0, g_assetNoNode = 0;
// 1 played, 0 the graph has no clip of that name, -1 exception.
int SafeClipByName(ULONG_PTR comp, const char* name, ULONG_PTR* res) {
    __try {
        if (!g_clipByNameFn || !g_findNodeFn || !g_assetTramp) return 0;
        if (!g_findNodeFn((void*)comp, name)) return 0;
        alignas(16) BYTE act[0x100] = {};
        g_clipByNameFn(act, (void*)comp, name);
        ULONG_PTR asset = *(ULONG_PTR*)(act + 0x60);
        *res = asset ? g_assetTramp((void*)comp, act, 1, nullptr) : 0;
        ULONG_PTR part = *(ULONG_PTR*)(act + 0x50);
        if (part) {
            int* cnt = (int*)(part + 8);
            if (--*cnt == 0) { typedef void (*Rel_t)(ULONG_PTR); ((Rel_t)(*(ULONG_PTR**)part)[1])(part); }
        }
        return asset ? 1 : 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return -1; }
}
// The partner's clip on the second Talion, built by name; false if this graph has no such clip.
bool AssetReplayByName(const char* name) {
    ULONG_PTR second = AnimCompOf((ULONG_PTR)g_puppetObj);
    if (g_assetStopped || !second) return false;
    ULONG_PTR res = 0;
    InterlockedIncrement(&g_assetBusy);
    int r = SafeClipByName(second, name, &res);
    InterlockedDecrement(&g_assetBusy);
    if (r < 0) { g_assetStopped = true; Log(L"ASSETNET playing \"%S\" by name on the second Talion RAISED AN EXCEPTION; stopped", name); return true; }
    if (r == 0) { LONG k = ++g_assetNoNode; if (k <= 20) Log(L"ASSETNET \"%S\": no clip of that name in the second Talion's graph", name); return false; }
    LONG n = ++g_assetByName;
    if (strncmp(name, "WeaponSheathe", 13) == 0) g_swordHoldDrawUntil = GetTickCount64() + 2000;
    if (n <= 100 || n % 50 == 0) Log(L"ASSETNET #%ld \"%S\" played by name on the second Talion -> %Iu", n, name, res);
    return true;
}
void HandleAssetMsg(const void* buf, int len) {
    AssetMsg m;
    if (!ParseAssetMsg(buf, len, g_assetRecvSeq, &m)) { ++g_animBad; return; }
    g_assetRecvSeq = m.seq;
    AssetSeen* seen = AssetLookup(m.name);
    if (g_clipByNameFn) {   // the game's own way first; the remembered copy only if the graph has no such name
        ULONGLONG t = GetTickCount64();
        if (seen && seen->lastPlayed && t - seen->lastPlayed < 250) { ++g_assetThrottled; return; }
        if (AssetReplayByName(m.name)) { if (seen) seen->lastPlayed = t; return; }
    }
    if (!seen || !seen->haveData) {
        LONG n = ++g_assetMissing;
        if (n <= 20) Log(L"ASSETNET \"%S\" from the partner: not seen on this side yet, not played", m.name);
        return;
    }
    ULONGLONG now = GetTickCount64();
    if (seen->lastPlayed && now - seen->lastPlayed < 1000) { ++g_assetThrottled; return; }
    if (!ActionStillIs(seen->data, m.name)) {
        seen->haveData = false;   // learnt again the next time this player's own Talion plays it
        LONG n = ++g_assetStale;
        if (n <= 20) Log(L"ASSETNET \"%S\" from the partner: the remembered animation is no longer valid, not played", m.name);
        return;
    }
    seen->lastPlayed = now;
    AssetReplay(m.name, seen->data, 0);
}

// Per server frame: keep the real Talion's component current (the wrapper compares against it), and summarise.
void PlayLogTick() {
    if (!g_playLog || !g_playTramp) return;
    SyncEndTick();
    ULONG_PTR b = 0, real = 0, comp = 0;
    if (Rd(g_exeBase + kRvaPlayersBegin, &b) && Rd(b, &real) && real && Rd(real + kPlayerAnimComp, &comp)) g_playRealComp = comp;
    ULONGLONG now = GetTickCount64();
    if (now < g_playNextSummary) return;
    g_playNextSummary = now + 20000;
    std::wstring s;
    AcquireSRWLockShared(&g_playLock);
    for (int k = 0; k < g_playNamesN && s.size() < 6000; ++k) { wchar_t w[96]; swprintf_s(w, L" [%S x%ld]", g_playNames[k].name, g_playNames[k].count); s += w; }
    ReleaseSRWLockShared(&g_playLock);
    Log(L"PLAYANIM summary: %ld on the real Talion (%d names), %ld on other components;%s", g_playTotal, g_playNamesN, g_playOther, s.c_str());
}

// ---------------------------------------------------------------- state log (logging only; statelog=1)
// What does the real Talion's state look like when he draws/sheathes the sword or crouches?
//  * Graph inputs: the component's parameter table *(comp+0x3258) {+0x28 int count; +0x38 entries of 0x30 bytes,
//    name hash at +0x28} (785bc0 looks names up there); each value is read with 77b250(comp, entry). Logs every
//    input that switches between zero and non-zero, a summary every 15 s (inputs that changed, how often, last
//    value), and dumps each entry once (to find where its name is kept).
//  * Sword: weapon component *(player+0x910), current slot *(u32)(+0x280), item *(+0x30 + slot*0x38), sheathed
//    byte item+0xA3 (7bc610 compares and sets it); logged for both Talions when either changes.
//  * Graph modes: the 7 active node slots at comp+0x34A0, when they change.
bool g_stateLog = false;
constexpr int kMaxParams = 512;
float g_paramPrev[kMaxParams];
LONG g_paramChanges[kMaxParams];
bool g_paramInit = false;
int g_paramCount = 0, g_stateLogs = 0;
ULONGLONG g_stateNextSummary = 0;
int g_sheathReal = -1, g_sheathSecond = -1;
DWORD g_stateModeSig = 0;

int SheathState(ULONG_PTR player) {   // -1 unknown, 0 drawn, 1 sheathed
    ULONG_PTR weap = 0, item = 0;
    DWORD slot = 0;
    BYTE sh = 0;
    if (!player || !Rd(player + 0x910, &weap) || !weap || !Rd(weap + 0x280, &slot) || slot > 7) return -1;
    if (!Rd(weap + 0x30 + (ULONG_PTR)slot * 0x38, &item) || !item || !Rd(item + 0xA3, &sh)) return -1;
    return sh ? 1 : 0;
}
bool SafeParamGet(ULONG_PTR comp, ULONG_PTR entry, float* out) {
    __try { *out = g_paramGet((void*)comp, (void*)entry); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
void StateLogParams(ULONG_PTR comp) {
    ULONG_PTR tab = 0, arr = 0;
    int count = 0;
    if (!g_paramGet || !Rd(comp + 0x3258, &tab) || !tab || !Rd(tab + 0x28, &count) || !Rd(tab + 0x38, &arr) || !arr || count <= 0) return;
    if (count > kMaxParams) count = kMaxParams;
    if (!g_paramInit) {
        g_paramInit = true; g_paramCount = count;
        Log(L"STATELOG graph inputs: %d", count);
        for (int i = 0; i < count && i < 40; ++i) {
            wchar_t lab[40]; DWORD h = 0; Rd(arr + (ULONG_PTR)i * 0x30 + 0x28, &h);
            swprintf_s(lab, L"input #%d %08X", i, h);
            DumpQwords(lab, arr + (ULONG_PTR)i * 0x30, 6);
        }
    }
    for (int i = 0; i < count; ++i) {
        ULONG_PTR e = arr + (ULONG_PTR)i * 0x30;
        float v = 0;
        if (!SafeParamGet(comp, e, &v)) { g_stateLog = false; Log(L"STATELOG reading input #%d RAISED AN EXCEPTION; stopped", i); return; }
        float pv = g_paramPrev[i];
        if (v != pv) {
            ++g_paramChanges[i];
            if (((pv == 0) != (v == 0)) && g_stateLogs < 4000) {
                DWORD h = 0; Rd(e + 0x28, &h);
                ++g_stateLogs;
                Log(L"STATELOG input #%d %08X: %g -> %g", i, h, pv, v);
            }
            g_paramPrev[i] = v;
        }
    }
}
void StateLogTick() {
    if (!g_stateLog || !g_exeBase) return;
    ULONG_PTR b = 0, real = 0, comp = 0;
    if (!Rd(g_exeBase + kRvaPlayersBegin, &b) || !Rd(b, &real) || !real || !Rd(real + kPlayerAnimComp, &comp) || !comp) return;
    StateLogParams(comp);
    int sr = SheathState(real), ss = SheathState((ULONG_PTR)g_puppetObj);
    if (sr != g_sheathReal || ss != g_sheathSecond) {
        Log(L"STATELOG sword: real %s, second %s", sr < 0 ? L"?" : sr ? L"sheathed" : L"DRAWN", ss < 0 ? L"?" : ss ? L"sheathed" : L"DRAWN");
        g_sheathReal = sr; g_sheathSecond = ss;
    }
    DWORD modes[kActiveSlots];
    ActiveHashes(comp, modes, nullptr);
    DWORD sig = 2166136261u;
    for (DWORD h : modes) sig = (sig ^ h) * 16777619u;
    if (sig != g_stateModeSig) {
        g_stateModeSig = sig;
        Log(L"STATELOG modes: %08X %08X %08X %08X %08X %08X %08X", modes[0], modes[1], modes[2], modes[3], modes[4], modes[5], modes[6]);
    }
    ULONGLONG now = GetTickCount64();
    if (now < g_stateNextSummary) return;
    g_stateNextSummary = now + 15000;
    std::wstring s;
    ULONG_PTR tab = 0, arr = 0;
    Rd(comp + 0x3258, &tab); if (tab) Rd(tab + 0x38, &arr);
    for (int i = 0; i < g_paramCount && s.size() < 5000; ++i) {
        if (!g_paramChanges[i]) continue;
        DWORD h = 0; if (arr) Rd(arr + (ULONG_PTR)i * 0x30 + 0x28, &h);
        wchar_t w[64]; swprintf_s(w, L" [#%d %08X x%ld =%g]", i, h, g_paramChanges[i], g_paramPrev[i]); s += w;
    }
    Log(L"STATELOG summary (inputs that changed):%s", s.c_str());
}

// Input mirror (inputmirror=1): every frame, copy the real Talion's graph number inputs to the second Talion, except
// the movement ones animparams derives. Both components share one input table (comp+0x3258), so the same entry is
// used with the game's getter/setter (77b250 / 77b1c0).
bool g_inputMirror = false;
LONG g_inputSets = 0, g_inputLogged = 0;
const DWORD kLocoHashes[] = {0x0B231717, 0x0B43FE2C, 0x73DAC10A, 0x691BE69E, 0x5C3517E8};
bool SafeParamSet(ULONG_PTR comp, ULONG_PTR e, float v) {
    __try { g_paramSet((void*)comp, (void*)e, v, 1); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
void InputNetTick();   // input net section (below the hit relay)
void InputMirrorTick() {
    InputNetTick();
    if (!g_inputMirror || !g_paramGet || !g_paramSet || !g_exeBase) return;
    ULONG_PTR real = AnimCompOf(RealPlayer()), second = AnimCompOf((ULONG_PTR)g_puppetObj);
    if (!real || !second || real == second) return;
    ULONG_PTR tR = 0, tS = 0, arr = 0;
    int count = 0;
    if (!Rd(real + 0x3258, &tR) || !Rd(second + 0x3258, &tS) || !tR || !Rd(tR + 0x28, &count) || !Rd(tR + 0x38, &arr) || !arr || count <= 0) return;
    if (tR != tS) { g_inputMirror = false; Log(L"INPUTMIRROR off: the two Talions use different input tables"); return; }
    if (count > kMaxParams) count = kMaxParams;
    for (int i = 0; i < count; ++i) {
        ULONG_PTR e = arr + (ULONG_PTR)i * 0x30;
        DWORD h = 0;
        if (!Rd(e + 0x28, &h)) continue;
        bool loco = false;
        for (DWORD lh : kLocoHashes) loco |= lh == h;
        if (loco) continue;
        float vr = 0, vs = 0;
        if (!SafeParamGet(real, e, &vr) || !SafeParamGet(second, e, &vs)) { g_inputMirror = false; Log(L"INPUTMIRROR reading input #%d RAISED AN EXCEPTION; stopped", i); return; }
        if (vr != vr || vr == vs) continue;
        if (!SafeParamSet(second, e, vr)) { g_inputMirror = false; Log(L"INPUTMIRROR setting input #%d RAISED AN EXCEPTION; stopped", i); return; }
        ++g_inputSets;
        if (((vs == 0) != (vr == 0) && g_inputLogged < 2000) || g_inputLogged < 100) {
            ++g_inputLogged;
            Log(L"INPUTMIRROR #%d %08X: %g -> %g", i, h, vs, vr);
        }
    }
}

// ---------------------------------------------------------------- orc list log (npclog=1; logging only)
// Enemy sync, phase 0. aae540 registers every NPC in a table at exe+19835C0 (capacity u32 at exe+1984C40), entries of
// 0x30 bytes: +0x00 NPC object, +0x08 byte (NPC+0x178 & 1), +0x0C..+0x14 position at registration, +0x28 awareness
// slot (int, -1 none); the NPC keeps &entry at +0xE88 (the destructor abff00 unregisters through it). Every 2 s: log
// NPCs that appeared (+) or went (-) with class, entry, engine position and distance to the real Talion; every 30 s a
// full list. Reads only.
constexpr ULONG_PTR kRvaNpcTable = 0x19835C0, kRvaNpcTableCap = 0x1984C40;
bool g_npcLog = false;
ULONGLONG g_npcNext = 0, g_npcNextFull = 0;
ULONG_PTR g_npcSeen[256] = {};
int g_npcSeenN = 0;
LONG g_npcLines = 0;
constexpr LONG kNpcMaxLines = 4000;
// The NPC's character record (NPC+0x2A8) is a data object: when bit 2 of its byte +1 is set, its name is at +0x20
// (aa1cf0, the game's own name getter). Empty string if not.
void NpcTypeName(ULONG_PTR rec, char* out, size_t cap) {
    out[0] = 0;
    BYTE f = 0;
    ULONG_PTR np = 0;
    if (!rec || !Rd(rec + 1, &f) || !(f & 2) || !Rd(rec + 0x20, &np) || !np) return;
    ReadCString(np, out, cap);
}
void NpcLine(const wchar_t* tag, int i, ULONG_PTR e, ULONG_PTR npc, const float* pxf, bool havePlayer) {
    if (g_npcLines >= kNpcMaxLines) return;
    ++g_npcLines;
    float ep[3] = {};
    BYTE fl = 0;
    int slot = -2;
    ULONG_PTR eng = 0, back = 0, rec = 0;
    SafeCopy(ep, (const void*)(e + 0x0C), 12);
    Rd(e + 0x08, &fl); Rd(e + 0x28, &slot);
    Rd(npc + 8, &eng); Rd(npc + 0xE88, &back); Rd(npc + 0x2A8, &rec);
    float xf[7] = {};
    bool haveXf = ReadXf(eng, xf);
    float d = -1;
    if (haveXf && havePlayer) { float dx = xf[0] - pxf[0], dy = xf[1] - pxf[1], dz = xf[2] - pxf[2]; d = sqrtf(dx * dx + dy * dy + dz * dz) / 100.0f; }
    char tname[64];
    NpcTypeName(rec, tname, sizeof(tname));
    Log(L"NPCLOG %s [%d] %p %s type \"%S\" at (%.0f %.0f %.0f) %.1f m; entry pos (%.0f %.0f %.0f) flag %u slot %d %s", tag, i, (void*)npc,
        VtRva(npc).c_str(), tname, xf[0], xf[1], xf[2], d, ep[0], ep[1], ep[2], fl, slot, back == e ? L"linked" : L"NOT LINKED");
}
// One scan; `full` logs every live NPC. Returns the live count, -1 if the table is not readable.
int NpcLogScan(bool full) {
    DWORD cap = 0;
    if (!Rd(g_exeBase + kRvaNpcTableCap, &cap) || cap == 0 || cap > 1024) {
        if (full && g_npcLines < kNpcMaxLines) { ++g_npcLines; Log(L"NPCLOG table capacity %u not plausible; nothing read", cap); }
        return -1;
    }
    ULONG_PTR b = 0, player = 0, peng = 0;
    float pxf[7] = {};
    bool havePlayer = Rd(g_exeBase + kRvaPlayersBegin, &b) && b && Rd(b, &player) && player && Rd(player + 8, &peng) && ReadXf(peng, pxf);
    ULONG_PTR live[256];
    int n = 0, total = 0;
    for (DWORD i = 0; i < cap; ++i) {
        ULONG_PTR e = g_exeBase + kRvaNpcTable + (ULONG_PTR)i * 0x30, npc = 0;
        if (!Rd(e, &npc) || !npc) continue;
        ++total;
        if (n < 256) live[n++] = npc;
        bool known = false;
        for (int k = 0; k < g_npcSeenN && !known; ++k) known = g_npcSeen[k] == npc;
        if (!known) NpcLine(L"+", (int)i, e, npc, pxf, havePlayer);
        else if (full) NpcLine(L" ", (int)i, e, npc, pxf, havePlayer);
    }
    for (int k = 0; k < g_npcSeenN; ++k) {
        bool still = false;
        for (int j = 0; j < n && !still; ++j) still = live[j] == g_npcSeen[k];
        if (!still && g_npcLines < kNpcMaxLines) { ++g_npcLines; Log(L"NPCLOG - %p left the table", (void*)g_npcSeen[k]); }
    }
    memcpy(g_npcSeen, live, n * sizeof(ULONG_PTR));
    g_npcSeenN = n;
    if (full && g_npcLines < kNpcMaxLines) { ++g_npcLines; Log(L"NPCLOG %d live of capacity %u", total, cap); }
    return total;
}
void NpcLogTick() {
    if (!g_npcLog || !g_exeBase) return;
    ULONGLONG now = GetTickCount64();
    if (now < g_npcNext) return;
    g_npcNext = now + 2000;
    bool full = now >= g_npcNextFull;
    if (full) g_npcNextFull = now + 30000;
    NpcLogScan(full);
}

// ---------------------------------------------------------------- NPC probe (npcprobe=1; CHANGES the game; lab only)
// Enemy sync, phase 1 research. (a) Every NPC the game spawns through the hooked call (AE2B53 -> B03640) is recorded
// per type name with its spawn arguments (anchor, template, f5, f6). (b) 40 s after the first NPCs: the nearest NPC
// within 25 m whose type name contains "Orc" is hidden with CCharacter.ForceSetHidden's native be1cc0(npc, 1) and its
// senses switched off (aaa650,
// npc+0xC78); its position is logged every 2 s; 30 s later it is shown again and its senses restored. (c) At 80 s one
// NPC of the most-spawned type is spawned 3 m from the player from the recorded arguments, senses off. The first
// exception stops the probe.
struct NpcType { char name[64]; void *anchor, *tmpl, *f5, *f6; int count; };
NpcType g_npcTypes[32] = {};
int g_npcTypesN = 0;
bool g_npcProbe = false, g_npcProbeStopped = false;
ULONGLONG g_npcProbeT0 = 0, g_npcProbeNextLog = 0;
int g_npcProbeStage = 0;   // 0 wait, 1 hidden, 2 shown again, 3 spawned
ULONG_PTR g_npcHidden = 0;
BYTE g_npcHiddenSenses = 1;
typedef void (*Hide_t)(ULONG_PTR, char);
constexpr ULONG_PTR kRvaForceHide = 0xBE1CC0;
char g_coopOrcName[32] = "CoopOrc";
bool g_npcNoSpawn = false;
LONG g_npcSkipped = 0;
ULONGLONG g_npcSkipNextLog = 0;
// The type key: the spawned NPC's record name, or (spawn skipped) the template's own data-object name, or "?<template>".
void NpcProbeRecordSpawn(void* r, void* anchor, void* tmpl, void* f5, void* f6) {
    ULONG_PTR rec = 0;
    char tn[64], tmplName[64];
    NpcTypeName((ULONG_PTR)tmpl, tmplName, sizeof(tmplName));
    if (r) { if (!Rd((ULONG_PTR)r + 0x2A8, &rec)) return; NpcTypeName(rec, tn, sizeof(tn)); }
    else strcpy_s(tn, tmplName);
    if (!tn[0]) sprintf_s(tn, "?%p", tmpl);
    for (int i = 0; i < g_npcTypesN; ++i)
        if (strcmp(g_npcTypes[i].name, tn) == 0) { ++g_npcTypes[i].count; return; }
    if (g_npcTypesN >= 32) return;
    NpcType& t = g_npcTypes[g_npcTypesN++];
    strcpy_s(t.name, tn); t.anchor = anchor; t.tmpl = tmpl; t.f5 = f5; t.f6 = f6; t.count = 1;
    Log(L"NPCPROBE new type \"%S\": template %p \"%S\" anchor %p f5 %p f6 %p (from NPC %p%s)", tn, tmpl, tmplName, anchor, f5, f6, r, r ? L"" : L", spawn skipped");
}
// be1cc0(char, hidden), as the script name says (launch 68: on screen the engine flags +0x5D were 2F and char+0x19/+0x1A
// 1/1; be1cc0(npc, 0) changed nothing; be1cc0(npc, 1) gave 22 and 0/0). 4b6c10 keeps char+0x19/+0x1A = visible and
// sets engine flags bits 2-3 (visible) or clears them (hidden) through the object API vt+0x100. Launch 67 had the right
// direction but hid a prisoner, not the orc the owner watched. The client proxy (if any) gets vt+0x90(!hidden).
Hide_t g_hideFnTest = nullptr;   // tests only
bool SafeHideNpc(ULONG_PTR npc, bool hide) {
    __try { (g_hideFnTest ? g_hideFnTest : (Hide_t)(g_exeBase + kRvaForceHide))(npc, hide ? 1 : 0); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// Engine object flag byte +0x5D (bits 2-3 set = visible, from 4b6c10) and the character's +0x19/+0x1A (1 = visible).
void NpcVisLog(const wchar_t* when, ULONG_PTR npc) {
    ULONG_PTR eng = 0;
    BYTE f5d = 0xEE, h19 = 0xEE, h1a = 0xEE;
    if (Rd(npc + 8, &eng) && eng) Rd(eng + 0x5D, &f5d);
    Rd(npc + 0x19, &h19); Rd(npc + 0x1A, &h1a);
    Log(L"NPCPROBE %s: engine flags +0x5D = %02X, character +0x19 = %u, +0x1A = %u", when, f5d, h19, h1a);
}
bool SafeSenses(ULONG_PTR npc, BYTE on, BYTE* old) {
    __try { BYTE* p = *(BYTE**)(npc + 0xC78); if (!p) return false; if (old) *old = *p; *p = on; return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
bool SafeSpawnTyped(const NpcType& t, float* xf, void** out) {
    __try { *out = g_origNpcSpawn(t.anchor, g_coopOrcName, xf, t.tmpl, t.f5, t.f6, nullptr, nullptr, nullptr); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { *out = nullptr; return false; }
}
bool NpcStillListed(ULONG_PTR npc) {
    DWORD cap = 0;
    if (!npc || !Rd(g_exeBase + kRvaNpcTableCap, &cap) || cap > 1024) return false;
    for (DWORD i = 0; i < cap; ++i) { ULONG_PTR v = 0; if (Rd(g_exeBase + kRvaNpcTable + (ULONG_PTR)i * 0x30, &v) && v == npc) return true; }
    return false;
}
void NpcProbeTick() {
    if (!g_npcProbe || g_npcProbeStopped || !g_exeBase) return;
    ULONGLONG now = GetTickCount64();
    ULONG_PTR b = 0, player = 0, peng = 0;
    float pxf[7] = {};
    if (!(Rd(g_exeBase + kRvaPlayersBegin, &b) && b && Rd(b, &player) && player && Rd(player + 8, &peng) && ReadXf(peng, pxf))) return;
    DWORD cap = 0;   // 0 while no NPC was ever registered (launch 69, npc_nospawn: the table never grew)
    if (!Rd(g_exeBase + kRvaNpcTableCap, &cap) || cap > 1024) return;
    if (!g_npcProbeT0) { g_npcProbeT0 = now; Log(L"NPCPROBE started (hide test at +40 s unless npc_nospawn, spawn test at +80 s)"); if (g_npcNoSpawn) g_npcProbeStage = 2; }
    ULONGLONG t = now - g_npcProbeT0;
    if (g_npcNoSpawn && now >= g_npcSkipNextLog) { g_npcSkipNextLog = now + 30000; Log(L"NPCPROBE no-spawn: %ld population spawns skipped so far, %d types recorded", g_npcSkipped, g_npcTypesN); }
    if (g_npcProbeStage == 0 && t >= 40000) {
        g_npcProbeStage = 1;
        ULONG_PTR best = 0;
        float bestD = 2500.0f;
        for (DWORD i = 0; i < cap; ++i) {
            ULONG_PTR npc = 0, eng = 0, rec = 0;
            float xf[7];
            char tn[64];
            if (!Rd(g_exeBase + kRvaNpcTable + (ULONG_PTR)i * 0x30, &npc) || !npc || !Rd(npc + 8, &eng) || !ReadXf(eng, xf)) continue;
            Rd(npc + 0x2A8, &rec); NpcTypeName(rec, tn, sizeof(tn));
            if (!strstr(tn, "Orc")) continue;
            float dx = xf[0] - pxf[0], dy = xf[1] - pxf[1], dz = xf[2] - pxf[2], d = sqrtf(dx * dx + dy * dy + dz * dz);
            if (d < bestD) { bestD = d; best = npc; }
        }
        if (!best) { Log(L"NPCPROBE hide test skipped: no orc within 25 m"); g_npcProbeStage = 2; }
        else if (NpcVisLog(L"before hiding", best), !SafeHideNpc(best, true)) { g_npcProbeStopped = true; Log(L"NPCPROBE hiding NPC %p RAISED AN EXCEPTION; stopped", (void*)best); return; }
        else {
            bool sOk = SafeSenses(best, 0, &g_npcHiddenSenses);
            g_npcHidden = best;
            char tn[64]; ULONG_PTR rec = 0; Rd(best + 0x2A8, &rec); NpcTypeName(rec, tn, sizeof(tn));
            Log(L"NPCPROBE HID NPC %p type \"%S\" at %.1f m; senses off %s (was %u)", (void*)best, tn, bestD / 100.0f, sOk ? L"ok" : L"FAILED", g_npcHiddenSenses);
            NpcVisLog(L"after hiding", best);
        }
    }
    if (g_npcProbeStage == 1 && g_npcHidden && now >= g_npcProbeNextLog) {
        g_npcProbeNextLog = now + 2000;
        ULONG_PTR eng = 0;
        float xf[7] = {};
        bool listed = NpcStillListed(g_npcHidden);
        if (listed && Rd(g_npcHidden + 8, &eng)) ReadXf(eng, xf);
        float dx = xf[0] - pxf[0], dz = xf[2] - pxf[2];
        Log(L"NPCPROBE hidden NPC %s at (%.0f %.0f %.0f), %.1f m from the player", listed ? L"still listed" : L"LEFT THE TABLE", xf[0], xf[1], xf[2], sqrtf(dx * dx + dz * dz) / 100.0f);
        if (!listed) { g_npcHidden = 0; g_npcProbeStage = 2; }
    }
    if (g_npcProbeStage == 1 && t >= 70000) {
        g_npcProbeStage = 2;
        if (g_npcHidden && NpcStillListed(g_npcHidden)) {
            bool ok = SafeHideNpc(g_npcHidden, false);
            bool sOk = SafeSenses(g_npcHidden, g_npcHiddenSenses, nullptr);
            Log(L"NPCPROBE SHOWED NPC %p again (%s); senses restored %s", (void*)g_npcHidden, ok ? L"ok" : L"RAISED AN EXCEPTION", sOk ? L"ok" : L"FAILED");
            NpcVisLog(L"after showing", g_npcHidden);
            if (!ok) { g_npcProbeStopped = true; return; }
        }
        g_npcHidden = 0;
    }
    if (g_npcProbeStage == 2 && t >= 80000) {
        g_npcProbeStage = 3;
        int bi = -1;
        for (int i = 0; i < g_npcTypesN; ++i)   // the most-spawned orc type (launch 67 picked a prisoner)
            if (g_npcTypes[i].tmpl && strstr(g_npcTypes[i].name, "Orc") && (bi < 0 || g_npcTypes[i].count > g_npcTypes[bi].count)) bi = i;
        if (bi < 0 && g_npcNoSpawn)             // template names may not say "Orc": then the most-recorded type
            for (int i = 0; i < g_npcTypesN; ++i)
                if (g_npcTypes[i].tmpl && (bi < 0 || g_npcTypes[i].count > g_npcTypes[bi].count)) bi = i;
        if (bi < 0) { Log(L"NPCPROBE spawn test skipped: no orc type recorded yet"); return; }
        float xf[7];
        memcpy(xf, pxf, sizeof(xf));
        xf[0] += 300.0f;
        void* obj = nullptr;
        if (!SafeSpawnTyped(g_npcTypes[bi], xf, &obj)) { g_npcProbeStopped = true; Log(L"NPCPROBE spawning type \"%S\" RAISED AN EXCEPTION; stopped", g_npcTypes[bi].name); return; }
        ULONG_PTR rec = 0;
        char tn[64] = "";
        bool sOk = false;
        if (obj) { Rd((ULONG_PTR)obj + 0x2A8, &rec); NpcTypeName(rec, tn, sizeof(tn)); sOk = SafeSenses((ULONG_PTR)obj, 0, nullptr); }
        Log(L"NPCPROBE SPAWNED type \"%S\" (recorded %d spawns): object %p %s type \"%S\" listed %s; senses off %s", g_npcTypes[bi].name, g_npcTypes[bi].count,
            obj, VtRva((ULONG_PTR)obj).c_str(), tn, NpcStillListed((ULONG_PTR)obj) ? L"yes" : L"no", sOk ? L"ok" : L"FAILED");
    }
}

// ---------------------------------------------------------------- enemy sync, phase 1 (npcsync=host|join|auto)
// The host's game owns the roaming NPCs; the joining game skips its own (npc_nospawn) and shows the host's as puppets.
// Host, every 100 ms: the NPC table (aae540, exe+19835C0) -> the kNpcMaxPerSnap nearest NPCs within kNpcSyncRange of
// either player -> one unreliable "SNPC" packet: header {magic, u32 seq, u16 count, u16 pad} + per NPC {u32 id
// (table slot | generation << 10; NPC objects are pooled), u8 type, u8 flags, u8 move, i8 delta yaw, float pos[3],
// float yaw}. move/delta yaw are the NPC's own graph inputs RawMoveMag (x255) and DeltaYaw (x32) (launch 75: an orc's
// animation component *(npc+0xC38) has the player's input names); the joiner sets them on the puppet every frame.
// Type numbers name the spawn TEMPLATE ("Orc_Infantry", noted when the host's game spawns the NPC); the names go as
// reliable "SNTY" {magic, u8 index, pad[3], char name[56]} when new and every 5 s.
// Joiner: a new id spawns a puppet of that type from the arguments of this game's own (skipped) spawns, senses off,
// at most kNpcSpawnsPerTick per frame; every frame each puppet is placed kNetInterpDelay behind, blended between
// samples. A puppet not in the stream for kNpcLostMs is hidden (be1cc0(npc, 1)), parked far below and reused for the
// next NPC of its type (nothing is destroyed). Phase 1: positions only (no animations, attacks, hits).
enum { kNpcRoleOff = 0, kNpcRoleHost = 1, kNpcRoleJoin = 2 };
int g_npcRole = kNpcRoleOff;
constexpr float kNpcSyncRange = 6000.0f;     // 60 m (1 unit ~ 1 cm)
constexpr int kNpcMaxPerSnap = 40, kNpcSpawnsPerTick = 4, kNpcMaxPuppets = 64;
// 2026-12-07 session: orcs disappeared and came back on the friend's screen. An NPC walking around the 60 m edge (or
// past the 40 nearest) left the stream and its puppet was removed after 1.5 s. Now one already sent stays in up to
// 75 m (kept ahead of new ones in the 40), and the joiner waits 4 s before removing a puppet that is not dead.
constexpr ULONGLONG kNpcLostMs = 4000;
constexpr float kNpcKeepRange = 7500.0f;   // 75 m
// Launch 71: a killed orc stays in the host's NPC table as a body, so its puppet stayed "alive". Entry flags bit 0 =
// dead (character+0x178 & 1, the game's IsDead); the joiner hides that puppet at once (a death animation needs the
// damage path of phase 2). Health is character+0x164 / +0x160 (GetHealthPct, 7c6820).
constexpr BYTE kNpcFlagDead = 1;
#pragma pack(push, 1)
struct NpcSnapHdr { char magic[4]; unsigned seq; unsigned short count, pad; };
struct NpcSnapEntry { unsigned id; BYTE type, flags; BYTE move; signed char dyaw; float pos[3]; float yaw; };   // move = RawMoveMag*255, dyaw = DeltaYaw*32
struct NpcTypeMsg { char magic[4]; BYTE idx; BYTE pad[3]; char name[56]; };
#pragma pack(pop)
static_assert(sizeof(NpcSnapHdr) == 12 && sizeof(NpcSnapEntry) == 24 && sizeof(NpcTypeMsg) == 64, "enemy sync layout");
// host state
char g_hostTypes[64][56] = {};
int g_hostTypesN = 0;
struct NpcTmplNote { ULONG_PTR npc; int type; };
NpcTmplNote g_hostNotes[512] = {};
int g_hostNotesNext = 0;
ULONG_PTR g_slotPtr[1024] = {};
unsigned g_slotGen[1024] = {};
unsigned g_npcSnapSeq = 0;
ULONGLONG g_npcNextSnap = 0, g_npcNextTypes = 0, g_npcNextStat = 0;
LONG g_npcSnapsSent = 0;
int HostTypeIndex(const char* name) {
    for (int i = 0; i < g_hostTypesN; ++i) if (strcmp(g_hostTypes[i], name) == 0) return i;   // (types)
    if (g_hostTypesN >= 64) return -1;
    strcpy_s(g_hostTypes[g_hostTypesN], name);
    g_npcNextTypes = 0;   // send the names now
    return g_hostTypesN++;
}
void NpcHostNoteSpawn(void* npc, void* tmpl) {
    if (g_npcRole != kNpcRoleHost) return;
    char tn[64];
    NpcTypeName((ULONG_PTR)tmpl, tn, sizeof(tn));
    if (!tn[0] || strlen(tn) >= 56 || !TagNameOk(tn, 56)) return;
    int t = HostTypeIndex(tn);
    if (t < 0) return;
    for (auto& n : g_hostNotes) if (n.npc == (ULONG_PTR)npc) { n.type = t; return; }   // pooled object: new type
    g_hostNotes[g_hostNotesNext] = {(ULONG_PTR)npc, t};
    g_hostNotesNext = (g_hostNotesNext + 1) % 512;
}
int HostNpcType(ULONG_PTR npc) {
    for (auto& n : g_hostNotes) if (n.npc == npc) return n.type;
    return -1;
}
// Graph-input handles for RawMoveMag / DeltaYaw, cached per input table (comp+0x3258; one per graph, shared by NPCs).
struct LocoHandles { ULONG_PTR tab; void *move, *dyaw; };
LocoHandles g_locoHandles[16] = {};
int g_locoHandlesNext = 0;
bool SafeFindPair(ULONG_PTR comp, void** move, void** dyaw) {
    __try { *move = g_paramFind((void*)comp, "RawMoveMag"); *dyaw = g_paramFind((void*)comp, "DeltaYaw"); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
const LocoHandles* LocoFor(ULONG_PTR comp) {
    ULONG_PTR tab = 0;
    if (!g_paramFind || !comp || !Rd(comp + 0x3258, &tab) || !tab) return nullptr;
    for (const auto& h : g_locoHandles) if (h.tab == tab) return &h;
    LocoHandles& h = g_locoHandles[g_locoHandlesNext++ % 16];
    h.tab = tab;
    if (!SafeFindPair(comp, &h.move, &h.dyaw)) { h.move = h.dyaw = nullptr; }
    return &h;
}
bool SafeGetPair(ULONG_PTR comp, const LocoHandles* h, float* move, float* dyaw) {
    __try { *move = h->move ? g_paramGet((void*)comp, h->move) : 0; *dyaw = h->dyaw ? g_paramGet((void*)comp, h->dyaw) : 0; return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
bool SafeSetPair(ULONG_PTR comp, const LocoHandles* h, float move, float dyaw) {
    __try { if (h->move) g_paramSet((void*)comp, h->move, move, 1); if (h->dyaw) g_paramSet((void*)comp, h->dyaw, dyaw, 1); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// host: NPC animation component -> network id (rebuilt with every snapshot)
struct HostCompId { ULONG_PTR comp; unsigned id; };
HostCompId g_hostComps[128] = {};
int g_hostCompsN = 0;
float YawRad(const float* q) { return (float)atan2(2.0 * (q[3] * q[1] + q[0] * q[2]), 1.0 - 2.0 * (q[1] * q[1] + q[0] * q[0])); }
// Builds one snapshot into `out` (cap bytes); returns its length (header only when nothing is near).
int BuildNpcSnapshot(BYTE* out, int cap, const float* me, const float* partner, bool havePartner) {
    struct Cand { NpcSnapEntry e; float d; };
    Cand c[128];
    int nc = 0;
    unsigned prev[128];
    int prevN = g_hostCompsN < 128 ? g_hostCompsN : 128;
    for (int i = 0; i < prevN; ++i) prev[i] = g_hostComps[i].id;
    g_hostCompsN = 0;
    DWORD capT = 0;
    if (!Rd(g_exeBase + kRvaNpcTableCap, &capT) || capT > 1024) capT = 0;
    for (DWORD i = 0; i < capT; ++i) {
        ULONG_PTR npc = 0, eng = 0;
        if (!Rd(g_exeBase + kRvaNpcTable + (ULONG_PTR)i * 0x30, &npc)) continue;
        if (npc != g_slotPtr[i]) { g_slotPtr[i] = npc; if (npc) g_slotGen[i] = (g_slotGen[i] + 1) & 0x3FFFFF; }
        if (!npc) continue;
        int t = HostNpcType(npc);
        float xf[7];
        if (t < 0 || !Rd(npc + 8, &eng) || !ReadXf(eng, xf)) continue;
        float dx = xf[0] - me[0], dy = xf[1] - me[1], dz = xf[2] - me[2], d = sqrtf(dx * dx + dy * dy + dz * dz);
        if (havePartner) { dx = xf[0] - partner[0]; dy = xf[1] - partner[1]; dz = xf[2] - partner[2]; float d2 = sqrtf(dx * dx + dy * dy + dz * dz); if (d2 < d) d = d2; }
        unsigned id = (unsigned)i | (g_slotGen[i] << 10);
        bool wasSent = false;
        for (int q = 0; q < prevN && !wasSent; ++q) wasSent = prev[q] == id;
        if (d > (wasSent ? kNpcKeepRange : kNpcSyncRange) || nc >= 128) continue;
        Cand& k = c[nc++];
        memset(&k.e, 0, sizeof(k.e));
        k.e.id = id;
        k.e.type = (BYTE)t;
        ULONG_PTR comp = 0;
        if (Rd(npc + 0xC38, &comp) && comp) {
            if (g_hostCompsN < 128) g_hostComps[g_hostCompsN++] = {comp, k.e.id};
            float mv = 0, dyv = 0;
            const LocoHandles* lh = LocoFor(comp);
            if (lh && SafeGetPair(comp, lh, &mv, &dyv) && isfinite(mv) && isfinite(dyv)) {
                mv = mv < 0 ? 0 : mv > 1 ? 1 : mv;
                float q = dyv * 32.0f;
                q = q < -127 ? -127 : q > 127 ? 127 : q;
                k.e.move = (BYTE)(mv * 255.0f + 0.5f);
                k.e.dyaw = (signed char)q;
            }
        }
        BYTE st = 0;
        if (Rd(npc + 0x178, &st) && (st & 1)) k.e.flags |= kNpcFlagDead;   // CCharacter.IsDead (7cacb0): character+0x178 bit 0
        memcpy(k.e.pos, xf, 12);
        k.e.yaw = YawRad(xf + 3);
        k.d = wasSent ? d * 0.5f : d;   // already shown: sorted ahead of new ones for the 40 places
    }
    for (int a = 1; a < nc; ++a) for (int b = a; b > 0 && c[b].d < c[b - 1].d; --b) { Cand t = c[b]; c[b] = c[b - 1]; c[b - 1] = t; }
    int count = nc < kNpcMaxPerSnap ? nc : kNpcMaxPerSnap;
    int len = (int)sizeof(NpcSnapHdr) + count * (int)sizeof(NpcSnapEntry);
    if (len > cap) return 0;
    NpcSnapHdr h{};
    memcpy(h.magic, "SNPC", 4);
    h.seq = ++g_npcSnapSeq;
    h.count = (unsigned short)count;
    memcpy(out, &h, sizeof(h));
    for (int i = 0; i < count; ++i) memcpy(out + sizeof(h) + i * sizeof(NpcSnapEntry), &c[i].e, sizeof(NpcSnapEntry));
    return len;
}
// Named NPC animations (79f150 on an NPC's component, e.g. Base_Idle, BipInf_SentryLowLoop, BaseToSuspicious_Unsheathe_L
// from exe+B62D34): host -> reliable "SNAN" {magic, u32 seq, u32 id, char name[64], char mask[32], float speed, weight,
// time, u8 flags[4], u8 bA0, pad[3], i32 iA8} (132 bytes); the joiner replays it on that NPC's puppet like the second
// Talion's attacks (7a16b0, 77af10, 79f150).
#pragma pack(push, 1)
struct NpcAnimMsg { char magic[4]; unsigned seq, id; char name[64], mask[32]; float speed, weight, time; BYTE flags[4]; BYTE bA0; BYTE pad[3]; int iA8; };
#pragma pack(pop)
static_assert(sizeof(NpcAnimMsg) == 132, "NPC animation message layout");
unsigned g_npcAnimSendSeq = 0;
LONG g_npcAnimSent = 0;
void NpcHostNoteAnim(ULONG_PTR comp, ULONG_PTR req) {
    if (g_npcRole != kNpcRoleHost || !g_netEnabled || g_netDone) return;
    if (g_netSteam ? (!g_steamNet || !g_steamPeer) : g_netSock == INVALID_SOCKET) return;
    unsigned id = 0;
    bool found = false;
    for (int i = 0; i < g_hostCompsN && !found; ++i) if (g_hostComps[i].comp == comp) { id = g_hostComps[i].id; found = true; }
    if (!found) return;   // not an NPC near either player
    NpcAnimMsg m{};
    ULONG_PTR np = 0, mp = 0;
    Rd(req + 0x98, &np); Rd(req + 0x28, &mp);
    ReadCString(np, m.name, sizeof(m.name)); ReadCString(mp, m.mask, sizeof(m.mask));
    if (!m.name[0] || !TagNameOk(m.name, sizeof(m.name))) return;
    if (m.mask[0] && !TagNameOk(m.mask, sizeof(m.mask))) return;
    Rd(req + 0x04, &m.speed); Rd(req + 0x08, &m.weight); Rd(req + 0x0C, &m.time);
    Rd(req + 0x60, &m.flags); Rd(req + 0xA0, &m.bA0); Rd(req + 0xA8, &m.iA8);
    memcpy(m.magic, "SNAN", 4);
    m.seq = ++g_npcAnimSendSeq;
    m.id = id;
    if (g_netSteam) SafeSteamSendOn(&m, sizeof(m), 2, kAnimChannel);
    else NetSendRaw(&m, (int)sizeof(m));
    ++g_npcAnimSent;
}
// Orc clips (2026-12-07 session: on the friend's screen orcs stood in idle and slid). An orc's locomotion is played as
// clips its graph picks (Idle, WalkForward, Run, IdleToWalk, TurnInPlace...: 79f9b0 from exe+79FE63, launch 75); a
// puppet with the host's movement inputs does not pick them. Host: every clip a synced NPC's component plays (the
// 79f9b0 hook; name at component+0x448) -> reliable "SNAS" {magic, u32 seq, u32 id, char name[52]} (64 bytes), at
// most once per 250 ms per NPC and name; housekeeping clips (0_, Null_, Prompt_, Hand_) are not sent. Joiner: plays it
// on that NPC's puppet by name (791d90 + 79f9b0, as for the partner's Talion).
#pragma pack(push, 1)
struct NpcClipMsg { char magic[4]; unsigned seq, id; char name[52]; };
#pragma pack(pop)
static_assert(sizeof(NpcClipMsg) == 64, "orc clip message layout");
struct NpcClipSeen { unsigned id; char name[52]; ULONGLONG at; };
NpcClipSeen g_npcClipSeen[64] = {};
int g_npcClipSeenNext = 0;
unsigned g_npcClipSendSeq = 0, g_npcClipRecvSeq = 0;
ULONGLONG g_npcClipRecvAt = 0;
LONG g_npcClipsSent = 0, g_npcClipsPlayed = 0, g_npcClipsNoNode = 0;
bool g_npcClipStopped = false;
bool g_npcClips = true;   // npc_clips=0 turns the orc clips off
void NpcHostNoteClip(ULONG_PTR comp) {
    if (!g_npcClips || g_npcRole != kNpcRoleHost || !g_netEnabled || g_netDone || !g_clipByNameFn) return;
    if (g_netSteam ? (!g_steamNet || !g_steamPeer) : g_netSock == INVALID_SOCKET) return;
    unsigned id = 0;
    bool found = false;
    for (int i = 0; i < g_hostCompsN && !found; ++i) if (g_hostComps[i].comp == comp) { id = g_hostComps[i].id; found = true; }
    if (!found) return;
    NpcClipMsg m{};
    ReadCString(comp + 0x448, m.name, sizeof(m.name));
    if (!m.name[0] || !TagNameOk(m.name, sizeof(m.name))) return;
    if (!strncmp(m.name, "0_", 2) || !strncmp(m.name, "Null_", 5) || !strncmp(m.name, "Prompt_", 7) || !strncmp(m.name, "Hand_", 5)) return;
    ULONGLONG now = GetTickCount64();
    for (auto& e : g_npcClipSeen) if (e.id == id && strcmp(e.name, m.name) == 0 && now - e.at < 250) return;
    NpcClipSeen& e = g_npcClipSeen[g_npcClipSeenNext++ & 63];
    e.id = id; strcpy_s(e.name, m.name); e.at = now;
    memcpy(m.magic, "SNAS", 4);
    m.seq = ++g_npcClipSendSeq;
    m.id = id;
    if (g_netSteam) SafeSteamSendOn(&m, sizeof(m), 2, kAnimChannel);
    else NetSendRaw(&m, (int)sizeof(m));
    ++g_npcClipsSent;
}
// Kills (2026-11-22, the friend's kills on puppets did not reach the host). The joiner reports "SKIL" {magic, u32 seq,
// u32 id} (12 bytes, reliable) when a puppet dies on its side; the host kills the real NPC with the damage message of
// the console command Player.FragSelf (3fb690 "Kills active player"): a 0xA0 record {+0 vt exe+13BB4E8, +8 embedded
// exe+14022C0 set up by *(exe+14022D0)(rec+8, rec), +0x10/+0x18 list node, +0x20 attacker handle, +0x30 vt exe+13DDF90,
// +0x38/+0x40 list node, +0x50 float amount = *(exe+1462B70), +0x64/+0x7C float *(exe+14A7314), +0x68 damage type
// 7a94f0("Explode")}; the attacker's node is linked into the handle's list at +0x28/+0x30 (unless handle+0x5C & 0x10),
// then c36a90(&rec, handle) delivers it (target vt+0xB8) and both nodes are unlinked again. As in FragSelf, attacker
// and target are the same character: its handle is *(character+0x420)+8.
#pragma pack(push, 1)
struct NpcKillMsg { char magic[4]; unsigned seq, id; };
#pragma pack(pop)
static_assert(sizeof(NpcKillMsg) == 12, "kill message layout");
constexpr ULONG_PTR kRvaDmgVt = 0x13BB4E8, kRvaDmgInnerVt = 0x14022C0, kRvaDmgInnerInit = 0x14022D0, kRvaDmgListVt = 0x13DDF90,
                    kRvaDmgAmount = 0x1462B70, kRvaUnitScale1 = 0x14A7314, kRvaDmgTypeLookup = 0x7A94F0, kRvaApplyDamage = 0xC36A90;
typedef void (*DmgInit_t)(void*, void*);
typedef ULONG_PTR (*DmgType_t)(const char*);
typedef void (*ApplyDmg_t)(void*, ULONG_PTR);
LONG g_npcKillsApplied = 0;
unsigned g_npcKillRecvSeq = 0;
bool g_npcKillStopped = false;
// Session with the friend (B1F21924): stage 1 failed, an NPC has no handle at +0x420 like the player. c36a90 only
// looks up the GameBase object behind the handle and calls 4b7790(object, attacker handle, &rec) -> object vt+0xB8;
// so the record goes straight to the NPC with 4b7790(npc, 0, &rec) (no attacker, nothing to link).
constexpr ULONG_PTR kRvaSendObjMsg = 0x4B7790;
typedef void (*SendObjMsg_t)(ULONG_PTR, ULONG_PTR, void*);
bool SafeKillNpc(ULONG_PTR npc, int* stage) {
    __try {
        *stage = 1;
        alignas(16) BYTE rec[0xA0] = {};
        ULONG_PTR* q = (ULONG_PTR*)rec;
        float unit = *(float*)(g_exeBase + kRvaUnitScale1);
        q[0] = g_exeBase + kRvaDmgVt;
        q[1] = g_exeBase + kRvaDmgInnerVt;
        q[2] = q[3] = (ULONG_PTR)(rec + 0x10);
        q[6] = g_exeBase + kRvaDmgListVt;
        q[7] = q[8] = (ULONG_PTR)(rec + 0x38);
        memcpy(rec + 0x64, &unit, 4);
        memcpy(rec + 0x7C, &unit, 4);
        *stage = 2;
        (*(DmgInit_t*)(g_exeBase + kRvaDmgInnerInit))(rec + 8, rec);
        *stage = 3;
        ULONG_PTR type = ((DmgType_t)(g_exeBase + kRvaDmgTypeLookup))("Explode");
        memcpy(rec + 0x68, &type, 8);
        memcpy(rec + 0x50, (const void*)(g_exeBase + kRvaDmgAmount), 4);
        *stage = 4;
        ((SendObjMsg_t)(g_exeBase + kRvaSendObjMsg))(npc, 0, rec);
        *stage = 5;
        // unlink the record's own list node (FragSelf's epilogue; the attacker node was never linked)
        ULONG_PTR** n2 = (ULONG_PTR**)(rec + 0x38);
        ((ULONG_PTR**)n2[0])[1] = (ULONG_PTR*)n2[1];
        *(ULONG_PTR**)n2[1] = (ULONG_PTR*)n2[0];
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// Host: the real NPC behind network id `id`, if it is still the same one (slot | generation).
ULONG_PTR HostNpcById(unsigned id) {
    unsigned slot = id & 0x3FF, gen = id >> 10;
    DWORD cap = 0;
    ULONG_PTR npc = 0;
    if (slot >= 1024 || !Rd(g_exeBase + kRvaNpcTableCap, &cap) || slot >= cap || g_slotGen[slot] != gen) return 0;
    if (!Rd(g_exeBase + kRvaNpcTable + (ULONG_PTR)slot * 0x30, &npc) || npc != g_slotPtr[slot]) return 0;
    return npc;
}
void HandleNpcKill(const void* buf, int len) {
    if (g_npcRole != kNpcRoleHost || g_npcKillStopped || len != (int)sizeof(NpcKillMsg)) return;
    NpcKillMsg m;
    memcpy(&m, buf, sizeof(m));
    if (memcmp(m.magic, "SKIL", 4) != 0 || m.seq == 0 || (g_npcKillRecvSeq && m.seq <= g_npcKillRecvSeq && m.seq + 1000 > g_npcKillRecvSeq)) return;
    g_npcKillRecvSeq = m.seq;
    ULONG_PTR npc = HostNpcById(m.id);
    BYTE st = 0;
    if (!npc) { Log(L"NPCSYNC host: the friend killed NPC %08X, but it is no longer here", m.id); return; }
    if (Rd(npc + 0x178, &st) && (st & 1)) return;   // already dead here
    int stage = 0;
    if (!SafeKillNpc(npc, &stage)) {
        g_npcKillStopped = true;
        Log(L"NPCSYNC host: killing NPC %08X for the friend FAILED at stage %d; kills from the friend are off for this session", m.id, stage);
        return;
    }
    BYTE after = 0;
    Rd(npc + 0x178, &after);
    LONG n = ++g_npcKillsApplied;
    if (n <= 100 || n % 50 == 0) Log(L"NPCSYNC host: the friend killed NPC %08X; killed here too (dead now: %u)", m.id, after & 1);
}
void SendNpcTypes() {
    for (int i = 0; i < g_hostTypesN; ++i) {
        NpcTypeMsg m{};
        memcpy(m.magic, "SNTY", 4);
        m.idx = (BYTE)i;
        strcpy_s(m.name, g_hostTypes[i]);
        if (g_netSteam) SafeSteamSendOn(&m, sizeof(m), 2, kAnimChannel);
        else NetSendRaw(&m, (int)sizeof(m));
    }
}
void NpcHostTick(ULONGLONG now) {
    if (now < g_npcNextSnap || !g_netEnabled || g_netDone) return;
    if (g_netSteam ? (!g_steamNet || !g_steamPeer) : g_netSock == INVALID_SOCKET) return;
    g_npcNextSnap = now + 100;
    ULONG_PTR b = 0, player = 0, peng = 0;
    float me[7] = {};
    if (!(Rd(g_exeBase + kRvaPlayersBegin, &b) && b && Rd(b, &player) && player && Rd(player + 8, &peng) && ReadXf(peng, me))) return;
    bool havePartner = g_netHave && now - g_netLastRecv < 2000;
    static bool partnerWas = false;
    if (havePartner && !partnerWas) g_npcNextTypes = 0;   // a (re)connected partner gets the type names at once
    partnerWas = havePartner;
    BYTE buf[sizeof(NpcSnapHdr) + kNpcMaxPerSnap * sizeof(NpcSnapEntry)];
    int len = BuildNpcSnapshot(buf, (int)sizeof(buf), me, g_netLast.pos, havePartner);
    if (len > 0) { NetSendRaw(buf, len); ++g_npcSnapsSent; }
    if (now >= g_npcNextTypes) { g_npcNextTypes = now + 5000; SendNpcTypes(); }
    if (now >= g_npcNextStat) {
        g_npcNextStat = now + 10000;
        unsigned short cnt = 0;
        if (len >= (int)sizeof(NpcSnapHdr)) memcpy(&cnt, buf + 8, 2);
        Log(L"NPCSYNC host: %ld snapshots sent, last with %u NPCs, %d types known, %ld NPC animations sent, %ld orc clips sent, %ld kills from the friend applied", g_npcSnapsSent, cnt, g_hostTypesN, g_npcAnimSent, g_npcClipsSent, g_npcKillsApplied);
        HitStatLine();
    }
}
// joiner state
char g_joinTypes[64][56] = {};
struct NpcPuppet { unsigned id; void* obj; ULONG_PTR eng, comp; int type; bool active, dead, killedHere; ULONGLONG lastSeen; NetSample ring[4]; int ringN; float move, dyaw;
                   ULONGLONG hitAt, deadAt; };   // hit relay: last hit on this side; when the host first reported it dead
// Hit relay (hitnet=1), defined further down; the joiner's snapshot and animation handling read these.
extern bool g_hitNet;
extern ULONGLONG g_hitQuietMs;
constexpr ULONGLONG kHitDeathGraceMs = 1500;   // the host says dead: wait this long for the relayed hit to kill the puppet here
LONG g_npcAnimQuiet = 0, g_npcDeathGraceRemoved = 0;
unsigned g_npcKillSendSeq = 0;
LONG g_npcKillsSent = 0;
ULONGLONG g_joinSyncUntil = 0;   // our own Talion is in a paired move (execution): leave nearby puppets alone
void SendNpcKill(unsigned id) {
    if (!g_netEnabled || g_netDone || (g_netSteam ? (!g_steamNet || !g_steamPeer) : g_netSock == INVALID_SOCKET)) return;
    NpcKillMsg m{};
    memcpy(m.magic, "SKIL", 4);
    m.seq = ++g_npcKillSendSeq;
    m.id = id;
    if (g_netSteam) SafeSteamSendOn(&m, sizeof(m), 2, kAnimChannel);
    else NetSendRaw(&m, (int)sizeof(m));
    ++g_npcKillsSent;
}
NpcPuppet g_puppets[kNpcMaxPuppets] = {};
int g_puppetsN = 0, g_npcSpawnsThisTick = 0;
unsigned g_npcRecvSeq = 0;
ULONGLONG g_npcLastSnapAt = 0;
LONG g_npcSnapsGood = 0, g_npcSnapsBad = 0, g_npcPuppetSpawns = 0, g_npcMissingType = 0, g_npcDeaths = 0;
bool g_npcSyncStopped = false;
bool ParseNpcSnap(const void* buf, int len, NpcSnapHdr* h) {
    if (len < (int)sizeof(NpcSnapHdr)) return false;
    memcpy(h, buf, sizeof(*h));
    if (memcmp(h->magic, "SNPC", 4) != 0 || h->count > kNpcMaxPerSnap || len != (int)sizeof(NpcSnapHdr) + h->count * (int)sizeof(NpcSnapEntry)) return false;
    for (int i = 0; i < h->count; ++i) {
        NpcSnapEntry e;
        memcpy(&e, (const BYTE*)buf + sizeof(NpcSnapHdr) + i * sizeof(NpcSnapEntry), sizeof(e));
        for (float v : e.pos) if (!isfinite(v) || fabsf(v) > 1e6f) return false;
        if (!isfinite(e.yaw) || fabsf(e.yaw) > 7.0f || e.type >= 64) return false;
    }
    return true;
}
void HandleNpcType(const void* buf, int len) {
    if (g_npcRole != kNpcRoleJoin || len != (int)sizeof(NpcTypeMsg)) return;
    NpcTypeMsg m;
    memcpy(&m, buf, sizeof(m));
    if (memcmp(m.magic, "SNTY", 4) != 0 || m.idx >= 64 || !TagNameOk(m.name, sizeof(m.name))) { ++g_npcSnapsBad; return; }
    if (strcmp(g_joinTypes[m.idx], m.name) != 0) { strcpy_s(g_joinTypes[m.idx], m.name); Log(L"NPCSYNC join: host type %u = \"%S\"", m.idx, m.name); }
}
NpcType* JoinTemplateFor(int type) {
    if (type < 0 || type >= 64 || !g_joinTypes[type][0]) return nullptr;
    for (int i = 0; i < g_npcTypesN; ++i) if (g_npcTypes[i].tmpl && strcmp(g_npcTypes[i].name, g_joinTypes[type]) == 0) return &g_npcTypes[i];
    return nullptr;
}
void PuppetPush(NpcPuppet& p, const NpcSnapEntry& e) {
    NetSample smp{};
    smp.t = QpcNow();
    memcpy(smp.pos, e.pos, 12);
    smp.rot[0] = 0; smp.rot[1] = sinf(e.yaw * 0.5f); smp.rot[2] = 0; smp.rot[3] = cosf(e.yaw * 0.5f);
    if (p.ringN) {   // a jump over kNetSnapDist (or time going back) starts over: snap, do not slide
        const NetSample& l = p.ring[p.ringN - 1];
        float dx = smp.pos[0] - l.pos[0], dy = smp.pos[1] - l.pos[1], dz = smp.pos[2] - l.pos[2];
        if (dx * dx + dy * dy + dz * dz > kNetSnapDist * kNetSnapDist || smp.t <= l.t) p.ringN = 0;
    }
    if (p.ringN == 4) { memmove(p.ring, p.ring + 1, 3 * sizeof(NetSample)); p.ringN = 3; }
    p.ring[p.ringN++] = smp;
}
bool PuppetInterp(const NpcPuppet& p, double rt, float* xf) {   // same blending as NetInterp, on the puppet's own ring
    if (!p.ringN) return false;
    const NetSample* a = &p.ring[0];
    const NetSample* b = a;
    if (rt > a->t) {
        int i = 1;
        while (i < p.ringN && p.ring[i].t < rt) ++i;
        if (i >= p.ringN) a = b = &p.ring[p.ringN - 1]; else { a = &p.ring[i - 1]; b = &p.ring[i]; }
    }
    float f = (b->t > a->t) ? (float)((rt - a->t) / (b->t - a->t)) : 0.0f;
    f = f < 0 ? 0 : f > 1 ? 1 : f;
    for (int k = 0; k < 3; ++k) xf[k] = a->pos[k] + (b->pos[k] - a->pos[k]) * f;
    float dot = 0, len = 0;
    for (int k = 0; k < 4; ++k) dot += a->rot[k] * b->rot[k];
    float sg = dot < 0 ? -1.0f : 1.0f;
    for (int k = 0; k < 4; ++k) { xf[3 + k] = a->rot[k] + (sg * b->rot[k] - a->rot[k]) * f; len += xf[3 + k] * xf[3 + k]; }
    len = sqrtf(len);
    if (len > 1e-6f) for (int k = 0; k < 4; ++k) xf[3 + k] /= len;
    return true;
}
NpcPuppet* PuppetFor(const NpcSnapEntry& e) {
    for (int i = 0; i < g_puppetsN; ++i) if (g_puppets[i].active && g_puppets[i].id == e.id) return &g_puppets[i];
    if (e.flags & kNpcFlagDead) return nullptr;   // a body the joiner never showed: nothing to spawn
    if (g_puppetsN >= kNpcMaxPuppets || g_npcSpawnsThisTick >= kNpcSpawnsPerTick) return nullptr;
    NpcType* t = JoinTemplateFor(e.type);
    if (!t) {
        if (++g_npcMissingType <= 20) Log(L"NPCSYNC join: no template on this side for host type %u \"%S\" yet", e.type, g_joinTypes[e.type][0] ? g_joinTypes[e.type] : "(name not received yet)");
        return nullptr;
    }
    float xf[7] = {e.pos[0], e.pos[1], e.pos[2], 0, sinf(e.yaw * 0.5f), 0, cosf(e.yaw * 0.5f)};
    void* obj = nullptr;
    ++g_npcSpawnsThisTick;
    if (!SafeSpawnTyped(*t, xf, &obj)) { g_npcSyncStopped = true; Log(L"NPCSYNC spawning a \"%S\" puppet RAISED AN EXCEPTION; stopped", t->name); return nullptr; }
    if (!obj) { Log(L"NPCSYNC spawning a \"%S\" puppet returned nothing", t->name); return nullptr; }
    SafeSenses((ULONG_PTR)obj, 0, nullptr);
    NpcPuppet& p = g_puppets[g_puppetsN++];
    memset(&p, 0, sizeof(p));
    p.id = e.id; p.obj = obj; p.type = e.type; p.active = true;
    Rd((ULONG_PTR)obj + 8, &p.eng);
    Rd((ULONG_PTR)obj + 0xC38, &p.comp);
    LONG n = ++g_npcPuppetSpawns;
    if (n <= 60 || n % 50 == 0) Log(L"NPCSYNC join: puppet #%ld \"%S\" for host NPC %08X at (%.0f %.0f %.0f)", n, t->name, e.id, e.pos[0], e.pos[1], e.pos[2]);
    return &p;
}
// Launch 73: a hidden puppet moved 1000 m down was put back on the ground (navmesh) and its outline stayed. So a dead
// or lost puppet is removed from the world the way GameBase.RemoveFromWorld does it: 4b65f0(obj) -> obj vt+0xB0
// (NPC: 4b6600) -> object interface *(exe+19D80D0) vt+0x50(engine object), the counterpart of the create call (vt+0x48)
// that spawned it. The entry is dropped (the last entry moves into its place); a new NPC gets a new puppet.
typedef void (*RemoveObj_t)(ULONG_PTR);
constexpr ULONG_PTR kRvaRemoveFromWorld = 0x4B65F0;
RemoveObj_t g_removeFnTest = nullptr;   // tests only
LONG g_npcRemoved = 0;
bool SafeRemoveObj(ULONG_PTR obj) {
    __try { (g_removeFnTest ? g_removeFnTest : (RemoveObj_t)(g_exeBase + kRvaRemoveFromWorld))(obj); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// Removes puppet `i` from the world and from the list. False if the game raised an exception (sync stops).
bool PuppetRemove(int i) {
    NpcPuppet& p = g_puppets[i];
    if (p.obj && !SafeRemoveObj((ULONG_PTR)p.obj)) { g_npcSyncStopped = true; Log(L"NPCSYNC removing a puppet RAISED AN EXCEPTION; stopped"); return false; }
    ++g_npcRemoved;
    g_puppets[i] = g_puppets[--g_puppetsN];
    memset(&g_puppets[g_puppetsN], 0, sizeof(NpcPuppet));
    return true;
}
unsigned g_npcAnimRecvSeq = 0;
ULONGLONG g_npcAnimLastAt = 0;
LONG g_npcAnimReplays = 0;
bool g_npcAnimReplayStopped = false;
char g_npcReplayNames[32][64], g_npcReplayMasks[32][32];
int g_npcReplayRing = 0;
bool ParseNpcAnimMsg(const void* buf, int len, NpcAnimMsg* m) {
    if (len != (int)sizeof(NpcAnimMsg)) return false;
    memcpy(m, buf, sizeof(*m));
    if (memcmp(m->magic, "SNAN", 4) != 0 || m->seq == 0) return false;
    if (!TagNameOk(m->name, sizeof(m->name)) || (m->mask[0] && !TagNameOk(m->mask, sizeof(m->mask)))) return false;
    if (!isfinite(m->speed) || !isfinite(m->weight) || !isfinite(m->time) || m->speed < 0 || m->speed > 10 || m->weight < 0 || m->weight > 100 || fabsf(m->time) > 1000) return false;
    if (m->iA8 < -1000000 || m->iA8 > 1000000) return false;
    return true;
}
void HandleNpcAnim(const void* buf, int len) {
    if (g_npcRole != kNpcRoleJoin || g_npcSyncStopped || g_npcAnimReplayStopped) return;
    NpcAnimMsg m;
    if (!ParseNpcAnimMsg(buf, len, &m)) { ++g_npcSnapsBad; return; }
    ULONGLONG now = GetTickCount64();
    if (g_npcAnimLastAt && now - g_npcAnimLastAt < kNetRestartGapMs && m.seq <= g_npcAnimRecvSeq) return;
    g_npcAnimRecvSeq = m.seq; g_npcAnimLastAt = now;
    NpcPuppet* p = nullptr;
    for (int i = 0; i < g_puppetsN && !p; ++i) if (g_puppets[i].active && g_puppets[i].id == m.id) p = &g_puppets[i];
    if (!p || !p->comp || !g_reqInit || !g_prePlay || !g_playTramp) return;
    if (g_hitNet) {
        // Hit relay: a puppet that is dead here keeps its own death pose; one hit just now plays the game's own
        // reaction here, so the host NPC's reaction (sent as an animation) would play it a second time.
        BYTE st = 0;
        if (p->dead || p->killedHere || (Rd((ULONG_PTR)p->obj + 0x178, &st) && (st & 1))) return;
        if (p->hitAt && now - p->hitAt < g_hitQuietMs) {
            LONG q = ++g_npcAnimQuiet;
            if (q <= 30 || q % 100 == 0) Log(L"HITNET join: \"%S\" for host NPC %08X not replayed: its puppet was hit %llu ms ago (#%ld)", m.name, m.id, now - p->hitAt, q);
            return;
        }
    }
    int slot = g_npcReplayRing++ & 31;
    strcpy_s(g_npcReplayNames[slot], m.name);
    strcpy_s(g_npcReplayMasks[slot], m.mask);
    PlayCapture c{};
    strcpy_s(c.name, m.name); strcpy_s(c.mask, m.mask);
    c.speed = m.speed; c.weight = m.weight; c.time = m.time;
    memcpy(c.flags, m.flags, 4); c.bA0 = m.bA0; c.iA8 = m.iA8;
    alignas(16) BYTE req[0xC0] = {};
    void* res = nullptr;
    if (!SafeReplay(p->comp, req, g_npcReplayNames[slot], c, m.mask[0] ? g_npcReplayMasks[slot] : nullptr, &res)) {
        g_npcAnimReplayStopped = true;
        Log(L"NPCSYNC replaying \"%S\" on a puppet RAISED AN EXCEPTION; NPC animation replay stopped", m.name);
        return;
    }
    LONG n = ++g_npcAnimReplays;
    if (n <= 60 || n % 100 == 0) Log(L"NPCSYNC join: puppet of host NPC %08X plays \"%S\" (#%ld)", m.id, m.name, n);
}
void HandleNpcClip(const void* buf, int len) {
    if (g_npcRole != kNpcRoleJoin || g_npcSyncStopped || g_npcClipStopped || len != (int)sizeof(NpcClipMsg)) return;
    NpcClipMsg m;
    memcpy(&m, buf, sizeof(m));
    if (memcmp(m.magic, "SNAS", 4) != 0 || m.seq == 0 || !TagNameOk(m.name, sizeof(m.name))) { ++g_npcSnapsBad; return; }
    ULONGLONG now = GetTickCount64();
    if (g_npcClipRecvAt && now - g_npcClipRecvAt < kNetRestartGapMs && m.seq <= g_npcClipRecvSeq) return;
    g_npcClipRecvSeq = m.seq; g_npcClipRecvAt = now;
    NpcPuppet* p = nullptr;
    for (int i = 0; i < g_puppetsN && !p; ++i) if (g_puppets[i].active && g_puppets[i].id == m.id) p = &g_puppets[i];
    if (!p || !p->comp || p->dead || p->killedHere) return;
    BYTE st = 0;
    if (Rd((ULONG_PTR)p->obj + 0x178, &st) && (st & 1)) return;
    if (p->hitAt && now - p->hitAt < g_hitQuietMs) return;   // its own hit reaction plays here
    ULONG_PTR res = 0;
    int r = SafeClipByName(p->comp, m.name, &res);
    if (r < 0) { g_npcClipStopped = true; Log(L"NPCSYNC playing clip \"%S\" on a puppet RAISED AN EXCEPTION; orc clips off", m.name); return; }
    if (r == 0) { LONG k = ++g_npcClipsNoNode; if (k <= 20) Log(L"NPCSYNC join: no clip \"%S\" in the puppet's graph", m.name); return; }
    LONG n = ++g_npcClipsPlayed;
    if (n <= 40 || n % 500 == 0) Log(L"NPCSYNC join: puppet of host NPC %08X plays clip \"%S\" (#%ld)", m.id, m.name, n);
}
void HandleNpcSnap(const void* buf, int len) {
    if (g_npcRole != kNpcRoleJoin || g_npcSyncStopped) return;
    NpcSnapHdr h;
    if (!ParseNpcSnap(buf, len, &h)) { ++g_npcSnapsBad; return; }
    ULONGLONG now = GetTickCount64();
    bool fresh = g_npcLastSnapAt && now - g_npcLastSnapAt < kNetRestartGapMs;
    if (fresh && h.seq <= g_npcRecvSeq) return;   // older (a restarted host counts from 1 again after a silence)
    g_npcRecvSeq = h.seq; g_npcLastSnapAt = now; ++g_npcSnapsGood;
    for (int i = 0; i < h.count && !g_npcSyncStopped; ++i) {
        NpcSnapEntry e;
        memcpy(&e, (const BYTE*)buf + sizeof(NpcSnapHdr) + i * sizeof(NpcSnapEntry), sizeof(e));
        NpcPuppet* p = PuppetFor(e);
        if (!p) continue;
        p->lastSeen = now;
        if (p->killedHere && !(e.flags & kNpcFlagDead)) continue;   // waiting for the host to confirm
        if (e.flags & kNpcFlagDead) {   // launches 72/73: hidden (and moved) it kept its outline -> remove it
            if (g_hitNet) {
                // Hit relay: the hit that killed the host's NPC was replayed here too, so the puppet normally dies
                // with the game's own death animation: keep that body (removed when the host drops its own body).
                BYTE st = 0;
                if (p->killedHere || (Rd((ULONG_PTR)p->obj + 0x178, &st) && (st & 1))) {
                    if (!p->dead) {
                        p->dead = true;
                        LONG n = ++g_npcDeaths;
                        if (n <= 60 || n % 50 == 0) Log(L"NPCSYNC join: host NPC %08X died; its puppet died here too (body kept)", e.id);
                    }
                    continue;
                }
                if (!p->deadAt) p->deadAt = now;
                if (now - p->deadAt < kHitDeathGraceMs) continue;   // the relayed hit may still be on its way
                LONG g = ++g_npcDeathGraceRemoved;
                if (g <= 30 || g % 50 == 0) Log(L"HITNET join: host NPC %08X is dead there but its puppet still lives here after %llu ms; removed (#%ld)", e.id, kHitDeathGraceMs, g);
            }
            if (!PuppetRemove((int)(p - g_puppets))) return;
            LONG n = ++g_npcDeaths;
            if (n <= 60 || n % 50 == 0) Log(L"NPCSYNC join: host NPC %08X died; its puppet was removed", e.id);
            continue;
        }
        PuppetPush(*p, e);
        p->move = e.move / 255.0f;
        p->dyaw = e.dyaw / 32.0f;
    }
}
// Orc inputs at animation time (npc_inputs_hook=1, 2026-12-07). Orcs on the friend's screen stood in idle and slid.
// The join tick sets each puppet's RawMoveMag / DeltaYaw after the game's update; next frame the puppet's own AI
// (it has nothing to do) presumably writes them back before the animation reads them. So the animation component
// update 7a0940 (21-byte prologue: mov [rsp+8],rcx; push rbp/rbx/r15; lea rbp; sub rsp) is hooked: for a puppet's
// component the host's values are set right before the update runs. It also counts how often the value found there
// differs from what was set last time (= someone else wrote it), as evidence.
struct PupIn { ULONG_PTR comp; float move, dyaw; };
PupIn g_pupIn[kNpcMaxPuppets] = {};
int g_pupInN = 0;
SRWLOCK g_pupInLock = SRWLOCK_INIT;
typedef ULONG_PTR (*AnimUpd_t)(void*);   // 7a0940 returns a value (launch 83 exited at 17 s with a void wrapper)
AnimUpd_t g_animUpdTramp = nullptr;
bool g_npcInputsHook = false, g_npcInputsHookWanted = false;
volatile LONG g_pupInApplied = 0, g_pupInOverwritten = 0;
const BYTE kAnimUpdPrologue[21] = {0x48, 0x89, 0x4C, 0x24, 0x08, 0x55, 0x53, 0x41, 0x57, 0x48, 0x8D, 0x6C, 0x24, 0x90,
                                   0x48, 0x81, 0xEC, 0x70, 0x01, 0x00, 0x00};
void PupInApply(ULONG_PTR comp) {
    float move = 0, dyaw = 0;
    bool hit = false;
    AcquireSRWLockShared(&g_pupInLock);
    for (int i = 0; i < g_pupInN; ++i) if (g_pupIn[i].comp == comp) { move = g_pupIn[i].move; dyaw = g_pupIn[i].dyaw; hit = true; break; }
    ReleaseSRWLockShared(&g_pupInLock);
    if (!hit) return;
    const LocoHandles* lh = LocoFor(comp);
    if (!lh) return;
    float cm = 0, cd = 0;
    if (SafeGetPair(comp, lh, &cm, &cd) && (fabsf(cm - move) > 1e-3f || fabsf(cd - dyaw) > 1e-3f)) InterlockedIncrement(&g_pupInOverwritten);
    if (SafeSetPair(comp, lh, move, dyaw)) InterlockedIncrement(&g_pupInApplied);
}
ULONG_PTR AnimUpdWrap(void* comp) {
    if (g_npcInputsHook && g_pupInN && g_paramSet) PupInApply((ULONG_PTR)comp);
    return g_animUpdTramp(comp);
}
// Only the joining game needs it: installed at start for an invited / lab joiner, or when the player picks Join.
void NpcInputsHookInstall() {
    if (!g_npcInputsHookWanted || g_npcInputsHook || !g_exeBase) return;
    g_paramFind = (ParamFind_t)(g_exeBase + kRvaParamFind); g_paramGet = (ParamGet_t)(g_exeBase + kRvaParamGet); g_paramSet = (ParamSet_t)(g_exeBase + kRvaParamSet);
    g_npcInputsHook = InstallEntryHook(g_exeBase + kRvaAnimUpdate, kAnimUpdPrologue, 21, (void*)&AnimUpdWrap, (void**)&g_animUpdTramp);
    Log(L"NPCSYNC orc inputs at animation time: %s", g_npcInputsHook ? L"hook on 7a0940 installed" : L"NOT enabled (hook not installed)");
}
void NpcJoinTick(ULONGLONG now) {
    if (g_npcInputsHook) {   // the values the hook applies at animation time
        AcquireSRWLockExclusive(&g_pupInLock);
        g_pupInN = 0;
        for (int i = 0; i < g_puppetsN && g_pupInN < kNpcMaxPuppets; ++i)
            if (g_puppets[i].active && g_puppets[i].comp && !g_puppets[i].dead && !g_puppets[i].killedHere)
                g_pupIn[g_pupInN++] = {g_puppets[i].comp, g_puppets[i].move, g_puppets[i].dyaw};
        ReleaseSRWLockExclusive(&g_pupInLock);
    }
    g_npcSpawnsThisTick = 0;
    if (g_npcSyncStopped || !g_puppetsN) return;
    ULONG_PTR api = 0, apiVt = 0, fn = 0;
    if (!Rd(g_exeBase + kRvaEngineIface2, &api) || !Rd(api, &apiVt) || !Rd(apiVt + kObjApiSetPosRot, &fn) || fn < g_exeBase || fn >= g_exeBase + 0x2000000) return;
    double rt = QpcNow() - kNetInterpDelay;
    ULONG_PTR mb = 0, mplayer = 0, meng = 0;
    float me[7] = {};
    bool haveMe = Rd(g_exeBase + kRvaPlayersBegin, &mb) && mb && Rd(mb, &mplayer) && mplayer && Rd(mplayer + 8, &meng) && ReadXf(meng, me);
    for (int i = 0; i < g_puppetsN; ++i) {
        NpcPuppet& p = g_puppets[i];
        if (!p.obj || !p.eng) continue;
        int rc = -1;
        if (now - p.lastSeen > kNpcLostMs) {   // left the host's range or its body was removed: remove the puppet
            if (!PuppetRemove(i)) return;
            --i;   // the last entry moved into slot i
            continue;
        }
        if (!p.active || p.dead) continue;
        // Killed on this side (our Talion killed the puppet): tell the host once, then leave the body where it fell.
        BYTE st = 0;
        if (!p.killedHere && Rd((ULONG_PTR)p.obj + 0x178, &st) && (st & 1)) {
            p.killedHere = true;
            SendNpcKill(p.id);
            LONG n = g_npcKillsSent;
            if (n <= 100 || n % 50 == 0) Log(L"NPCSYNC join: killed the puppet of host NPC %08X here; told the host", p.id);
        }
        if (p.killedHere) continue;
        float xf[7];
        if (!PuppetInterp(p, rt, xf)) continue;
        if (now < g_joinSyncUntil && haveMe) {   // an execution in progress: the victim must play its half (launch with the friend: frozen Talion)
            float dx = xf[0] - me[0], dy = xf[1] - me[1], dz = xf[2] - me[2];
            if (dx * dx + dy * dy + dz * dz < 400.0f * 400.0f) continue;
        }
        if (!SafeSetPosRot((SetPosRot_t)fn, (void*)api, (void*)p.eng, xf, &rc)) { g_npcSyncStopped = true; Log(L"NPCSYNC placing a puppet RAISED AN EXCEPTION; stopped"); return; }
        if (p.comp && g_paramSet) {   // the host NPC's own movement inputs
            const LocoHandles* lh = LocoFor(p.comp);
            if (lh && !SafeSetPair(p.comp, lh, p.move, p.dyaw)) { g_npcSyncStopped = true; Log(L"NPCSYNC setting puppet graph inputs RAISED AN EXCEPTION; stopped"); return; }
        }
    }
    if (now >= g_npcNextStat) {
        g_npcNextStat = now + 10000;
        int active = 0;
        for (int i = 0; i < g_puppetsN; ++i) active += g_puppets[i].active;
        Log(L"NPCSYNC join: %ld snapshots ok, %ld rejected, %d puppets, %ld spawned, %ld removed, %ld deaths, %ld NPC animations replayed, %ld orc clips played (%ld not in the graph); orc inputs at animation time: %ld set, %ld found changed by someone else", g_npcSnapsGood, g_npcSnapsBad, g_puppetsN, g_npcPuppetSpawns, g_npcRemoved, g_npcDeaths, g_npcAnimReplays, g_npcClipsPlayed, g_npcClipsNoNode, g_pupInApplied, g_pupInOverwritten);
        (void)active;
        HitStatLine();
    }
}
// ---------------------------------------------------------------- hit relay (hitnet=1; phases 2-3, 2026-11-23)
// Not shared before: the friend's hits that do not kill, the way orcs fall, and orcs fighting the friend. Every melee
// hit goes through the attack sweep c73a60 (strings "[COMBAT|STATS]: Target can not be damaged during attack %s"); the
// sweep is c73a60(ATTACKER engine object, TARGET character, float* position, attack record, weapon value (7bc9a0),
// u8, u8, u8). Launch 79 (HITLOG) corrected the static reading, which had attacker and target the other way round:
// the friend's "PC_Bip_SneakInstaKill_Silent_B_2" came with its own Talion's engine object first and the orc second,
// an orc's "AI_Infantry_Melee_Front_3_LL" with the orc first; two orcs gave the same weapon value (the attacker's). The sweep checks alignment and immunity, applies the damage and plays the reaction
// with the game's own code. The mod hooks its entry (20-byte prologue: four register spills, nothing RIP-relative).
// Kind 0, players hit enemies:
//  - joiner: our own Talion hits a puppet -> reliable "SDMG" to the host;
//  - host: our own Talion hits an NPC that has a puppet (in the snapshot) -> the same message to the joiner;
//  - the receiver replays the hit on its copy (host: the real NPC, joiner: the puppet) through the sweep, attacker = the
//    second Talion (the partner) so the target turns on the right Talion. Replays are never sent back.
// Kind 1, enemies hit the friend (host only; with aiseen the host's orcs fight the second Talion):
//  - host: a synced NPC hits the second Talion -> SDMG kind 1 to the joiner, and the hit is NOT applied to the second
//    Talion here (he only stands in for the friend; his health here means nothing);
//  - joiner: replays it on its own Talion, attacker = the puppet of that NPC.
// SDMG {magic, u32 seq, u32 host NPC id, u8 b6, b7, b8, u8 kind, u32 category, char attack[60]} (80 bytes, channel 9).
// Attack records are data records (other addresses in the other game). A record is a 0x30-byte entry of a category
// table {+0x28 count, +0x38 entries}; entries are sorted by the IDS hash of their name (h = h*0x397 + table[c],
// table exe+13BAD70, as in 73c1e0 / 95f930 / 7864a0), name at +0x20 (aa1cf0). The category tables are globals near
// exe+18F8000 (sensor sets 18F88E0, damage types 18F8B48, threat records 18F9158). The sender finds which global holds
// its record and sends that RVA; the receiver looks the name up in its own table. Records seen in the sweep are also
// remembered by name. Last resort for kind 0: our own Talion's last attack (logged).
#pragma pack(push, 1)
struct HitMsg { char magic[4]; unsigned seq, id; BYTE b6, b7, b8, kind; unsigned cat; char attack[60]; };
#pragma pack(pop)
static_assert(sizeof(HitMsg) == 80, "hit message layout");
enum { kHitKindPlayer = 0, kHitKindOnPartner = 1 };
constexpr ULONG_PTR kRvaSweep = 0xC73A60, kRvaWeaponValue = 0x7BC9A0;
constexpr ULONG_PTR kCharCombatComp = 0x6D0, kCharWeaponComp = 0x910;
constexpr ULONG_PTR kRvaIdsHashTable = 0x13BAD70, kRvaCatBegin = 0x18F0000, kRvaCatEnd = 0x1900000;
const BYTE kSweepPrologue[20] = {0x4C, 0x89, 0x4C, 0x24, 0x20, 0x4C, 0x89, 0x44, 0x24, 0x18,
                                 0x48, 0x89, 0x54, 0x24, 0x10, 0x48, 0x89, 0x4C, 0x24, 0x08};
typedef unsigned (*Sweep_t)(ULONG_PTR, ULONG_PTR, float*, ULONG_PTR, ULONG_PTR, BYTE, BYTE, BYTE);
typedef ULONG_PTR (*WeaponVal_t)(ULONG_PTR);
Sweep_t g_sweepTramp = nullptr;
WeaponVal_t g_weaponValFn = nullptr;
bool g_hitNet = false, g_hitLog = false, g_hitStopped = false, g_hitPartner = true;
ULONGLONG g_hitQuietMs = 700;
volatile LONG g_hitReplaying = 0;
int g_hitLogLeft = 60;
unsigned g_hitSendSeq = 0, g_hitRecvSeq = 0;
ULONGLONG g_hitRecvAt = 0;
LONG g_hitsSeen = 0, g_hitsSent = 0, g_hitsApplied = 0, g_hitsNoTarget = 0, g_hitsNoRecord = 0, g_hitsFallbackRec = 0, g_hitsFallbackAtk = 0, g_hitsBad = 0;
LONG g_hitsByCat = 0, g_hitsOnPartnerSent = 0, g_hitsOnMeApplied = 0;
struct AtkRec { char name[64]; ULONG_PTR rec; unsigned cat; };   // cat: category RVA, 0 = not looked up, 1 = none found
AtkRec g_atkRecs[256] = {};
int g_atkRecsN = 0, g_atkRecsNext = 0;
ULONG_PTR g_atkLastOwn = 0;
char g_atkLastOwnName[64] = {};
unsigned g_catKnown[16] = {};
int g_catKnownN = 0;
// Printable ASCII, NUL-terminated inside cap, not empty (record names are only compared, never formatted for the game).
bool HitNameOk(const char* n, size_t cap) {
    size_t i = 0;
    for (; i < cap && n[i]; ++i) if (n[i] < 0x20 || n[i] > 0x7E) return false;
    return i > 0 && i < cap;
}
// 2026-12-07 session: the friend's stealth kill "PC_Bip_SneakInstaKill_Silent_B", replayed through the sweep with the
// second Talion (a player) as attacker, started the game's kill cam on the host. Paired moves and kills are not
// relayed as hits: the death itself still reaches the other game (dead flag / SKIL), without a camera.
bool HitSpecial(const char* n) {
    static const char* const k[] = {"Sync", "Insta", "Stealth", "Grab", "Drain", "Brand", "Execut", "Finish", "GTD", "Kill", "Takedown"};
    for (auto w : k) if (strstr(n, w)) return true;
    return false;
}
LONG g_hitsSpecialSkipped = 0;
bool HitCatOk(unsigned cat) { return cat == 0 || (cat >= kRvaCatBegin && cat < kRvaCatEnd && (cat & 7) == 0); }
bool ParseHitMsg(const void* buf, int len, HitMsg* m) {
    if (len != (int)sizeof(HitMsg)) return false;
    memcpy(m, buf, sizeof(*m));
    return memcmp(m->magic, "SDMG", 4) == 0 && m->seq != 0 && m->kind <= kHitKindOnPartner && HitCatOk(m->cat) && HitNameOk(m->attack, sizeof(m->attack));
}
// Name of a record via aa1cf0 (SEH); empty if unreadable.
void AtkName(ULONG_PTR rec, char* out, size_t cap) {
    out[0] = 0;
    const char* s = nullptr;
    if (!rec || !g_assetNameFn || !SafeAssetName(rec, &s) || !s) return;
    char tmp[64] = {};
    ReadCString((ULONG_PTR)s, tmp, sizeof(tmp));
    if (!HitNameOk(tmp, sizeof(tmp))) return;
    strncpy_s(out, cap, tmp, _TRUNCATE);
}
AtkRec* AtkRemember(ULONG_PTR rec, const char* name) {
    for (int i = 0; i < g_atkRecsN; ++i) if (strcmp(g_atkRecs[i].name, name) == 0) { if (g_atkRecs[i].rec != rec) { g_atkRecs[i].rec = rec; g_atkRecs[i].cat = 0; } return &g_atkRecs[i]; }
    AtkRec& a = g_atkRecs[g_atkRecsNext];
    g_atkRecsNext = (g_atkRecsNext + 1) % 256;
    if (g_atkRecsN < 256) ++g_atkRecsN;
    strcpy_s(a.name, name);
    a.rec = rec;
    a.cat = 0;
    return &a;
}
// A remembered record for `name` that still carries that name; 0 if none.
ULONG_PTR AtkFind(const char* name) {
    for (int i = 0; i < g_atkRecsN; ++i) {
        if (strcmp(g_atkRecs[i].name, name) != 0) continue;
        char now[64];
        AtkName(g_atkRecs[i].rec, now, sizeof(now));
        if (strcmp(now, name) == 0) return g_atkRecs[i].rec;
        g_atkRecs[i].name[0] = 0;   // stale: forget it
    }
    return 0;
}
// The game's name hash (IDS): h = h * 0x397 + (signed char)table[c], table at exe+13BAD70.
signed char g_idsTab[256];
bool g_idsTabOk = false;
bool IdsHash(const char* s, unsigned* out) {
    if (!g_idsTabOk) { if (!SafeCopy(g_idsTab, (const void*)(g_exeBase + kRvaIdsHashTable), 256)) return false; g_idsTabOk = true; }
    unsigned h = 0;
    for (; *s; ++s) h = h * 0x397 + (unsigned)(int)g_idsTab[(BYTE)*s];
    *out = h;
    return true;
}
// Category table behind the global at `cat` (RVA): {count, entries}; false if it does not look like one.
bool CatTable(unsigned cat, ULONG_PTR* ents, int* count) {
    ULONG_PTR tab = 0;
    int n = 0;
    if (!Rd(g_exeBase + cat, &tab) || tab < 0x10000 || !Rd(tab + 0x28, &n) || n <= 0 || n > 200000 || !Rd(tab + 0x38, ents) || *ents < 0x10000) return false;
    *count = n;
    return true;
}
bool CatHolds(unsigned cat, ULONG_PTR rec) {
    ULONG_PTR e = 0;
    int n = 0;
    return CatTable(cat, &e, &n) && rec >= e && rec < e + (ULONG_PTR)n * 0x30 && (rec - e) % 0x30 == 0;
}
// RVA of the category global whose table holds `rec`: known ones first, then a scan of exe+18F0000..1900000.
unsigned CatOf(ULONG_PTR rec) {
    for (int i = 0; i < g_catKnownN; ++i) if (CatHolds(g_catKnown[i], rec)) return g_catKnown[i];
    for (unsigned c = (unsigned)kRvaCatBegin; c < (unsigned)kRvaCatEnd; c += 8) {
        if (!CatHolds(c, rec)) continue;
        if (g_catKnownN < 16) g_catKnown[g_catKnownN++] = c;
        Log(L"HITNET attack records live in the category at exe+%X", c);
        return c;
    }
    return 0;
}
// The record named `name` in the category at `cat` (binary search on the IDS hash, then the name checked); 0 if none.
ULONG_PTR CatFind(unsigned cat, const char* name) {
    ULONG_PTR e = 0;
    int n = 0;
    unsigned h = 0;
    if (!cat || !CatTable(cat, &e, &n) || !IdsHash(name, &h)) return 0;
    int lo = 0, hi = n - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        unsigned k = 0;
        if (!Rd(e + (ULONG_PTR)mid * 0x30 + 0x28, &k)) return 0;
        if (k == h) {
            char now[64];
            AtkName(e + (ULONG_PTR)mid * 0x30, now, sizeof(now));
            return strcmp(now, name) == 0 ? e + (ULONG_PTR)mid * 0x30 : 0;
        }
        if (h < k) hi = mid - 1; else lo = mid + 1;
    }
    return 0;
}
ULONG_PTR MyTalion() {
    ULONG_PTR b = 0, player = 0;
    return Rd(g_exeBase + kRvaPlayersBegin, &b) && b && Rd(b, &player) ? player : 0;
}
ULONG_PTR SecondTalion() { return (g_puppetVtRva == kRvaPlayerVtbl) ? (ULONG_PTR)g_puppetObj : 0; }
// Network id of the synced NPC (host) / puppet (joiner) that is the target character; 0 if none.
unsigned HitTargetId(ULONG_PTR tgt, NpcPuppet** pup) {
    if (pup) *pup = nullptr;
    if (!tgt) return 0;
    if (g_npcRole == kNpcRoleJoin) {
        for (int i = 0; i < g_puppetsN; ++i)
            if (g_puppets[i].active && (ULONG_PTR)g_puppets[i].obj == tgt) { if (pup) *pup = &g_puppets[i]; return g_puppets[i].id; }
    } else if (g_npcRole == kNpcRoleHost) {
        for (int i = 0; i < g_hostCompsN; ++i)   // NPCs of the last snapshot: the joiner has a puppet for them
            if (HostNpcById(g_hostComps[i].id) == tgt) return g_hostComps[i].id;
    }
    return 0;
}
// Host: network id of a synced NPC character (the attacker of a sweep); 0 if not synced.
unsigned HostNpcIdOfChar(ULONG_PTR ch) {
    if (g_npcRole != kNpcRoleHost || !ch) return 0;
    for (int i = 0; i < g_hostCompsN; ++i) if (HostNpcById(g_hostComps[i].id) == ch) return g_hostComps[i].id;
    return 0;
}
const wchar_t* HitWho(ULONG_PTR ch, ULONG_PTR me, ULONG_PTR second) { return !ch ? L"nobody" : ch == me ? L"MY Talion" : ch == second ? L"SECOND Talion" : L"other"; }
void SendHit(BYTE kind, unsigned id, AtkRec* a, BYTE b6, BYTE b7, BYTE b8) {
    if (!g_netEnabled || g_netDone || (g_netSteam ? (!g_steamNet || !g_steamPeer) : g_netSock == INVALID_SOCKET)) return;
    if (!a->cat) { a->cat = CatOf(a->rec); if (!a->cat) a->cat = 1; }
    HitMsg m{};
    memcpy(m.magic, "SDMG", 4);
    m.seq = ++g_hitSendSeq;
    m.id = id;
    m.b6 = b6; m.b7 = b7; m.b8 = b8; m.kind = kind;
    m.cat = a->cat > 1 ? a->cat : 0;
    strncpy_s(m.attack, a->name, _TRUNCATE);
    if (g_netSteam) SafeSteamSendOn(&m, sizeof(m), 2, kAnimChannel);
    else NetSendRaw(&m, (int)sizeof(m));
    ++g_hitsSent;
}
// Runs in the hooked sweep, before the game's own code, for every hit in this game (never for our replays). Returns
// false if the hit must not be applied here (an enemy's hit on the second Talion: it goes to the friend instead).
bool HitObserve(ULONG_PTR atkEng, ULONG_PTR tgt, const float* pos, ULONG_PTR rec, ULONG_PTR wv, BYTE b6, BYTE b7, BYTE b8) {
    ++g_hitsSeen;
    char name[64];
    AtkName(rec, name, sizeof(name));
    AtkRec* a = (name[0] && strlen(name) < 60) ? AtkRemember(rec, name) : nullptr;
    ULONG_PTR me = MyTalion(), second = SecondTalion(), atk = 0;
    Rd(atkEng + 0x38, &atk);   // the attacker's character (engine object +0x38)
    if (atk && atk == me && a) { g_atkLastOwn = rec; strcpy_s(g_atkLastOwnName, name); }
    NpcPuppet* pup = nullptr;
    unsigned id = HitTargetId(tgt, &pup);
    unsigned atkId = (second && tgt == second) ? HostNpcIdOfChar(atk) : 0;
    if (g_hitLogLeft > 0) {
        --g_hitLogLeft;
        float p[3] = {};
        if (pos) SafeCopy(p, pos, sizeof(p));
        Log(L"HITLOG sweep: attacker %s%s (eng %p, char %p) -> target %s (char %p, id %08X), attack \"%S\" rec %p, pos (%.0f %.0f %.0f), weapon value %p, flags %u %u %u",
            HitWho(atk, me, second), atkId ? L" (a synced NPC)" : L"", (void*)atkEng, (void*)atk,
            tgt == me ? L"MY Talion" : tgt == second ? L"SECOND Talion" : id ? (g_npcRole == kNpcRoleJoin ? L"puppet" : L"synced NPC") : L"other",
            (void*)tgt, id, name[0] ? name : "?", (void*)rec, p[0], p[1], p[2], (void*)wv, b6, b7, b8);
    }
    if (!g_hitNet || g_hitStopped || !atk || !a) return true;
    if (atk == me && id) {   // kind 0: our Talion hit a shared enemy
        if (HitSpecial(name)) { LONG q = ++g_hitsSpecialSkipped; if (q <= 30) Log(L"HITNET \"%S\" on %08X is an execution / grab / stealth kill: not relayed (the death is)", name, id); return true; }
        if (pup) pup->hitAt = GetTickCount64();
        SendHit(kHitKindPlayer, id, a, b6, b7, b8);
        return true;
    }
    if (atkId && g_hitPartner) {   // kind 1 (host): a synced enemy hit the friend's stand-in
        SendHit(kHitKindOnPartner, atkId, a, b6, b7, b8);
        LONG n = ++g_hitsOnPartnerSent;
        if (n <= 40 || n % 100 == 0) Log(L"HITNET host: NPC %08X hit the friend's Talion with \"%S\"; sent to the friend, not applied here (#%ld)", atkId, name, n);
        return false;
    }
    return true;
}
unsigned HitWrap(ULONG_PTR atkEng, ULONG_PTR tgt, float* pos, ULONG_PTR rec, ULONG_PTR wv, BYTE b6, BYTE b7, BYTE b8) {
    if (!g_hitReplaying && !HitObserve(atkEng, tgt, pos, rec, wv, b6, b7, b8)) return 0;   // reads under SEH only
    return g_sweepTramp(atkEng, tgt, pos, rec, wv, b6, b7, b8);
}
bool SafeWeaponVal(ULONG_PTR ch, ULONG_PTR* out) {
    __try { ULONG_PTR w = *(ULONG_PTR*)(ch + kCharWeaponComp); *out = w ? g_weaponValFn(w) : 0; return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
bool SafeSweep(ULONG_PTR atkEng, ULONG_PTR tgt, float* pos, ULONG_PTR rec, ULONG_PTR wv, BYTE b6, BYTE b7, BYTE b8, unsigned* res) {
    InterlockedExchange(&g_hitReplaying, 1);
    bool ok = true;
    __try { *res = g_sweepTramp(atkEng, tgt, pos, rec, wv, b6, b7, b8); }
    __except (EXCEPTION_EXECUTE_HANDLER) { ok = false; }
    InterlockedExchange(&g_hitReplaying, 0);
    return ok;
}
void HandleHitMsg(const void* buf, int len) {
    if (!g_hitNet || g_hitStopped || !g_sweepTramp) return;
    HitMsg m;
    if (!ParseHitMsg(buf, len, &m)) { ++g_hitsBad; return; }
    ULONGLONG now = GetTickCount64();
    bool fresh = g_hitRecvAt && now - g_hitRecvAt < kNetRestartGapMs;
    if (fresh && m.seq <= g_hitRecvSeq) return;   // reliable channel: only a restarted partner counts from 1 again
    g_hitRecvSeq = m.seq; g_hitRecvAt = now;
    if (m.kind == kHitKindPlayer && HitSpecial(m.attack)) { ++g_hitsSpecialSkipped; return; }   // from an older build
    ULONG_PTR tgtChar = 0, atk = 0;
    NpcPuppet* pup = nullptr;
    bool fallbackAtk = false;
    if (m.kind == kHitKindOnPartner) {
        // an enemy of the host's world hit our Talion there: replay it here from that enemy's puppet
        if (g_npcRole != kNpcRoleJoin) { ++g_hitsBad; return; }
        for (int i = 0; i < g_puppetsN && !pup; ++i) if (g_puppets[i].active && g_puppets[i].id == m.id) pup = &g_puppets[i];
        tgtChar = MyTalion();
        BYTE ast = 0;
        if (!pup || !pup->obj || (Rd((ULONG_PTR)pup->obj + 0x178, &ast) && (ast & 1))) { ++g_hitsNoTarget; return; }   // no living puppet to hit from
        atk = (ULONG_PTR)pup->obj;
    } else {
        // the target here
        if (g_npcRole == kNpcRoleHost) {
            tgtChar = HostNpcById(m.id);
        } else if (g_npcRole == kNpcRoleJoin) {
            for (int i = 0; i < g_puppetsN && !pup; ++i) if (g_puppets[i].active && g_puppets[i].id == m.id) pup = &g_puppets[i];
            if (pup) tgtChar = (ULONG_PTR)pup->obj;
        }
        // the attacker here: the partner's Talion, if it can fight (combat component), else our own
        ULONG_PTR cc = 0;
        atk = SecondTalion();
        if (!atk || !Rd(atk + kCharCombatComp, &cc) || !cc) {
            atk = MyTalion(); fallbackAtk = true;
            if (++g_hitsFallbackAtk <= 5) Log(L"HITNET the partner's Talion has no combat component here; the hit \"%S\" is replayed with our own Talion as attacker", m.attack);
        }
    }
    BYTE st = 0;
    if (!tgtChar || (Rd(tgtChar + 0x178, &st) && (st & 1))) { ++g_hitsNoTarget; return; }   // gone or dead already
    if (!atk) return;
    // the record: remembered, else looked up in the sender's category, else (kind 0 only) our own last attack
    ULONG_PTR rec = AtkFind(m.attack);
    bool fallbackRec = false, byCat = false;
    if (!rec && m.cat) { rec = CatFind(m.cat, m.attack); if (rec) { byCat = true; ++g_hitsByCat; AtkRemember(rec, m.attack)->cat = m.cat; } }
    if (!rec && m.kind == kHitKindPlayer && g_atkLastOwn && AtkFind(g_atkLastOwnName) == g_atkLastOwn) { rec = g_atkLastOwn; fallbackRec = true; ++g_hitsFallbackRec; }
    if (!rec) { if (++g_hitsNoRecord <= 30) Log(L"HITNET no attack record here for \"%S\" (category exe+%X); hit on %08X skipped", m.attack, m.cat, m.id); return; }
    ULONG_PTR aeng = 0, wv = 0;
    float axf[7] = {};
    if (!Rd(atk + 8, &aeng) || !ReadXf(aeng, axf)) return;
    if (!SafeWeaponVal(atk, &wv)) { wv = 0; }
    if (pup && m.kind == kHitKindPlayer) pup->hitAt = now;
    unsigned res = 0;
    if (!SafeSweep(aeng, tgtChar, axf, rec, wv, m.b6, m.b7, m.b8, &res)) {
        g_hitStopped = true;
        Log(L"HITNET replaying \"%S\" on %08X RAISED AN EXCEPTION; the hit relay is off for this session", m.attack, m.id);
        return;
    }
    BYTE after = 0;
    Rd(tgtChar + 0x178, &after);
    if (m.kind == kHitKindOnPartner) {
        LONG k = ++g_hitsOnMeApplied;
        if (k <= 60 || k % 100 == 0) Log(L"HITNET join: host NPC %08X hit our Talion there with \"%S\"%s; replayed here (result %u, dead now %u) #%ld", m.id, m.attack, byCat ? L" (record found by name)" : L"", res, after & 1, k);
        return;
    }
    LONG n = ++g_hitsApplied;
    if (n <= 80 || n % 100 == 0)
        Log(L"HITNET %s: the partner's hit \"%S\"%s on %08X replayed (attacker %s, result %u, dead now %u) #%ld", g_npcRole == kNpcRoleHost ? L"host" : L"join",
            m.attack, fallbackRec ? L" (record unknown here: used our last attack)" : byCat ? L" (record found by name)" : L"", m.id, fallbackAtk ? L"our own Talion" : L"the partner's Talion", res, after & 1, n);
}
void HitStatLine() {
    if (!g_hitNet && !g_hitLog) return;
    Log(L"HITNET %ld hits seen, %ld sent, %ld replayed (%ld records found by name, %ld with a stand-in record, %ld with our own Talion as attacker), %ld enemy hits on the friend sent, %ld on us replayed, %ld without target, %ld without record, %ld bad, %d records known, %ld partner animations skipped after a hit, %ld puppets removed without dying here",
        g_hitsSeen, g_hitsSent, g_hitsApplied, g_hitsByCat, g_hitsFallbackRec, g_hitsFallbackAtk, g_hitsOnPartnerSent, g_hitsOnMeApplied, g_hitsNoTarget, g_hitsNoRecord, g_hitsBad, g_atkRecsN, g_npcAnimQuiet, g_npcDeathGraceRemoved);
}

// ---------------------------------------------------------------- AI sees the partner (aiseen=1, host; phase 3, 2026-11-23)
// "Orcs ignore the friend" (v0.1.0). A player is perceived through two persistent AI stimuli (CAIStimulusMgr,
// b0cf30) that the player registers in bd6f30 (CPlayerObj vt+0x310) -> bee640 -> bea3b0 (ids at player+0x2D4 and
// +0x2D8). bd6f30 registers them only if player+0xD10 (SetAISpectatorInvisible, bd6d50) is 0, the player is alive
// (vt+0x298), the player state byte +0xD00 is 2 and +0xD11 is 0; otherwise it removes them. The state is set by
// bdf250(player, state, force) (constructor be13c0: 1; EnterWorld be0e80: 2), which for state 2 also sets bit 1 of
// +0x178 (unless a global is set), calls vt+0x310 and object-API flag calls, and sends a client message for the
// player's client id (+0xB68: 0 for BOTH Talions here, so not used). The second Talion is created with the object API
// and never entered the world: state 1, no stimuli. So, on the host, every 2 s: state byte 2, bit 1 of +0x178 as on
// our own Talion, then vt+0x310 (the game's own registration; it keeps stimuli that did not change). Logged.
bool g_aiSeen = false, g_aiSeenStopped = false;
ULONGLONG g_aiSeenNext = 0;
int g_aiSeenLogs = 0;
unsigned g_aiSeenLastIds[2] = {};
constexpr ULONG_PTR kPlayerState = 0xD00, kPlayerAiInvisible = 0xD10, kPlayerStateB = 0xD11, kPlayerStimA = 0x2D4, kPlayerStimB = 0x2D8, kPlayerVtStimuli = 0x310;
typedef void (*PlayerFn_t)(ULONG_PTR);
bool SafePokeByte(ULONG_PTR addr, BYTE v) { __try { *(volatile BYTE*)addr = v; return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; } }
bool SafePlayerStimuli(ULONG_PTR p) {
    __try { ULONG_PTR vt = *(ULONG_PTR*)p; ((PlayerFn_t)(*(ULONG_PTR*)(vt + kPlayerVtStimuli)))(p); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
void AiSeenLogState(const wchar_t* when, ULONG_PTR p, const wchar_t* who) {
    BYTE st = 0, inv = 0, stb = 0, fl = 0;
    unsigned a = 0, b = 0;
    Rd(p + kPlayerState, &st); Rd(p + kPlayerAiInvisible, &inv); Rd(p + kPlayerStateB, &stb); Rd(p + 0x178, &fl);
    Rd(p + kPlayerStimA, &a); Rd(p + kPlayerStimB, &b);
    Log(L"AISEEN %s %s: state %u, AI-invisible %u, +D11 %u, flags +178 %02X, stimuli %u / %u", when, who, st, inv, stb, fl, a, b);
}
void AiSeenTick(ULONGLONG now) {
    if (!g_aiSeen || g_aiSeenStopped || g_npcRole != kNpcRoleHost || now < g_aiSeenNext) return;
    g_aiSeenNext = now + 2000;
    ULONG_PTR second = SecondTalion(), me = MyTalion();
    if (!second || !me || second == me) return;
    BYTE st = 0, fl = 0, myFl = 0;
    if (!Rd(second + kPlayerState, &st) || !Rd(second + 0x178, &fl) || !Rd(me + 0x178, &myFl)) return;
    if (fl & 1) return;   // dead stand-in: leave him alone
    bool first = g_aiSeenLogs == 0;
    if (first) { AiSeenLogState(L"before", me, L"our Talion"); AiSeenLogState(L"before", second, L"the friend's Talion"); }
    BYTE want = (BYTE)((fl & ~2) | (myFl & 2));
    if (st != 2 || want != fl) {
        if (!SafePokeByte(second + kPlayerState, 2) || !SafePokeByte(second + 0x178, want)) { g_aiSeenStopped = true; Log(L"AISEEN writing the friend's Talion state FAILED; off"); return; }
    }
    if (!SafePlayerStimuli(second)) { g_aiSeenStopped = true; Log(L"AISEEN registering the friend's Talion with the AI RAISED AN EXCEPTION; off"); return; }
    unsigned ids[2] = {};
    Rd(second + kPlayerStimA, &ids[0]); Rd(second + kPlayerStimB, &ids[1]);
    if (first || ids[0] != g_aiSeenLastIds[0] || ids[1] != g_aiSeenLastIds[1]) {
        if (g_aiSeenLogs++ < 20) AiSeenLogState(L"after", second, L"the friend's Talion");
        g_aiSeenLastIds[0] = ids[0]; g_aiSeenLastIds[1] = ids[1];
    }
}

// ---------------------------------------------------------------- input net (inputnet=1, 2026-12-07)
// Session: after crouching (Ctrl) the partner's Talion stood frozen in idle while the partner moved. Only three
// movement inputs (RawMoveMag, DeltaYaw, Game_SmoothedVelocity) were sent; the graph has ~500 named number inputs
// (component+0x3258 {+0x28 count, +0x38 entries of 0x30 bytes, hash at +0x28}, the same table for both Talions and
// both games), and crouched, falling and traversal movement read others. Now every input of our Talion that changed
// goes to the partner ("SINP" {magic, u32 seq, u16 count, u16 pad, count x {u32 hash, f32 value}}, count <= 64,
// reliable channel 9, at most 20 per second), and every 3 s all non-zero ones again. The receiver keeps the newest
// value per input and sets it on the second Talion every frame (77b1c0), by hash. Not sent: the three movement
// inputs (packet v2 has them) and camera / combat-target inputs (they describe the sender's own screen).
#pragma pack(push, 1)
struct InputEntry { unsigned hash; float value; };
struct InputHdr { char magic[4]; unsigned seq; unsigned short count, pad; };
#pragma pack(pop)
static_assert(sizeof(InputHdr) == 12 && sizeof(InputEntry) == 8, "input message layout");
constexpr int kInputMaxPerMsg = 64;
bool g_inputNet = false, g_inputNetStopped = false;
float g_inSent[kMaxParams];
bool g_inSentValid[kMaxParams] = {};
unsigned g_inSkip[32] = {};
int g_inSkipN = 0;
bool g_inSkipReady = false;
unsigned g_inSendSeq = 0, g_inRecvSeq = 0;
ULONGLONG g_inNextSend = 0, g_inNextFull = 0, g_inRecvAt = 0;
struct InputWant { unsigned hash; float value; };
InputWant g_inWant[kMaxParams];
int g_inWantN = 0;
LONG g_inMsgsSent = 0, g_inMsgsGood = 0, g_inMsgsBad = 0, g_inSets = 0;
ULONGLONG g_inNextStat = 0;
bool InputSkipped(unsigned h) {
    if (!g_inSkipReady) {
        static const char* const names[] = {"RawMoveMag", "DeltaYaw", "Game_SmoothedVelocity", "CameraDeltaYaw", "CameraYawMinusPlayerYaw",
            "PlayerCameraDeltaYaw", "RawCameraMag", "Game_CameraPitch", "Game_CombatTargetObject", "Game_CombatMountTargetObject",
            "Game_CombatTargetDeltaY", "Game_CombatTargetDeltaYaw", "Game_CombatTargetRot", "Game_CombatTargetPos", "LastSpike"};
        for (auto n : names) { unsigned x = 0; if (g_inSkipN < 32 && IdsHash(n, &x)) g_inSkip[g_inSkipN++] = x; }
        g_inSkipReady = true;
    }
    for (int i = 0; i < g_inSkipN; ++i) if (g_inSkip[i] == h) return true;
    return false;
}
bool InputTable(ULONG_PTR comp, ULONG_PTR* arr, int* count) {
    ULONG_PTR t = 0;
    if (!comp || !Rd(comp + 0x3258, &t) || !t || !Rd(t + 0x28, count) || !Rd(t + 0x38, arr) || !*arr || *count <= 0) return false;
    if (*count > kMaxParams) *count = kMaxParams;
    return true;
}
void InputSendBatch(const InputEntry* e, int n) {
    if (n <= 0) return;
    BYTE buf[sizeof(InputHdr) + kInputMaxPerMsg * sizeof(InputEntry)];
    InputHdr h{};
    memcpy(h.magic, "SINP", 4);
    h.seq = ++g_inSendSeq;
    h.count = (unsigned short)n;
    memcpy(buf, &h, sizeof(h));
    memcpy(buf + sizeof(h), e, n * sizeof(InputEntry));
    int len = (int)(sizeof(h) + n * sizeof(InputEntry));
    if (g_netSteam) SafeSteamSendOn(buf, (unsigned)len, 2, kAnimChannel);
    else NetSendRaw(buf, len);
    ++g_inMsgsSent;
}
bool ParseInputMsg(const void* buf, int len, InputHdr* h) {
    if (len < (int)sizeof(InputHdr)) return false;
    memcpy(h, buf, sizeof(*h));
    if (memcmp(h->magic, "SINP", 4) != 0 || h->seq == 0 || h->count == 0 || h->count > kInputMaxPerMsg || len != (int)(sizeof(InputHdr) + h->count * sizeof(InputEntry))) return false;
    for (int i = 0; i < h->count; ++i) {
        InputEntry e;
        memcpy(&e, (const BYTE*)buf + sizeof(InputHdr) + i * sizeof(InputEntry), sizeof(e));
        if (!isfinite(e.value) || fabsf(e.value) > 1e7f) return false;
    }
    return true;
}
void HandleInputMsg(const void* buf, int len) {
    if (!g_inputNet || g_inputNetStopped) return;
    InputHdr h;
    if (!ParseInputMsg(buf, len, &h)) { ++g_inMsgsBad; return; }
    ULONGLONG now = GetTickCount64();
    if (g_inRecvAt && now - g_inRecvAt < kNetRestartGapMs && h.seq <= g_inRecvSeq) return;
    g_inRecvSeq = h.seq; g_inRecvAt = now; ++g_inMsgsGood;
    for (int i = 0; i < h.count; ++i) {
        InputEntry e;
        memcpy(&e, (const BYTE*)buf + sizeof(InputHdr) + i * sizeof(InputEntry), sizeof(e));
        if (InputSkipped(e.hash)) continue;
        int k = 0;
        while (k < g_inWantN && g_inWant[k].hash != e.hash) ++k;
        if (k == g_inWantN) { if (g_inWantN >= kMaxParams) continue; ++g_inWantN; }
        g_inWant[k].hash = e.hash; g_inWant[k].value = e.value;
    }
}
void ModeTick(ULONGLONG now);
void SecondEnterTick(ULONGLONG now);
void InputNetTick() {
    if (!g_inputNet || g_inputNetStopped || !g_paramGet || !g_paramSet || !g_exeBase || !g_netEnabled || g_netDone) return;
    ULONG_PTR real = AnimCompOf(RealPlayer()), second = AnimCompOf((ULONG_PTR)g_puppetObj);
    ULONGLONG now = GetTickCount64();
    ModeTick(now);
    SecondEnterTick(now);
    ULONG_PTR arr = 0;
    int count = 0;
    // send: our Talion's inputs that changed (all non-zero ones every 3 s)
    bool linked = g_netSteam ? (g_steamNet && g_steamPeer) : g_netSock != INVALID_SOCKET;
    if (linked && real && now >= g_inNextSend && InputTable(real, &arr, &count)) {
        g_inNextSend = now + 50;
        bool full = now >= g_inNextFull;
        if (full) g_inNextFull = now + 3000;
        InputEntry batch[kInputMaxPerMsg];
        int n = 0;
        for (int i = 0; i < count; ++i) {
            ULONG_PTR e = arr + (ULONG_PTR)i * 0x30;
            unsigned hsh = 0;
            float v = 0;
            if (!Rd(e + 0x28, &hsh) || InputSkipped(hsh)) continue;
            if (!SafeParamGet(real, e, &v)) { g_inputNetStopped = true; Log(L"INPUTNET reading input #%d RAISED AN EXCEPTION; stopped", i); return; }
            if (!isfinite(v)) continue;
            bool changed = !g_inSentValid[i] || fabsf(v - g_inSent[i]) > 1e-4f;
            if (!changed && !(full && v != 0.0f)) continue;
            g_inSent[i] = v; g_inSentValid[i] = true;
            batch[n].hash = hsh; batch[n].value = v;
            if (++n == kInputMaxPerMsg) { InputSendBatch(batch, n); n = 0; }
        }
        InputSendBatch(batch, n);
    }
    // apply: the partner's newest values on the second Talion, every frame (its own graph may move them)
    if (second && g_inWantN && now - g_inRecvAt < 5000 && InputTable(second, &arr, &count)) {
        for (int k = 0; k < g_inWantN; ++k) {
            int lo = 0, hi = count - 1;   // entries are sorted by hash (7864a0 searches the same way)
            ULONG_PTR e = 0;
            while (lo <= hi) {
                int mid = (lo + hi) / 2;
                unsigned hm = 0;
                if (!Rd(arr + (ULONG_PTR)mid * 0x30 + 0x28, &hm)) break;
                if (hm == g_inWant[k].hash) { e = arr + (ULONG_PTR)mid * 0x30; break; }
                if (g_inWant[k].hash < hm) hi = mid - 1; else lo = mid + 1;
            }
            if (!e) continue;
            float cur = 0;
            if (!SafeParamGet(second, e, &cur)) { g_inputNetStopped = true; Log(L"INPUTNET reading the second Talion's input RAISED AN EXCEPTION; stopped"); return; }
            if (cur == g_inWant[k].value) continue;
            if (!SafeParamSet(second, e, g_inWant[k].value)) { g_inputNetStopped = true; Log(L"INPUTNET setting input %08X RAISED AN EXCEPTION; stopped", g_inWant[k].hash); return; }
            ++g_inSets;
        }
    }
    if (now >= g_inNextStat) {
        g_inNextStat = now + 20000;
        Log(L"INPUTNET %ld messages sent, %ld received (%ld rejected), %d partner inputs known, %ld values set on the second Talion", g_inMsgsSent, g_inMsgsGood, g_inMsgsBad, g_inWantN, g_inSets);
    }
}

// ---------------------------------------------------------------- mode check (with inputnet; diagnostic, 2026-12-07)
// Sessions: after crouching or a stealth kill the partner's Talion stayed in idle. Every second each side sends the 7
// active graph-node hashes of its own Talion (component+0x34A0, "SMOD" {magic, u32 seq, u32 hash[7]}, 36 bytes); the
// receiver compares them with the second Talion's and logs a MODECHECK line when they differ (and when they match
// again), with the switches that differ. Logging only.
#pragma pack(push, 1)
struct ModeMsg { char magic[4]; unsigned seq; DWORD h[kActiveSlots]; };
#pragma pack(pop)
static_assert(sizeof(ModeMsg) == 36, "mode message layout");
unsigned g_modeSendSeq = 0;
ULONGLONG g_modeNextSend = 0, g_modeDiffSince = 0;
DWORD g_modePartner[kActiveSlots] = {};
bool g_modeHave = false, g_modeDiff = false;
LONG g_modeLines = 0;
void ModeTick(ULONGLONG now) {
    if (!g_inputNet || now < g_modeNextSend || !g_netEnabled || g_netDone) return;
    g_modeNextSend = now + 1000;
    if (g_netSteam ? (!g_steamNet || !g_steamPeer) : g_netSock == INVALID_SOCKET) return;
    ULONG_PTR real = AnimCompOf(RealPlayer());
    ModeMsg m{};
    if (!real || ActiveHashes(real, m.h, nullptr) <= 0) return;
    memcpy(m.magic, "SMOD", 4);
    m.seq = ++g_modeSendSeq;
    if (g_netSteam) SafeSteamSendOn(&m, sizeof(m), 2, kAnimChannel);
    else NetSendRaw(&m, (int)sizeof(m));
    // compare the partner's with what the second Talion shows
    ULONG_PTR second = AnimCompOf((ULONG_PTR)g_puppetObj);
    DWORD mine[kActiveSlots] = {};
    if (!g_modeHave || !second || ActiveHashes(second, mine, nullptr) <= 0) return;
    int missing = 0;
    std::wstring a, b;
    for (int i = 0; i < kActiveSlots; ++i) {
        bool there = false;
        for (int k = 0; k < kActiveSlots; ++k) there |= mine[k] == g_modePartner[i];
        if (g_modePartner[i] && !there) ++missing;
        wchar_t w[16]; swprintf_s(w, L" %08X", g_modePartner[i]); a += w; swprintf_s(w, L" %08X", mine[i]); b += w;
    }
    bool diff = missing > 0;
    if (diff && !g_modeDiff) g_modeDiffSince = now;
    if ((diff != g_modeDiff || (diff && now - g_modeDiffSince >= 5000 && (now - g_modeDiffSince) % 10000 < 1000)) && g_modeLines < 300) {
        ++g_modeLines;
        Log(L"MODECHECK %s: partner's Talion:%s | shown here:%s", diff ? L"DIFFERENT" : L"same again", a.c_str(), b.c_str());
    }
    g_modeDiff = diff;
}
// second_enter=1 (lab experiment, 2026-12-07). MODECHECK: the second Talion's graph never leaves its start node
// (D1AE0651, sometimes 63BBC67A) while a real player goes D1AE0651 -> E095675B ("Teleport", hash of the name) ->
// C600ECE7 when the world loads (launch 53). Activating C600ECE7 directly crashed (launch 53). Try the game's path:
// step 1, 2 s after the second Talion's animation runs: teleport him where he is with the Teleport command's native
// 3f1050; step 2, if his node is still a start one 2 s later: activate the "Teleport" node (7864a0 + 7933c0), as the
// player-event handler does for event 0x17. Every step logs his nodes 2 s later. SEH-guarded, once per session.
bool g_secondEnter = false;
int g_secondEnterStep = 0;
ULONGLONG g_secondEnterAt = 0;
bool SafeActivateByName(ULONG_PTR comp, const char* name, int* r) {
    __try {
        void* e = g_findNodeFn ? g_findNodeFn((void*)comp, name) : nullptr;
        if (!e) { *r = 0; return true; }
        ((NodeActivate_t)(g_exeBase + kRvaNodeActivate))((void*)comp, e, 0);
        *r = 1;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
void SecondEnterTick(ULONGLONG now) {
    if (!g_secondEnter || g_secondEnterStep >= 5) return;
    ULONG_PTR second = (ULONG_PTR)g_puppetObj, comp = AnimCompOf(second), eng = 0;
    if (!second || !comp || g_puppetVtRva != kRvaPlayerVtbl) return;
    if (!g_secondEnterAt) { g_secondEnterAt = now + 2000; return; }
    if (now < g_secondEnterAt) return;
    DWORD h[kActiveSlots] = {};
    ActiveHashes(comp, h, nullptr);
    bool start = h[0] == 0xD1AE0651 || h[0] == 0x63BBC67A || h[0] == 0;
    Log(L"SECONDENTER step %d: second Talion's node %08X (%s)", g_secondEnterStep, h[0], start ? L"start node" : L"NOT a start node");
    float xf[7];
    if (g_secondEnterStep == 0) {
        if (!Rd(second + 8, &eng) || !ReadXf(eng, xf)) return;
        bool ok = SafeTeleport(second, xf);
        Log(L"SECONDENTER teleported the second Talion where he stands (3f1050) %s", ok ? L"ok" : L"RAISED AN EXCEPTION");
        g_secondEnterStep = ok ? 1 : 5;
    } else if (g_secondEnterStep == 1) {
        if (!start) { Log(L"SECONDENTER done: the teleport moved his graph out of the start node"); g_secondEnterStep = 5; return; }
        int r = 0;
        bool ok = SafeActivateByName(comp, "Teleport", &r);
        Log(L"SECONDENTER activating node \"Teleport\" on the second Talion: %s", !ok ? L"RAISED AN EXCEPTION" : r ? L"ok" : L"no such node");
        g_secondEnterStep = ok && r ? 2 : 5;
    } else {
        ++g_secondEnterStep;   // log two more checks, then stop
    }
    g_secondEnterAt = now + 2000;
}
void HandleModeMsg(const void* buf, int len) {
    if (len != (int)sizeof(ModeMsg)) return;
    ModeMsg m;
    memcpy(&m, buf, sizeof(m));
    if (memcmp(m.magic, "SMOD", 4) != 0) return;
    memcpy(g_modePartner, m.h, sizeof(g_modePartner));
    g_modeHave = true;
}

// ---------------------------------------------------------------- clean quit (quitclean=1, 2026-11-23)
// Every session with the second Talion's controller (ctrlslot) ended in 0xC0000005 at exe+D59E56: a reference count
// underflow assert in d59db0, called from the exe's static destructors that the C runtime's doexit (exe+F0FDA8,
// Visual Studio 2010 CRT: doexit(code, quick, retcaller)) runs AFTER the game's own shutdown (saves are written long
// before). Without the controller the game exits with code 0. So: when the controller exists and the game is really
// leaving (quick 0, retcaller 0), skip the destructors and go straight to ExitProcess(code), the call doexit itself
// ends with. Other DLLs still get their normal process detach. Prologue: three register spills (15 bytes).
typedef void (*DoExit_t)(UINT, int, int);
constexpr ULONG_PTR kRvaDoExit = 0xF0FDA8;
const BYTE kDoExitPrologue[15] = {0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x44, 0x89, 0x44, 0x24, 0x18};
DoExit_t g_doExitTramp = nullptr;
bool g_quitClean = false;
void DoExitWrap(UINT code, int quick, int retcaller) {
    if (g_quitClean && g_slotCtrl && quick == 0 && retcaller == 0) {
        Log(L"QUITCLEAN the game is quitting (code %u) with the partner's Talion controller in place: static destructors skipped (known crash at exe+D59E56), ExitProcess", code);
        ExitProcess(code);
    }
    g_doExitTramp(code, quick, retcaller);
}

// ---------------------------------------------------------------- session check (both roles, with npcsync)
// "Always check the session to be sure that what I see is what my friend sees" (2026-11-22). Every 5 s each side sends
// reliable "SCHK" {magic, u32 seq, u32 role, float me[3], float partnerShown[3] (where this game shows the partner;
// all 0 if not shown), u16 count, u16 pad, then count x {u32 id, float pos[3]}} (count <= 30: the host's synced NPCs /
// the joiner's active puppets). The receiver logs one SESSIONCHECK line: how far off it shows the partner, how far off
// the partner shows it, and for NPCs matched / average / largest difference, missing and extra; differences over 3 m
// get their own line (at most 5 per check).
#pragma pack(push, 1)
struct SessHdr { char magic[4]; unsigned seq, role; float me[3], partnerShown[3]; unsigned short count, pad; };
struct SessNpc { unsigned id; float pos[3]; };
#pragma pack(pop)
static_assert(sizeof(SessHdr) == 40 && sizeof(SessNpc) == 16, "session check layout");
constexpr int kSessMaxNpc = 30;
unsigned g_sessSendSeq = 0;
ULONGLONG g_sessNext = 0;
LONG g_sessChecks = 0;
bool ParseSessCheck(const void* buf, int len, SessHdr* h) {
    if (len < (int)sizeof(SessHdr)) return false;
    memcpy(h, buf, sizeof(*h));
    if (memcmp(h->magic, "SCHK", 4) != 0 || h->count > kSessMaxNpc || len != (int)sizeof(SessHdr) + h->count * (int)sizeof(SessNpc)) return false;
    for (float v : h->me) if (!isfinite(v) || fabsf(v) > 1e6f) return false;
    for (float v : h->partnerShown) if (!isfinite(v) || fabsf(v) > 1e6f) return false;
    for (int i = 0; i < h->count; ++i) {
        SessNpc e;
        memcpy(&e, (const BYTE*)buf + sizeof(SessHdr) + i * sizeof(SessNpc), sizeof(e));
        for (float v : e.pos) if (!isfinite(v) || fabsf(v) > 1e6f) return false;
    }
    return true;
}
float Dist3(const float* a, const float* b) { float dx = a[0] - b[0], dy = a[1] - b[1], dz = a[2] - b[2]; return sqrtf(dx * dx + dy * dy + dz * dz); }
// This side's NPC view: host = the NPCs of the last snapshot (current positions), joiner = active puppets.
int SessLocalNpcs(SessNpc* out, int cap) {
    int n = 0;
    if (g_npcRole == kNpcRoleHost) {
        for (int i = 0; i < g_hostCompsN && n < cap; ++i) {
            ULONG_PTR npc = HostNpcById(g_hostComps[i].id), eng = 0;
            float xf[7];
            BYTE st = 0;
            if (!npc || !Rd(npc + 8, &eng) || !ReadXf(eng, xf) || (Rd(npc + 0x178, &st) && (st & 1))) continue;   // bodies are not compared
            out[n].id = g_hostComps[i].id; memcpy(out[n].pos, xf, 12); ++n;
        }
    } else if (g_npcRole == kNpcRoleJoin) {
        for (int i = 0; i < g_puppetsN && n < cap; ++i) {
            float xf[7];
            if (!g_puppets[i].active || g_puppets[i].killedHere || g_puppets[i].dead || !ReadXf(g_puppets[i].eng, xf)) continue;
            out[n].id = g_puppets[i].id; memcpy(out[n].pos, xf, 12); ++n;
        }
    }
    return n;
}
bool SessMyPos(float* me) {
    ULONG_PTR b = 0, player = 0, peng = 0;
    float xf[7];
    if (!(Rd(g_exeBase + kRvaPlayersBegin, &b) && b && Rd(b, &player) && player && Rd(player + 8, &peng) && ReadXf(peng, xf))) return false;
    memcpy(me, xf, 12);
    return true;
}
void SessionCheckTick(ULONGLONG now) {
    if (now < g_sessNext || !g_netEnabled || g_netDone) return;
    if (g_netSteam ? (!g_steamNet || !g_steamPeer) : g_netSock == INVALID_SOCKET) return;
    g_sessNext = now + 5000;
    BYTE buf[sizeof(SessHdr) + kSessMaxNpc * sizeof(SessNpc)];
    SessHdr h{};
    memcpy(h.magic, "SCHK", 4);
    h.seq = ++g_sessSendSeq;
    h.role = (unsigned)g_npcRole;
    if (!SessMyPos(h.me)) return;
    float xf[7];
    if (g_puppetObj && g_puppetEng && ReadXf(g_puppetEng, xf)) memcpy(h.partnerShown, xf, 12);
    SessNpc* list = (SessNpc*)(buf + sizeof(SessHdr));
    h.count = (unsigned short)SessLocalNpcs(list, kSessMaxNpc);
    memcpy(buf, &h, sizeof(h));
    int len = (int)sizeof(SessHdr) + h.count * (int)sizeof(SessNpc);
    if (g_netSteam) SafeSteamSendOn(buf, (unsigned)len, 2, kAnimChannel);
    else NetSendRaw(buf, len);
}
void HandleSessCheck(const void* buf, int len) {
    SessHdr h;
    if (!ParseSessCheck(buf, len, &h)) { ++g_npcSnapsBad; return; }
    float me[3] = {}, shown[7] = {};
    bool haveMe = SessMyPos(me);
    bool haveShown = g_puppetObj && g_puppetEng && ReadXf(g_puppetEng, shown);
    bool partnerShowsMe = h.partnerShown[0] != 0 || h.partnerShown[1] != 0 || h.partnerShown[2] != 0;
    wchar_t a[96], b[96];
    if (haveShown) swprintf_s(a, L"partner shown here %.1f m from where it says it is", Dist3(shown, h.me) / 100.0f);
    else wcscpy_s(a, L"partner NOT shown here");
    if (haveMe && partnerShowsMe) swprintf_s(b, L"it shows this player %.1f m off", Dist3(h.partnerShown, me) / 100.0f);
    else wcscpy_s(b, L"it does NOT show this player");
    SessNpc mine[kSessMaxNpc];
    int nMine = SessLocalNpcs(mine, kSessMaxNpc), matched = 0, extra = 0, big = 0;
    float sum = 0, mx = 0;
    for (int i = 0; i < h.count; ++i) {
        SessNpc e;
        memcpy(&e, (const BYTE*)buf + sizeof(SessHdr) + i * sizeof(SessNpc), sizeof(e));
        int k = 0;
        while (k < nMine && mine[k].id != e.id) ++k;
        if (k >= nMine) { ++extra; continue; }
        float d = Dist3(mine[k].pos, e.pos) / 100.0f;
        ++matched; sum += d; if (d > mx) mx = d;
        if (d > 3.0f && big < 5) { ++big; Log(L"SESSIONCHECK   NPC %08X: %.1f m apart (here %.0f %.0f %.0f, partner %.0f %.0f %.0f)", e.id, d, mine[k].pos[0], mine[k].pos[1], mine[k].pos[2], e.pos[0], e.pos[1], e.pos[2]); }
    }
    int missing = nMine - matched;
    LONG n = ++g_sessChecks;
    if (n <= 400 || n % 20 == 0)
        Log(L"SESSIONCHECK #%ld from the %s: %s; %s; NPCs: %d matched (average %.1f m, largest %.1f m), %d only here, %d only there",
            n, h.role == 1 ? L"host" : h.role == 2 ? L"friend" : L"partner", a, b, matched, matched ? sum / matched : 0.0f, mx, missing, extra);
}

// Host gone (2026-11-23; README: "If the host disconnects, the friend's world has no roaming enemies until they restart").
// The joiner skips its own population spawns for as long as it shows the host's. When nothing has come from the host
// (positions or enemy snapshots) for npc_host_lost_s (default 90 s: the game stops while its window is in the
// background, so short silences are normal), the joiner removes the puppets and spawns its own enemies again, for the
// rest of this session (enemy sync stays off until the game is restarted with an invite).
ULONGLONG g_npcHostLostMs = 90000, g_npcJoinT0 = 0;
bool g_npcHostGone = false;
void NpcJoinHostLostCheck(ULONGLONG now) {
    if (g_npcRole != kNpcRoleJoin || g_npcHostGone) return;
    if (!g_npcJoinT0) g_npcJoinT0 = now;
    ULONGLONG last = g_npcJoinT0;
    if (g_netHave && g_netLastRecv > last) last = g_netLastRecv;
    if (g_npcLastSnapAt > last) last = g_npcLastSnapAt;
    if (now - last < g_npcHostLostMs) return;
    g_npcHostGone = true;
    int had = g_puppetsN;
    for (int i = g_puppetsN - 1; i >= 0; --i) if (!PuppetRemove(i)) break;
    g_npcNoSpawn = false;
    g_npcSyncStopped = true;
    Log(L"NPCSYNC join: nothing from the host for %llu s; %d puppets removed, this game spawns its own enemies again (enemy sync off until a restart)", (now - last) / 1000, had);
}
void NpcSyncTick() {
    if (g_npcRole == kNpcRoleOff || !g_exeBase) return;
    ULONGLONG now = GetTickCount64();
    if (g_npcRole == kNpcRoleHost) { NpcHostTick(now); AiSeenTick(now); } else { NpcJoinHostLostCheck(now); NpcJoinTick(now); }
    SessionCheckTick(now);
}

// ---------------------------------------------------------------- NPC animation probe (npcanim=1; logging only)
// Orc animations for the puppets: what drives an NPC's animation? NPC vt+0xF0 (abe120) returns *(npc+0xC38), the
// player's returns *(player+0xB60) = the animation component. Every 1 s the map component -> NPC is rebuilt from the NPC
// table. Logged: named 79f150 requests and 79f9b0 asset plays on NPC components (name, NPC, type); every 5 s for the
// nearest NPC: component class, real speed, candidate locomotion inputs by name (785bc0 / 77b250); for 30 s from the
// first look, which of its graph inputs change (hash, old -> new). Reads only.
bool g_npcAnim = false;
struct NpcCompMap { ULONG_PTR comp, npc; char type[40]; };
NpcCompMap g_npcComps[256] = {};
int g_npcCompsN = 0;
ULONGLONG g_npcAnimNextMap = 0, g_npcAnimNextLook = 0, g_npcAnimWatchUntil = 0;
LONG g_npcAnimLines = 0;
ULONG_PTR g_npcAnimWatchComp = 0;
float g_npcAnimPrev[kMaxParams] = {};
float g_npcAnimLastPos[3] = {};
bool g_npcAnimHaveLast = false;
LARGE_INTEGER g_npcAnimLastQpc = {};
constexpr LONG kNpcAnimMaxLines = 3000;
static const char* const kNpcLocoNames[] = {"RawMoveMag", "DeltaYaw", "Game_SmoothedVelocity", "Game_Velocity", "Game_VelocityX", "Game_VelocityZ",
    "Speed", "MoveSpeed", "DesiredSpeed", "Game_DesiredSpeed", "AI_Speed", "AI_DesiredSpeed", "LocomotionSpeed", "Game_Speed", "Velocity", "TurnRate", "Game_TurnRate", "CameraDeltaYaw"};
// The value of graph input `name` on component `comp` (785bc0 lookup, 77b250 read); false if absent or on an exception.
bool SafeParamByName(ULONG_PTR comp, const char* name, float* out) {
    __try { void* h = g_paramFind((void*)comp, name); if (!h) return false; *out = g_paramGet((void*)comp, h); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
const NpcCompMap* NpcForComp(ULONG_PTR comp) {
    for (int i = 0; i < g_npcCompsN; ++i) if (g_npcComps[i].comp == comp) return &g_npcComps[i];
    return nullptr;
}
void NpcAnimNoteReq(ULONG_PTR comp, ULONG_PTR req, ULONG_PTR caller) {
    const NpcCompMap* m = NpcForComp(comp);
    if (!m || g_npcAnimLines >= kNpcAnimMaxLines) return;
    char name[64] = {}, mask[32] = {};
    ULONG_PTR np = 0, mp = 0;
    float speed = 0, weight = 0;
    BYTE fl[4] = {};
    Rd(req + 0x98, &np); Rd(req + 0x28, &mp); ReadCString(np, name, sizeof(name)); ReadCString(mp, mask, sizeof(mask));
    Rd(req + 0x04, &speed); Rd(req + 0x08, &weight); Rd(req + 0x60, &fl);
    ++g_npcAnimLines;
    Log(L"NPCANIM %p \"%S\" plays \"%S\" mask \"%S\" speed %.2f weight %.2f flags %02X %02X %02X %02X (from%s)", (void*)m->npc, m->type, name, mask, speed, weight, fl[0], fl[1], fl[2], fl[3], Frame(caller).c_str());
}
void NpcAnimNoteAsset(ULONG_PTR comp) {
    const NpcCompMap* m = NpcForComp(comp);
    if (!m || g_npcAnimLines >= kNpcAnimMaxLines) return;
    char asset[64] = {};
    ReadCString(comp + 0x448, asset, sizeof(asset));
    ++g_npcAnimLines;
    Log(L"NPCANIM %p \"%S\" asset \"%S\"", (void*)m->npc, m->type, asset);
}
void NpcAnimTick() {
    if (!g_npcAnim || !g_exeBase) return;
    ULONGLONG now = GetTickCount64();
    DWORD cap = 0;
    if (!Rd(g_exeBase + kRvaNpcTableCap, &cap) || cap > 1024) return;
    if (now >= g_npcAnimNextMap) {
        g_npcAnimNextMap = now + 1000;
        int n = 0;
        for (DWORD i = 0; i < cap && n < 256; ++i) {
            ULONG_PTR npc = 0, comp = 0, rec = 0;
            if (!Rd(g_exeBase + kRvaNpcTable + (ULONG_PTR)i * 0x30, &npc) || !npc || !Rd(npc + 0xC38, &comp) || !comp) continue;
            g_npcComps[n].comp = comp; g_npcComps[n].npc = npc;
            Rd(npc + 0x2A8, &rec);
            char tn[64]; NpcTypeName(rec, tn, sizeof(tn)); strncpy_s(g_npcComps[n].type, tn, _TRUNCATE);
            ++n;
        }
        g_npcCompsN = n;
    }
    ULONG_PTR b = 0, player = 0, peng = 0;
    float me[7] = {};
    if (!(Rd(g_exeBase + kRvaPlayersBegin, &b) && b && Rd(b, &player) && player && Rd(player + 8, &peng) && ReadXf(peng, me))) return;
    if (now >= g_npcAnimNextLook && g_npcAnimLines < kNpcAnimMaxLines) {
        g_npcAnimNextLook = now + 5000;
        int best = -1;
        float bestD = 1e9f;
        for (int i = 0; i < g_npcCompsN; ++i) {
            ULONG_PTR eng = 0;
            float xf[7];
            if (!strstr(g_npcComps[i].type, "Orc") || !Rd(g_npcComps[i].npc + 8, &eng) || !ReadXf(eng, xf)) continue;
            float dx = xf[0] - me[0], dz = xf[2] - me[2], d = sqrtf(dx * dx + dz * dz);
            if (d < bestD) { bestD = d; best = i; }
        }
        if (best >= 0) {
            ULONG_PTR comp = g_npcComps[best].comp, tab = 0, eng = 0;
            int count = 0;
            Rd(comp + 0x3258, &tab); if (tab) Rd(tab + 0x28, &count);
            float xf[7] = {}, speed = -1;
            Rd(g_npcComps[best].npc + 8, &eng);
            if (ReadXf(eng, xf)) {
                if (g_npcAnimWatchComp == comp && g_npcAnimHaveLast) SpeedFrom(xf, g_npcAnimLastPos, &g_npcAnimLastQpc, &g_npcAnimHaveLast, &speed);
                else { memcpy(g_npcAnimLastPos, xf, 12); QueryPerformanceCounter(&g_npcAnimLastQpc); g_npcAnimHaveLast = true; }
            }
            std::wstring vals;
            if (g_paramFind && g_paramGet) {
                for (const char* nm : kNpcLocoNames) {
                    float v = 0;
                    if (!SafeParamByName(comp, nm, &v)) continue;
                    wchar_t w[64]; swprintf_s(w, L" %S=%.3f", nm, v); vals += w;
                }
            }
            ++g_npcAnimLines;
            Log(L"NPCANIM nearest orc %p \"%S\" at %.1f m: component %p %s, %d graph inputs, speed %.0f units/s; inputs found:%s", (void*)g_npcComps[best].npc,
                g_npcComps[best].type, bestD / 100.0f, (void*)comp, VtRva(comp).c_str(), count, speed, vals.empty() ? L" (none of the candidates)" : vals.c_str());
            if (!g_npcAnimWatchComp && count > 0) {   // watch this orc's inputs for 30 s
                g_npcAnimWatchComp = comp; g_npcAnimWatchUntil = now + 30000;
                ULONG_PTR arr = 0; Rd(tab + 0x38, &arr);
                for (int i = 0; i < count && i < kMaxParams; ++i) SafeParamGet(comp, arr + (ULONG_PTR)i * 0x30, &g_npcAnimPrev[i]);
                Log(L"NPCANIM watching the graph inputs of component %p for 30 s", (void*)comp);
            }
        }
    }
    if (g_npcAnimWatchComp && now < g_npcAnimWatchUntil && g_npcAnimLines < kNpcAnimMaxLines) {
        ULONG_PTR tab = 0, arr = 0;
        int count = 0;
        if (Rd(g_npcAnimWatchComp + 0x3258, &tab) && tab && Rd(tab + 0x28, &count) && Rd(tab + 0x38, &arr) && arr) {
            if (count > kMaxParams) count = kMaxParams;
            for (int i = 0; i < count && g_npcAnimLines < kNpcAnimMaxLines; ++i) {
                ULONG_PTR e = arr + (ULONG_PTR)i * 0x30;
                float v = 0;
                if (!SafeParamGet(g_npcAnimWatchComp, e, &v) || v == g_npcAnimPrev[i]) continue;
                if ((v == 0) != (g_npcAnimPrev[i] == 0) || fabsf(v - g_npcAnimPrev[i]) > 0.25f * (fabsf(g_npcAnimPrev[i]) + 1.0f)) {
                    DWORD h = 0; Rd(e + 0x28, &h);
                    ++g_npcAnimLines;
                    Log(L"NPCANIM input #%d %08X: %g -> %g", i, h, g_npcAnimPrev[i], v);
                }
                g_npcAnimPrev[i] = v;
            }
        }
    }
}

void AttractTick();
// Frame profiler (frameprof=1; 2026-11-22, the owner: "the game now stutters every few seconds" in the lab). Every
// server update: the game's own update and each of this mod's per-frame steps are timed (QPC). A gap of more than
// kProfHitchMs between two updates is logged with the game's time, the mod's time and the three slowest steps; every
// 10 s a summary (frames, longest gap, longest game update, longest mod time and its slowest step).
bool g_frameProf = false;
constexpr int kProfSteps = 21;
static const char* const kProfNames[kProfSteps] = {"MovePuppet", "WalkPuppet", "AttractTick", "NetTick", "AnimProbeTick", "CtrlInfoTick",
    "CompDiffTick", "MsgLogTick", "DwatchTick", "LayerLogTick", "PlayLogTick", "SwordTick", "TagTick", "NpcLogTick", "NpcProbeTick",
    "NpcSyncTick", "NpcAnimTick", "InputMirrorTick", "StateLogTick", "AnimTick", "game update"};
constexpr double kProfHitchMs = 100.0;
double g_profLastStart = 0, g_profNextSummary = 0, g_profMaxGap = 0, g_profMaxGame = 0, g_profMaxOurs = 0, g_profStepMax[kProfSteps] = {};
LONG g_profFrames = 0, g_profHitches = 0, g_profLines = 0;
void ProfReport(double gap, double gameMs, double oursMs, const double* steps) {
    int top[3] = {-1, -1, -1};
    for (int i = 0; i < kProfSteps - 1; ++i)
        for (int k = 0; k < 3; ++k)
            if (top[k] < 0 || steps[i] > steps[top[k]]) { for (int m = 2; m > k; --m) top[m] = top[m - 1]; top[k] = i; break; }
    Log(L"FRAMEPROF hitch: %.0f ms since the last update; game update %.1f ms, mod %.2f ms (slowest: %S %.2f, %S %.2f, %S %.2f ms)", gap, gameMs, oursMs,
        kProfNames[top[0]], steps[top[0]], kProfNames[top[1]], steps[top[1]], kProfNames[top[2]], steps[top[2]]);
}
void* ServerUpdateWrap(void* a, void* b, void* c, void* d) {
    ReadCacheTick();
    double t0 = QpcNow(), steps[kProfSteps] = {};
    void* r = g_origServerUpdate(a, b, c, d);
    double t = QpcNow();
    steps[kProfSteps - 1] = (t - t0) * 1000.0;
    void (*const fns[kProfSteps - 1])() = {MovePuppet, WalkPuppet, AttractTick, NetTick, AnimProbeTick, CtrlInfoTick, CompDiffTick, MsgLogTick, DwatchTick,
        LayerLogTick, PlayLogTick, SwordTick, TagTick, NpcLogTick, NpcProbeTick, NpcSyncTick, NpcAnimTick, InputMirrorTick, StateLogTick, AnimTick};
    for (int i = 0; i < kProfSteps - 1; ++i) { fns[i](); double u = QpcNow(); steps[i] = (u - t) * 1000.0; t = u; }
    if (g_frameProf) {
        double ours = (t - t0) * 1000.0 - steps[kProfSteps - 1];
        double gap = g_profLastStart ? (t0 - g_profLastStart) * 1000.0 : 0;
        g_profLastStart = t0;
        ++g_profFrames;
        if (gap > g_profMaxGap) g_profMaxGap = gap;
        if (steps[kProfSteps - 1] > g_profMaxGame) g_profMaxGame = steps[kProfSteps - 1];
        if (ours > g_profMaxOurs) g_profMaxOurs = ours;
        for (int i = 0; i < kProfSteps; ++i) if (steps[i] > g_profStepMax[i]) g_profStepMax[i] = steps[i];
        if (gap > kProfHitchMs) { ++g_profHitches; if (++g_profLines <= 400) ProfReport(gap, steps[kProfSteps - 1], ours, steps); }
        if (t0 >= g_profNextSummary) {
            if (g_profNextSummary) {
                int worst = 0;
                for (int i = 1; i < kProfSteps - 1; ++i) if (g_profStepMax[i] > g_profStepMax[worst]) worst = i;
                Log(L"FRAMEPROF 10 s: %ld updates, %ld hitches, longest gap %.0f ms, longest game update %.1f ms, longest mod time %.2f ms (slowest step %S %.2f ms); %ld memory queries",
                    g_profFrames, g_profHitches, g_profMaxGap, g_profMaxGame, g_profMaxOurs, kProfNames[worst], g_profStepMax[worst], InterlockedExchange(&g_readQueries, 0));
            }
            g_profNextSummary = t0 + 10.0;
            g_profFrames = g_profHitches = 0; g_profMaxGap = g_profMaxGame = g_profMaxOurs = 0;
            memset(g_profStepMax, 0, sizeof(g_profStepMax));
        }
    }
    return r;
}

// Replace one function pointer (e.g. a vtable slot) that must currently hold `expected`.
bool InstallSlotHook(ULONG_PTR slot, ULONG_PTR expected, void* hook, void** orig) {
    ULONG_PTR cur = 0;
    if (!Rd(slot, &cur) || cur != expected) { Log(L"MOVETEST slot hook NOT installed: %p holds %p, expected %p", (void*)slot, (void*)cur, (void*)expected); return false; }
    *orig = (void*)cur;
    DWORD old = 0;
    if (!VirtualProtect((void*)slot, 8, PAGE_READWRITE, &old)) { Log(L"MOVETEST slot hook NOT installed: VirtualProtect"); return false; }
    InterlockedExchangePointer((void**)slot, hook);
    VirtualProtect((void*)slot, 8, old, &old);
    Log(L"MOVETEST slot hook installed at %s (original %s)", Frame(slot).c_str(), Frame(cur).c_str());
    return true;
}

// ---------------------------------------------------------------- stimulus log (logging only; stimlog=1)
// Hooks the entry of CAIStimulusMgr::RegisterStimulus (b0cf30, ~25 direct callers) to learn what the
// owner's G "attract" press registers. The first 17 bytes (push rbp; push rbx; push r14;
// lea rbp,[rsp-70h]; sub rsp,170h: no RIP-relative operands) are copied to a trampoline that jumps back
// to +17; the entry gets "mov rax, wrapper; jmp rax". rax is not an argument and is not read before it is
// written in the original. The wrapper logs caller and descriptor, then calls the original unchanged.
// Logs at most 6 calls per distinct caller (footprints etc. are frequent) and every 1000th call overall.
constexpr ULONG_PTR kRvaRegisterStimulus = 0xB0CF30;
const BYTE kStimPrologue[17] = {0x40, 0x55, 0x53, 0x41, 0x56, 0x48, 0x8D, 0x6C, 0x24, 0x90, 0x48, 0x81, 0xEC, 0x70, 0x01, 0x00, 0x00};
typedef int (*RegStim_t)(void*, ULONG_PTR*);
RegStim_t g_stimTramp = nullptr;
SRWLOCK g_stimLock = SRWLOCK_INIT;
ULONG_PTR g_stimCallers[64] = {};
LONG g_stimCounts[64] = {};
volatile LONG g_stimTotal = 0;

// attracttest: learn the Attract stimulus type. The player's presence stimuli are registered from
// bea3b0 (return address exe+BEA53A) with Talion as source and no target. Types seen in the first 3 s
// after the first one are "normal"; the first different type afterwards is taken as Attract (launch 20).
bool g_attractEnabled = false;
ULONG_PTR g_presenceTypes[8] = {};
int g_presenceTypeCount = 0;
ULONGLONG g_presenceT0 = 0;
volatile ULONG_PTR g_attractType = 0;
constexpr ULONG_PTR kRvaPresenceCaller = 0xBEA53A;

void LearnAttract(ULONG_PTR caller, const ULONG_PTR* q, ULONG_PTR playerEng) {
    if (!g_attractEnabled || g_attractType || caller != g_exeBase + kRvaPresenceCaller || !playerEng || q[4] != playerEng || !q[0] || q[11]) return;
    ULONGLONG now = GetTickCount64();
    if (!g_presenceT0) g_presenceT0 = now;
    for (int i = 0; i < g_presenceTypeCount; ++i) if (g_presenceTypes[i] == q[0]) return;
    if (now - g_presenceT0 < 3000) {
        if (g_presenceTypeCount < 8) g_presenceTypes[g_presenceTypeCount++] = q[0];
        Log(L"ATTRACTTEST normal player presence type %p", (void*)q[0]);
        return;
    }
    g_attractType = q[0];
    Log(L"ATTRACTTEST learned attract type %p (first new player presence type)", (void*)q[0]);
}

int StimWrap(void* mgr, ULONG_PTR* desc) {
    ULONG_PTR caller = (ULONG_PTR)_ReturnAddress();
    LONG total = InterlockedIncrement(&g_stimTotal);
    LONG n = 0;
    AcquireSRWLockExclusive(&g_stimLock);
    for (int i = 0; i < 64; ++i) {
        if (g_stimCallers[i] == caller || g_stimCallers[i] == 0) { g_stimCallers[i] = caller; n = ++g_stimCounts[i]; break; }
    }
    ReleaseSRWLockExclusive(&g_stimLock);
    int r = g_stimTramp(mgr, desc);
    ULONG_PTR q[16] = {};
    SafeCopy(q, desc, sizeof(q));
    // Descriptor (from launch 19): +0x00 type record, +0x20 source engine object, +0x28 position, +0x58 target.
    ULONG_PTR b = 0, player = 0, peng = 0;
    bool fromPlayer = g_exeBase && q[0] && Rd(g_exeBase + kRvaPlayersBegin, &b) && Rd(b, &player) && Rd(player + 8, &peng) && peng && q[4] == peng;
    if (fromPlayer) LearnAttract(caller, q, peng);
    static volatile LONG playerLogs = 0;
    if (fromPlayer ? InterlockedIncrement(&playerLogs) <= 300 : (n && (n <= 6 || total % 1000 == 0))) {
        float pos[3] = {};
        memcpy(pos, (BYTE*)q + 0x28, sizeof(pos));
        Log(L"STIM%s #%ld from%s (call %ld from it) -> %d; type %p source %p target %p; pos (%.2f %.2f %.2f); q7..15 %llX %llX %llX %llX %llX %llX %llX %llX %llX",
            fromPlayer ? L" PLAYER" : L"", total, Frame(caller).c_str(), n, r, (void*)q[0], (void*)q[4], (void*)q[11], pos[0], pos[1], pos[2],
            q[7], q[8], q[9], q[10], q[11], q[12], q[13], q[14], q[15]);
    }
    return r;
}

// ---------------------------------------------------------------- attract test (CHANGES GAME BEHAVIOUR; attracttest=1)
// Needs stimlog=1 (to learn the type), spawntest=1, brandtest=1. Once the attract type is known and the
// puppet exists, every 3 s for 90 s: removes the previous test stimulus (b0be50) and registers a new one
// of the attract type through RegisterStimulus, built exactly like bea3b0 builds the player's presence
// stimulus (source = Talion, temporarily linked into his weak-reference list and unlinked afterwards),
// but at a point 300 units (~3 m) beside Talion instead of at his feet. Target left empty, as the game does.
constexpr ULONG_PTR kRvaStimMgr = 0x19855E8, kRvaStimRemove = 0xB0BE50, kRvaWeakRefVtbl = 0x13DDF90;
typedef void (*StimRemove_t)(void*, int);
bool g_attractDone = false;
ULONGLONG g_attractNext = 0, g_attractT0 = 0;
int g_attractHandle = 0, g_attractCount = 0;

bool SafeRegister(void* mgr, BYTE* d, int* h) {
    __try { *h = ((RegStim_t)(g_exeBase + kRvaRegisterStimulus))(mgr, (ULONG_PTR*)d); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
bool SafeRemove(void* mgr, int h) {
    __try { ((StimRemove_t)(g_exeBase + kRvaStimRemove))(mgr, h); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

void AttractTick() {
    if (!g_attractEnabled || g_attractDone || !g_attractType || !g_puppetObj || !g_exeBase) return;
    ULONGLONG now = GetTickCount64();
    if (now < g_attractNext) return;
    g_attractNext = now + 3000;
    if (!g_attractT0) g_attractT0 = now;
    ULONG_PTR mgr = 0, b = 0, player = 0, peng = 0;
    float pxf[7] = {}, cur[7] = {};
    if (!Rd(g_exeBase + kRvaStimMgr, &mgr) || !mgr) return;
    if (!SameLive(g_puppetObj, g_exeBase + kRvaNpcVtbl, g_puppetEng)) { g_attractDone = true; Log(L"ATTRACTTEST stopped: puppet no longer the same live NPC"); return; }
    if (g_attractHandle > 0) { SafeRemove((void*)mgr, g_attractHandle); g_attractHandle = 0; }
    if (now - g_attractT0 >= 90000) { g_attractDone = true; ReadXf(g_puppetEng, cur); Log(L"ATTRACTTEST finished after %d stimuli; puppet at (%.2f %.2f %.2f)", g_attractCount, cur[0], cur[1], cur[2]); return; }
    if (!Rd(g_exeBase + kRvaPlayersBegin, &b) || !Rd(b, &player) || !Rd(player + 8, &peng) || !ReadXf(peng, pxf)) return;
    BYTE flags = 0;
    if (!Rd(peng + 0x5C, &flags) || (flags & 0x10)) return;  // bea3b0 does not link such sources either
    BYTE d[0x90] = {};
    float pos[3] = {pxf[0] + 300.0f, pxf[1], pxf[2]}, one = 1.0f;
    int on = 1;
    *(ULONG_PTR*)(d + 0x00) = g_attractType;
    *(ULONG_PTR*)(d + 0x08) = g_exeBase + kRvaWeakRefVtbl;
    *(ULONG_PTR*)(d + 0x20) = peng;
    memcpy(d + 0x28, pos, 12);
    *(ULONG_PTR*)(d + 0x38) = player + 0x48;
    *(ULONG_PTR*)(d + 0x40) = g_exeBase + kRvaWeakRefVtbl;
    *(BYTE**)(d + 0x48) = d + 0x48;  // empty target reference (self-loop), as in bea3b0
    *(BYTE**)(d + 0x50) = d + 0x48;
    memcpy(d + 0x60, &one, 4);
    memcpy(d + 0x68, &on, 4);
    // Link the source reference node (+0x10) into Talion's list exactly as bea3b0 does, then unlink.
    ULONG_PTR* node = (ULONG_PTR*)(d + 0x10);
    node[0] = peng + 0x28;
    node[1] = *(ULONG_PTR*)(peng + 0x30);
    *(ULONG_PTR*)node[1] = (ULONG_PTR)node;
    *(ULONG_PTR*)(peng + 0x30) = (ULONG_PTR)node;
    int h = -1;
    bool ok = SafeRegister((void*)mgr, d, &h);
    *(ULONG_PTR*)(node[0] + 8) = node[1];
    *(ULONG_PTR*)node[1] = node[0];
    if (!ok) { g_attractDone = true; Log(L"ATTRACTTEST stopped: RegisterStimulus RAISED AN EXCEPTION"); return; }
    g_attractHandle = h;
    ++g_attractCount;
    ReadXf(g_puppetEng, cur);
    float dx = cur[0] - pos[0], dz = cur[2] - pos[2];
    Log(L"ATTRACTTEST #%d t=%.0f handle %d at (%.2f %.2f %.2f); player (%.2f %.2f %.2f) puppet (%.2f %.2f %.2f) puppet-point %.0f",
        g_attractCount, (now - g_attractT0) / 1000.0, h, pos[0], pos[1], pos[2], pxf[0], pxf[1], pxf[2], cur[0], cur[1], cur[2], sqrt(dx * dx + dz * dz));
}

// Entry hook for a function whose first `len` bytes equal `prologue` and are position-independent.
bool InstallEntryHook(ULONG_PTR fn, const BYTE* prologue, int len, void* hook, void** tramp) {
    BYTE cur[32] = {};
    if (len < 12 || len > 24 || !SafeCopy(cur, (const void*)fn, len) || memcmp(cur, prologue, len) != 0) {
        Log(L"STIMLOG entry hook NOT installed: bytes at %p do not match this build", (void*)fn);
        return false;
    }
    BYTE* t = (BYTE*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!t) { Log(L"STIMLOG entry hook NOT installed: VirtualAlloc"); return false; }
    memcpy(t, prologue, len);
    ULONG_PTR back = fn + len;
    BYTE jmpBack[12] = {0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0};
    memcpy(jmpBack + 2, &back, 8);
    memcpy(t + len, jmpBack, 12);
    FlushInstructionCache(GetCurrentProcess(), t, len + 12);
    *tramp = t;
    BYTE patch[24];
    memset(patch, 0xCC, sizeof(patch));
    BYTE jmpHook[12] = {0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0};
    memcpy(jmpHook + 2, &hook, 8);
    memcpy(patch, jmpHook, 12);
    DWORD old = 0;
    if (!VirtualProtect((void*)fn, len, PAGE_EXECUTE_READWRITE, &old)) { Log(L"STIMLOG entry hook NOT installed: VirtualProtect"); return false; }
    memcpy((void*)fn, patch, len);
    VirtualProtect((void*)fn, len, old, &old);
    FlushInstructionCache(GetCurrentProcess(), (void*)fn, len);
    Log(L"STIMLOG entry hook installed at %s (trampoline %p)", Frame(fn).c_str(), t);
    return true;
}

// Executable page within +-2 GB of `nearAddr` (for a rel32 CALL to reach it).
BYTE* NearAlloc(ULONG_PTR nearAddr) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    ULONG_PTR g = si.dwAllocationGranularity, base = nearAddr & ~(g - 1);
    for (ULONG_PTR d = g * 16; d < 0x70000000; d += g) {
        for (int s = -1; s <= 1; s += 2) {
            if (s < 0 && base < d + 0x10000) continue;
            void* p = VirtualAlloc((void*)(s < 0 ? base - d : base + d), 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (p) return (BYTE*)p;
        }
    }
    return nullptr;
}

// Redirect one CALL rel32 at `site` (which must currently call `expectedTarget`) to `hook`.
bool InstallCallHook(ULONG_PTR site, ULONG_PTR expectedTarget, void* hook, void** orig) {
    BYTE ins[5] = {};
    if (!SafeCopy(ins, (const void*)site, 5) || ins[0] != 0xE8) { Log(L"SPAWNTEST call hook NOT installed: no CALL at %p", (void*)site); return false; }
    LONG rel = 0;
    memcpy(&rel, ins + 1, 4);
    ULONG_PTR target = site + 5 + (LONG_PTR)rel;
    if (target != expectedTarget) { Log(L"SPAWNTEST call hook NOT installed: CALL at %p goes to %p, expected %p", (void*)site, (void*)target, (void*)expectedTarget); return false; }
    BYTE* t = NearAlloc(site);
    if (!t) { Log(L"SPAWNTEST call hook NOT installed: no memory near the call site"); return false; }
    LONG_PTR dist = (LONG_PTR)t - (LONG_PTR)(site + 5);
    if (dist > 0x7FFFFFF0LL || dist < -0x7FFFFFF0LL) { VirtualFree(t, 0, MEM_RELEASE); Log(L"SPAWNTEST call hook NOT installed: trampoline out of reach"); return false; }
    BYTE stub[12] = {0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0};  // mov rax, hook; jmp rax
    memcpy(stub + 2, &hook, 8);
    memcpy(t, stub, sizeof(stub));
    FlushInstructionCache(GetCurrentProcess(), t, sizeof(stub));
    *orig = (void*)target;
    LONG nrel = (LONG)dist;
    DWORD old = 0;
    if (!VirtualProtect((void*)(site + 1), 4, PAGE_EXECUTE_READWRITE, &old)) { Log(L"SPAWNTEST call hook NOT installed: VirtualProtect"); return false; }
    memcpy((void*)(site + 1), &nrel, 4);
    VirtualProtect((void*)(site + 1), 4, old, &old);
    FlushInstructionCache(GetCurrentProcess(), (void*)site, 5);
    Log(L"SPAWNTEST call hook installed at %s -> trampoline %p (original %s)", Frame(site).c_str(), t, Frame(target).c_str());
    return true;
}

// ---------------------------------------------------------------- config & startup
// Profile for running a second copy (env SOMGUARD_PROFILE, 1-8 letters/digits): a key "<key>_<profile>"
// in the ini overrides "<key>" (e.g. sandbox_B, net_port_B). Anything else in the variable is ignored.
std::wstring g_profile;
std::wstring IniRaw(const std::wstring& file, const std::wstring& key) {
    wchar_t buf[2048];
    GetPrivateProfileStringW(L"guard", key.c_str(), L"\x01", buf, (DWORD)_countof(buf), file.c_str());
    return buf;
}
std::wstring Ini(const std::wstring& file, const wchar_t* key) {
    if (!g_profile.empty()) {
        std::wstring v = IniRaw(file, std::wstring(key) + L"_" + g_profile);
        if (v != L"\x01") return v;
    }
    std::wstring v = IniRaw(file, key);
    return v == L"\x01" ? L"" : v;
}

std::wstring DllDir(HMODULE self) {
    wchar_t p[MAX_PATH * 2];
    GetModuleFileNameW(self, p, (DWORD)_countof(p));
    std::wstring s = p;
    return s.substr(0, s.find_last_of(L'\\'));
}

std::wstring RegString(HKEY root, const wchar_t* sub, const wchar_t* val) {
    wchar_t buf[MAX_PATH * 2];
    DWORD sz = sizeof(buf);
    if (RegGetValueW(root, sub, val, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, nullptr, buf, &sz) != ERROR_SUCCESS) return L"";
    return buf;  // RegGetValueW expands REG_EXPAND_SZ
}

std::wstring Sha256File(const std::wstring& path, ULONGLONG* sizeOut) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return L"";
    LARGE_INTEGER sz{};
    GetFileSizeEx(f, &sz);
    if (sizeOut) *sizeOut = (ULONGLONG)sz.QuadPart;
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hh = nullptr;
    std::wstring out;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptCreateHash(alg, &hh, nullptr, 0, nullptr, 0, 0) == 0) {
        std::vector<BYTE> buf(1 << 20);
        DWORD rd = 0;
        while (ReadFile(f, buf.data(), (DWORD)buf.size(), &rd, nullptr) && rd) BCryptHashData(hh, buf.data(), rd, 0);
        BYTE dig[32];
        if (BCryptFinishHash(hh, dig, 32, 0) == 0) {
            wchar_t hex[65];
            for (int i = 0; i < 32; ++i) swprintf_s(hex + i * 2, 3, L"%02x", dig[i]);
            out = hex;
        }
    }
    if (hh) BCryptDestroyHash(hh);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(f);
    return out;
}

void OpenLog(const std::wstring& dir) {
    CreateDirectoryW(dir.c_str(), nullptr);
    std::wstring p = dir + L"\\somguard.log";
    g_log = CreateFileW(p.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
}

void Startup(HMODULE self) {
    g_t0 = GetTickCount64();
    wchar_t env[MAX_PATH * 2];
    g_testMode = GetEnvironmentVariableW(L"SOMGUARD_TEST", env, (DWORD)_countof(env)) && wcscmp(env, L"1") == 0;
    std::wstring ini;
    if (g_testMode) {
        if (!GetEnvironmentVariableW(L"SOMGUARD_INI", env, (DWORD)_countof(env))) TerminateProcess(GetCurrentProcess(), kExitConfig);
        ini = env;
    } else {
        ini = DllDir(self) + L"\\somguard.ini";
    }
    if (GetEnvironmentVariableW(L"SOMGUARD_PROFILE", env, (DWORD)_countof(env))) {
        std::wstring p = env;
        bool okp = !p.empty() && p.size() <= 8;
        for (wchar_t c : p) okp = okp && iswalnum(c);
        if (okp) { g_profile = p; g_profileStore = p; }
    }
    std::wstring mode = Ini(ini, L"mode");
    g_modMode = !g_testMode && mode == L"mod";
    g_sandbox = Ini(ini, L"sandbox");
    if (g_modMode && g_sandbox.empty()) g_sandbox = DllDir(self) + L"\\somcoop\\coop";
    while (!g_sandbox.empty() && (g_sandbox.back() == L'\\' || g_sandbox.back() == L'/')) g_sandbox.pop_back();
    if (g_sandbox.empty() || (mode != (g_testMode ? L"test" : L"game") && !g_modMode)) TerminateProcess(GetCurrentProcess(), kExitConfig);
    if (g_modMode) {
        CreateDirectoryW((DllDir(self) + L"\\somcoop").c_str(), nullptr);
        // Steam starts an invited player's game with "+connect_lobby <lobby id>".
        const wchar_t* cl = GetCommandLineW();
        const wchar_t* k = cl ? wcsstr(cl, L"+connect_lobby") : nullptr;
        if (k) g_joinLobby = _wcstoui64(k + wcslen(L"+connect_lobby"), nullptr, 10);
        g_modRedirect = g_joinLobby != 0;
    }
    CreateDirectoryW(g_sandbox.c_str(), nullptr);
    CreateDirectoryW((g_sandbox + L"\\cloud").c_str(), nullptr);
    OpenLog(g_sandbox);
    Log(L"---- somguard start, mode=%s, ini=%s, profile=%s", mode.c_str(), ini.c_str(), g_profile.empty() ? L"(none)" : g_profile.c_str());
    BuildDeviceTable();
    g_allowedRoot = Normalize(Ini(ini, L"allowed_root"));
    if (g_modMode) {   // the game's install folder (the dll sits in its x64 folder)
        std::wstring d = DllDir(self);
        g_allowedRoot = Normalize(d.substr(0, d.find_last_of(L'\\')));
        Log(L"mod mode: install %s, session %s%s", g_allowedRoot.c_str(), g_sandbox.c_str(),
        g_joinLobby ? L", invited (lobby from the command line)" : L"; not started by an invite (no +connect_lobby)");
    }
    g_sandboxNorm = Normalize(g_sandbox);
    if (g_allowedRoot.size() < 4) Fatal(kExitConfig, L"allowed_root missing");

    for (int i = 1; i <= 32; ++i) {
        wchar_t key[16];
        swprintf_s(key, L"protect%d", i);
        std::wstring v = Ini(ini, key);
        if (!v.empty()) g_protected.push_back(Normalize(v));
    }

    if (!g_testMode) {
        wchar_t exe[MAX_PATH * 2];
        GetModuleFileNameW(nullptr, exe, (DWORD)_countof(exe));
        std::wstring exeNorm = Normalize(exe);
        if (!Under(exeNorm, g_allowedRoot) || (!g_modMode && exeNorm.find(L"\\steamapps\\") != std::wstring::npos))
            Fatal(kExitLocation, L"exe %s is outside allowed_root %s or inside a Steam library", exe, g_allowedRoot.c_str());
        ULONGLONG size = 0;
        std::wstring hash = Sha256File(exe, &size);
        if (size != _wcstoui64(Ini(ini, L"exe_size").c_str(), nullptr, 10) || _wcsicmp(hash.c_str(), Ini(ini, L"exe_sha256").c_str()) != 0) {
            if (g_modMode) {   // owner's choice: on another build the mod stays off and the game runs normally
                g_modOff = true;
                Log(L"mod OFF: unknown exe build (size %llu sha256 %s); the game runs without co-op", size, hash.c_str());
                return;
            }
            Fatal(kExitExe, L"unknown exe build: size %llu sha256 %s", size, hash.c_str());
        }
        std::wstring exeDir = std::wstring(exe).substr(0, std::wstring(exe).find_last_of(L'\\'));
        char appid[32] = {};
        HANDLE f = CreateFileW((exeDir + L"\\steam_appid.txt").c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        DWORD rd = 0;
        if (f != INVALID_HANDLE_VALUE) { ReadFile(f, appid, sizeof(appid) - 1, &rd, nullptr); CloseHandle(f); }
        if (!g_modMode) {   // the lab copy is started directly; an installed mod is started by Steam
            if (strtoul(appid, nullptr, 10) != 241930) Fatal(kExitAppId, L"steam_appid.txt missing or not 241930");
            SetEnvironmentVariableW(L"SteamAppId", L"241930");
            SetEnvironmentVariableW(L"SteamGameId", L"241930");
        }

        // Real locations that must never be written, derived at runtime.
        std::wstring docs = RegString(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders", L"Personal");
        std::wstring steam = RegString(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"SteamPath");
        if (docs.empty() || steam.empty()) Fatal(kExitRealPaths, L"cannot derive Documents (%s) or Steam path (%s)", docs.c_str(), steam.c_str());
        if (!g_modMode) {
            g_protected.push_back(Normalize(docs + L"\\WB Games"));
            g_protected.push_back(Normalize(steam + L"\\userdata"));
            if (GetEnvironmentVariableW(L"LOCALAPPDATA", env, (DWORD)_countof(env))) g_protected.push_back(Normalize(std::wstring(env) + L"\\WB Games"));
        } else if (g_modRedirect) {
            g_protected.push_back(Normalize(steam + L"\\userdata"));   // invited: the real save must stay as it is
        } else {
            g_userdataLate = Normalize(steam + L"\\userdata");   // protected if this game joins with a room code
        }
    }
    for (auto& p : g_protected) {
        if (Under(g_sandboxNorm, p) || Under(p, g_sandboxNorm)) Fatal(kExitSandbox, L"sandbox %s overlaps protected %s", g_sandboxNorm.c_str(), p.c_str());
        Log(L"protected: %s", p.c_str());
    }
    if (!Under(g_sandboxNorm, g_allowedRoot)) Fatal(kExitSandbox, L"sandbox must be inside allowed_root");

    InstallNtHooks();

    if (!g_testMode) {
        HMODULE exe = GetModuleHandleW(nullptr);
        bool ok = PatchIat(exe, "steam_api64.dll", "SteamRemoteStorage", 0, (void*)&Hk_SteamRemoteStorage, (void**)&o_SteamRemoteStorage) &&
                  PatchIat(exe, "steam_api64.dll", "SteamAPI_RestartAppIfNecessary", 0, (void*)&Hk_RestartApp, (void**)&o_RestartApp) &&
                  PatchIat(exe, "SHELL32.dll", "SHGetFolderPathA", 0, (void*)&Hk_SHGetFolderPathA, (void**)&o_SHGetFolderPathA);
        if (!ok) Fatal(kExitImport, L"could not patch SteamRemoteStorage / RestartAppIfNecessary / SHGetFolderPathA imports");
        if (Ini(ini, L"block_network") == L"1") {
            int n = 0;
            n += PatchIat(exe, "WS2_32.dll", nullptr, 4, (void*)&Hk_connect, (void**)&o_connect);
            n += PatchIat(exe, "WS2_32.dll", nullptr, 20, (void*)&Hk_sendto, (void**)&o_sendto);
            n += PatchIat(exe, "WS2_32.dll", "getaddrinfo", 0, (void*)&Hk_getaddrinfo, (void**)&o_getaddrinfo);
            n += PatchIat(exe, "WS2_32.dll", nullptr, 52, (void*)&Hk_gethostbyname, (void**)&o_gethostbyname);
            if (n != 4) Fatal(kExitImport, L"network imports: patched %d of 4", n);
            Log(L"network: exe's connect/sendto/getaddrinfo/gethostbyname limited to loopback");
        }
        if (!g_profile.empty()) {
            if (!PatchIat(exe, "KERNEL32.dll", "CreateMutexW", 0, (void*)&Hk_CreateMutexW, (void**)&o_CreateMutexW))
                Fatal(kExitImport, L"profile %s: could not patch CreateMutexW", g_profile.c_str());
            Log(L"profile %s: single-instance mutex will be renamed", g_profile.c_str());
        }
        Log(L"import patches installed; exe build verified");
        // Session window: a game Steam did not start from an invite asks how to play before it reads its save.
        if (!g_joinLobby && Ini(ini, L"session_ui") == L"1") {   // the lab copy (game mode, sandboxed saves) shows it too, for testing
            g_sessionEvt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            HANDLE th = g_sessionEvt ? CreateThread(nullptr, 0, SessionThread, self, 0, nullptr) : nullptr;
            if (th) { CloseHandle(th); g_sessionUi = true; Log(L"SESSION window shown: the game waits until the player chooses Play alone, Host or Join"); }
            else Log(L"SESSION window could not be created; the game starts as before (Steam invites)");
        }
        g_exeBase = (ULONG_PTR)exe;
        if (Ini(ini, L"crashlog") == L"1") {
            AddVectoredExceptionHandler(1, &CrashLogHandler);
            Log(L"CRASHLOG handler installed (logs, never handles)");
        }
        if (Ini(ini, L"quitclean") == L"1") {
            g_quitClean = InstallEntryHook(g_exeBase + kRvaDoExit, kDoExitPrologue, 15, (void*)&DoExitWrap, (void**)&g_doExitTramp);
            Log(L"QUITCLEAN %s", g_quitClean ? L"on: with the partner's controller, quitting skips the exe's static destructors" : L"NOT enabled: the hook could not be installed");
        }
        if (Ini(ini, L"spawnlog") == L"1") {
            for (int i = 0; i < 2; ++i) InstallSpawnHook(i, g_exeBase + g_spawn[i].descRva, g_exeBase + g_spawn[i].createRva);
        }
        if (Ini(ini, L"stimlog") == L"1")
            InstallEntryHook(g_exeBase + kRvaRegisterStimulus, kStimPrologue, 17, (void*)&StimWrap, (void**)&g_stimTramp);
        if (Ini(ini, L"spawntest") == L"1") {
            g_brandPuppet = Ini(ini, L"brandtest") == L"1";
            g_talionLook = Ini(ini, L"talionlook") == L"1";
            g_lookKeep = Ini(ini, L"talionlook_keep") == L"1";
            g_lookHybrid = Ini(ini, L"talionlook_hybrid") == L"1";
            g_lookModel = Ini(ini, L"talionlook_model") == L"1";
            g_secondTalion = Ini(ini, L"secondtalion") == L"1";
            g_secondTalionAnim = Ini(ini, L"secondtalion_anim") == L"1";
            g_animProbe = Ini(ini, L"animprobe") == L"1" && g_secondTalion;
            if (Ini(ini, L"animprobe") == L"1" && !g_secondTalion) Log(L"ANIMPROBE not enabled: needs secondtalion=1");
            g_ctrlInfo = Ini(ini, L"ctrlinfo") == L"1" && g_secondTalion;
            if (Ini(ini, L"ctrlinfo") == L"1" && !g_secondTalion) Log(L"CTRLINFO not enabled: needs secondtalion=1");
            g_msgLog = Ini(ini, L"msglog") == L"1" && g_secondTalion && !g_animProbe;
            if (Ini(ini, L"msglog") == L"1" && !g_msgLog) Log(L"MSGLOG not enabled: needs secondtalion=1 and animprobe=0");
            g_animTick = Ini(ini, L"animtick") == L"1" && g_secondTalionAnim;
            if (Ini(ini, L"animtick") == L"1" && !g_secondTalionAnim) Log(L"ANIMTICK not enabled: needs secondtalion_anim=1");
            g_animParams = Ini(ini, L"animparams") == L"1" && g_animTick;
            g_animCal = Ini(ini, L"animcal") == L"1" && g_animParams;
            g_animMirror = Ini(ini, L"animmirror") == L"1" && g_animTick;
            if (Ini(ini, L"animmirror") == L"1" && !g_animTick) Log(L"ANIMMIRROR not enabled: needs animtick=1");
            if (Ini(ini, L"animcal") == L"1" && !g_animParams) Log(L"ANIMCAL not enabled: needs animparams=1");
            if (Ini(ini, L"animparams") == L"1" && !g_animTick) Log(L"ANIMPARAMS not enabled: needs animtick=1");
            { std::wstring rs = Ini(ini, L"anim_runspeed"); if (!rs.empty() && rs != L"\x01") { float v = (float)_wtof(rs.c_str()); if (v > 1.0f && v < 100000.0f) g_animRunSpeed = v; } }
            g_dwatch = Ini(ini, L"dwatch") == L"1" && g_secondTalion;
            {   // dwatch_offsets=890+898, dwatch_seconds=90
                std::wstring o = Ini(ini, L"dwatch_offsets"), sec = Ini(ini, L"dwatch_seconds");
                for (size_t pos = 0; !o.empty() && pos < o.size() && g_dwatchNOffs < 4;) {
                    size_t e = o.find(L'+', pos);
                    std::wstring part = o.substr(pos, e == std::wstring::npos ? std::wstring::npos : e - pos);
                    ULONG_PTR v = (ULONG_PTR)wcstoull(part.c_str(), nullptr, 16);
                    if (v && v < 0x10000 && (v & 3) == 0) g_dwatchOffs[g_dwatchNOffs++] = v;
                    if (e == std::wstring::npos) break;
                    pos = e + 1;
                }
                int secs = sec.empty() ? 0 : _wtoi(sec.c_str());
                if (secs > 0 && secs <= 600) g_dwatchSecs = secs;
            }
            g_layerLog = Ini(ini, L"layerlog") == L"1";
            if (Ini(ini, L"statelog") == L"1") { g_stateLog = true; g_paramGet = (ParamGet_t)(g_exeBase + kRvaParamGet); Log(L"STATELOG on (logging only)"); }
            if (Ini(ini, L"playlog") == L"1") {
                g_playLog = InstallEntryHook(g_exeBase + kRvaPlayAnim, kPlayPrologue, 14, (void*)&PlayWrap, (void**)&g_playTramp);
                Log(L"PLAYANIM %s", g_playLog ? L"hook on 79f150 installed (logging only)" : L"NOT enabled: the hook could not be installed");
                if (g_playLog && (Ini(ini, L"playnet") == L"1" || Ini(ini, L"playmirror") == L"1")) g_sheathFn = (Sheath_t)(g_exeBase + kRvaSheath);
                if (g_playLog && Ini(ini, L"playnet") == L"1") {
                    g_playNet = true;
                    g_reqInit = (ReqInit_t)(g_exeBase + kRvaReqInit);
                    g_prePlay = (PrePlay_t)(g_exeBase + kRvaPrePlay);
                    Log(L"PLAYNET on: this player's named animations are sent to the partner and theirs are replayed here");
                }
                if (g_playLog && Ini(ini, L"playmirror") == L"1") {
                    g_playMirror = true;
                    g_reqInit = (ReqInit_t)(g_exeBase + kRvaReqInit);
                    g_prePlay = (PrePlay_t)(g_exeBase + kRvaPrePlay);
                    Log(L"PLAYMIRROR on: the second Talion replays the real Talion's named animations");
                }
                if (g_playLog && (Ini(ini, L"assetmirror") == L"1" || Ini(ini, L"assetnet") == L"1")) {
                    std::wstring pre = Ini(ini, L"asset_prefixes");
                    if (!pre.empty()) {
                        g_assetPrefixN = 0;
                        size_t pos = 0;
                        while (pos <= pre.size() && g_assetPrefixN < kAssetMaxPrefixes) {
                            size_t e = pre.find(L',', pos);
                            std::wstring one = pre.substr(pos, e == std::wstring::npos ? std::wstring::npos : e - pos);
                            if (!one.empty() && one.size() < 32) { for (size_t k = 0; k <= one.size(); ++k) g_assetPrefixes[g_assetPrefixN][k] = (char)one.c_str()[k]; ++g_assetPrefixN; }
                            if (e == std::wstring::npos) break;
                            pos = e + 1;
                        }
                    }
                    g_assetNameFn = (AssetName_t)(g_exeBase + kRvaAssetName);
                    g_clipByNameFn = (ClipByName_t)(g_exeBase + kRvaClipByName);
                    g_findNodeFn = (FindNode_t)(g_exeBase + kRvaFindNode);
                    if (InstallEntryHook(g_exeBase + kRvaPlayAsset, kAssetPrologue, 19, (void*)&AssetWrap, (void**)&g_assetTramp)) {
                        g_assetMirror = Ini(ini, L"assetmirror") == L"1";
                        g_assetNet = Ini(ini, L"assetnet") == L"1";
                        Log(L"ASSETMIRROR hook on 79f9b0 installed (mirror %d, net %d, %d name prefixes, first \"%S\")", g_assetMirror, g_assetNet, g_assetPrefixN, g_assetPrefixes[0]);
                    } else Log(L"ASSETMIRROR NOT enabled: the hook could not be installed");
                }
            }
            if (Ini(ini, L"npclog") == L"1") { g_npcLog = true; Log(L"NPCLOG on (logging only): the game's NPC table every 2 s"); }
            if (Ini(ini, L"frameprof") == L"1") { g_frameProf = true; Log(L"FRAMEPROF on: hitches over 100 ms and a 10-s summary of update times"); }
            if (Ini(ini, L"npcanim") == L"1") {
                g_npcAnim = true;
                g_paramFind = (ParamFind_t)(g_exeBase + kRvaParamFind); g_paramGet = (ParamGet_t)(g_exeBase + kRvaParamGet);
                Log(L"NPCANIM on (logging only): NPC animation requests and graph inputs");
            }
            if (Ini(ini, L"npcprobe") == L"1") { g_npcProbe = true; Log(L"NPCPROBE on (CHANGES the game): records NPC types, hides one NPC for 30 s, spawns one NPC"); }
            {
                std::wstring role = Ini(ini, L"npcsync");
                if (role == L"auto") { g_npcAuto = true; role = g_joinLobby ? L"join" : L"host"; }   // a room join switches it later
                if (role == L"host") g_npcRole = kNpcRoleHost;
                else if (role == L"join") { g_npcRole = kNpcRoleJoin; g_npcNoSpawn = true; }
                if (g_npcRole) {
                    g_paramFind = (ParamFind_t)(g_exeBase + kRvaParamFind); g_paramGet = (ParamGet_t)(g_exeBase + kRvaParamGet); g_paramSet = (ParamSet_t)(g_exeBase + kRvaParamSet);
                    g_reqInit = (ReqInit_t)(g_exeBase + kRvaReqInit); g_prePlay = (PrePlay_t)(g_exeBase + kRvaPrePlay);
                }
                {
                    std::wstring lost = Ini(ini, L"npc_host_lost_s");
                    if (!lost.empty()) { int v = _wtoi(lost.c_str()); if (v >= 10 && v <= 3600) g_npcHostLostMs = (ULONGLONG)v * 1000; }
                }
                if (g_npcRole) Log(L"NPCSYNC on as %s (phase 1: the host's roaming NPCs shown as puppets on the joining side)", g_npcRole == kNpcRoleHost ? L"HOST" : L"JOINER (own population spawns skipped)");
            }
            if (Ini(ini, L"hitnet") == L"1" || Ini(ini, L"hitlog") == L"1") {
                // Hit relay (phase 2): hook the attack sweep c73a60; hitlog = log the first sweeps only.
                g_assetNameFn = (AssetName_t)(g_exeBase + kRvaAssetName);
                g_weaponValFn = (WeaponVal_t)(g_exeBase + kRvaWeaponValue);
                std::wstring q = Ini(ini, L"hitnet_quiet_ms");
                if (!q.empty()) { int v = _wtoi(q.c_str()); if (v >= 0 && v <= 5000) g_hitQuietMs = (ULONGLONG)v; }
                if (InstallEntryHook(g_exeBase + kRvaSweep, kSweepPrologue, 20, (void*)&HitWrap, (void**)&g_sweepTramp)) {
                    g_hitLog = true;
                    g_hitNet = Ini(ini, L"hitnet") == L"1" && g_npcRole != kNpcRoleOff;   // the link itself is checked on every send
                    g_hitPartner = Ini(ini, L"hitnet_partner") != L"0";
                    Log(L"HITNET hook on c73a60 installed: %s (quiet %llu ms after a hit)", g_hitNet ? L"hits on shared enemies are sent and the partner's are replayed (CHANGES the game)" : L"logging the first sweeps only", g_hitQuietMs);
                } else Log(L"HITNET NOT enabled: the hook could not be installed");
            }
            if (Ini(ini, L"aiseen") == L"1" && g_npcRole == kNpcRoleHost) { g_aiSeen = true; Log(L"AISEEN on (CHANGES the game): the friend's Talion is entered into the world for the AI (state 2, stimuli)"); }
            if (Ini(ini, L"npc_nospawn") == L"1") { g_npcNoSpawn = true; Log(L"NPCPROBE no-spawn on (CHANGES the game): population NPC spawns are skipped, their arguments recorded"); }
            {
                std::wstring sk = Ini(ini, L"tag_skip");
                size_t pos = 0;
                while (!sk.empty() && pos <= sk.size() && g_tagSkipN < 8) {
                    size_t e = sk.find(L',', pos);
                    std::wstring one = sk.substr(pos, e == std::wstring::npos ? std::wstring::npos : e - pos);
                    if (!one.empty() && one.size() < 32) { for (size_t k = 0; k <= one.size(); ++k) g_tagSkip[g_tagSkipN][k] = (char)one.c_str()[k]; ++g_tagSkipN; }
                    if (e == std::wstring::npos) break;
                    pos = e + 1;
                }
                if (g_tagSkipN) Log(L"TAG switches not set on the second Talion: %s", sk.c_str());
                if (Ini(ini, L"second_enter") == L"1") { g_secondEnter = true; g_findNodeFn = (FindNode_t)(g_exeBase + kRvaFindNode); Log(L"SECONDENTER on (lab experiment): the second Talion is teleported in place / given the Teleport node"); }
                if (Ini(ini, L"npc_inputs_hook") == L"1") {   // joiner only; a room join becomes the joiner after the window
                    g_npcInputsHookWanted = true;
                    if (g_npcRole == kNpcRoleJoin) NpcInputsHookInstall();
                }
                if (Ini(ini, L"npc_clips") == L"0") { g_npcClips = false; Log(L"NPCSYNC orc clips off (npc_clips=0)"); }
            }
            if (Ini(ini, L"inputnet") == L"1") {
                g_inputNet = true;
                g_paramGet = (ParamGet_t)(g_exeBase + kRvaParamGet);
                g_paramSet = (ParamSet_t)(g_exeBase + kRvaParamSet);
                Log(L"INPUTNET on: this Talion's changed graph inputs go to the partner; theirs are set on the second Talion");
            }
            if (Ini(ini, L"inputmirror") == L"1") {
                g_inputMirror = true;
                g_paramGet = (ParamGet_t)(g_exeBase + kRvaParamGet);
                g_paramSet = (ParamSet_t)(g_exeBase + kRvaParamSet);
                Log(L"INPUTMIRROR on: the second Talion gets the real Talion's graph inputs (movement ones excepted)");
            }
            if (Ini(ini, L"taglog") == L"1" || Ini(ini, L"tagmirror") == L"1" || Ini(ini, L"tagnet") == L"1") {
                g_setPred = (SetPred_t)(g_exeBase + kRvaSetPred);
                g_predTrue = (void*)(g_exeBase + kRvaPredTrue);
                void* unusedTramp = nullptr;   // the thunk is not relocated: TagWrap calls 785a70 itself
                if (InstallEntryHook(g_exeBase + kRvaSetPredThunk, kTagThunk, 16, (void*)&TagWrap, &unusedTramp)) {
                    g_tagLog = Ini(ini, L"taglog") == L"1";
                    g_tagMirror = Ini(ini, L"tagmirror") == L"1";
                    g_tagNet = Ini(ini, L"tagnet") == L"1";
                    Log(L"TAG hook on 785bb0 installed (log %d, mirror %d, net %d)", g_tagLog, g_tagMirror, g_tagNet);
                } else { g_setPred = nullptr; Log(L"TAG NOT enabled: the hook could not be installed"); }
            }
            if (Ini(ini, L"dwatch") == L"1" && !g_secondTalion) Log(L"DWATCH not enabled: needs secondtalion=1");
            g_postSpawn = Ini(ini, L"postspawn") == L"1" && g_secondTalionAnim;
            if (Ini(ini, L"postspawn") == L"1" && !g_secondTalionAnim) Log(L"POSTSPAWN not enabled: needs secondtalion_anim=1");
            g_compDiff = Ini(ini, L"compdiff") == L"1" && g_secondTalion;
            if (Ini(ini, L"compdiff") == L"1" && !g_secondTalion) Log(L"COMPDIFF not enabled: needs secondtalion=1");
            g_ctrlSlot = Ini(ini, L"ctrlslot") == L"1" && g_secondTalion;
            g_ctrlBind = Ini(ini, L"ctrlbind") == L"1" && g_ctrlSlot;
            if (Ini(ini, L"ctrlbind") == L"1" && !g_ctrlSlot) Log(L"CTRLBIND not enabled: needs ctrlslot=1");
            if (Ini(ini, L"ctrlslot") == L"1" && !g_secondTalion) Log(L"CTRLSLOT not enabled: needs secondtalion=1");
            bool spawnOk = InstallCallHook(g_exeBase + kRvaNpcSpawnCall, g_exeBase + kRvaNpcSpawn, (void*)&NpcSpawnWrap, (void**)&g_origNpcSpawn);
            g_moveEnabled = Ini(ini, L"movetest") == L"1";
            g_walkEnabled = Ini(ini, L"walktest") == L"1";
            g_walkSensesOff = Ini(ini, L"walk_senses_off") == L"1";
            g_attractEnabled = Ini(ini, L"attracttest") == L"1" && g_stimTramp != nullptr;
            if (Ini(ini, L"attracttest") == L"1" && !g_stimTramp) Log(L"ATTRACTTEST not enabled: needs stimlog=1 (entry hook)");
            g_netEnabled = Ini(ini, L"netlink") == L"1";
            if (g_netEnabled && Ini(ini, L"net_transport") == L"steam") {
                std::wstring peer = Ini(ini, L"net_steam_peer"), ch = Ini(ini, L"net_steam_channel");
                g_steamPeer = (peer.empty() || peer == L"") ? 0 : _wcstoui64(peer.c_str(), nullptr, 10);
                if (!ch.empty() && ch != L"") g_steamChannel = (int)wcstol(ch.c_str(), nullptr, 10);
                // A SteamID64 for an individual account is 7656119xxxxxxxxxx (0x0110000100000000 + account id).
                if (g_modMode && g_steamPeer == 0) { g_netSteam = true; Log(L"NETLINK Steam P2P: the peer comes from the Steam lobby (invite)"); }
                else if ((g_steamPeer >> 32) != 0x01100001ull) { g_netEnabled = false; Log(L"NETLINK not enabled: net_steam_peer %s is not an individual SteamID64", peer.c_str()); }
                else g_netSteam = true;
            }
            if (g_netEnabled) {
                std::wstring p = Ini(ini, L"net_port"), pp = Ini(ini, L"net_peer_port");
                if (!p.empty()) g_netPort = (USHORT)wcstoul(p.c_str(), nullptr, 10);
                if (!pp.empty()) g_netPeerPort = (USHORT)wcstoul(pp.c_str(), nullptr, 10);
            }
            if (spawnOk && (g_moveEnabled || g_walkEnabled || g_attractEnabled || g_netEnabled || g_animProbe || g_ctrlInfo || g_compDiff || g_msgLog || g_dwatch || g_animTick || g_layerLog || g_playLog || g_stateLog || g_npcLog || g_npcProbe || g_npcNoSpawn || g_npcRole || g_npcAnim || g_frameProf))
                InstallSlotHook(g_exeBase + kRvaServerVtbl + 9 * 8, g_exeBase + kRvaServerUpdate, (void*)&ServerUpdateWrap, (void**)&g_origServerUpdate);
        }
        if (Ini(ini, L"probe") == L"1") {
            std::wstring d = Ini(ini, L"probe_delay_s");
            if (!d.empty()) g_probeDelayMs = (DWORD)wcstoul(d.c_str(), nullptr, 10) * 1000;
            g_probeRepl = Ini(ini, L"probe_repl") == L"1";
            HANDLE t = CreateThread(nullptr, 0, &ProbeThread, nullptr, 0, nullptr);  // never waited on in DllMain
            if (t) CloseHandle(t);
            Log(L"read-only probe thread started (waits for first cloud write + %lu s, getter call %s)", g_probeDelayMs / 1000,
                g_probeRepl ? L"on" : L"off");
        }
    }
}

}  // namespace

// ---------------------------------------------------------------- test entry points (test mode only)
EXPORT_C void* SomGuardTest_MakeRemoteStorage(void* real) {
    if (!g_testMode) return nullptr;
    InitProxy(real);
    return &g_proxy;
}
EXPORT_C void* SomGuardTest_Hook(const char* name) {
    if (!g_testMode || !name) return nullptr;
    if (!strcmp(name, "connect")) return (void*)&Hk_connect;
    if (!strcmp(name, "sendto")) return (void*)&Hk_sendto;
    if (!strcmp(name, "getaddrinfo")) return (void*)&Hk_getaddrinfo;
    if (!strcmp(name, "gethostbyname")) return (void*)&Hk_gethostbyname;
    if (!strcmp(name, "SHGetFolderPathA")) return (void*)&Hk_SHGetFolderPathA;
    if (!strcmp(name, "RestartApp")) return (void*)&Hk_RestartApp;
    if (!strcmp(name, "CreateMutexW")) return (void*)&Hk_CreateMutexW;
    return nullptr;
}
EXPORT_C int SomGuardTest_SafeRead(ULONG_PTR addr, ULONG_PTR* out) {
    if (!g_testMode) return -1;
    return Rd(addr, out) ? 1 : 0;
}
// Installs spawn hook slot `which` on a fake descriptor; 1 = installed, 0 = refused.
EXPORT_C int SomGuardTest_SpawnHook(int which, void* desc, void* expectedCreate) {
    if (!g_testMode || which < 0 || which > 1) return -1;
    return InstallSpawnHook(which, (ULONG_PTR)desc, (ULONG_PTR)expectedCreate) ? 1 : 0;
}
// Record reading and cloning against a fake field descriptor, for the offline tests.
EXPORT_C ULONG_PTR SomGuardTest_CharModel(ULONG_PTR desc, ULONG_PTR rec) {
    if (!g_testMode) return 0;
    g_charModelDescOverride = desc;
    return CharModelOf(rec);
}
EXPORT_C ULONG_PTR SomGuardTest_CloneModel(ULONG_PTR desc, ULONG_PTR rec, ULONG_PTR model) {
    if (!g_testMode) return 0;
    g_charModelDescOverride = desc;
    return CloneTemplateWithModel(rec, model);
}
EXPORT_C int SomGuardTest_PokeSlot(ULONG_PTR rec, unsigned slot, ULONG_PTR value, ULONG_PTR* old) {
    if (!g_testMode) return -1;
    return PokeSlot(rec, slot, value, old) ? 1 : 0;
}
EXPORT_C int SomGuardTest_FindLink(ULONG_PTR rec, ULONG_PTR target) {
    if (!g_testMode) return -2;
    return FindLinkSlot(rec, target);
}
// Fill-empty-links and restore, for the offline tests: returns filled count * 100 + restore mismatches.
EXPORT_C int SomGuardTest_FillRestore(ULONG_PTR dst, ULONG_PTR src, int restore) {
    if (!g_testMode) return -1;
    int filled = FillEmptyLinks(dst, src, L"test");
    int bad = restore ? RestorePokes() : 0;
    return filled * 100 + bad;
}
EXPORT_C int SomGuardTest_SameLayout(ULONG_PTR a, ULONG_PTR b) { return g_testMode ? (SameLayout(a, b) ? 1 : 0) : -1; }
// Packet validation, for the offline tests.
EXPORT_C int SomGuardTest_ParseNet(const void* buf, int len, unsigned lastSeq) {
    if (!g_testMode) return -1;
    NetPacket p;
    return ParseNetPacket(buf, len, lastSeq, &p) ? 1 : 0;
}
// Parses and returns anim[i] of a valid packet (-2 if invalid).
// Save transfer: op 0 = host: run SaveHostPoll up to n times (returns 1 when done sending), op 1 = guest: handle
// one message (returns 1 when the save is complete and stored), op 2 = reset transfer state.
EXPORT_C int SomGuardTest_SaveXfer(int op, const void* msg, int n) {
    if (!g_testMode) return -1;
    if (op == 0) { for (int i = 0; i < n; ++i) SaveHostPoll(); return g_saveSending ? 0 : 1; }
    if (op == 1) return SaveGuestHandle((const BYTE*)msg, n) ? 1 : 0;
    g_saveOut.clear(); g_saveIn.clear(); g_saveOutOff = 0; g_saveSending = g_saveHaveHdr = g_saveDone = false;
    return 1;
}
// Room codes and the session choice. op 0: encode account a -> writes 9 wchar to p, returns 1. op 1: decode the
// string p -> account (0 if invalid). op 2: HandleP2PRequest from SteamID a with fake networking p -> the peer.
// op 3: SessionChoose(b, a) -> 1. op 4: is path p (normalized) protected now? op 5: reset; b = own SteamID.
// op 6: set the protected-later userdata path to p.
EXPORT_C unsigned long long SomGuardTest_Room(int op, void* p, unsigned long long a, unsigned long long b) {
    if (!g_testMode) return 0;
    switch (op) {
    case 0: RoomEncode((unsigned)a, (wchar_t*)p); return 1;
    case 1: { unsigned id = 0; return RoomDecode((const wchar_t*)p, &id) ? id : 0; }
    case 2: g_steamNet = p; { BYTE m[8]; memcpy(m, &a, 8); HandleP2PRequest(m); } return g_steamPeer;
    case 3: if (!g_sessionEvt) g_sessionEvt = CreateEventW(nullptr, TRUE, FALSE, nullptr); SessionChoose((LONG)b, a); return 1;
    case 4: return ProtectedHit(Normalize((const wchar_t*)p)) ? 1 : 0;
    case 5: g_steamPeer = 0; g_steamSelf = b; g_joinRoom = 0; g_joinLobby = 0; g_soloOnly = g_hostRoom = false; g_modRedirect = false;
            g_sessionChoice = kSessPending; if (g_sessionEvt) ResetEvent(g_sessionEvt); return 1;
    case 6: g_userdataLate = Normalize((const wchar_t*)p); return 1;
    }
    return 0;
}
// Lobby handlers against a fake ISteamMatchmaking: op 0 = set mm, self, joinLobby; 1 = LobbyEnter_t;
// 2 = LobbyChatUpdate_t; 3 = read the peer.
EXPORT_C unsigned long long SomGuardTest_Lobby(int op, void* p, unsigned long long a, unsigned long long b) {
    if (!g_testMode) return 0;
    if (op == 0) { g_mm = p; g_steamSelf = a; g_joinLobby = b; g_steamPeer = 0; g_lobby = 0; g_lobbyJoinSent = false; return 1; }
    if (op == 1) { HandleLobbyEnter((const BYTE*)p); return g_lobby; }
    if (op == 2) { HandleLobbyChat((const BYTE*)p); return g_steamPeer; }
    if (op == 4) { HandleJoinRequested((const BYTE*)p); return g_joinLobby; }   // GameLobbyJoinRequested_t (333)
    return g_steamPeer;
}
// Steam transport against a fake ISteamNetworking: op 0 = set up (net, peer, channel), 1 = send buf/len
// (returns 1 unless the link stopped), 2 = receive into buf/len (NetRecvRaw result), 3 = foreign count.
EXPORT_C long SomGuardTest_SteamNet(int op, void* p, unsigned long long peer, int n) {
    if (!g_testMode) return -100;
    if (op == 0) { g_steamNet = p; g_steamPeer = peer; g_steamChannel = n; g_netSteam = true; g_netDone = false; g_netForeign = 0; return 1; }
    if (op == 1) { NetSendRaw(p, n); return g_netDone ? 0 : 1; }
    if (op == 2) return NetRecvRaw((char*)p, n);
    return g_netForeign;
}
EXPORT_C float SomGuardTest_ParseNetAnim(const void* buf, int len, int i) {
    if (!g_testMode || i < 0 || i > 2) return -3.0f;
    NetPacket p;
    return ParseNetPacket(buf, len, 0, &p) ? p.anim[i] : -2.0f;
}
// Entry-hooks a fake function that starts with the RegisterStimulus prologue; 1 = installed, 0 = refused.
EXPORT_C int SomGuardTest_EntryHook(void* fn) {
    if (!g_testMode) return -1;
    return InstallEntryHook((ULONG_PTR)fn, kStimPrologue, 17, (void*)&StimWrap, (void**)&g_stimTramp) ? 1 : 0;
}
// Hooks a fake vtable slot; 1 = installed, 0 = refused. The wrapper then forwards calls to `expected`.
EXPORT_C int SomGuardTest_SlotHook(void** slot, void* expected) {
    if (!g_testMode) return -1;
    return InstallSlotHook((ULONG_PTR)slot, (ULONG_PTR)expected, (void*)&ServerUpdateWrap, (void**)&g_origServerUpdate) ? 1 : 0;
}
// Redirects a fake CALL at `site`; 1 = installed, 0 = refused.
EXPORT_C int SomGuardTest_CallHook(void* site, void* expectedTarget) {
    if (!g_testMode) return -1;
    void* orig = nullptr;
    return InstallCallHook((ULONG_PTR)site, (ULONG_PTR)expectedTarget, (void*)&NpcSpawnWrap, &orig) ? 1 : 0;
}
// Animation probe on a fake vtable whose code lives in the calling exe; returns wrapped slot count.
EXPORT_C int SomGuardTest_Probe(void* vt, void* realThis, void* secondThis) {
    if (!g_testMode) return -1;
    ULONG_PTR lo = 0, hi = 0;
    if (!CodeRange((ULONG_PTR)GetModuleHandleW(nullptr), &lo, &hi)) return -2;
    return ProbeVtable(L"TestTable", (ULONG_PTR)vt, (ULONG_PTR)realThis, (ULONG_PTR)secondThis, lo, hi);
}
EXPORT_C long long SomGuardTest_ProbeCount(int slot, int second) {
    if (!g_testMode || !g_probeTables || slot < 0 || slot >= g_probe[0].n) return -1;
    return second ? g_probe[0].slots[slot].cSecond : g_probe[0].slots[slot].cReal;
}
// Slot controller against a fake client shell and a fake create function; returns the controller or 0.
EXPORT_C void* SomGuardTest_SlotController(void* cs, unsigned slot, void* proxy, void* player, void* fn) {
    if (!g_testMode) return nullptr;
    return (void*)CreateSlotController((ULONG_PTR)cs, slot, (ULONG_PTR)proxy, (ULONG_PTR)player, (CtrlCreate_t)fn);
}
// Locomotion parameters with caller-supplied find/set: feeds two positions `dist` units apart, `ms` apart;
// returns 1 if still enabled. Values read back with SomGuardTest_LocoVal.
EXPORT_C int SomGuardTest_Loco(void* find, void* set, void* comp, float dist, int ms, float runSpeed) {
    if (!g_testMode) return -1;
    g_paramFind = (ParamFind_t)find; g_paramSet = (ParamSet_t)set;
    g_animParams = true; g_animRunSpeed = runSpeed; g_locoHavePos = false; g_locoSmooth = 0; memset(g_locoVals, 0, sizeof(g_locoVals));
    float p0[3] = {0, 0, 0}, p1[3] = {dist, 0, 0};
    LocoUpdate((ULONG_PTR)comp, p0);
    Sleep((DWORD)ms);
    LocoUpdate((ULONG_PTR)comp, p1);
    return g_animParams ? 1 : 0;
}
// Calibration with caller-supplied find/get: `n` samples moving `step` units along x and turning `turn`
// degrees about Y each, `ms` apart, then one flush (logged as t=1).
EXPORT_C int SomGuardTest_Cal(void* find, void* get, void* comp, int n, float step, float turnDeg, int ms) {
    if (!g_testMode) return -1;
    g_paramFind = (ParamFind_t)find; g_paramGet = (ParamGet_t)get; g_animCal = true; g_calHave = false; g_calListed = false;
    for (int i = 0; i < n; ++i) {
        double a = i * turnDeg / 57.29577951308232;
        float xf[7] = {i * step, 0, 0, 0, (float)sin(a / 2), 0, (float)cos(a / 2)};
        CalSample((ULONG_PTR)comp, xf);
        if (i + 1 < n) Sleep((DWORD)ms);
    }
    CalFlush(1);
    return g_animCal ? 1 : 0;
}
EXPORT_C float SomGuardTest_LocoVal(int i) { return (g_testMode && i >= 0 && i < 3) ? g_locoVals[i] : -1.0f; }
// Controller bind with a caller-supplied bind function; returns *(comp+0x8D8) afterwards (0 if none).
EXPORT_C void* SomGuardTest_CtrlBind(void* ctrl, void* bindFn) {
    if (!g_testMode) return nullptr;
    g_subBind = (SubBind_t)bindFn;
    BindController((ULONG_PTR)ctrl);
    ULONG_PTR sub = 0, comp = 0, out = 0;
    if (Rd((ULONG_PTR)ctrl + kCtrlSub, &sub) && sub && Rd(sub + kSubComp, &comp) && comp) Rd(comp + kCompPoseOut, &out);
    return (void*)out;
}
// Animation tick with caller-supplied functions: runs `ticks` ticks on `comp`; returns the tick count.
EXPORT_C long SomGuardTest_AnimTick(void* pre, void* update, void* comp, int ticks) {
    if (!g_testMode) return -1;
    g_animPre = (CompFn_t)pre; g_animUpdate = (CompFn_t)update;
    g_animTickComp = (ULONG_PTR)comp; g_animTickCount = 0; g_animTickStopped = false;
    for (int i = 0; i < ticks; ++i) AnimTick();
    return g_animTickCount;
}
// Graph node mirror with caller-supplied components and activate function; returns activations so far.
EXPORT_C long SomGuardTest_Mirror(void* real, void* second, void* activate) {
    if (!g_testMode) return -1;
    g_animMirror = true; g_nodeActivate = (NodeActivate_t)activate;
    MirrorTick((ULONG_PTR)real, (ULONG_PTR)second);
    return g_mirrorStopped ? -2 : g_mirrorActivations;
}
// Play-animation log: hook a caller-supplied function that starts with the 79f150 prologue; real = the component
// whose calls are logged. Returns 1 if installed.
EXPORT_C int SomGuardTest_PlayLog(void* fn, void* real) {
    if (!g_testMode) return -1;
    g_playRealComp = (ULONG_PTR)real;
    g_playLog = InstallEntryHook((ULONG_PTR)fn, kPlayPrologue, 14, (void*)&PlayWrap, (void**)&g_playTramp);
    return g_playLog ? 1 : 0;
}
// Play mirror: hook fn (79f150 prologue) logging `real`, replay onto `second` with caller-supplied init/pre-play.
EXPORT_C long SomGuardTest_PlayMirror(void* fn, void* real, void* second, void* init, void* pre) {
    if (!g_testMode) return -1;
    g_playRealComp = (ULONG_PTR)real;
    if (fn && !InstallEntryHook((ULONG_PTR)fn, kPlayPrologue, 14, (void*)&PlayWrap, (void**)&g_playTramp)) return -3;
    g_playLog = true; g_playMirror = true; g_playMirrorStopped = false;
    g_animTickComp = (ULONG_PTR)second; g_reqInit = (ReqInit_t)init; g_prePlay = (PrePlay_t)pre;
    return g_playMirrorStopped ? -2 : g_playReplays;
}
// Attack message parser: 1 = valid and newer than lastSeq.
EXPORT_C int SomGuardTest_ParseAnim(const void* buf, int len, unsigned lastSeq) {
    if (!g_testMode) return -1;
    AnimMsg m;
    return ParseAnimMsg(buf, len, lastSeq, &m) ? 1 : 0;
}
// State log against a fake image base with a caller-supplied getter; runs one tick.
EXPORT_C int SomGuardTest_StateLog(void* fakeBase, void* getter) {
    if (!g_testMode) return -1;
    ULONG_PTR saved = g_exeBase;
    g_exeBase = (ULONG_PTR)fakeBase; g_stateLog = true; g_paramGet = (ParamGet_t)getter;
    StateLogTick();
    g_exeBase = saved;
    return g_stateLogs;
}
// Session check: 1 if the message is valid.
EXPORT_C int SomGuardTest_SessParse(const void* buf, int len) {
    SessHdr h;
    return ParseSessCheck(buf, len, &h) ? 1 : 0;
}
// Kills: HostNpcById / SKIL parsing against a fake image base (no kill is attempted for a dead or unknown NPC).
EXPORT_C int SomGuardTest_NpcKill(void* fakeBase, unsigned id, int deadFirst) {
    if (!g_testMode) return -1;
    ULONG_PTR saved = g_exeBase;
    g_exeBase = (ULONG_PTR)fakeBase; g_npcRole = kNpcRoleHost;
    ULONG_PTR npc = HostNpcById(id);
    int r = npc ? 1 : 0;
    if (npc && deadFirst) {   // a dead NPC: the message is accepted and nothing is called
        NpcKillMsg m{}; memcpy(m.magic, "SKIL", 4); m.seq = ++g_npcKillRecvSeq + 1; m.id = id;
        HandleNpcKill(&m, sizeof(m));
        r = g_npcKillStopped ? -2 : 2;
    }
    g_exeBase = saved;
    return r;
}
// Hit relay. op 0: parse (a = buffer, n = length) -> 1/0. op 1: fakes (a = aa1cf0, b = sweep, c = 7bc9a0) and role n.
// op 2: puppet 0 = {obj a, engine b, id n}. op 3: second Talion = a. op 4: fake image base a (players list).
// op 5: one sweep through the hook's observer (a = target engine, b = attacker, c = record) -> hits sent so far.
// op 6: HandleHitMsg(a, n) -> hits replayed. op 7: stopped. op 8: stand-in records used. op 9: hits without a record.
// op 10: install the entry hook on a (a fake sweep whose first 20 bytes are the prologue) -> 1 if installed.
// op 11: puppet 0 hitAt (ms ago, -1 if never). op 12: joiner snapshot reports puppet 0 dead -> puppets left.
// op 13: host silent for n ms (fake 4b65f0 in a). op 14: one aiseen tick (host) -> 1 unless it stopped.
// op 15: CatFind(category n, name a) -> record. op 16: CatOf(record a) -> category RVA.
EXPORT_C LONG_PTR SomGuardTest_Hit(int op, void* a, void* b, void* c, int n) {
    if (!g_testMode) return -1;
    switch (op) {
    case 0: { HitMsg m; return ParseHitMsg(a, n, &m) ? 1 : 0; }
    case 20: return HitSpecial((const char*)a) ? 1 : 0;
    case 1: g_assetNameFn = (AssetName_t)a; g_sweepTramp = (Sweep_t)b; g_weaponValFn = (WeaponVal_t)c; g_npcRole = n;
            g_hitNet = g_hitLog = true; g_hitStopped = false; return 0;
    case 2: memset(&g_puppets[0], 0, sizeof(NpcPuppet)); g_puppets[0].obj = a; g_puppets[0].eng = (ULONG_PTR)b; g_puppets[0].id = (unsigned)n;
            g_puppets[0].active = true; g_puppets[0].lastSeen = GetTickCount64(); g_puppetsN = 1; return 0;
    case 3: g_puppetObj = a; g_puppetVtRva = kRvaPlayerVtbl; return 0;
    case 4: g_exeBase = (ULONG_PTR)a; return 0;
    case 5: HitObserve((ULONG_PTR)a, (ULONG_PTR)b, nullptr, (ULONG_PTR)c, 0, 1, 2, 3); return g_hitsSent;
    case 6: HandleHitMsg(a, n); return g_hitsApplied;
    case 7: return g_hitStopped ? 1 : 0;
    case 8: return g_hitsFallbackRec;
    case 9: return g_hitsNoRecord;
    case 10: return InstallEntryHook((ULONG_PTR)a, kSweepPrologue, 20, (void*)&HitWrap, (void**)&g_sweepTramp) ? 1 : 0;
    case 11: return g_puppets[0].hitAt ? (LONG_PTR)(GetTickCount64() - g_puppets[0].hitAt) : -1;
    case 14: g_aiSeen = true; g_aiSeenStopped = false; g_npcRole = kNpcRoleHost; g_aiSeenNext = 0; AiSeenTick(GetTickCount64()); return g_aiSeenStopped ? 0 : 1;
    case 15: return (LONG_PTR)CatFind((unsigned)n, (const char*)a);
    case 16: return (LONG_PTR)CatOf((ULONG_PTR)a);
    case 13: {   // host lost: last host packet n ms ago, fake 4b65f0 in a; -> no-spawn * 10 + puppets left
        g_removeFnTest = (RemoveObj_t)a; g_npcNoSpawn = true; g_npcHostGone = false; g_npcSyncStopped = false;
        ULONGLONG now = GetTickCount64();
        g_npcJoinT0 = now - (ULONGLONG)n; g_netHave = true; g_netLastRecv = now - (ULONGLONG)n; g_npcLastSnapAt = 0;
        NpcJoinHostLostCheck(now);
        return (g_npcNoSpawn ? 10 : 0) + g_puppetsN;
    }
    case 12: {
        NpcSnapHdr h{}; NpcSnapEntry e{};
        memcpy(h.magic, "SNPC", 4); h.seq = ++g_npcRecvSeq + 1; h.count = 1;
        e.id = g_puppets[0].id; e.flags = kNpcFlagDead;
        BYTE buf[sizeof(h) + sizeof(e)];
        memcpy(buf, &h, sizeof(h)); memcpy(buf + sizeof(h), &e, sizeof(e));
        g_npcLastSnapAt = 0;
        HandleNpcSnap(buf, (int)sizeof(buf));
        return g_puppetsN * 10 + (g_puppetsN ? (g_puppets[0].dead ? 1 : 0) : 0);
    }
    }
    return -2;
}
// Clean quit: install the doexit hook on `fn` (a fake whose first 15 bytes are the prologue); `ctrl` stands in for the
// second Talion's controller. Returns 1 if installed.
EXPORT_C int SomGuardTest_Quit(void* fn, ULONG_PTR ctrl) {
    if (!g_testMode) return -1;
    g_slotCtrl = ctrl;
    g_quitClean = InstallEntryHook((ULONG_PTR)fn, kDoExitPrologue, 15, (void*)&DoExitWrap, (void**)&g_doExitTramp);
    return g_quitClean ? 1 : 0;
}
// Input net: op 0 parse (p, n) -> 1/0; op 1 handle (p, n) -> partner inputs known; op 2 set fake base p (IDS table)
// and on; op 3 the value wanted for hash n -> value * 1000 (or -1).
EXPORT_C LONG_PTR SomGuardTest_InputNet(int op, void* p, int n) {
    if (!g_testMode) return -1;
    switch (op) {
    case 0: { InputHdr h; return ParseInputMsg(p, n, &h) ? 1 : 0; }
    case 1: HandleInputMsg(p, n); return g_inWantN;
    case 2: g_exeBase = (ULONG_PTR)p; g_inputNet = true; g_inputNetStopped = false; g_idsTabOk = false; g_inSkipReady = false; g_inSkipN = 0; g_inWantN = 0; g_inRecvAt = 0; return 1;
    case 3: for (int k = 0; k < g_inWantN; ++k) if (g_inWant[k].hash == (unsigned)n) return (LONG_PTR)(g_inWant[k].value * 1000.0f); return -1;
    }
    return -2;
}
// Enemy sync: build one host snapshot against a fake image base; types come from NpcHostNoteSpawn.
EXPORT_C int SomGuardTest_NpcSnapBuild(void* fakeBase, void** npcs, void** tmpls, int n, const float* me, BYTE* out, int cap) {
    if (!g_testMode) return -1;
    if (!fakeBase) { g_paramFind = (ParamFind_t)npcs; g_paramGet = (ParamGet_t)tmpls; return 0; }   // set fake 785bc0 / 77b250
    if (n < 0) { NpcAnimMsg m; return ParseNpcAnimMsg(me, -n, &m) ? 1 : 0; }
    ULONG_PTR saved = g_exeBase;
    g_exeBase = (ULONG_PTR)fakeBase; g_npcRole = kNpcRoleHost;
    for (int i = 0; i < n; ++i) NpcHostNoteSpawn(npcs[i], tmpls[i]);
    int len = BuildNpcSnapshot(out, cap, me, me, false);
    g_exeBase = saved;
    return len;
}
// Enemy sync, joiner: op 0 = type message, 1 = snapshot (spawns with the fake B03640 in `spawnFn`, template args
// recorded under `tmplName`); returns the puppet count.
EXPORT_C int SomGuardTest_NpcSnapJoin(int op, const void* buf, int len, void* spawnFn, void* tmpl) {
    if (!g_testMode) return -1;
    if (op == 2) { g_hideFnTest = (Hide_t)spawnFn; return 0; }   // set a fake be1cc0
    if (op == 4) { g_removeFnTest = (RemoveObj_t)spawnFn; return 0; }   // set a fake 4b65f0
    if (op == 3) return (int)g_npcDeaths;
    g_npcRole = kNpcRoleJoin; g_origNpcSpawn = (NpcSpawn_t)spawnFn; g_npcSpawnsThisTick = 0;
    if (tmpl) NpcProbeRecordSpawn(nullptr, (void*)0xA000, tmpl, (void*)1, (void*)1);
    if (op == 0) HandleNpcType(buf, len); else HandleNpcSnap(buf, len);
    return g_npcSyncStopped ? -2 : g_puppetsN;
}
// No-spawn: one NpcSpawnWrap call with a fake B03640; returns the wrapper's result (nullptr = skipped).
EXPORT_C void* SomGuardTest_NoSpawn(void* origFn, void* tmpl, int noSpawn) {
    if (!g_testMode) return (void*)-1;
    g_origNpcSpawn = (NpcSpawn_t)origFn; g_npcNoSpawn = noSpawn != 0;
    float xf[7] = {};
    char name[] = "Pop_01.Orc_0AI";
    return NpcSpawnWrap((void*)0xA000, name, xf, tmpl, (void*)0x10000000001ull, (void*)1, nullptr, nullptr, nullptr);
}
// Orc list log: one scan against a fake image base (table at base+kRvaNpcTable, capacity at base+kRvaNpcTableCap).
EXPORT_C int SomGuardTest_NpcLog(void* fakeBase, int full) {
    if (!g_testMode) return -100;
    ULONG_PTR saved = g_exeBase;
    g_exeBase = (ULONG_PTR)fakeBase; g_npcLog = true;
    int n = NpcLogScan(full != 0);
    g_exeBase = saved;
    return n;
}
// Seeing each other: op 0 = SpawnDue(t), 1 = SpawnFailed(t) then tries, 2 = NetLastSeqFor(t) with a packet
// (seq `seq`) received at `recvAt`, 3 = g_animRecvSeq after setting all receive numbers to `seq` and op 2.
EXPORT_C long long SomGuardTest_Seen(int op, unsigned long long t, unsigned seq, unsigned long long recvAt) {
    if (!g_testMode) return -1;
    if (op == 0) return SpawnDue(t) ? 1 : 0;
    if (op == 1) { SpawnFailed(t); return g_spawnTries; }
    if (op == 4) { g_spawnLeftover = true; g_spawnTries = 0; g_spawnNextTry = 0; return SpawnDue(t) ? 1 : 0; }
    g_netHave = true; g_netLast.seq = seq; g_netLastRecv = recvAt;
    if (op == 2) return NetLastSeqFor(t);
    g_animRecvSeq = g_swordRecvSeq = g_tagRecvSeq = g_assetRecvSeq = seq; g_netGapNoted = false;
    NetLastSeqFor(t);
    return (long long)g_animRecvSeq + g_swordRecvSeq + g_tagRecvSeq + g_assetRecvSeq;
}
// Smoothing: push n samples (t, x, y, z, qx, qy, qz, qw each) into a cleared buffer, then the transform at `rt`.
EXPORT_C int SomGuardTest_NetInterp(const float* samples, int n, double rt, float* out) {
    if (!g_testMode) return -1;
    g_netRingN = 0;
    for (int i = 0; i < n; ++i) NetPushSample(samples[i * 8], samples + i * 8 + 1, samples + i * 8 + 4);
    return NetInterp(rt, out) ? g_netRingN : 0;
}
// Paired move: replay `name` on a fake component with fake 7a16b0 / 77af10 / 79f150, then run SyncEndTick after
// `waitMs`; returns how many times 7a16b0 ran.
EXPORT_C int SomGuardTest_SyncEnd(void* comp, const char* name, void* prePlay, void* reqInit, void* play, int waitMs) {
    if (!g_testMode) return -1;
    g_playNet = true; g_playMirrorStopped = false; g_animTickComp = (ULONG_PTR)comp;
    g_prePlay = (PrePlay_t)prePlay; g_reqInit = (ReqInit_t)reqInit; g_playTramp = (PlayAnim_t)play;
    PlayCapture c{};
    strcpy_s(c.name, name);
    c.speed = 1; c.weight = 1; c.time = -1;
    ReplayAnim((ULONG_PTR)comp, c);
    Sleep((DWORD)waitMs);
    SyncEndTick();
    return (int)g_syncEnds;
}
// Asset mirror: one AssetWrap call with a fake 79f9b0 (it writes the asset name to comp+0x448).
EXPORT_C int SomGuardTest_Asset(void* realComp, void* callComp, void* second, void* playFn, void* action) {
    if (!g_testMode) return -1;
    g_playRealComp = (ULONG_PTR)realComp; g_puppetObj = second; g_assetTramp = (PlayAsset_t)playFn; g_assetMirror = true;
    AssetWrap(callComp, action, 0, nullptr);
    g_puppetObj = nullptr;
    return g_assetStopped ? -2 : (int)g_assetReplays;
}
// Network side, with a fake aa1cf0 (asset -> name) for the stale-action check.
EXPORT_C int SomGuardTest_AssetNet(void* second, const void* buf, int len, void* nameFn) {
    if (!g_testMode) return -1;
    g_puppetObj = second; g_assetNameFn = (AssetName_t)nameFn;
    HandleAssetMsg(buf, len);
    g_puppetObj = nullptr;
    return (int)g_assetReplays;
}
// Input mirror: one tick against a fake image base with caller-supplied getter/setter.
EXPORT_C int SomGuardTest_InputMirror(void* fakeBase, void* second, void* getter, void* setter) {
    if (!g_testMode) return -1;
    ULONG_PTR saved = g_exeBase;
    g_exeBase = (ULONG_PTR)fakeBase; g_puppetObj = second; g_inputMirror = true;
    g_paramGet = (ParamGet_t)getter; g_paramSet = (ParamSet_t)setter;
    InputMirrorTick();
    g_exeBase = saved; g_puppetObj = nullptr;
    return g_inputMirror ? (int)g_inputSets : -2;
}
// Graph switches: one TagWrap call against a fake image base, fake real/second Talions and a fake 785a70.
EXPORT_C int SomGuardTest_Tag(void* fakeBase, void* second, void* setPred, ULONG_PTR comp, const char* name, int on) {
    if (!g_testMode) return -1;
    ULONG_PTR saved = g_exeBase;
    g_exeBase = (ULONG_PTR)fakeBase; g_puppetObj = second; g_setPred = (SetPred_t)setPred; g_predTrue = (void*)0x77A130;
    g_tagLog = true; g_tagMirror = true;
    TagWrap(comp, name, (char)on);
    g_exeBase = saved; g_puppetObj = nullptr;
    return g_tagStopped ? -2 : (int)g_tagApplied;
}
EXPORT_C int SomGuardTest_ParseTag(const void* buf, int len, unsigned lastSeq) {
    TagMsg m;
    return ParseTagMsg(buf, len, lastSeq, &m) ? 1 : 0;
}
// Sword sync: one local-mirror tick against a fake image base, fake second Talion and fake 7bdc70.
EXPORT_C int SomGuardTest_Sword(void* fakeBase, void* second, void* sheathFn) {
    if (!g_testMode) return -1;
    ULONG_PTR saved = g_exeBase;
    g_exeBase = (ULONG_PTR)fakeBase; g_playMirror = true; g_puppetObj = second; g_sheathFn = (Sheath_t)sheathFn;
    SwordTick();
    g_exeBase = saved; g_puppetObj = nullptr;
    return g_swordStopped ? -2 : (int)g_swordApplied;
}
// Sword message check: 1 valid, 0 rejected.
EXPORT_C int SomGuardTest_ParseSword(const void* buf, int len, unsigned lastSeq) {
    SwordMsg m;
    return ParseSwordMsg(buf, len, lastSeq, &m) ? 1 : 0;
}
// Layer log against a fake image base (players list at base+kRvaPlayersBegin); runs one tick.
EXPORT_C int SomGuardTest_LayerLog(void* fakeBase) {
    if (!g_testMode) return -1;
    ULONG_PTR saved = g_exeBase;
    g_exeBase = (ULONG_PTR)fakeBase; g_layerLog = true;
    LayerLogTick();
    g_exeBase = saved;
    return g_layerChanges;
}
// Data watch: op 0 = arm on `addr` (waits for the helper thread), 1 = stop (waits), 2 = hits, 3 = distinct stacks.
EXPORT_C long SomGuardTest_Dwatch(int op, void* addr) {
    if (!g_testMode) return -1;
    static const wchar_t* const names[1] = {L"test word"};
    if (op == 0) { ULONG_PTR a = (ULONG_PTR)addr; DwatchStart(&a, names, 1, true); return 1; }
    if (op == 1) { DwatchStop(true); return 1; }
    if (op == 2) return g_watchHits;
    return g_watchStackCount;
}
// Message log on a fake slot: op 0 = install side 0 (slot must hold `expected`), 1 = report + restore,
// 2 = real total, 3 = second total, 4 = number of kinds.
EXPORT_C long SomGuardTest_MsgLog(int op, void* slot, void* expected, void* real, void* second) {
    if (!g_testMode) return -1;
    if (op == 0) return InstallMsgSlot(g_msg[0], (ULONG_PTR)slot, (ULONG_PTR)expected, (void*)&MsgWrapPlayer, (ULONG_PTR)real, (ULONG_PTR)second) ? 1 : 0;
    if (op == 1) { ReportMsgs(L"final"); RestoreMsgSlots(); return 1; }
    if (op == 2) return g_msg[0].total;
    if (op == 3) return g_msg[0].secondTotal;
    return g_msg[0].nKeys;
}
// Post-spawn calls against a fake image base whose +0x19D80C8 holds a fake engine pointer.
EXPORT_C int SomGuardTest_PostSpawn(void* fakeBase) {
    if (!g_testMode) return -1;
    ULONG_PTR saved = g_exeBase;
    g_exeBase = (ULONG_PTR)fakeBase;
    PostSpawnCalls();
    g_exeBase = saved;
    return 1;
}
// Component diff on caller buffers: op 0 = start, 1 = step, 2 = report.
EXPORT_C int SomGuardTest_CompDiff(int op, void* real, void* second, int size) {
    if (!g_testMode) return -1;
    if (op == 0) { DiffStart(L"Test", (ULONG_PTR)real, (ULONG_PTR)second, (SIZE_T)size); return g_diffTargets; }
    if (op == 1) { DiffStep(); return g_diffSteps; }
    DiffReport();
    return 1;
}
// Crash log: treat the calling exe as "the exe", install the handler, and return 1.
EXPORT_C int SomGuardTest_CrashLog() {
    if (!g_testMode) return -1;
    g_exeBase = (ULONG_PTR)GetModuleHandleW(nullptr);
    AddVectoredExceptionHandler(1, &CrashLogHandler);
    return 1;
}
EXPORT_C int SomGuardTest_DumpQwords(void* addr, int n) {
    if (!g_testMode) return -1;
    DumpQwords(L"test", (ULONG_PTR)addr, n);
    return 1;
}
EXPORT_C void* SomGuardTest_ProbeCaller(int slot) {
    if (!g_testMode || !g_probeTables || slot < 0 || slot >= g_probe[0].n) return nullptr;
    return (void*)g_probe[0].slots[slot].callerReal;
}
EXPORT_C int SomGuardTest_ProbeRestore() {
    if (!g_testMode) return -1;
    ReportProbes(L"final");
    RestoreProbes();
    return 1;
}
EXPORT_C int SomGuardTest_ForwarderCount() { return SOMGUARD_FORWARDER_COUNT; }
EXPORT_C const char* SomGuardTest_ForwarderName(int i) {
    return (i >= 0 && i < SOMGUARD_FORWARDER_COUNT) ? kForwardedNames[i] : nullptr;
}

BOOL WINAPI DllMain(HMODULE self, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(self);
        Startup(self);
    }
    return TRUE;
}
