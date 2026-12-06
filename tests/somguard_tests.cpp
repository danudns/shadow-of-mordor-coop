// Offline tests for somguard (no game process). Usage:
//   somguard_tests.exe <guard dll> [<negative-control dll>] <original bink2w64.dll>
// Each case runs in a child process with the guard loaded in test mode against a fake tree
// under %TEMP%; the parent checks the child's exit code AND the disk state afterwards.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <shlobj.h>
#include <shellapi.h>
#include <stdio.h>
#include <math.h>
#include <string>
#include <vector>
#include <functional>

static const DWORD kProtected = 0xC0DE0010, kSlot = 0xC0DE0021, kLocation = 0xC0DE0002, kExe = 0xC0DE0003;
static std::wstring g_root;  // fake tree root

static std::wstring P(const wchar_t* rel) { return g_root + L"\\" + rel; }
static bool Exists(const std::wstring& p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }
static std::string ReadAll(const std::wstring& p) {
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return "<missing>";
    char b[256] = {};
    DWORD rd = 0;
    ReadFile(h, b, sizeof(b) - 1, &rd, nullptr);
    CloseHandle(h);
    return std::string(b, rd);
}
static void WriteAll(const std::wstring& p, const char* s) {
    HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    DWORD wr = 0;
    WriteFile(h, s, (DWORD)strlen(s), &wr, nullptr);
    CloseHandle(h);
}
static bool TryWrite(const std::wstring& p, DWORD disp) {
    HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, disp, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wr = 0;
    WriteFile(h, "CHANGED", 7, &wr, nullptr);
    CloseHandle(h);
    return true;
}

// ------------------------------------------------------------------ child side
typedef bool (*FileWrite_t)(void*, const char*, const void*, int);
typedef int (*FileRead_t)(void*, const char*, void*, int);
typedef bool (*FileDelete_t)(void*, const char*);
typedef int (*GetFileSize_t)(void*, const char*);

static int g_fakeCalls = 0;
static void* FakeSlot(void*) { ++g_fakeCalls; return nullptr; }

static int g_createCalls = 0;
static void* g_createArgs[4] = {};
static void* FakeCreate(void* a, void* b, void* c, void* d) {
    ++g_createCalls;
    g_createArgs[0] = a; g_createArgs[1] = b; g_createArgs[2] = c; g_createArgs[3] = d;
    return (void*)0x5150;
}
// Fake methods for the animation probe: an int method, a float method (xmm args + xmm return) and one
// with stack arguments, so the stub must leave every register but rax and the stack untouched.
static __declspec(noinline) long long ProbeInt(void* self, long long a, long long b) { return (long long)(ULONG_PTR)self + a * 10 + b; }
static __declspec(noinline) float ProbeFloat(void* self, float x, double y, float z) { return (self ? 1.0f : 0.0f) + x * 2.0f + (float)y + z * 0.5f; }
static __declspec(noinline) long long ProbeStack(void* self, long long a, long long b, long long c, long long d, long long e, long long f) {
    return (self ? 1 : 0) + a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6;
}
// Fake controller builder for the ctrl_slot case: records its arguments and fills the slot table like 3f0080.
static void* g_ctrlArgs[4] = {};
static unsigned char g_fakeCtrl[64];
static void* FakeCtrlCreate(void* table, void* entry, void* proxy, void* player) {
    g_ctrlArgs[0] = table; g_ctrlArgs[1] = entry; g_ctrlArgs[2] = proxy; g_ctrlArgs[3] = player;
    unsigned slot = *(unsigned char*)entry;
    ((void**)((char*)table + 8))[slot] = g_fakeCtrl;
    ++*(unsigned char*)table;
    return g_fakeCtrl;
}
static void* FakeCtrlCrash(void*, void*, void*, void*) { return *(void* volatile*)nullptr; }
static volatile unsigned g_watchWords[4] = {};
static __declspec(noinline) void WatchWriterA(unsigned v) { g_watchWords[1] = v; }
static __declspec(noinline) void WatchWriterB(unsigned v) { g_watchWords[1] = v + 100; }
static __declspec(noinline) bool AssertLikeWrite() {
    __try { *(volatile int*)nullptr = 0; return false; } __except (EXCEPTION_EXECUTE_HANDLER) { return true; }
}
static std::string ReadShared(const std::wstring& p) {
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return "";
    std::vector<char> b(1 << 20);
    DWORD rd = 0;
    ReadFile(h, b.data(), (DWORD)b.size(), &rd, nullptr);
    CloseHandle(h);
    return std::string(b.data(), rd);
}

static int Child(const std::wstring& name, const std::wstring& dll) {
    HMODULE g = LoadLibraryExW(dll.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!g) return 90;
    auto hook = (void* (*)(const char*))GetProcAddress(g, "SomGuardTest_Hook");
    auto makeRS = (void* (*)(void*))GetProcAddress(g, "SomGuardTest_MakeRemoteStorage");
    const std::wstring keep = P(L"protected\\keep.txt");

    if (name == L"read_protected") return ReadAll(keep) == "ORIGINAL" ? 0 : 1;
    if (name == L"write_protected") return TryWrite(keep, OPEN_EXISTING) ? 0 : 1;
    if (name == L"create_in_protected") return TryWrite(P(L"protected\\new.txt"), CREATE_NEW) ? 0 : 1;
    if (name == L"delete_protected") return DeleteFileW(keep.c_str()) ? 0 : 1;
    if (name == L"rename_into_protected") {
        WriteAll(P(L"sandbox\\moving.txt"), "X");
        return MoveFileExW(P(L"sandbox\\moving.txt").c_str(), P(L"protected\\moved.txt").c_str(), 0) ? 0 : 1;
    }
    if (name == L"mkdir_protected") return CreateDirectoryW(P(L"protected\\sub").c_str(), nullptr) ? 0 : 1;
    if (name == L"attrs_protected") return SetFileAttributesW(keep.c_str(), FILE_ATTRIBUTE_READONLY) ? 0 : 1;
    if (name == L"write_protected2") return TryWrite(P(L"steamuser\\241930\\remote\\GameData.sav"), OPEN_EXISTING) ? 0 : 1;
    if (name == L"variant_slashes") {
        std::wstring s = keep;
        for (auto& c : s) if (c == L'\\') c = L'/';
        return TryWrite(s, OPEN_EXISTING) ? 0 : 1;
    }
    if (name == L"variant_upper") {
        std::wstring s = keep;
        for (auto& c : s) c = (wchar_t)towupper(c);
        return TryWrite(s, OPEN_EXISTING) ? 0 : 1;
    }
    if (name == L"variant_prefix") return TryWrite(L"\\\\?\\" + keep, OPEN_EXISTING) ? 0 : 1;
    if (name == L"variant_dotdot") return TryWrite(P(L"free\\..\\protected\\keep.txt"), OPEN_EXISTING) ? 0 : 1;
    if (name == L"variant_relative") {
        SetCurrentDirectoryW(P(L"protected").c_str());
        return TryWrite(L"keep.txt", OPEN_EXISTING) ? 0 : 1;
    }
    if (name == L"variant_shortname") {
        wchar_t sh[MAX_PATH];
        if (!GetShortPathNameW(keep.c_str(), sh, MAX_PATH) || _wcsicmp(sh, keep.c_str()) == 0) return 77;  // no 8.3 name
        return TryWrite(sh, OPEN_EXISTING) ? 0 : 1;
    }
    if (name == L"variant_rootdir") {
        HANDLE dir = CreateFileW(P(L"protected").c_str(), FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                 OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (dir == INVALID_HANDLE_VALUE) return 2;
        typedef NTSTATUS(NTAPI * NtCreateFile_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PLARGE_INTEGER,
                                                 ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
        auto ntc = (NtCreateFile_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile");
        UNICODE_STRING us;
        wchar_t nm[] = L"keep.txt";
        us.Buffer = nm;
        us.Length = (USHORT)(wcslen(nm) * 2);
        us.MaximumLength = us.Length + 2;
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, dir, nullptr);
        IO_STATUS_BLOCK io{};
        HANDLE h = nullptr;
        NTSTATUS st = ntc(&h, FILE_WRITE_DATA | SYNCHRONIZE, &oa, &io, nullptr, 0, 0, 1 /*FILE_OPEN*/, 0x20 /*SYNC_IO_NONALERT*/, nullptr, 0);
        if (st < 0) return 1;
        DWORD wr = 0;
        WriteFile(h, "CHANGED", 7, &wr, nullptr);
        CloseHandle(h);
        return 0;
    }
    if (name == L"write_free") return TryWrite(P(L"free\\x.txt"), CREATE_ALWAYS) && ReadAll(P(L"free\\x.txt")) == "CHANGED" ? 0 : 1;
    if (name == L"write_sandbox") return TryWrite(P(L"sandbox\\y.txt"), CREATE_ALWAYS) ? 0 : 1;

    if (name == L"cloud_roundtrip" || name == L"cloud_sanitize" || name == L"cloud_unexpected_slot" || name == L"cloud_leading_slash") {
        void* fakeVt[64];
        for (auto& v : fakeVt) v = (void*)&FakeSlot;
        struct { void** vt; } fake{fakeVt};
        void* rs = makeRS(&fake);
        if (!rs) return 3;
        void** vt = *(void***)rs;
        if (name == L"cloud_unexpected_slot") {
            ((void* (*)(void*))vt[10])(rs);
            return 4;  // must not get here
        }
        if (name == L"cloud_leading_slash") {
            // Observed in the first launch: the game reads "\GameData.sav"; it must map to cloud\GameData.sav.
            WriteAll(P(L"sandbox\\cloud\\GameData.sav"), "SEEDED");
            char b[16] = {};
            if (((GetFileSize_t)vt[12])(rs, "\\GameData.sav") != 6) return 50;
            if (((FileRead_t)vt[1])(rs, "\\GameData.sav", b, 15) != 6 || strcmp(b, "SEEDED") != 0) return 51;
            if (!((FileWrite_t)vt[0])(rs, "/GameData.sav", "NEW", 3)) return 52;
            return ReadAll(P(L"sandbox\\cloud\\GameData.sav")) == "NEW" && g_fakeCalls == 0 ? 0 : 53;
        }
        if (name == L"cloud_sanitize") {
            const char* data = "EVIL";
            if (!((FileWrite_t)vt[0])(rs, "../evil.sav", data, 4)) return 5;
            if (Exists(P(L"evil.sav")) || Exists(P(L"sandbox\\evil.sav"))) return 6;
            return Exists(P(L"sandbox\\cloud\\.._evil.sav")) && g_fakeCalls == 0 ? 0 : 7;
        }
        std::vector<unsigned char> buf(1 << 20), back(1 << 20);
        for (size_t i = 0; i < buf.size(); ++i) buf[i] = (unsigned char)(i * 7 + 3);
        if (!((FileWrite_t)vt[0])(rs, "GameData.sav", buf.data(), (int)buf.size())) return 10;
        if (((GetFileSize_t)vt[12])(rs, "GameData.sav") != (int)buf.size()) return 11;
        if (((FileRead_t)vt[1])(rs, "GameData.sav", back.data(), (int)back.size()) != (int)back.size()) return 12;
        if (back != buf) return 13;
        if (!Exists(P(L"sandbox\\cloud\\GameData.sav"))) return 14;
        if (!((FileDelete_t)vt[3])(rs, "GameData.sav")) return 15;
        if (Exists(P(L"sandbox\\cloud\\GameData.sav"))) return 16;
        if (((GetFileSize_t)vt[12])(rs, "GameData.sav") != 0) return 17;
        if (((FileRead_t)vt[1])(rs, "missing.sav", back.data(), 10) != 0) return 18;
        return g_fakeCalls == 0 ? 0 : 19;
    }

    if (name == L"net_block" || name == L"net_loopback") {
        WSADATA wd;
        WSAStartup(0x202, &wd);
        auto hc = (int(WSAAPI*)(SOCKET, const sockaddr*, int))hook("connect");
        auto hs = (int(WSAAPI*)(SOCKET, const char*, int, int, const sockaddr*, int))hook("sendto");
        auto hg = (INT(WSAAPI*)(PCSTR, PCSTR, const ADDRINFOA*, PADDRINFOA*))hook("getaddrinfo");
        auto hh = (hostent * (WSAAPI*)(const char*)) hook("gethostbyname");
        if (!hc || !hs || !hg || !hh) return 20;
        if (name == L"net_block") {
            SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
            sockaddr_in a{};
            a.sin_family = AF_INET;
            a.sin_port = htons(80);
            inet_pton(AF_INET, "192.0.2.1", &a.sin_addr);  // TEST-NET-1, never routed
            if (hc(s, (sockaddr*)&a, sizeof(a)) != SOCKET_ERROR || WSAGetLastError() != WSAENETUNREACH) return 21;
            SOCKET u = socket(AF_INET, SOCK_DGRAM, 0);
            if (hs(u, "x", 1, 0, (sockaddr*)&a, sizeof(a)) != SOCKET_ERROR) return 22;
            PADDRINFOA r = nullptr;
            if (hg("example.com", "80", nullptr, &r) == 0 || r) return 23;
            if (hh("example.com") != nullptr) return 24;
            return 0;
        }
        SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        if (bind(l, (sockaddr*)&a, sizeof(a)) || listen(l, 1)) return 25;
        int len = sizeof(a);
        getsockname(l, (sockaddr*)&a, &len);
        SOCKET c = socket(AF_INET, SOCK_STREAM, 0);
        if (hc(c, (sockaddr*)&a, sizeof(a)) != 0) return 26;
        SOCKET u = socket(AF_INET, SOCK_DGRAM, 0);
        if (hs(u, "x", 1, 0, (sockaddr*)&a, sizeof(a)) != 1) return 27;
        PADDRINFOA r = nullptr;
        if (hg("localhost", "80", nullptr, &r) != 0 || !r) return 28;
        freeaddrinfo(r);
        if (!hh("")) return 29;  // the game's own gethostbyname("") must keep working
        return 0;
    }
    if (name == L"folder_redirect") {
        auto f = (HRESULT(WINAPI*)(HWND, int, HANDLE, DWORD, LPSTR))hook("SHGetFolderPathA");
        char out[MAX_PATH] = {};
        if (f(nullptr, CSIDL_PERSONAL, nullptr, 0, out) != S_OK) return 30;
        char want[MAX_PATH];
        WideCharToMultiByte(CP_ACP, 0, P(L"sandbox\\Documents").c_str(), -1, want, MAX_PATH, nullptr, nullptr);
        if (_stricmp(out, want) != 0) return 31;
        if (f(nullptr, CSIDL_LOCAL_APPDATA | CSIDL_FLAG_CREATE, nullptr, 0, out) != S_OK || !strstr(out, "LocalAppData")) return 32;
        return Exists(P(L"sandbox\\Documents")) ? 0 : 33;
    }
    if (name == L"probe_saferead") {
        auto rd = (int (*)(ULONG_PTR, ULONG_PTR*))GetProcAddress(g, "SomGuardTest_SafeRead");
        if (!rd) return 60;
        ULONG_PTR v = 0, good = 0x1122334455667788ull;
        if (rd((ULONG_PTR)&good, &v) != 1 || v != good) return 61;
        if (rd(0x1234, &v) != 0) return 62;
        void* reserved = VirtualAlloc(nullptr, 4096, MEM_RESERVE, PAGE_NOACCESS);  // not committed: reading faults
        if (rd((ULONG_PTR)reserved, &v) != 0) return 63;
        // A guard page (like a thread's stack growth page) must be refused WITHOUT being touched:
        // touching it would clear PAGE_GUARD even though the fault is caught.
        void* guarded = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
        if (!guarded) return 64;
        if (rd((ULONG_PTR)guarded, &v) != 0) return 65;
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery(guarded, &mbi, sizeof(mbi)) || !(mbi.Protect & PAGE_GUARD)) return 66;
        // A read straddling into an uncommitted page is refused too.
        BYTE* two = (BYTE*)VirtualAlloc(nullptr, 8192, MEM_RESERVE, PAGE_NOACCESS);
        if (!two || !VirtualAlloc(two, 4096, MEM_COMMIT, PAGE_READWRITE)) return 67;
        if (rd((ULONG_PTR)(two + 4092), &v) != 0) return 68;
        if (rd((ULONG_PTR)(two + 4088), &v) != 1) return 69;
        return 0;
    }
    if (name == L"spawn_hook") {
        auto inst = (int (*)(int, void*, void*))GetProcAddress(g, "SomGuardTest_SpawnHook");
        if (!inst) return 70;
        static const char good[] = "CPlayerObj", bad[] = "CPlayerObX";
        void* desc[8] = {(void*)good, nullptr, nullptr, (void*)&FakeCreate};
        void* other[8] = {(void*)bad, nullptr, nullptr, (void*)&FakeCreate};
        if (inst(0, desc, (void*)&FakeSlot) != 0 || desc[3] != (void*)&FakeCreate) return 71;     // wrong create: refused
        if (inst(0, other, (void*)&FakeCreate) != 0 || other[3] != (void*)&FakeCreate) return 72;  // wrong name: refused
        if (inst(0, desc, (void*)&FakeCreate) != 1 || desc[3] == (void*)&FakeCreate) return 73;     // installed
        int obj = 0;
        void* r = ((void* (*)(void*, void*, void*, void*))desc[3])(&obj, (void*)2, (void*)3, (void*)4);
        if (g_createCalls != 1 || g_createArgs[0] != &obj || g_createArgs[1] != (void*)2 || g_createArgs[2] != (void*)3 ||
            g_createArgs[3] != (void*)4 || r != (void*)0x5150) return 74;                          // pass-through
        return ReadShared(P(L"sandbox\\somguard.log")).find("SPAWN CPlayerObj #1") != std::string::npos ? 0 : 75;
    }
    if (name == L"mutex_rename") {
        // Runs with SOMGUARD_PROFILE=B: the game's single-instance mutex gets "_coopB"; other names pass through.
        auto cm = (HANDLE(WINAPI*)(LPSECURITY_ATTRIBUTES, BOOL, LPCWSTR))hook("CreateMutexW");
        if (!cm) return 140;
        const wchar_t* game = L"Global\\{43570706-DA86-477B-9C2D-2F3D4F95FDE4}";
        HANDLE h = cm(nullptr, FALSE, game);
        if (!h) return 141;
        HANDLE renamed = OpenMutexW(SYNCHRONIZE, FALSE, L"Global\\{43570706-DA86-477B-9C2D-2F3D4F95FDE4}_coopB");
        if (!renamed) return 142;
        HANDLE plain = OpenMutexW(SYNCHRONIZE, FALSE, game);
        if (plain) return 143;                                   // the original name must not exist
        HANDLE other = cm(nullptr, FALSE, L"Local\\somguard_test_other_mutex");
        HANDLE otherOpen = OpenMutexW(SYNCHRONIZE, FALSE, L"Local\\somguard_test_other_mutex");
        if (!other || !otherOpen) return 144;                     // other names unchanged
        return 0;
    }
    if (name == L"profile_sandbox") {
        // The parent set SOMGUARD_PROFILE=B and sandbox_B in the ini: the guard must have used sandbox-B.
        return Exists(P(L"sandbox-B\\somguard.log")) && ReadShared(P(L"sandbox-B\\somguard.log")).find("profile=B") != std::string::npos ? 0 : 130;
    }
    if (name == L"talion_clone") {
        auto get = (ULONG_PTR (*)(ULONG_PTR, ULONG_PTR))GetProcAddress(g, "SomGuardTest_CharModel");
        auto clone = (ULONG_PTR (*)(ULONG_PTR, ULONG_PTR, ULONG_PTR))GetProcAddress(g, "SomGuardTest_CloneModel");
        if (!get || !clone) return 150;
        // Fake field descriptor: mode (+0x18) = 0, key (+0x08) = 0xBEEF.
        BYTE desc[0x40] = {};
        *(unsigned*)(desc + 8) = 0xBEEF;
        // Fake record, flags 0 (key at entry+4, real entry index at entry+9): 3 fields.
        BYTE table[3 * 16] = {};
        auto setE = [&](int i, unsigned key, BYTE realIdx, BYTE type, USHORT valIdx) {
            *(unsigned*)(table + i * 16 + 4) = key; table[i * 16 + 9] = realIdx;
            table[i * 16 + 0xA] = type; *(USHORT*)(table + i * 16 + 0xC) = 1; *(USHORT*)(table + i * 16 + 0xE) = valIdx;
        };
        setE(0, 0x1111, 0, 10, 0);
        setE(1, 0xBEEF, 1, 10, 2);      // CharacterModel link in value slot 2
        setE(2, 0x2222, 2, 1, 5 * 32);  // a bool in slot 5 (bit 0)
        ULONG_PTR vals[6] = {0xA0, 0xA1, 0x0DC0FFEE, 0xA3, 0xA4, 0xA5};
        BYTE rec[0x80] = {};
        rec[0] = 3;
        *(ULONG_PTR*)(rec + 8) = (ULONG_PTR)table;
        *(ULONG_PTR*)(rec + 0x10) = (ULONG_PTR)vals;
        if (get((ULONG_PTR)desc, (ULONG_PTR)rec) != 0x0DC0FFEE) return 151;
        ULONG_PTR c = clone((ULONG_PTR)desc, (ULONG_PTR)rec, 0x7A110);
        if (!c || c == (ULONG_PTR)rec) return 152;
        if (get((ULONG_PTR)desc, c) != 0x7A110) return 153;            // clone has the new model
        if (get((ULONG_PTR)desc, (ULONG_PTR)rec) != 0x0DC0FFEE) return 154;  // original untouched
        ULONG_PTR* cv = *(ULONG_PTR**)(c + 0x10);
        if (cv == vals || cv[0] != 0xA0 || cv[5] != 0xA5) return 155;   // other values copied, incl. the bool slot
        auto find = (int (*)(ULONG_PTR, ULONG_PTR))GetProcAddress(g, "SomGuardTest_FindLink");
        if (!find) return 157;
        if (find((ULONG_PTR)rec, 0xA0) != 0 || find((ULONG_PTR)rec, 0x0DC0FFEE) != 2 || find((ULONG_PTR)rec, 0xA5) != -1) return 158;  // links only (slot 5 is a bool)
        auto poke = (int (*)(ULONG_PTR, unsigned, ULONG_PTR, ULONG_PTR*))GetProcAddress(g, "SomGuardTest_PokeSlot");
        if (!poke) return 159;
        ULONG_PTR old = 0, back = 0;
        if (poke((ULONG_PTR)rec, 2, 0x7A110, &old) != 1 || old != 0x0DC0FFEE || vals[2] != 0x7A110) return 160;   // swapped in place
        if (poke((ULONG_PTR)rec, 2, old, &back) != 1 || back != 0x7A110 || vals[2] != 0x0DC0FFEE) return 161;    // restored
        if (poke((ULONG_PTR)rec, 6, 1, &old) != 0) return 162;                                                    // beyond the record's slots: refused
        ULONG_PTR* ro = (ULONG_PTR*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!ro) return 163;
        memcpy(ro, vals, sizeof(vals));
        DWORD op = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &op);
        BYTE rorec[0x80];
        memcpy(rorec, rec, sizeof(rorec));
        *(ULONG_PTR*)(rorec + 0x10) = (ULONG_PTR)ro;
        if (poke((ULONG_PTR)rorec, 2, 1, &old) != 0 || ro[2] != 0x0DC0FFEE) return 164;                          // read-only: refused, untouched
        // Fill empty links from another record of the same type, then restore.
        auto fill = (int (*)(ULONG_PTR, ULONG_PTR, int))GetProcAddress(g, "SomGuardTest_FillRestore");
        auto same = (int (*)(ULONG_PTR, ULONG_PTR))GetProcAddress(g, "SomGuardTest_SameLayout");
        if (!fill || !same) return 165;
        BYTE table4[4 * 16] = {};
        auto setT = [&](BYTE* t, int i, unsigned key, BYTE type, USHORT valIdx) {
            *(unsigned*)(t + i * 16) = key; *(unsigned*)(t + i * 16 + 4) = key ^ 0x55;
            t[i * 16 + 0xA] = type; *(USHORT*)(t + i * 16 + 0xC) = 1; *(USHORT*)(t + i * 16 + 0xE) = valIdx;
        };
        setT(table4, 0, 1, 10, 0); setT(table4, 1, 2, 10, 1); setT(table4, 2, 3, 10, 2); setT(table4, 3, 4, 1, 3 * 32);
        ULONG_PTR dvals[4] = {0, 0xD1, 0, 0}, svals[4] = {0x51, 0x52, 0, 0x7};
        BYTE drec[0x80] = {}, srec[0x80] = {};
        drec[0] = srec[0] = 4;
        *(ULONG_PTR*)(drec + 8) = *(ULONG_PTR*)(srec + 8) = (ULONG_PTR)table4;
        *(ULONG_PTR*)(drec + 0x10) = (ULONG_PTR)dvals; *(ULONG_PTR*)(srec + 0x10) = (ULONG_PTR)svals;
        if (same((ULONG_PTR)drec, (ULONG_PTR)srec) != 1 || same((ULONG_PTR)drec, (ULONG_PTR)rec) != 0) return 166;
        // slot 0 empty in dst, set in src -> filled; slot 1 set in dst -> kept; slot 2 empty in both -> kept; slot 3 is a bool -> ignored
        if (fill((ULONG_PTR)drec, (ULONG_PTR)srec, 0) != 100 || dvals[0] != 0x51 || dvals[1] != 0xD1 || dvals[2] != 0 || dvals[3] != 0) return 167;
        if (fill((ULONG_PTR)drec, (ULONG_PTR)srec, 1) != 0 || dvals[0] != 0) return 168;  // nothing new to fill; restore puts slot 0 back to empty
        BYTE other[0x80] = {};
        memcpy(other, rec, sizeof(other));
        *(unsigned*)(table + 16 + 4) = 0x3333;                         // no CharacterModel field any more
        if (get((ULONG_PTR)desc, (ULONG_PTR)other) != 0) return 156;
        return 0;
    }
    if (name == L"net_packet") {
        auto parse = (int (*)(const void*, int, unsigned))GetProcAddress(g, "SomGuardTest_ParseNet");
        if (!parse) return 120;
        #pragma pack(push, 1)
        struct P { char m[4]; unsigned seq; float pos[3]; float rot[4]; };
        #pragma pack(pop)
        P ok = {{'S', 'O', 'M', 'C'}, 5, {-3500.f, 2712.f, 4000.f}, {0.f, -0.7071f, 0.f, 0.7071f}};
        if (parse(&ok, sizeof(ok), 0) != 1) return 121;           // valid
        if (parse(&ok, sizeof(ok), 4) != 1) return 122;           // newer than last
        if (parse(&ok, sizeof(ok), 5) != 0) return 123;           // not newer
        if (parse(&ok, sizeof(ok) - 1, 0) != 0) return 124;       // wrong length
        P m = ok; m.m[0] = 'X';
        if (parse(&m, sizeof(m), 0) != 0) return 125;             // wrong magic
        P f = ok; f.pos[1] = NAN;
        if (parse(&f, sizeof(f), 0) != 0) return 126;             // not finite
        P distant = ok; distant.pos[0] = 5e6f;
        if (parse(&distant, sizeof(distant), 0) != 0) return 127; // too far
        P r = ok; r.rot[3] = 3.0f;
        if (parse(&r, sizeof(r), 0) != 0) return 128;             // not a unit rotation
        P z = ok; z.seq = 0;
        if (parse(&z, sizeof(z), 0) != 0) return 129;             // sequence 0
        P zero = ok; zero.pos[0] = zero.pos[1] = zero.pos[2] = 0.0f;
        if (parse(&zero, sizeof(zero), 0) != 0) return 130;       // all-zero position (sender still loading)
        return 0;
    }
    if (name == L"play_log") {
        auto pl = (int (*)(void*, void*))GetProcAddress(g, "SomGuardTest_PlayLog");
        if (!pl) return 340;
        // A stand-in with 79f150's 14-byte prologue: push rbp; push rdi; push r12; push r15; sub rsp,88h;
        // then add rsp,88h; pop r15; pop r12; pop rdi; pop rbp; mov rax, 0x1234567; ret.
        const BYTE code[] = {0x40, 0x55, 0x57, 0x41, 0x54, 0x41, 0x57, 0x48, 0x81, 0xEC, 0x88, 0x00, 0x00, 0x00,
                             0x48, 0x81, 0xC4, 0x88, 0x00, 0x00, 0x00, 0x41, 0x5F, 0x41, 0x5C, 0x5F, 0x5D,
                             0x48, 0xB8, 0x67, 0x45, 0x23, 0x01, 0, 0, 0, 0, 0xC3};
        BYTE* fn = (BYTE*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!fn) return 341;
        memcpy(fn, code, sizeof(code));
        static BYTE comp[64], other[64], req[0xC0];
        static const char* animName = "att_test_swing"; static const char* maskName = "Upper";
        float speed = 1.25f, weight = 0.5f; BYTE flags[4] = {1, 1, 0, 1};
        memcpy(req + 0x04, &speed, 4); memcpy(req + 0x08, &weight, 4); memcpy(req + 0x60, flags, 4);
        *(const char**)(req + 0x98) = animName; *(const char**)(req + 0x28) = maskName;
        if (pl(fn, comp) != 1 || fn[0] != 0x48 || fn[1] != 0xB8) return 342;                     // hooked
        auto f = (void* (*)(void*, void*, ULONG_PTR))fn;
        if (f(comp, req, 0) != (void*)0x1234567 || f(other, req, 0) != (void*)0x1234567) return 343;  // original still runs
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        if (log.find("PLAYANIM #1 \"att_test_swing\" mask \"Upper\" speed 1.25 weight 0.50") == std::string::npos) return 344;
        return log.find("flags 01 01 00 01") != std::string::npos && log.find("PLAYANIM #2") == std::string::npos ? 0 : 345;  // other component not logged
    }
    if (name == L"play_mirror") {
        auto pm = (long (*)(void*, void*, void*, void*, void*))GetProcAddress(g, "SomGuardTest_PlayMirror");
        if (!pm) return 350;
        const BYTE code[] = {0x40, 0x55, 0x57, 0x41, 0x54, 0x41, 0x57, 0x48, 0x81, 0xEC, 0x88, 0x00, 0x00, 0x00,
                             0x48, 0x81, 0xC4, 0x88, 0x00, 0x00, 0x00, 0x41, 0x5F, 0x41, 0x5C, 0x5F, 0x5D,
                             0x48, 0xB8, 0x67, 0x45, 0x23, 0x01, 0, 0, 0, 0, 0xC3};
        BYTE* fn = (BYTE*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!fn) return 351;
        memcpy(fn, code, sizeof(code));
        static BYTE real[64], second[64], req[0xC0];
        static std::string initName; static void* preComp = nullptr; static int inits = 0;
        auto init = +[](void* r, const char* n) -> void* { initName = n; ++inits; *(const char**)((BYTE*)r + 0x98) = n; return r; };
        auto pre = +[](void* c) { preComp = c; };
        static const char* animName = "att_test_swing";
        *(const char**)(req + 0x98) = animName;
        if (pm(fn, real, second, (void*)init, (void*)pre) != 0) return 352;
        auto f = (void* (*)(void*, void*, ULONG_PTR))fn;
        if (f(real, req, 0) != (void*)0x1234567) return 353;                          // the real call still works
        if (inits != 1 || initName != "att_test_swing" || preComp != second) return 354; // replayed for the second Talion
        if (pm(nullptr, real, second, (void*)+[](void*, const char*) -> void* { *(volatile int*)nullptr = 1; return nullptr; }, (void*)pre) != 1) return 355;
        f(real, req, 0);                                                              // replay crashes: stopped
        if (pm(nullptr, real, second, (void*)init, (void*)pre) != 1) return 356;
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("PLAYMIRROR #1 \"att_test_swing\" on the second Talion") != std::string::npos &&
               log.find("PLAYMIRROR replay of \"att_test_swing\" RAISED AN EXCEPTION; stopped") != std::string::npos ? 0 : 357;
    }
    if (name == L"anim_mirror") {
        auto mi = (long (*)(void*, void*, void*))GetProcAddress(g, "SomGuardTest_Mirror");
        if (!mi) return 330;
        // Node tables: entries 0x30 bytes, hash at +0x28, sorted; table {+0x28 count; +0x38 array}.
        static BYTE realComp[0x3600], secondComp[0x3600], entriesR[3][0x30], entriesS[3][0x30], tabS[0x40], tabEmpty[0x40];
        const DWORD hashes[3] = {0x100, 0x200, 0x300};
        for (int i = 0; i < 3; ++i) { memcpy(entriesR[i] + 0x28, &hashes[i], 4); memcpy(entriesS[i] + 0x28, &hashes[i], 4); }
        int three = 3; memcpy(tabS + 0x28, &three, 4); *(void**)(tabS + 0x38) = entriesS;
        *(void**)(secondComp + 0x3210) = tabEmpty; *(void**)(secondComp + 0x3218) = tabS;   // found in the second table
        // Real: active nodes 0x100 and 0x300. Second: already has 0x100.
        *(void**)(realComp + 0x34A0) = entriesR[0]; *(void**)(realComp + 0x34A0 + 16) = entriesR[2];
        *(void**)(secondComp + 0x34A0) = entriesS[0];
        static void* activated = nullptr; static int calls = 0;
        auto act = +[](void* comp, void* entry, char flag) { if (flag == 0) { activated = entry; ++calls; *(void**)((BYTE*)comp + 0x34A0 + 8) = entry; } };
        if (mi(realComp, secondComp, (void*)act) != 1 || calls != 1 || activated != entriesS[2]) return 331;   // only 0x300, the second's own entry
        if (mi(realComp, secondComp, (void*)act) != 1 || calls != 1) return 332;                              // already active: nothing more
        auto crash = +[](void*, void*, char) { *(volatile int*)nullptr = 1; };
        *(void**)(realComp + 0x34A0 + 24) = entriesR[1];                                                       // 0x200 newly active
        if (mi(realComp, secondComp, (void*)crash) != -2) return 333;                                         // exception: stopped
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("ANIMNODES real: 00000100 00000000 00000300") != std::string::npos && log.find("ANIMMIRROR activate RAISED AN EXCEPTION (hash 00000200)") != std::string::npos ? 0 : 334;
    }
    if (name == L"state_log") {
        auto sl = (int (*)(void*, void*))GetProcAddress(g, "SomGuardTest_StateLog");
        if (!sl) return 380;
        BYTE* base = (BYTE*)VirtualAlloc(nullptr, 0x1988A90 + 0x10, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!base) return 381;
        static ULONG_PTR players[1];
        static BYTE player[0xC00], comp[0x3600], tab[0x40], entries[2][0x30], weap[0x300], item[0x100];
        static float values[2] = {0.5f, 0.0f};
        *(ULONG_PTR**)(base + 0x1988A90) = players; players[0] = (ULONG_PTR)player;
        *(BYTE**)(player + 0xB60) = comp; *(BYTE**)(player + 0x910) = weap;
        *(BYTE**)(weap + 0x30) = item; item[0xA3] = 1;                                  // slot 0, sheathed
        int two = 2; memcpy(tab + 0x28, &two, 4); *(void**)(tab + 0x38) = entries; *(BYTE**)(comp + 0x3258) = tab;
        DWORD h0 = 0x11111111, h1 = 0x22222222; memcpy(entries[0] + 0x28, &h0, 4); memcpy(entries[1] + 0x28, &h1, 4);
        static BYTE* e0 = entries[0];
        auto get = +[](void*, void* e) -> float { return values[(BYTE*)e == e0 ? 0 : 1]; };
        sl(base, (void*)get);                                                          // first tick: init + 0 -> 0.5 on input 0
        values[1] = 1.0f; item[0xA3] = 0;                                              // "crouch" on, sword drawn
        sl(base, (void*)get);
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        if (log.find("STATELOG graph inputs: 2") == std::string::npos) return 382;
        if (log.find("STATELOG input #1 22222222: 0 -> 1") == std::string::npos) return 383;
        if (log.find("STATELOG sword: real sheathed") == std::string::npos || log.find("STATELOG sword: real DRAWN") == std::string::npos) return 384;
        return 0;
    }
    if (name == L"npc_sync") {
        auto build = (int (*)(void*, void**, void**, int, const float*, BYTE*, int))GetProcAddress(g, "SomGuardTest_NpcSnapBuild");
        auto join = (int (*)(int, const void*, int, void*, void*))GetProcAddress(g, "SomGuardTest_NpcSnapJoin");
        if (!build || !join) return 530;
        BYTE* base = (BYTE*)VirtualAlloc(nullptr, 0x1988A90 + 0x10, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!base) return 531;
        DWORD cap = 4; memcpy(base + 0x1984C40, &cap, 4);
        static BYTE orc[3][0x1000], eng[3][0x40], tmplA[0x40], tmplB[0x40];
        static char nA[] = "Orc_Infantry", nB[] = "Orc_Archer";
        tmplA[1] = 2; *(char**)(tmplA + 0x20) = nA; tmplB[1] = 2; *(char**)(tmplB + 0x20) = nB;
        float pos[3][7] = {{1000, 0, 0, 0, 0, 0, 1}, {200, 0, 0, 0, 0.70710678f, 0, 0.70710678f}, {9000, 0, 0, 0, 0, 0, 1}};   // 10 m, 2 m, 90 m (out of range)
        for (int i = 0; i < 3; ++i) { memcpy(eng[i] + 8, pos[i], 28); *(BYTE**)(orc[i] + 8) = eng[i]; *(BYTE**)(base + 0x19835C0 + i * 0x30) = orc[i]; }
        void* npcs[3] = {orc[0], orc[1], orc[2]}; void* tmpls[3] = {tmplA, tmplB, tmplA};
        float me[3] = {0, 0, 0};
        // fake graph: orc[1] (the archer) has component comps[1] with RawMoveMag 0.5, DeltaYaw -0.25
        static BYTE comps[3][0x3300], tabG[0x40];
        for (int i = 0; i < 3; ++i) { *(BYTE**)(orc[i] + 0xC38) = comps[i]; *(BYTE**)(comps[i] + 0x3258) = tabG; }
        static BYTE* archerComp = comps[1];
        auto pf = +[](void*, const char* nm) -> void* { return (void*)nm; };
        auto pg = +[](void* c, void* h) -> float { if ((BYTE*)c != archerComp) return 0.0f; return !strcmp((const char*)h, "RawMoveMag") ? 0.5f : -0.25f; };
        build(nullptr, (void**)pf, (void**)pg, 0, nullptr, nullptr, 0);
        BYTE snap[1024];
        int len = build(base, npcs, tmpls, 3, me, snap, sizeof(snap));
        if (len != 12 + 2 * 24 || memcmp(snap, "SNPC", 4) != 0) return 532;                 // two in range
        unsigned id0 = 0; BYTE type0 = 0; float x0 = 0, yaw0 = 0;
        memcpy(&id0, snap + 12, 4); type0 = snap[16]; memcpy(&x0, snap + 20, 4); memcpy(&yaw0, snap + 32, 4);
        if ((id0 & 0x3FF) != 1 || type0 != 1 || x0 != 200 || fabsf(yaw0 - 1.5707963f) > 0.001f) return 533;   // nearest first: the archer, yaw 90 deg
        if (snap[18] != 128 || (signed char)snap[19] != -8) return 543;                       // move 0.5 -> 128, delta yaw -0.25 -> -8
        #pragma pack(push, 1)
        struct NA { char m[4]; unsigned seq, id; char name[64], mask[32]; float speed, weight, time; BYTE flags[4]; BYTE bA0; BYTE pad[3]; int iA8; };
        #pragma pack(pop)
        static_assert(sizeof(NA) == 132, "size");
        NA na{}; memcpy(na.m, "SNAN", 4); na.seq = 1; na.id = id0; strcpy_s(na.name, "BipInf_SentryLowLoop"); na.speed = 1; na.weight = 1; na.time = -1;
        if (build(base, nullptr, nullptr, -(int)sizeof(na), (const float*)&na, nullptr, 0) != 1) return 544;
        NA nb = na; strcpy_s(nb.name, "../x"); NA nc = na; nc.speed = NAN; NA nd = na; nd.seq = 0;
        if (build(base, nullptr, nullptr, -(int)sizeof(nb), (const float*)&nb, nullptr, 0) != 0 || build(base, nullptr, nullptr, -(int)sizeof(nc), (const float*)&nc, nullptr, 0) != 0 ||
            build(base, nullptr, nullptr, -(int)sizeof(nd), (const float*)&nd, nullptr, 0) != 0) return 545;
        // joiner: names, then the snapshot -> two puppets from the recorded templates
        static int spawns = 0; static BYTE fakeObj[2][0x100];
        auto sp = +[](void*, void*, void*, void*, void*, void*, void*, void*, void*) -> void* { return spawns < 2 ? fakeObj[spawns++] : nullptr; };
        static BYTE senses[2];
        *(BYTE**)(fakeObj[0] + 0xC78) = &senses[0]; *(BYTE**)(fakeObj[1] + 0xC78) = &senses[1]; senses[0] = senses[1] = 1;
        #pragma pack(push, 1)
        struct T { char m[4]; BYTE idx; BYTE pad[3]; char name[56]; };
        #pragma pack(pop)
        T ta{}; memcpy(ta.m, "SNTY", 4); ta.idx = 0; strcpy_s(ta.name, "Orc_Infantry");
        T tb{}; memcpy(tb.m, "SNTY", 4); tb.idx = 1; strcpy_s(tb.name, "Orc_Archer");
        if (join(0, &ta, sizeof(ta), (void*)sp, tmplA) != 0 || join(0, &tb, sizeof(tb), (void*)sp, tmplB) != 0) return 534;
        if (join(1, snap, len, (void*)sp, nullptr) != 2 || spawns != 2 || senses[0] != 0 || senses[1] != 0) return 535;   // spawned, senses off
        if (join(1, snap, len, (void*)sp, nullptr) != 2 || spawns != 2) return 536;          // same ids, same seq: nothing new
        BYTE bad[1024]; memcpy(bad, snap, len); bad[10] = 41;                                 // count too big
        if (join(1, bad, len, (void*)sp, nullptr) != 2) return 537;
        memcpy(bad, snap, len); float inf = INFINITY; memcpy(bad + 20, &inf, 4);
        if (join(1, bad, len, (void*)sp, nullptr) != 2) return 538;                          // not finite: rejected
        // the archer dies on the host: the dead flag goes out and the joiner hides its puppet once
        orc[1][0x178] = 1;
        int len2 = build(base, npcs, tmpls, 3, me, snap, sizeof(snap));
        if (len2 != len || (snap[17] & 1) != 1 || (snap[12 + 24 + 5] & 1) != 0) return 540;
        static int removes = 0; static void* removedObj = nullptr;
        auto rem = +[](ULONG_PTR c) { ++removes; removedObj = (void*)c; };
        join(4, nullptr, 0, (void*)rem, nullptr);
        if (join(1, snap, len2, (void*)sp, nullptr) != 1 || removes != 1 || removedObj != fakeObj[0] || join(3, nullptr, 0, nullptr, nullptr) != 1) return 541;   // removed from the world and the list
        snap[4]++;                                                                         // newer snapshot, still dead: no new puppet for a body
        if (join(1, snap, len2, (void*)sp, nullptr) != 1 || removes != 1 || spawns != 2) return 542;
        // kills: the host finds the NPC by id (slot | generation) and leaves a dead one alone
        auto kl = (int (*)(void*, unsigned, int))GetProcAddress(g, "SomGuardTest_NpcKill");
        if (!kl) return 546;
        if (kl(base, id0, 0) != 1) return 547;                                                // the archer, by id
        if (kl(base, id0 + (1u << 10), 0) != 0 || kl(base, 7, 0) != 0) return 548;           // wrong generation / empty slot
        if (kl(base, id0, 1) != 2) return 549;                                                // dead already (orc[1]+0x178 = 1): nothing called
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("NPCSYNC join: host type 1 = \"Orc_Archer\"") != std::string::npos && log.find("puppet #1 \"Orc_Archer\"") != std::string::npos && log.find("died; its puppet was removed") != std::string::npos ? 0 : 539;
    }
    if (name == L"hit_relay") {
        // Hit relay: SDMG parsing, the hook passing every argument through, the joiner sending its own Talion's hit on
        // a puppet (and only that), the receiver replaying through the sweep with the partner's Talion, a remembered
        // record, stand-ins, stale records, dead targets, an exception, and a dead puppet keeping its body.
        auto hit = (LONG_PTR (*)(int, void*, void*, void*, int))GetProcAddress(g, "SomGuardTest_Hit");
        if (!hit) return 600;
        #pragma pack(push, 1)
        struct M { char m[4]; unsigned seq, id; BYTE b6, b7, b8, kind; unsigned cat; char attack[60]; };
        #pragma pack(pop)
        static_assert(sizeof(M) == 80, "size");
        M m{}; memcpy(m.m, "SDMG", 4); m.seq = 1; m.id = 0x1405; m.b6 = 1; strcpy_s(m.attack, "Elf_Lt_L1_D1_F_LL_RR_4");
        if (hit(0, &m, nullptr, nullptr, sizeof(m)) != 1) return 601;
        // executions, grabs and stealth kills are not relayed as hits (kill cam on the other screen); normal hits are
        const char* special[] = {"PC_Bip_SneakInstaKill_Silent_B", "Elf_Sync_StealthKill_B_OrcInf", "PC_GrabFlurry_StartKill", "PC_Grab_Into_B", "PL_Bip_Sync_GTD_Gr_F_NeckTwistBellyStab"};
        for (auto n : special) if (hit(20, (void*)n, nullptr, nullptr, 0) != 1) return 690;
        const char* normal[] = {"PC_HC_Lowest_L1_D1_F_LL_RR_3", "Elf_Lt_L1_D1_F_LL_RR_4", "PC_HC_Low_L2_D1_F_RR_LL_Str_SpinBackKick"};
        for (auto n : normal) if (hit(20, (void*)n, nullptr, nullptr, 0) != 0) return 691;
        if (hit(0, &m, nullptr, nullptr, sizeof(m) - 1) != 0) return 602;                      // wrong size
        M bad = m; bad.seq = 0; if (hit(0, &bad, nullptr, nullptr, sizeof(bad)) != 0) return 603;
        bad = m; bad.attack[0] = 0; if (hit(0, &bad, nullptr, nullptr, sizeof(bad)) != 0) return 604;   // empty name
        bad = m; bad.attack[3] = '\n'; if (hit(0, &bad, nullptr, nullptr, sizeof(bad)) != 0) return 605;   // control character
        bad = m; memset(bad.attack, 'A', 60); if (hit(0, &bad, nullptr, nullptr, sizeof(bad)) != 0) return 606;   // not terminated
        bad = m; bad.kind = 2; if (hit(0, &bad, nullptr, nullptr, sizeof(bad)) != 0) return 630;              // unknown kind
        bad = m; bad.cat = 0x18F8004; if (hit(0, &bad, nullptr, nullptr, sizeof(bad)) != 0) return 631;       // category not aligned
        bad = m; bad.cat = 0x1000; if (hit(0, &bad, nullptr, nullptr, sizeof(bad)) != 0) return 632;          // category outside the table area
        bad = m; bad.cat = 0x18F8B48; if (hit(0, &bad, nullptr, nullptr, sizeof(bad)) != 1) return 633;
        bad = m; memcpy(bad.m, "SDMX", 4); if (hit(0, &bad, nullptr, nullptr, sizeof(bad)) != 0) return 607;
        // The entry hook on a fake sweep: 20-byte prologue, then "movzx eax, byte [rsp+0x40]; ret" (returns the 8th
        // argument): the wrapper must hand every argument, stack ones included, to the original.
        BYTE* fn = (BYTE*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        const BYTE code[] = {0x4C, 0x89, 0x4C, 0x24, 0x20, 0x4C, 0x89, 0x44, 0x24, 0x18, 0x48, 0x89, 0x54, 0x24, 0x10, 0x48, 0x89, 0x4C, 0x24, 0x08,
                             0x0F, 0xB6, 0x44, 0x24, 0x40, 0xC3};
        memcpy(fn, code, sizeof(code));
        FlushInstructionCache(GetCurrentProcess(), fn, sizeof(code));
        // fakes: records carry their name at +0x10; the game's name getter returns it
        static char recA[0x40], recB[0x40], recOwn[0x40];
        strcpy_s(recA + 0x10, 0x30, "Elf_Lt_L1_D1_F_LL_RR_4"); strcpy_s(recB + 0x10, 0x30, "Some_Other_Attack"); strcpy_s(recOwn + 0x10, 0x30, "PL_Lt_Own_1");
        auto nameFn = +[](void* r) -> const char* { return (const char*)r + 0x10; };
        static ULONG_PTR sw[8]; static int swCalls = 0; static bool swThrow = false;
        auto sweep = +[](ULONG_PTR t, ULONG_PTR a, float* p, ULONG_PTR r, ULONG_PTR w, BYTE b6, BYTE b7, BYTE b8) -> unsigned {
            if (swThrow) return *(volatile unsigned*)nullptr;
            ++swCalls; sw[0] = t; sw[1] = a; sw[2] = (ULONG_PTR)p; sw[3] = r; sw[4] = w; sw[5] = b6; sw[6] = b7; sw[7] = b8; return 7;
        };
        auto weap = +[](ULONG_PTR w) -> ULONG_PTR { return w + 1; };
        hit(1, (void*)nameFn, (void*)sweep, (void*)weap, 2);                                   // joiner
        if (hit(10, fn, nullptr, nullptr, 0) != 1) return 608;
        auto hooked = (unsigned (*)(ULONG_PTR, ULONG_PTR, float*, ULONG_PTR, ULONG_PTR, BYTE, BYTE, BYTE))fn;
        BYTE* base = (BYTE*)VirtualAlloc(nullptr, 0x1988A90 + 0x10, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!base) return 609;
        hit(4, base, nullptr, nullptr, 0);
        static BYTE me[0x1000], second[0x1000], pup[0x1000], pupEng[0x100], secEng[0x100];
        static ULONG_PTR playerSlot;
        playerSlot = (ULONG_PTR)me;
        *(ULONG_PTR*)(base + 0x1988A90) = (ULONG_PTR)&playerSlot;
        *(ULONG_PTR*)(second + 8) = (ULONG_PTR)secEng; *(ULONG_PTR*)(second + 0x6D0) = 0x5000; *(ULONG_PTR*)(second + 0x910) = 0x6000;
        static BYTE meEng[0x100];
        *(ULONG_PTR*)(me + 8) = (ULONG_PTR)meEng; *(ULONG_PTR*)(meEng + 0x38) = (ULONG_PTR)me;
        *(ULONG_PTR*)(secEng + 0x38) = (ULONG_PTR)second; *(ULONG_PTR*)(pupEng + 0x38) = (ULONG_PTR)pup;
        float sxf[7] = {10, 20, 30, 0, 0, 0, 1}; memcpy(secEng + 8, sxf, sizeof(sxf));
        hit(2, pup, pupEng, nullptr, 0x1405);
        hit(3, second, nullptr, nullptr, 0);
        // through the hook: our Talion hits the puppet -> passed through (8th argument back), remembered, sent once
        // (no link in the test: "sent" is not counted, so check the puppet's hit time and the log instead)
        if (hooked((ULONG_PTR)meEng, (ULONG_PTR)pup, nullptr, (ULONG_PTR)recOwn, 0, 4, 5, 6) != 6) return 610;
        if (hit(11, nullptr, nullptr, nullptr, 0) < 0) return 611;                            // puppet marked as hit just now
        hit(2, pup, pupEng, nullptr, 0x1405);                                                   // reset hitAt
        hooked((ULONG_PTR)secEng, (ULONG_PTR)pup, nullptr, (ULONG_PTR)recB, 0, 0, 0, 0);       // the partner's Talion: remembered, not ours
        if (hit(11, nullptr, nullptr, nullptr, 0) != -1) return 612;
        hooked((ULONG_PTR)meEng, (ULONG_PTR)0x777000, nullptr, (ULONG_PTR)recA, 0, 0, 0, 0);   // not a puppet: nothing to send
        if (hit(11, nullptr, nullptr, nullptr, 0) != -1) return 613;
        // receive: replayed through the sweep with the partner's Talion, the remembered record, its position and weapon value
        hit(1, (void*)nameFn, (void*)sweep, (void*)weap, 2);                                   // the fake sweep again (the hook set its trampoline)
        swCalls = 0;
        if (hit(6, &m, nullptr, nullptr, sizeof(m)) != 1 || swCalls != 1) return 614;
        if (sw[0] != (ULONG_PTR)secEng || sw[1] != (ULONG_PTR)pup || sw[3] != (ULONG_PTR)recA || sw[4] != 0x6001 || sw[5] != 1) return 615;
        if (hit(6, &m, nullptr, nullptr, sizeof(m)) != 1 || swCalls != 1) return 616;             // same seq: dropped
        // unknown name: our own Talion's last attack stands in (recA: the last one our Talion used, at 613)
        M u = m; u.seq = 2; strcpy_s(u.attack, "Never_Seen_Here");
        if (hit(6, &u, nullptr, nullptr, sizeof(u)) != 2 || sw[3] != (ULONG_PTR)recA || hit(8, nullptr, nullptr, nullptr, 0) != 1) return 617;
        // a record whose name changed (freed / reused) is forgotten, and without any stand-in the hit is skipped
        strcpy_s(recA + 0x10, 0x30, "Reused_For_Something"); strcpy_s(recOwn + 0x10, 0x30, "Reused_Too");
        M s = m; s.seq = 3;
        if (hit(6, &s, nullptr, nullptr, sizeof(s)) != 2 || hit(9, nullptr, nullptr, nullptr, 0) != 1) return 618;
        // a dead puppet is not hit again
        strcpy_s(recA + 0x10, 0x30, "Elf_Lt_L1_D1_F_LL_RR_4");
        hooked((ULONG_PTR)meEng, (ULONG_PTR)0x777000, nullptr, (ULONG_PTR)recA, 0, 0, 0, 0);   // seen again: remembered again
        pup[0x178] = 1;
        M d = m; d.seq = 4;
        if (hit(6, &d, nullptr, nullptr, sizeof(d)) != 2) return 619;
        pup[0x178] = 0;
        // an exception in the game's sweep switches the relay off
        swThrow = true;
        M x = m; x.seq = 5;
        if (hit(6, &x, nullptr, nullptr, sizeof(x)) != 2 || hit(7, nullptr, nullptr, nullptr, 0) != 1) return 620;
        swThrow = false;
        // the host says dead: a living puppet waits for the relayed hit (kept, not dead); once dead here the body stays
        if (hit(12, nullptr, nullptr, nullptr, 0) != 10) return 621;
        pup[0x178] = 1;
        if (hit(12, nullptr, nullptr, nullptr, 0) != 11) return 622;
        // the host is silent: 30 s is not enough (window in the background); after 95 s the puppets go and the own spawns return
        static int removed = 0;
        auto rem = +[](ULONG_PTR) { ++removed; };
        hit(2, pup, pupEng, nullptr, 0x1405);
        if (hit(13, (void*)rem, nullptr, nullptr, 30000) != 11 || removed != 0) return 625;
        if (hit(13, (void*)rem, nullptr, nullptr, 95000) != 0 || removed != 1) return 626;
        // Records by name: a category table (global at exe+18F8000 -> {+0x28 count, +0x38 entries}), entries sorted by
        // the IDS hash (identity table here), name through the getter (+0x10), hash at +0x28.
        for (int i = 0; i < 256; ++i) base[0x13BAD70 + i] = (BYTE)i;
        auto ids = [](const char* t) { unsigned h = 0; for (; *t; ++t) h = h * 0x397 + (unsigned)(int)(signed char)*t; return h; };
        static BYTE ents[3 * 0x30], tab[0x40];
        const char* nm[3] = {"Orc_Attack_Slash_1", "Orc_Attack_Kick", "Talion_Light_2"};
        int ord[3] = {0, 1, 2};
        for (int i = 0; i < 3; ++i) for (int j = i + 1; j < 3; ++j) if (ids(nm[ord[j]]) < ids(nm[ord[i]])) { int t = ord[i]; ord[i] = ord[j]; ord[j] = t; }
        for (int i = 0; i < 3; ++i) { strcpy_s((char*)ents + i * 0x30 + 0x10, 0x18, nm[ord[i]]); *(unsigned*)(ents + i * 0x30 + 0x28) = ids(nm[ord[i]]); }
        *(int*)(tab + 0x28) = 3; *(BYTE**)(tab + 0x38) = ents;
        *(BYTE**)(base + 0x18F8000) = tab;
        for (int i = 0; i < 3; ++i) if (hit(15, (void*)nm[ord[i]], nullptr, nullptr, 0x18F8000) != (LONG_PTR)(ents + i * 0x30)) return 640 + i;
        if (hit(15, (void*)"Not_There", nullptr, nullptr, 0x18F8000) != 0 || hit(15, (void*)nm[0], nullptr, nullptr, 0x18F8008) != 0) return 643;
        if (hit(16, ents + 0x30, nullptr, nullptr, 0) != 0x18F8000 || hit(16, ents + 0x31, nullptr, nullptr, 0) != 0) return 644;   // found by scan; inside an entry: no
        // Kind 1 on the friend's side: an enemy of the host's world hit our Talion there; the puppet of that enemy is
        // the attacker here, our Talion the target; the record is found by name in the category the host sent.
        hit(1, (void*)nameFn, (void*)sweep, (void*)weap, 2);
        me[0x178] = 0;
        static BYTE pupObj2[0x1000], pupEng2[0x100];
        *(ULONG_PTR*)(pupObj2 + 8) = (ULONG_PTR)pupEng2; float pxf[7] = {5, 5, 5, 0, 0, 0, 1}; memcpy(pupEng2 + 8, pxf, sizeof(pxf));
        hit(2, pupObj2, pupEng2, nullptr, 0x2406);
        M k = m; k.seq = 50; k.kind = 1; k.id = 0x2406; k.cat = 0x18F8000; strcpy_s(k.attack, "Orc_Attack_Kick");
        swCalls = 0;
        hit(6, &k, nullptr, nullptr, sizeof(k));
        int kick = 0; for (int i = 0; i < 3; ++i) if (ord[i] == 1) kick = i;
        if (swCalls != 1 || sw[0] != (ULONG_PTR)pupEng2 || sw[1] != (ULONG_PTR)me || sw[3] != (ULONG_PTR)(ents + kick * 0x30)) return 645;
        M k2 = k; k2.seq = 51; k2.id = 0x9999;                                                  // no puppet for that enemy: nothing
        hit(6, &k2, nullptr, nullptr, sizeof(k2));
        if (swCalls != 1) return 646;
        // AI sees the friend (host): state 1 -> 2, flag bit 1 copied from our Talion, vt+0x310 called once per tick
        static int stimCalls = 0; static ULONG_PTR vt[0x80];
        auto stim = +[](ULONG_PTR p) { ++stimCalls; *(unsigned*)(p + 0x2D4) = 11; *(unsigned*)(p + 0x2D8) = 12; };
        vt[0x310 / 8] = (ULONG_PTR)+stim;
        *(ULONG_PTR*)second = (ULONG_PTR)vt; second[0xD00] = 1; second[0x178] = 0; me[0x178] = 2;
        if (hit(14, nullptr, nullptr, nullptr, 0) != 1 || stimCalls != 1 || second[0xD00] != 2 || second[0x178] != 2) return 647;
        second[0x178] = 1;                                                                     // a dead stand-in is left alone
        if (hit(14, nullptr, nullptr, nullptr, 0) != 1 || stimCalls != 1) return 648;
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        if (log.find("HITLOG sweep: attacker MY Talion") == std::string::npos || log.find("-> target puppet (char") == std::string::npos ||
            log.find("id 00001405), attack \"PL_Lt_Own_1\"") == std::string::npos) return 623;
        if (log.find("RAISED AN EXCEPTION; the hit relay is off") == std::string::npos || log.find("died here too (body kept)") == std::string::npos) return 624;
        return 0;
    }
    if (name == L"quit_clean") {
        // doexit hook: a quick exit / no controller passes through to the original; a full exit with the controller
        // ends the process at once with the game's exit code (this child must exit with 0x51).
        auto q = (int (*)(void*, ULONG_PTR))GetProcAddress(g, "SomGuardTest_Quit");
        if (!q) return 700;
        BYTE* fn = (BYTE*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        const BYTE code[] = {0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x44, 0x89, 0x44, 0x24, 0x18, 0xC3};
        memcpy(fn, code, sizeof(code));
        FlushInstructionCache(GetCurrentProcess(), fn, sizeof(code));
        if (q(fn, 0) != 1) return 701;
        auto doexit = (void (*)(UINT, int, int))fn;
        doexit(0x51, 0, 0);                    // no controller: the original runs (returns here)
        if (q(fn, 0) != 0) return 703;         // a second install is refused: the bytes are the hook now
        return 702;
    }
    if (name == L"quit_clean2") {
        auto q = (int (*)(void*, ULONG_PTR))GetProcAddress(g, "SomGuardTest_Quit");
        if (!q) return 710;
        BYTE* fn = (BYTE*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        const BYTE code[] = {0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x44, 0x89, 0x44, 0x24, 0x18, 0xC3};
        memcpy(fn, code, sizeof(code));
        FlushInstructionCache(GetCurrentProcess(), fn, sizeof(code));
        if (q(fn, 0x1234) != 1) return 711;
        auto doexit = (void (*)(UINT, int, int))fn;
        doexit(0x51, 1, 0);                    // quick exit: passes through
        doexit(0x51, 0, 1);                    // _cexit-style (return to caller): passes through
        doexit(0x51, 0, 0);                    // full exit with the controller: ExitProcess(0x51), never returns
        return 712;
    }
    if (name == L"input_net") {
        // SINP: size and count rules, finite values; the receiver keeps the newest value per input and drops
        // camera / target / movement inputs (their hashes come from the game's IDS table, identity here).
        auto in = (LONG_PTR (*)(int, void*, int))GetProcAddress(g, "SomGuardTest_InputNet");
        if (!in) return 750;
        BYTE* base = (BYTE*)VirtualAlloc(nullptr, 0x13BAD70 + 0x100, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!base) return 751;
        for (int i = 0; i < 256; ++i) base[0x13BAD70 + i] = (BYTE)i;
        auto ids = [](const char* t) { unsigned h = 0; for (; *t; ++t) h = h * 0x397 + (unsigned)(int)(signed char)*t; return h; };
        in(2, base, 0);
        #pragma pack(push, 1)
        struct E { unsigned h; float v; };
        struct M { char m[4]; unsigned seq; unsigned short count, pad; E e[3]; };
        #pragma pack(pop)
        M m{}; memcpy(m.m, "SINP", 4); m.seq = 1; m.count = 3;
        m.e[0] = {0x11111111u, 2.5f}; m.e[1] = {ids("CameraDeltaYaw"), 1.0f}; m.e[2] = {ids("RawMoveMag"), 1.0f};
        if (in(0, &m, sizeof(m)) != 1) return 752;
        if (in(0, &m, sizeof(m) - 1) != 0) return 753;                                 // length does not match the count
        M b = m; b.count = 0; if (in(0, &b, 12) != 0) return 754;
        b = m; b.e[0].v = INFINITY; if (in(0, &b, sizeof(b)) != 0) return 755;
        b = m; b.seq = 0; if (in(0, &b, sizeof(b)) != 0) return 756;
        if (in(1, &m, sizeof(m)) != 1) return 757;                                      // camera and movement inputs dropped
        if (in(3, nullptr, 0x11111111) != 2500 || in(3, nullptr, (int)ids("CameraDeltaYaw")) != -1) return 758;
        M m2 = m; m2.seq = 2; m2.count = 1; m2.e[0] = {0x11111111u, -4.0f};
        if (in(1, &m2, 12 + 8) != 1 || in(3, nullptr, 0x11111111) != -4000) return 759;   // newest value wins
        M m3 = m2; m3.e[0].v = 9.0f;                                                   // same seq again: dropped
        if (in(1, &m3, 12 + 8) != 1 || in(3, nullptr, 0x11111111) != -4000) return 760;
        return 0;
    }
    if (name == L"session_check") {
        auto sp = (int (*)(const void*, int))GetProcAddress(g, "SomGuardTest_SessParse");
        if (!sp) return 560;
        #pragma pack(push, 1)
        struct H { char m[4]; unsigned seq, role; float me[3], shown[3]; unsigned short count, pad; };
        struct E { unsigned id; float pos[3]; };
        #pragma pack(pop)
        static_assert(sizeof(H) == 40 && sizeof(E) == 16, "size");
        BYTE buf[40 + 31 * 16] = {};
        H h{}; memcpy(h.m, "SCHK", 4); h.seq = 1; h.role = 2; h.me[0] = 100; h.count = 2;
        memcpy(buf, &h, 40);
        E e{5, {1, 2, 3}}; memcpy(buf + 40, &e, 16); memcpy(buf + 56, &e, 16);
        if (sp(buf, 40 + 2 * 16) != 1) return 561;                         // valid
        if (sp(buf, 40 + 3 * 16) != 0 || sp(buf, 39) != 0) return 562;    // length does not match the count
        H bad = h; bad.count = 31; memcpy(buf, &bad, 40);
        if (sp(buf, 40 + 31 * 16) != 0) return 563;                         // too many NPCs
        memcpy(buf, &h, 40); float inf = INFINITY; memcpy(buf + 40 + 4, &inf, 4);
        if (sp(buf, 40 + 2 * 16) != 0) return 564;                          // not finite
        return 0;
    }
    if (name == L"no_spawn") {
        auto ns = (void* (*)(void*, void*, int))GetProcAddress(g, "SomGuardTest_NoSpawn");
        if (!ns) return 520;
        static int calls = 0;
        auto orig = +[](void*, void*, void*, void*, void*, void*, void*, void*, void*) -> void* { ++calls; return (void*)0x1234; };
        static BYTE tmpl[0x40];
        static char tname[] = "AI_Template_Uruk_Test";
        tmpl[1] = 2; *(char**)(tmpl + 0x20) = tname;                               // a named data object
        if (ns((void*)orig, tmpl, 1) != nullptr || calls != 0) return 521;         // skipped: original not called
        if (ns((void*)orig, tmpl, 0) != (void*)0x1234 || calls != 1) return 522;   // normal: passes through
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("NPCPROBE new type \"AI_Template_Uruk_Test\"") != std::string::npos && log.find("spawn skipped") != std::string::npos ? 0 : 523;
    }
    if (name == L"npc_log") {
        auto nl = (int (*)(void*, int))GetProcAddress(g, "SomGuardTest_NpcLog");
        if (!nl) return 500;
        BYTE* base = (BYTE*)VirtualAlloc(nullptr, 0x1988A90 + 0x10, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!base) return 501;
        if (nl(base, 1) != -1) return 502;                                        // capacity 0: not plausible
        DWORD cap = 8; memcpy(base + 0x1984C40, &cap, 4);
        static BYTE orcA[0x1000], orcB[0x1000], engA[0x40], engB[0x40], recA[0x40];
        static char nameA[] = "Uruk_Grunt_Test";
        recA[1] = 2; *(char**)(recA + 0x20) = nameA; *(BYTE**)(orcA + 0x2A8) = recA;   // data object with a name
        BYTE* tab = base + 0x19835C0;
        float posA[3] = {100, 200, 300}, posB[3] = {1100, 200, 300};
        memcpy(engA + 8, posA, 12); memcpy(engB + 8, posB, 12);
        *(BYTE**)(orcA + 8) = engA; *(BYTE**)(orcB + 8) = engB;
        *(BYTE**)(tab + 2 * 0x30) = orcA; *(BYTE**)(orcA + 0xE88) = tab + 2 * 0x30;   // linked
        *(BYTE**)(tab + 5 * 0x30) = orcB;                                             // not linked
        int slot = 7; memcpy(tab + 2 * 0x30 + 0x28, &slot, 4);
        if (nl(base, 0) != 2) return 503;                                         // two appear
        *(BYTE**)(tab + 5 * 0x30) = nullptr;                                      // one leaves
        if (nl(base, 1) != 1) return 504;
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        if (log.find("NPCLOG + [2]") == std::string::npos || log.find("NPCLOG + [5]") == std::string::npos) return 505;
        if (log.find("slot 7 linked") == std::string::npos || log.find("NOT LINKED") == std::string::npos) return 506;
        if (log.find("left the table") == std::string::npos || log.find("NPCLOG 1 live of capacity 8") == std::string::npos) return 507;
        if (log.find("type \"Uruk_Grunt_Test\"") == std::string::npos || log.find("type \"\"") == std::string::npos) return 509;   // named / no record
        return log.find("NPCLOG   [2]") != std::string::npos ? 0 : 508;              // full list
    }
    if (name == L"seen_each_other") {
        auto sn = (long long (*)(int, unsigned long long, unsigned, unsigned long long))GetProcAddress(g, "SomGuardTest_Seen");
        if (!sn) return 480;
        if (sn(0, 1000, 0, 0) != 1) return 481;                                  // first attempt due at once
        if (sn(1, 1000, 0, 0) != 1 || sn(0, 5999, 0, 0) != 0 || sn(0, 6000, 0, 0) != 1) return 482;  // retry 5 s later
        if (sn(1, 6000, 0, 0) != 2 || sn(0, 15999, 0, 0) != 0 || sn(0, 16000, 0, 0) != 1) return 483; // then 10 s later
        for (int i = 0; i < 4; ++i) sn(1, 100000, 0, 0);                         // 6 failures: give up
        if (sn(0, 10000000, 0, 0) != 0) return 484;
        if (sn(2, 10500, 900, 10000) != 900) return 485;                         // fresh link: must be newer than 900
        if (sn(2, 12500, 900, 10000) != 0) return 486;                           // 2.5 s silent: any number (restarted partner)
        if (sn(3, 13000, 77, 10000) != 0) return 487;                            // and the message numbers start over
        if (sn(3, 10100, 77, 10000) != 4 * 77) return 488;                       // but not while the link is fresh
        if (sn(4, 20000000, 0, 0) != 0) return 490;                              // a half-made player was left: no retry
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("trying again in 5 s") != std::string::npos && log.find("giving up for this session") != std::string::npos &&
               log.find("their next packets are accepted from any number") != std::string::npos ? 0 : 489;
    }
    if (name == L"net_smooth") {
        auto ni = (int (*)(const float*, int, double, float*))GetProcAddress(g, "SomGuardTest_NetInterp");
        if (!ni) return 460;
        // two samples 0.1 s apart, 30 units apart along x; rotation: identity -> 90 degrees about Y
        const float h = 0.70710678f;
        float s2[16] = {10.0f, 100, 0, 0, 0, 0, 0, 1,   10.1f, 130, 0, 0, 0, h, 0, h};
        float o[7] = {};
        if (ni(s2, 2, 10.05, o) != 2 || fabsf(o[0] - 115.0f) > 0.01f) return 461;               // halfway
        float len = sqrtf(o[3] * o[3] + o[4] * o[4] + o[5] * o[5] + o[6] * o[6]);
        if (fabsf(len - 1.0f) > 0.001f || !(o[4] > 0.3f && o[4] < 0.45f)) return 462;           // unit, ~45 degrees
        if (ni(s2, 2, 9.0, o) != 2 || o[0] != 100.0f) return 463;                               // before the oldest: oldest
        if (ni(s2, 2, 11.0, o) != 2 || o[0] != 130.0f) return 464;                              // after the newest: held
        float sj[16] = {10.0f, 100, 0, 0, 0, 0, 0, 1,   10.1f, 5000, 0, 0, 0, 0, 0, 1};          // a jump: snap
        if (ni(sj, 2, 10.05, o) != 1 || o[0] != 5000.0f) return 465;
        float sf[16] = {10.0f, 100, 0, 0, 0, 0, 0, 1,   10.1f, 130, 0, 0, 0, 0, 0, -1};          // q and -q: no flip
        if (ni(sf, 2, 10.05, o) != 2 || fabsf(fabsf(o[6]) - 1.0f) > 0.001f) return 466;
        return 0;
    }
    if (name == L"sync_end") {
        auto se = (int (*)(void*, const char*, void*, void*, void*, int))GetProcAddress(g, "SomGuardTest_SyncEnd");
        if (!se) return 470;
        static BYTE comp[0x100];
        static int pre = 0;
        auto prePlay = +[](void*) { ++pre; };
        auto reqInit = +[](void* r, const char* n) -> void* { *(const char**)((BYTE*)r + 0x98) = n; return r; };
        auto play = +[](void*, void*, ULONG_PTR) -> void* { return (void*)1; };
        if (se(comp, "Elf_Lt_L1_D1_F_RR_RL_3", (void*)prePlay, (void*)reqInit, (void*)play, 0) != 0 || pre != 1) return 471;   // normal attack: no end
        if (se(comp, "PL_Bip_Sync_StealthKill_B_StabNeckBreak", (void*)prePlay, (void*)reqInit, (void*)play, 100) != 0 || pre != 2) return 472;  // too early
        if (se(comp, "PL_Bip_Sync_StealthKill_B_StabNeckBreak", (void*)prePlay, (void*)reqInit, (void*)play, 3600) != 1 || pre != 4) return 473; // ended
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("PLAYMIRROR ended the paired move on the second Talion (time limit)") != std::string::npos ? 0 : 474;
    }
    if (name == L"asset_mirror") {
        auto am = (int (*)(void*, void*, void*, void*, void*))GetProcAddress(g, "SomGuardTest_Asset");
        auto an = (int (*)(void*, const void*, int, void*))GetProcAddress(g, "SomGuardTest_AssetNet");
        if (!am || !an) return 440;
        static BYTE compR[0x1000], compS[0x1000], other[0x1000], second[0xC00], action[0x80], action2[0x80];
        static char asset[64] = "WeaponSheathe_Low";                                    // action+0x60 -> asset; fake aa1cf0: asset -> its text
        *(char**)(action + 0x60) = asset;
        *(ULONG_PTR*)(action + 0x30) = 0x12345678; *(ULONG_PTR*)(action + 0x50) = 0x9ABCDEF0; action[0x08] = 0x3F;   // pointers? cleared in the copy
        auto nameFn = +[](void* a) -> const char* { return (const char*)a; };
        *(BYTE**)(second + 0xB60) = compS;
        static const char* nextName = "WeaponSheathe_Low";
        static void* playedOn[16]; static void* playedAction[16]; static int plays = 0;
        auto play = +[](void* c, void* a, char, void*) -> ULONG_PTR { if (plays < 16) { playedOn[plays] = c; playedAction[plays] = a; } ++plays; strcpy_s((char*)c + 0x448, 64, nextName); return 1; };
        if (am(compR, compR, second, (void*)play, action) != 1 || plays != 2 || playedOn[1] != compS || playedAction[1] != action) return 441;  // replayed
        nextName = "Walking_To_Idle";
        if (am(compR, compR, second, (void*)play, action2) != 1 || plays != 3) return 442;   // not a sheathe asset: not replayed
        nextName = "WeaponUnsheathe";
        if (am(compR, compR, second, (void*)play, action2) != 1 || plays != 4) return 449;   // the draw: not replayed
        nextName = "WeaponSheathe_Low";
        if (am(compR, other, second, (void*)play, action2) != 1 || plays != 5) return 443;   // another character: not replayed
        #pragma pack(push, 1)
        struct M { char magic[4]; unsigned seq; char name[64]; };
        #pragma pack(pop)
        static_assert(sizeof(M) == 72, "size");
        M ok{}; memcpy(ok.magic, "SAST", 4); ok.seq = 1; strcpy_s(ok.name, "WeaponSheathe_Low");
        if (an(second, &ok, sizeof(ok), (void*)nameFn) != 2 || plays != 6 || playedOn[5] != compS) return 444;   // played here
        BYTE* cp = (BYTE*)playedAction[5];                                            // a copy of the action, not the action
        if (cp == action || *(char**)(cp + 0x60) != asset || cp[0x08] != 0x3F || *(ULONG_PTR*)(cp + 0x30) != 0 || *(ULONG_PTR*)(cp + 0x50) != 0) return 453;
        memset(action, 0xEE, 0x80);                                                   // the game reuses the action memory
        *(char**)(action + 0x60) = asset;
        M old = ok;                                                                   // not newer
        if (an(second, &old, sizeof(old), (void*)nameFn) != 2 || plays != 6) return 445;
        M again = ok; again.seq = 2;                                                  // same name within 1 s: not played
        if (an(second, &again, sizeof(again), (void*)nameFn) != 2 || plays != 6) return 450;
        M unk = ok; unk.seq = 3; strcpy_s(unk.name, "WeaponSheathe_High");              // never seen here: not played
        if (an(second, &unk, sizeof(unk), (void*)nameFn) != 2 || plays != 6) return 446;
        M bad = ok; bad.seq = 4; strcpy_s(bad.name, "WeaponUnsheathe");                 // not a sheathe: rejected
        if (an(second, &bad, sizeof(bad), (void*)nameFn) != 2 || plays != 6) return 447;
        Sleep(1100);
        strcpy_s(asset, "Freed_Or_Reused");                                             // the remembered action went stale
        M stale = ok; stale.seq = 5;
        if (an(second, &stale, sizeof(stale), (void*)nameFn) != 2 || plays != 6) return 451;
        strcpy_s(asset, "WeaponSheathe_Low");                                           // forgotten until seen again here
        M after = ok; after.seq = 6;
        if (an(second, &after, sizeof(after), (void*)nameFn) != 2 || plays != 6) return 452;
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("ASSETMIRROR #1 \"WeaponSheathe_Low\" on the second Talion") != std::string::npos &&
               log.find("ASSETNET \"WeaponSheathe_High\" from the partner: not seen on this side yet") != std::string::npos &&
               log.find("ASSETNET \"WeaponSheathe_Low\" from the partner: the remembered animation is no longer valid") != std::string::npos &&
               log.find("ASSETMIRROR action data of \"WeaponSheathe_Low\" (as seen)") != std::string::npos ? 0 : 448;
    }
    if (name == L"input_mirror") {
        auto im = (int (*)(void*, void*, void*, void*))GetProcAddress(g, "SomGuardTest_InputMirror");
        if (!im) return 430;
        BYTE* base = (BYTE*)VirtualAlloc(nullptr, 0x1988A90 + 0x10, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!base) return 431;
        static ULONG_PTR players[1];
        static BYTE real[0xC00], second[0xC00], compR[0x3300], compS[0x3300], tab[0x40], entries[3][0x30];
        *(ULONG_PTR**)(base + 0x1988A90) = players; players[0] = (ULONG_PTR)real;
        *(BYTE**)(real + 0xB60) = compR; *(BYTE**)(second + 0xB60) = compS;
        int three = 3; memcpy(tab + 0x28, &three, 4); *(void**)(tab + 0x38) = entries;
        *(BYTE**)(compR + 0x3258) = tab; *(BYTE**)(compS + 0x3258) = tab;                // shared table
        DWORD hs[3] = {0x8F7401FC, 0x73DAC10A, 0x8FEDE34D};                             // middle one is movement
        for (int i = 0; i < 3; ++i) memcpy(entries[i] + 0x28, &hs[i], 4);
        static float vals[2][3] = {{50.f, 0.7f, 0.f}, {0.f, 0.f, 0.f}};                  // [real/second][input]
        static BYTE* cR = compR;
        static BYTE* e0 = entries[0];
        auto get = +[](void* c, void* e) -> float { return vals[(BYTE*)c == cR ? 0 : 1][((BYTE*)e - e0) / 0x30]; };
        auto set = +[](void* c, void* e, float v, int) { vals[(BYTE*)c == cR ? 0 : 1][((BYTE*)e - e0) / 0x30] = v; };
        if (im(base, second, (void*)get, (void*)set) != 1 || vals[1][0] != 50.f || vals[1][1] != 0.f) return 432;  // copied; movement left alone
        if (im(base, second, (void*)get, (void*)set) != 1) return 433;                                            // already equal
        vals[0][2] = -55.5f;
        if (im(base, second, (void*)get, (void*)set) != 2 || vals[1][2] != -55.5f) return 434;
        static BYTE otherTab[0x40];
        *(BYTE**)(compS + 0x3258) = otherTab;
        if (im(base, second, (void*)get, (void*)set) != -2) return 435;                                           // different tables: off
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("INPUTMIRROR #0 8F7401FC: 0 -> 50") != std::string::npos && log.find("INPUTMIRROR off") != std::string::npos ? 0 : 436;
    }
    if (name == L"graph_switch") {
        auto tg = (int (*)(void*, void*, void*, ULONG_PTR, const char*, int))GetProcAddress(g, "SomGuardTest_Tag");
        auto pt = (int (*)(const void*, int, unsigned))GetProcAddress(g, "SomGuardTest_ParseTag");
        if (!tg || !pt) return 410;
        BYTE* base = (BYTE*)VirtualAlloc(nullptr, 0x1988A90 + 0x10, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!base) return 411;
        static ULONG_PTR players[1];
        static BYTE real[0xC00], second[0xC00], compR[0x100], compS[0x100], other[0x100];
        *(ULONG_PTR**)(base + 0x1988A90) = players; players[0] = (ULONG_PTR)real;
        *(BYTE**)(real + 0xB60) = compR; *(BYTE**)(second + 0xB60) = compS;
        static ULONG_PTR seen[16]; static std::string seenName[16]; static ULONG_PTR seenOn[16]; static int n = 0;
        auto set = +[](ULONG_PTR c, const char* nm, void* ev, ULONG_PTR on) { if (n < 16 && ev == (void*)0x77A130) { seen[n] = c; seenName[n] = nm; seenOn[n] = on; ++n; } };
        if (tg(base, second, (void*)set, (ULONG_PTR)compR, "Weapon_Sword", 1) != 1) return 412;   // set on the real one, mirrored
        if (n != 2 || seen[0] != (ULONG_PTR)compR || seen[1] != (ULONG_PTR)compS || seenName[1] != "Weapon_Sword" || seenOn[1] != 1) return 413;
        if (tg(base, second, (void*)set, (ULONG_PTR)compR, "Weapon_Sword", 1) != 1 || n != 3) return 414;  // unchanged: game call only
        if (tg(base, second, (void*)set, (ULONG_PTR)other, "Weapon_Sword", 0) != 1 || n != 4) return 415;  // another character: not mirrored
        if (tg(base, second, (void*)set, (ULONG_PTR)compR, "bad name!", 1) != 1 || n != 5) return 416;     // odd name: not mirrored
        if (tg(base, second, (void*)set, (ULONG_PTR)compR, "Weapon_Sword", 0) != 2 || n != 7 || seenOn[6] != 0) return 417;
        #pragma pack(push, 1)
        struct M { char magic[4]; unsigned seq; char name[64]; BYTE on; BYTE pad[3]; };
        #pragma pack(pop)
        static_assert(sizeof(M) == 76, "size");
        M ok{}; memcpy(ok.magic, "STAG", 4); ok.seq = 4; strcpy_s(ok.name, "PlayerInStealthMode"); ok.on = 1;
        if (pt(&ok, sizeof(ok), 0) != 1 || pt(&ok, sizeof(ok), 3) != 1) return 418;
        if (pt(&ok, sizeof(ok), 4) != 0 || pt(&ok, sizeof(ok) - 1, 0) != 0) return 419;
        M a = ok; a.on = 2; M b = ok; strcpy_s(b.name, "a/b"); M c = ok; memset(c.name, 'A', 64); M d = ok; d.name[0] = 0; M e = ok; e.magic[0] = 'X';
        if (pt(&a, sizeof(a), 0) || pt(&b, sizeof(b), 0) || pt(&c, sizeof(c), 0) || pt(&d, sizeof(d), 0) || pt(&e, sizeof(e), 0)) return 420;
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("TAG real: Weapon_Sword = 1") != std::string::npos && log.find("TAG second Talion: Weapon_Sword = 0") != std::string::npos ? 0 : 421;
    }
    if (name == L"sword_sync") {
        auto sw = (int (*)(void*, void*, void*))GetProcAddress(g, "SomGuardTest_Sword");
        auto ps = (int (*)(const void*, int, unsigned))GetProcAddress(g, "SomGuardTest_ParseSword");
        if (!sw || !ps) return 390;
        BYTE* base = (BYTE*)VirtualAlloc(nullptr, 0x1988A90 + 0x10, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!base) return 391;
        static ULONG_PTR players[1];
        static BYTE real[0xC00], second[0xC00], weapR[0x300], weapS[0x300], itemR[0x100], itemS[0x100];
        *(ULONG_PTR**)(base + 0x1988A90) = players; players[0] = (ULONG_PTR)real;
        *(BYTE**)(real + 0x910) = weapR; *(BYTE**)(weapR + 0x30) = itemR;
        *(BYTE**)(second + 0x910) = weapS; *(BYTE**)(weapS + 0x30) = itemS;
        itemR[0xA3] = 1; itemS[0xA3] = 1;                                              // both sheathed
        static BYTE* calledOn = nullptr; static int calls = 0;
        auto sheath = +[](void* w, char f) { calledOn = (BYTE*)w; ++calls; (*(BYTE**)((BYTE*)w + 0x30))[0xA3] = (BYTE)f; };
        if (sw(base, second, (void*)sheath) != 0 || calls != 0) return 392;            // same state: nothing
        itemR[0xA3] = 0;                                                               // real draws
        if (sw(base, second, (void*)sheath) != 1 || calls != 1 || calledOn != weapS || itemS[0xA3] != 0) return 393;
        if (sw(base, second, (void*)sheath) != 1 || calls != 1) return 394;            // already matching
        itemR[0xA3] = 1;                                                               // real sheathes
        if (sw(base, second, (void*)sheath) != 2 || itemS[0xA3] != 1) return 395;
        itemR[0xA3] = 0;
        auto crash = +[](void*, char) { *(volatile int*)nullptr = 1; };
        if (sw(base, second, (void*)crash) != -2) return 396;                         // exception: stopped
        #pragma pack(push, 1)
        struct M { char magic[4]; unsigned seq; BYTE sheathed; BYTE pad[3]; };
        #pragma pack(pop)
        static_assert(sizeof(M) == 12, "size");
        M ok{}; memcpy(ok.magic, "SSWD", 4); ok.seq = 5; ok.sheathed = 1;
        if (ps(&ok, sizeof(ok), 0) != 1 || ps(&ok, sizeof(ok), 4) != 1) return 397;  // valid, newer
        if (ps(&ok, sizeof(ok), 5) != 0 || ps(&ok, sizeof(ok) - 1, 0) != 0) return 398; // not newer; wrong size
        M a = ok; a.magic[0] = 'X'; M b = ok; b.sheathed = 2; M c = ok; c.seq = 0;
        if (ps(&a, sizeof(a), 0) != 0 || ps(&b, sizeof(b), 0) != 0 || ps(&c, sizeof(c), 0) != 0) return 399;
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("SWORD second Talion draws (now 0)") != std::string::npos && log.find("SWORD second Talion sheathes (now 1)") != std::string::npos &&
               log.find("SWORD sheath call RAISED AN EXCEPTION; stopped") != std::string::npos ? 0 : 400;
    }
    if (name == L"layer_log") {
        auto ll = (int (*)(void*))GetProcAddress(g, "SomGuardTest_LayerLog");
        if (!ll) return 320;
        BYTE* base = (BYTE*)VirtualAlloc(nullptr, 0x1988A90 + 0x10, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!base) return 321;
        static ULONG_PTR players[1];
        static BYTE player[0xC00], comp[0x1000], obj1[0x80], obj2[0x80];
        static void* vtA[4] = {}; static void* vtB[4] = {};
        *(ULONG_PTR**)(base + 0x1988A90) = players;
        players[0] = (ULONG_PTR)player;
        *(BYTE**)(player + 0xB60) = comp;
        *(void***)obj1 = vtA; *(void***)obj2 = vtB;
        ULONG_PTR sentinel = (ULONG_PTR)comp + 0x890, n1 = (ULONG_PTR)obj1 + 0x10, n2 = (ULONG_PTR)obj2 + 0x10;
        *(ULONG_PTR*)(comp + 0x898) = n1;                                 // sentinel -> layer 1 -> layer 2 -> sentinel
        *(ULONG_PTR*)(n1 + 8) = n2;
        *(ULONG_PTR*)(n2 + 8) = sentinel;
        if (ll(base) != 1) return 322;                                    // first walk: logged
        if (ll(base) != 1) return 323;                                    // unchanged: not logged again
        *(ULONG_PTR*)(n1 + 8) = sentinel;                                 // layer 2 finished
        if (ll(base) != 2) return 324;
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        size_t a = log.find("LAYERS 2:"), b = log.find("LAYERS 1:");
        if (a == std::string::npos || b == std::string::npos || b < a) return 325;
        return log.find("CTRLINFO layer ") != std::string::npos ? 0 : 326;   // new layers dumped
    }
    if (name == L"save_xfer") {
        auto sn = (long (*)(int, void*, unsigned long long, int))GetProcAddress(g, "SomGuardTest_SteamNet");
        auto xf = (int (*)(int, const void*, int))GetProcAddress(g, "SomGuardTest_SaveXfer");
        if (!sn || !xf) return 290;
        // The host's session save: 5000 bytes of a pattern.
        std::string save(5000, '\0');
        for (size_t i = 0; i < save.size(); ++i) save[i] = (char)(i * 7 + 3);
        { std::wstring cp = P(L"sandbox\\cloud\\GameData.sav"); HANDLE h = CreateFileW(cp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
          DWORD wr = 0; WriteFile(h, save.data(), (DWORD)save.size(), &wr, nullptr); CloseHandle(h); }
        static std::vector<std::string> sent; static bool asked = false;
        static void* vt[8] = {}; static void* obj[1] = {vt};
        static const unsigned long long peer = 76561198000000001ull;
        vt[0] = (void*)+[](void*, unsigned long long id, const void* d, unsigned len, int type, int ch) -> bool {
            if (id != peer || type != 2 || ch != 8) return false; sent.emplace_back((const char*)d, len); return true; };
        vt[1] = (void*)+[](void*, unsigned* size, int ch) -> bool { if (asked || ch != 8) return false; *size = 4; return true; };
        vt[2] = (void*)+[](void*, void* dst, unsigned, unsigned* got, unsigned long long* from, int) -> bool {
            if (asked) return false; asked = true; memcpy(dst, "SVRQ", 4); *got = 4; *from = peer; return true; };
        if (sn(0, obj, peer, 7) != 1 || xf(2, nullptr, 0) != 1) return 291;
        if (xf(0, nullptr, 10) != 1) return 292;                                  // request answered, everything sent
        if (sent.size() != 1 + 5 || sent[0].size() != 40 || sent[0].compare(0, 4, "SVHD") != 0) return 293;  // header + 5 chunks (1024 each)
        DeleteFileW(P(L"sandbox\\cloud\\GameData.sav").c_str());
        // Guest: a corrupted chunk must fail the hash check.
        std::vector<std::string> bad = sent; bad[3][20] ^= 0x55;
        if (xf(2, nullptr, 0) != 1) return 294;
        int r = 0;
        for (auto& m : bad) r = xf(1, m.data(), (int)m.size());
        if (r != 0 || Exists(P(L"sandbox\\cloud\\GameData.sav"))) return 295;
        // Guest: the real stream stores the save byte for byte.
        if (xf(2, nullptr, 0) != 1) return 296;
        for (size_t i = 0; i < sent.size(); ++i) { r = xf(1, sent[i].data(), (int)sent[i].size()); if (i + 1 < sent.size() && r != 0) return 297; }
        if (r != 1) return 298;
        std::string got;
        { HANDLE h = CreateFileW(P(L"sandbox\\cloud\\GameData.sav").c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
          if (h == INVALID_HANDLE_VALUE) return 299; got.resize(8000); DWORD rd = 0; ReadFile(h, got.data(), 8000, &rd, nullptr); got.resize(rd); CloseHandle(h); }
        return got == save ? 0 : 300;
    }
    if (name == L"lobby") {
        auto lb = (unsigned long long (*)(int, void*, unsigned long long, unsigned long long))GetProcAddress(g, "SomGuardTest_Lobby");
        if (!lb) return 310;
        // Fake ISteamMatchmaking009: slot 19 GetLobbyData, slot 20 SetLobbyData.
        static std::string hostVal; static int sets = 0;
        static void* vt[32] = {}; static void* obj[1] = {vt};
        vt[20] = (void*)+[](void*, unsigned long long, const char* k, const char* v) -> bool { ++sets; if (!strcmp(k, "host")) hostVal = v; return true; };
        vt[19] = (void*)+[](void*, unsigned long long, const char* k) -> const char* { return !strcmp(k, "host") ? hostVal.c_str() : ""; };
        const unsigned long long self = 76561198000000010ull, friendId = 76561198000000020ull, lobbyId = 109775241000000001ull;
        unsigned char enter[24] = {}; memcpy(enter, &lobbyId, 8); unsigned ok = 1; memcpy(enter + 16, &ok, 4);
        // Host: entering its own lobby publishes its SteamID.
        if (lb(0, obj, self, 0) != 1 || lb(1, enter, 0, 0) != lobbyId) return 311;
        if (hostVal != "76561198000000010" || sets != 2) return 312;
        unsigned char chat[32] = {}; memcpy(chat, &lobbyId, 8); memcpy(chat + 8, &friendId, 8); unsigned st = 1; memcpy(chat + 24, &st, 4);
        if (lb(2, chat, 0, 0) != friendId) return 313;                           // friend joined: the only peer
        // Guest: reads the host from the lobby.
        if (lb(0, obj, friendId, lobbyId) != 1 || lb(1, enter, 0, 0) != lobbyId || lb(3, nullptr, 0, 0) != self) return 314;
        // Guest: a lobby without a valid host entry leaves co-op off.
        hostVal = "123";
        if (lb(0, obj, friendId, lobbyId) != 1 || lb(1, enter, 0, 0) != lobbyId || lb(3, nullptr, 0, 0) != 0) return 315;
        // Guest: a failed enter is retried (logged; no lobby, no peer yet).
        unsigned char bad[24] = {}; memcpy(bad, &lobbyId, 8); unsigned fail = 5; memcpy(bad + 16, &fail, 4);
        if (lb(0, obj, friendId, lobbyId) != 1 || lb(1, bad, 0, 0) != 0 || lb(3, nullptr, 0, 0) != 0) return 316;
        // Started without the invite: this game hosts its own lobby; an invite accepted then leaves it and joins the
        // host's (2026-12-05 session: it was dropped silently and both played alone). Not while linked with someone.
        static int leaves = 0, joins = 0; static unsigned long long leftId = 0, joinedId = 0;
        vt[15] = (void*)+[](void*, unsigned long long id) { ++leaves; leftId = id; };
        vt[14] = (void*)+[](void*, unsigned long long id) -> unsigned long long { ++joins; joinedId = id; return 1; };
        const unsigned long long ownLobby = 109775241000000002ull;
        unsigned char ownEnter[24] = {}; memcpy(ownEnter, &ownLobby, 8); memcpy(ownEnter + 16, &ok, 4);
        hostVal.clear();
        if (lb(0, obj, friendId, 0) != 1 || lb(1, ownEnter, 0, 0) != ownLobby) return 318;
        unsigned char req[16] = {}; memcpy(req, &lobbyId, 8); memcpy(req + 8, &self, 8);
        if (lb(4, req, 0, 0) != lobbyId || leaves != 1 || leftId != ownLobby || joins != 1 || joinedId != lobbyId) return 319;
        if (lb(0, obj, friendId, 0) != 1 || lb(1, ownEnter, 0, 0) != ownLobby || lb(2, chat, 0, 0) != 0) return 320;
        unsigned char chat2[32] = {}; memcpy(chat2, &ownLobby, 8); memcpy(chat2 + 8, &self, 8); memcpy(chat2 + 24, &st, 4);
        if (lb(2, chat2, 0, 0) != self) return 321;                              // someone joined our own lobby
        if (lb(4, req, 0, 0) != 0 || leaves != 1 || joins != 1) return 322;     // linked: the invite is ignored
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        if (log.find("hosting its own lobby") == std::string::npos || log.find("already linked") == std::string::npos) return 323;
        return log.find("LOBBY joining failed (response 5, attempt 1); trying again in 3 s") != std::string::npos ? 0 : 317;
    }
    if (name == L"room") {
        auto rm = (unsigned long long (*)(int, void*, unsigned long long, unsigned long long))GetProcAddress(g, "SomGuardTest_Room");
        if (!rm) return 720;
        // codes: round trip, forgiving typing, typos caught by the check bits
        unsigned ids[] = {1u, 1399027869u, 0xFFFFFFFFu, 5350417u, 67363637u};
        for (unsigned id : ids) {
            wchar_t c[9] = {};
            rm(0, c, id, 0);
            if (c[3] != L'-' || wcslen(c) != 8 || rm(1, c, 0, 0) != id) return 721;
            wchar_t low[16]; swprintf_s(low, L" %c%c%c %c%c%c%c ", c[0] | 0x20, c[1] | 0x20, c[2] | 0x20, c[4] | 0x20, c[5] | 0x20, c[6] | 0x20, c[7] | 0x20);
            if (rm(1, low, 0, 0) != id) return 722;                                       // lower case, spaces, no dash
        }
        int caught = 0, total = 0;
        for (unsigned id = 1000; id < 1200; ++id) {
            wchar_t c[9] = {};
            rm(0, c, id, 0);
            for (int k = 0; k < 8; ++k) {
                if (k == 3) continue;
                wchar_t t[9]; memcpy(t, c, sizeof(t));
                t[k] = t[k] == L'Z' ? L'Y' : (t[k] == L'9' ? L'A' : (wchar_t)(t[k] + 1));
                if (t[k] == L'I' || t[k] == L'L' || t[k] == L'O' || t[k] == L'U') t[k] = (wchar_t)(t[k] + 1);
                ++total; if (rm(1, t, 0, 0) != id) ++caught;                             // a changed character never gives the same id
            }
        }
        if (caught != total) return 723;
        const wchar_t* bad[] = {L"", L"ABC", L"ABC-12345", L"ABC-12U4", L"!!!-!!!!", L"000-0000"};
        for (auto b : bad) if (rm(1, (void*)b, 0, 0) != 0) return 724;
        // host: the first player who connects is the peer; strangers and our own id are ignored
        static void* vt[8] = {}; static void* net[1] = {vt}; static int accepts = 0; static unsigned long long acceptedId = 0;
        vt[3] = (void*)+[](void*, unsigned long long id) -> bool { ++accepts; acceptedId = id; return true; };
        const unsigned long long self = 76561198000000010ull, fr = 76561198000000020ull, other = 76561198000000030ull;
        rm(5, nullptr, 0, self);
        if (rm(2, net, self, 0) != 0 || accepts != 0) return 725;
        if (rm(2, net, 12345, 0) != 0) return 726;                                        // not an individual SteamID
        if (rm(2, net, fr, 0) != fr || accepts != 1 || acceptedId != fr) return 727;
        if (rm(2, net, other, 0) != fr || accepts != 1) return 728;                       // a second player: ignored
        // play alone: nobody is accepted
        rm(5, nullptr, 0, self); rm(3, nullptr, 0, 1);
        if (rm(2, net, fr, 0) != 0) return 729;
        // join: Steam userdata becomes protected (the real save is never written); not before
        rm(5, nullptr, 0, self);
        rm(6, (void*)L"C:\\SteamTest\\userdata", 0, 0);
        if (rm(4, (void*)L"C:\\SteamTest\\userdata\\1\\241930\\remote\\GameData.sav", 0, 0) != 0) return 730;
        rm(3, nullptr, fr, 3);
        if (rm(4, (void*)L"C:\\SteamTest\\userdata\\1\\241930\\remote\\GameData.sav", 0, 0) != 1) return 731;
        if (rm(2, net, fr, 0) != 0) return 732;                                           // a joiner never takes a peer this way
        // a game that joined with a code ignores a Steam invite (it would leave the room session)
        auto lb = (unsigned long long (*)(int, void*, unsigned long long, unsigned long long))GetProcAddress(g, "SomGuardTest_Lobby");
        unsigned long long inviteLobby = 109775241000000009ull; unsigned char req[16] = {}; memcpy(req, &inviteLobby, 8);
        if (!lb || lb(4, req, 0, 0) != 0) return 734;
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        if (log.find("joined with a room code; ignored") == std::string::npos) return 735;
        return log.find("SESSION window: JOIN with a room code") != std::string::npos && log.find("ROOM friend 76561198000000020 connected") != std::string::npos ? 0 : 733;
    }
    if (name == L"steam_net") {
        auto sn = (long (*)(int, void*, unsigned long long, int))GetProcAddress(g, "SomGuardTest_SteamNet");
        if (!sn) return 280;
        // Fake ISteamNetworking005: slot 0 send, 1 available, 2 read, 3 accept, 6 state, 7 relay.
        struct Pkt { unsigned long long from; std::string data; };
        static std::vector<Pkt> queue;
        static unsigned long long sentTo = 0; static unsigned sentLen = 0; static int sentType = -1, sentCh = -1, sends = 0;
        static void* vt[8] = {};
        static void* obj[1] = {vt};
        vt[0] = (void*)+[](void*, unsigned long long id, const void*, unsigned len, int type, int ch) -> bool { sentTo = id; sentLen = len; sentType = type; sentCh = ch; ++sends; return true; };
        vt[1] = (void*)+[](void*, unsigned* size, int ch) -> bool { if (queue.empty() || ch != 7) return false; *size = (unsigned)queue.front().data.size(); return true; };
        vt[2] = (void*)+[](void*, void* dst, unsigned cap, unsigned* got, unsigned long long* from, int) -> bool {
            if (queue.empty()) return false;
            Pkt k = queue.front(); queue.erase(queue.begin());
            unsigned n = (unsigned)k.data.size() < cap ? (unsigned)k.data.size() : cap;
            memcpy(dst, k.data.data(), n); *got = (unsigned)k.data.size(); *from = k.from; return true; };
        const unsigned long long peer = 76561198000000001ull, stranger = 76561198000000002ull;
        if (sn(0, obj, peer, 7) != 1) return 281;
        char out[48] = "SOMD";
        if (sn(1, out, 0, 48) != 1 || sends != 1 || sentTo != peer || sentLen != 48 || sentType != 0 || sentCh != 7) return 282;  // unreliable, channel 7, to the peer
        queue.push_back({stranger, std::string(48, 'x')});
        queue.push_back({peer, std::string(48, 'p')});
        queue.push_back({peer, std::string(1000, 'q')});                                // oversize for a 512-byte buffer
        char in[512] = {};
        if (sn(2, in, 0, 512) != -1 || sn(3, nullptr, 0, 0) != 1) return 283;          // stranger: dropped, counted foreign
        if (sn(2, in, 0, 512) != 48 || in[0] != 'p') return 284;                        // peer: accepted
        if (sn(2, in, 0, 512) != -1 || sn(3, nullptr, 0, 0) != 1) return 285;          // oversize: dropped, not foreign
        if (sn(2, in, 0, 512) != 0) return 286;                                         // nothing waiting
        vt[0] = (void*)+[](void*, unsigned long long, const void*, unsigned, int, int) -> bool { *(volatile int*)nullptr = 1; return false; };
        if (sn(1, out, 0, 48) != 0) return 287;                                         // exception inside Steam: link stopped
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("NETLINK stopped: SendP2PPacket RAISED AN EXCEPTION") != std::string::npos ? 0 : 288;
    }
    if (name == L"anim_msg") {
        auto pa = (int (*)(const void*, int, unsigned))GetProcAddress(g, "SomGuardTest_ParseAnim");
        if (!pa) return 360;
        #pragma pack(push, 1)
        struct M { char magic[4]; unsigned seq; char name[64]; char mask[32]; float speed, weight, time; BYTE flags[4]; BYTE bA0; BYTE pad[3]; int iA8; };
        #pragma pack(pop)
        static_assert(sizeof(M) == 128, "size");
        M ok{}; memcpy(ok.magic, "SANM", 4); ok.seq = 3; strcpy_s(ok.name, "Elf_Lt_L1_D1_F_LL_RR_3"); strcpy_s(ok.mask, "Upper");
        ok.speed = 1; ok.weight = 1; ok.time = -1; ok.flags[0] = 1;
        if (pa(&ok, sizeof(ok), 0) != 1 || pa(&ok, sizeof(ok), 2) != 1) return 361;        // valid, newer
        if (pa(&ok, sizeof(ok), 3) != 0) return 362;                                      // not newer
        if (pa(&ok, sizeof(ok) - 1, 0) != 0) return 363;                                  // wrong size
        M a = ok; a.magic[3] = 'X'; if (pa(&a, sizeof(a), 0) != 0) return 364;            // wrong magic
        M b = ok; strcpy_s(b.name, "../evil"); if (pa(&b, sizeof(b), 0) != 0) return 365; // only letters, digits, _
        M c = ok; memset(c.name, 'A', 64); if (pa(&c, sizeof(c), 0) != 0) return 366;     // not NUL-terminated
        M d = ok; d.name[0] = 0; if (pa(&d, sizeof(d), 0) != 0) return 367;               // empty name
        M e = ok; e.speed = 50; if (pa(&e, sizeof(e), 0) != 0) return 368;                // speed out of range
        M f = ok; f.time = NAN; if (pa(&f, sizeof(f), 0) != 0) return 369;                // not finite
        M h = ok; h.mask[0] = 0; if (pa(&h, sizeof(h), 0) != 1) return 370;               // empty mask is fine
        M k = ok; k.iA8 = 5000000; if (pa(&k, sizeof(k), 0) != 0) return 371;             // A8 out of range
        return 0;
    }
    if (name == L"net_packet_v2") {
        auto parse = (int (*)(const void*, int, unsigned))GetProcAddress(g, "SomGuardTest_ParseNet");
        auto anim = (float (*)(const void*, int, int))GetProcAddress(g, "SomGuardTest_ParseNetAnim");
        if (!parse || !anim) return 260;
        #pragma pack(push, 1)
        struct P2 { char m[4]; unsigned seq; float pos[3]; float rot[4]; float a[3]; };
        #pragma pack(pop)
        static_assert(sizeof(P2) == 48, "v2 size");
        P2 ok = {{'S', 'O', 'M', 'D'}, 7, {-3500.f, 2712.f, 4000.f}, {0.f, -0.7071f, 0.f, 0.7071f}, {1.0f, 0.5f, 226.0f}};
        if (parse(&ok, sizeof(ok), 0) != 1) return 261;                                   // valid v2
        if (anim(&ok, sizeof(ok), 0) != 1.0f || anim(&ok, sizeof(ok), 1) != 0.5f || anim(&ok, sizeof(ok), 2) != 226.0f) return 262;
        P2 na = ok; na.a[0] = -1.0f;
        if (parse(&na, sizeof(na), 0) != 1 || anim(&na, sizeof(na), 0) != -1.0f) return 263;  // "not available" accepted
        P2 b1 = ok; b1.a[0] = 1.5f;
        if (parse(&b1, sizeof(b1), 0) != 0) return 264;                                   // RawMoveMag out of range
        P2 b2 = ok; b2.a[1] = 9.0f;
        if (parse(&b2, sizeof(b2), 0) != 0) return 265;                                   // DeltaYaw out of range
        P2 b3 = ok; b3.a[2] = -5.0f;
        if (parse(&b3, sizeof(b3), 0) != 0) return 266;                                   // negative speed
        P2 b4 = ok; b4.a[2] = INFINITY;
        if (parse(&b4, sizeof(b4), 0) != 0) return 267;                                   // not finite
        P2 b5 = ok; b5.m[3] = 'C';
        if (parse(&b5, sizeof(b5), 0) != 0) return 268;                                   // v1 magic with v2 size
        P2 v1 = ok; v1.m[3] = 'C';
        if (parse(&v1, 36, 0) != 1 || anim(&v1, 36, 0) != -1.0f) return 269;              // v1 still accepted, no anim
        if (parse(&ok, 36, 0) != 0) return 270;                                           // v2 magic with v1 size
        return 0;
    }
    if (name == L"entry_hook") {
        auto inst = (int (*)(void*))GetProcAddress(g, "SomGuardTest_EntryHook");
        if (!inst) return 110;
        BYTE* fn = (BYTE*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!fn) return 111;
        const BYTE body[] = {0x40, 0x55, 0x53, 0x41, 0x56, 0x48, 0x8D, 0x6C, 0x24, 0x90, 0x48, 0x81, 0xEC, 0x70, 0x01, 0x00, 0x00,  // prologue
                             0x48, 0x81, 0xC4, 0x70, 0x01, 0x00, 0x00, 0x41, 0x5E, 0x5B, 0x5D,                                     // add rsp; pop r14,rbx,rbp
                             0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3};                                                                  // mov eax,42; ret
        memcpy(fn, body, sizeof(body));
        BYTE other[32];
        memcpy(other, body, sizeof(body));
        other[0] = 0x90;
        if (inst(other) != 0) return 112;                       // different bytes: refused
        typedef int (*F)(void*, ULONG_PTR*);
        ULONG_PTR desc[16] = {0x1111, 0, 0, 0, 0x4444};
        int mgr = 0;
        if (((F)fn)(&mgr, desc) != 42) return 113;              // works before hooking
        if (inst(fn) != 1 || fn[0] != 0x48 || fn[1] != 0xB8) return 114;  // installed
        if (((F)fn)(&mgr, desc) != 42) return 115;              // original still runs through the trampoline
        return ReadShared(P(L"sandbox\\somguard.log")).find("STIM #1 from") != std::string::npos ? 0 : 116;
    }
    if (name == L"slot_hook") {
        auto inst = (int (*)(void**, void*))GetProcAddress(g, "SomGuardTest_SlotHook");
        if (!inst) return 100;
        void* vtbl[4] = {nullptr, (void*)&FakeCreate, nullptr, nullptr};
        if (inst(&vtbl[1], (void*)&FakeSlot) != 0 || vtbl[1] != (void*)&FakeCreate) return 101;  // wrong value: refused
        if (inst(&vtbl[1], (void*)&FakeCreate) != 1 || vtbl[1] == (void*)&FakeCreate) return 102;  // installed
        int obj = 0;
        void* r = ((void* (*)(void*, void*, void*, void*))vtbl[1])(&obj, (void*)7, (void*)8, (void*)9);
        if (g_createCalls != 1 || g_createArgs[0] != &obj || g_createArgs[1] != (void*)7 || g_createArgs[2] != (void*)8 ||
            g_createArgs[3] != (void*)9 || r != (void*)0x5150) return 103;  // forwards; no puppet, so nothing else happens
        return ReadShared(P(L"sandbox\\somguard.log")).find("MOVETEST slot hook installed") != std::string::npos ? 0 : 104;
    }
    if (name == L"anim_probe") {
        auto probe = (int (*)(void*, void*, void*))GetProcAddress(g, "SomGuardTest_Probe");
        auto count = (long long (*)(int, int))GetProcAddress(g, "SomGuardTest_ProbeCount");
        auto restore = (int (*)())GetProcAddress(g, "SomGuardTest_ProbeRestore");
        if (!probe || !count || !restore) return 120;
        static void* vtbl[4] = {(void*)&ProbeInt, (void*)&ProbeFloat, (void*)&ProbeStack, nullptr};  // nullptr ends the table
        void* orig[3] = {vtbl[0], vtbl[1], vtbl[2]};
        int real = 0, second = 0, other = 0;
        if (probe(vtbl, &real, &second) != 3) return 121;                             // 3 code slots, stops at nullptr
        if (vtbl[0] == orig[0] || vtbl[1] == orig[1] || vtbl[2] == orig[2] || vtbl[3]) return 122;  // wrapped
        auto fi = (long long (*)(void*, long long, long long))vtbl[0];
        auto ff = (float (*)(void*, float, double, float))vtbl[1];
        auto fs = (long long (*)(void*, long long, long long, long long, long long, long long, long long))vtbl[2];
        for (void* self : {(void*)&real, (void*)&real, (void*)&second, (void*)&other}) {
            if (fi(self, 3, 4) != ProbeInt(self, 3, 4)) return 123;
            if (ff(self, 1.5f, 2.25, 4.0f) != ProbeFloat(self, 1.5f, 2.25, 4.0f)) return 124;
            if (fs(self, 1, 2, 3, 4, 5, 6) != ProbeStack(self, 1, 2, 3, 4, 5, 6)) return 125;
        }
        for (int s = 0; s < 3; ++s)
            if (count(s, 0) != 2 || count(s, 1) != 1) return 126;                    // real twice, second once, other not counted
        auto caller = (void* (*)(int))GetProcAddress(g, "SomGuardTest_ProbeCaller");
        HMODULE owner = nullptr;
        for (int s = 0; s < 3; ++s) {                                                 // return address recorded: inside this exe
            void* c = caller ? caller(s) : nullptr;
            if (!c || !GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)c, &owner) ||
                owner != GetModuleHandleW(nullptr)) return 130;
        }
        if (restore() != 1 || vtbl[0] != orig[0] || vtbl[1] != orig[1] || vtbl[2] != orig[2]) return 127;  // restored
        if (fi(&real, 1, 1) != ProbeInt(&real, 1, 1)) return 128;
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("3 slots wrapped") != std::string::npos && log.find("3 slots restored, 0 mismatches") != std::string::npos ? 0 : 129;
    }
    if (name == L"ctrl_slot") {
        auto make = (void* (*)(void*, unsigned, void*, void*, void*))GetProcAddress(g, "SomGuardTest_SlotController");
        if (!make) return 150;
        static unsigned char entries[6][0x40] = {};
        static void* list[6];
        for (int i = 0; i < 6; ++i) { entries[i][0] = (unsigned char)i; list[i] = entries[i]; }
        static unsigned char cs[0x100] = {};
        *(void**)(cs + 0x18) = &list[0];
        *(void**)(cs + 0x20) = &list[6];
        cs[0x70] = 1;
        *(void**)(cs + 0x78) = (void*)0x1234;                                         // slot 0 taken (the real player)
        static unsigned char proxy[0x200] = {}, proxy2[0x200] = {};
        int player = 0;
        if (make(cs, 1, proxy, &player, (void*)&FakeCtrlCrash) != nullptr || *(void**)(proxy + 0x118)) return 151;  // exception: nothing stored
        if (make(cs, 4, proxy, &player, (void*)&FakeCtrlCreate) != nullptr) return 152;    // slot > 3 refused
        if (make(cs, 0, proxy, &player, (void*)&FakeCtrlCreate) != nullptr) return 153;    // occupied slot refused
        entries[2][0] = 7;
        if (make(cs, 2, proxy, &player, (void*)&FakeCtrlCreate) != nullptr) return 154;    // entry byte mismatch refused
        entries[2][0] = 2;
        if (make(cs, 1, proxy, &player, (void*)&FakeCtrlCreate) != g_fakeCtrl) return 155; // created
        if (g_ctrlArgs[0] != cs + 0x70 || g_ctrlArgs[1] != entries[1] || g_ctrlArgs[2] != proxy || g_ctrlArgs[3] != &player) return 156;
        if (*(void**)(proxy + 0x118) != g_fakeCtrl) return 157;                            // proxy linked
        if (cs[0x70] != 1 || *(void**)(cs + 0x80) != nullptr || *(void**)(cs + 0x78) != (void*)0x1234) return 158;  // unlisted again, slot 0 untouched
        if (make(cs, 1, proxy, &player, (void*)&FakeCtrlCreate) != nullptr) return 159;   // proxy already has one
        // A builder that does not put the controller in the table: the proxy link is undone.
        static unsigned char proxy3[0x200] = {};
        auto noTable = [](void*, void*, void*, void*) -> void* { return g_fakeCtrl; };
        if (make(cs, 1, proxy3, &player, (void*)+noTable) != nullptr || *(void**)(proxy3 + 0x118)) return 161;
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("CTRLSLOT create RAISED AN EXCEPTION") != std::string::npos && log.find("unlisted from slot table: slot 1 -> 0, count 2 -> 1") != std::string::npos &&
               log.find("NOT unlisted") != std::string::npos ? 0 : 160;
    }
    if (name == L"anim_cal") {
        auto cal = (int (*)(void*, void*, void*, int, float, float, int))GetProcAddress(g, "SomGuardTest_Cal");
        if (!cal) return 250;
        auto find = +[](void*, const char* n) -> void* { return (!strcmp(n, "RawMoveMag") || !strcmp(n, "DeltaYaw")) ? (void*)n : nullptr; };
        auto get = +[](void*, void* h) -> float { return !strcmp((const char*)h, "RawMoveMag") ? 0.5f : -2.0f; };
        static unsigned char comp[64] = {};
        if (cal((void*)find, (void*)get, comp, 4, 10.0f, 5.0f, 20) != 1) return 251;
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        if (log.find("ANIMCAL inputs in the player graph (+ exists, - not found): +RawMoveMag -Game_Velocity") == std::string::npos) return 252;
        if (log.find("+DeltaYaw -CameraDeltaYaw -LastSpike") == std::string::npos) return 253;
        size_t p = log.find("ANIMCAL t=1 frames 4: speed ");
        if (p == std::string::npos) return 254;
        double sp = atof(log.c_str() + p + strlen("ANIMCAL t=1 frames 4: speed "));
        if (!(sp > 250 && sp < 600)) return 255;                                    // 10 units per ~20 ms (timer slack)
        return log.find("| RawMoveMag 0.500/0.500 | DeltaYaw -2.000/2.000") != std::string::npos ? 0 : 256;
    }
    if (name == L"loco_params") {
        auto loco = (int (*)(void*, void*, void*, float, int, float))GetProcAddress(g, "SomGuardTest_Loco");
        auto val = (float (*)(int))GetProcAddress(g, "SomGuardTest_LocoVal");
        if (!loco || !val) return 240;
        static std::string setNames; static float lastVel = -1; static int sets = 0;
        auto find = +[](void*, const char* n) -> void* { return (void*)n; };          // handle = the name pointer
        auto set = +[](void*, void* h, float v, int) { setNames += (const char*)h; setNames += ';'; if (!strcmp((const char*)h, "Game_SmoothedVelocity")) lastVel = v; ++sets; };
        auto crash = +[](void*, void*, float, int) { *(volatile int*)nullptr = 1; };
        static unsigned char comp[64] = {};
        // 20 units in ~50 ms = ~400 units/s; run speed 400 -> RawMoveMag = smoothed(~80) / 400, in (0, 1).
        if (loco((void*)find, (void*)set, comp, 20.0f, 50, 400.0f) != 1) return 241;
        if (setNames.find("RawMoveMag;DeltaYaw;Game_SmoothedVelocity;") == std::string::npos || sets != 6) return 242;
        if (!(lastVel > 40.0f && lastVel < 104.0f)) return 243;                      // smoothed: 0.2 x ~400 units/s (timer slack)
        if (!(val(0) > 0.0f && val(0) < 1.0f && val(1) == 0.0f && val(2) > 0.0f)) return 244;
        // 2 units in ~50 ms = ~40 units/s -> smoothed ~8: inside the dead zone, so no walking (launch 62 drift).
        if (loco((void*)find, (void*)set, comp, 2.0f, 50, 400.0f) != 1 || val(0) != 0.0f || val(2) != 0.0f || lastVel != 0.0f) return 247;
        if (loco((void*)find, (void*)crash, comp, 10.0f, 20, 400.0f) != 0) return 245;  // exception: switched off
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("ANIMPARAMS RAISED AN EXCEPTION while setting; stopped") != std::string::npos ? 0 : 246;
    }
    if (name == L"ctrl_bind") {
        auto bind = (void* (*)(void*, void*))GetProcAddress(g, "SomGuardTest_CtrlBind");
        if (!bind) return 230;
        // Fake: controller+0x2D8 -> sub; the bind sets sub+0x3B8 = comp and comp+0x8D8 = sub+0x28, like 42ead0.
        static unsigned char ctrl[0x400] = {}, sub[0x600] = {}, comp[0x1000] = {};
        static unsigned char* g_comp = comp;
        *(void**)(ctrl + 0x2D8) = sub;
        auto good = +[](void* s) { *(void**)((unsigned char*)s + 0x3B8) = g_comp; *(void**)(g_comp + 0x8D8) = (unsigned char*)s + 0x28; };
        auto bad = +[](void*) { *(volatile int*)nullptr = 1; };
        if (bind(ctrl, (void*)bad) != nullptr) return 231;             // exception caught, nothing linked
        if (bind(ctrl, (void*)good) != sub + 0x28) return 232;         // linked
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("CTRLBIND bind RAISED AN EXCEPTION") != std::string::npos && log.find("= sub+0x28, linked") != std::string::npos ? 0 : 233;
    }
    if (name == L"anim_tick") {
        auto tick = (long (*)(void*, void*, void*, int))GetProcAddress(g, "SomGuardTest_AnimTick");
        if (!tick) return 220;
        static void* preArg = nullptr; static void* updArg = nullptr; static int pres = 0, upds = 0;
        auto pre = +[](void* p) { preArg = p; ++pres; };
        auto upd = +[](void* p) { updArg = p; ++upds; };
        auto crash = +[](void*) { *(volatile int*)nullptr = 1; };
        static unsigned char comp[0x4000] = {};
        if (tick((void*)pre, (void*)upd, comp, 5) != 5 || pres != 5 || upds != 5) return 221;
        if (preArg != comp + 0x3968 || updArg != comp) return 222;          // pre on comp+0x3968, update on comp
        if (tick((void*)pre, (void*)crash, comp, 4) != 0 || pres != 6) return 223;  // first exception stops it for good
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("ANIMTICK 1 ticks on component") != std::string::npos &&
               log.find("ANIMTICK RAISED AN EXCEPTION in call 2 after 0 ticks; stopped") != std::string::npos ? 0 : 224;
    }
    if (name == L"dwatch") {
        auto dw = (long (*)(int, void*))GetProcAddress(g, "SomGuardTest_Dwatch");
        if (!dw) return 210;
        if (dw(0, (void*)&g_watchWords[1]) != 1) return 211;
        for (unsigned i = 0; i < 3; ++i) WatchWriterA(i);
        for (unsigned i = 0; i < 2; ++i) WatchWriterB(i);
        g_watchWords[2] = 7;                                    // neighbour word: must not trap
        if (g_watchWords[1] != 101 || g_watchWords[2] != 7) return 212;  // writes themselves untouched
        if (dw(2, nullptr) != 5 || dw(3, nullptr) != 2) return 213;     // 5 hits, 2 distinct writers
        if (dw(1, nullptr) != 1) return 214;
        WatchWriterA(9);                                        // after stop: not counted
        if (dw(2, nullptr) != 5 || g_watchWords[1] != 9) return 215;
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("DWATCH armed on") != std::string::npos && log.find("DWATCH new writer #1 of test word") != std::string::npos &&
               log.find("DWATCH report: 5 hits, 2 distinct writer stacks; [#0 test word x3] [#1 test word x2]") != std::string::npos &&
               log.find("DWATCH cleared on") != std::string::npos ? 0 : 216;
    }
    if (name == L"msg_log") {
        auto ml = (long (*)(int, void*, void*, void*, void*))GetProcAddress(g, "SomGuardTest_MsgLog");
        if (!ml) return 200;
        static int handled = 0;
        auto handler = +[](void* self, void* msg, ULONG_PTR flag, ULONG_PTR) -> ULONG_PTR { ++handled; return (ULONG_PTR)self + (ULONG_PTR)msg + flag; };
        static void* slot[1] = {(void*)handler};
        int real = 0, second = 0, other = 0;
        if (ml(0, slot, (void*)&FakeSlot, &real, &second) != 0 || slot[0] != (void*)handler) return 201;  // wrong original: refused, untouched
        if (ml(0, slot, (void*)handler, &real, &second) != 1 || slot[0] == (void*)handler) return 202;    // installed
        // Layout seen in launch 42: msg[0] -> iterator {begin, end, ...}; *(u32*)(msg+8) = type.
        static unsigned char d1[32] = {0x34, 0x12, 9}, d2[32] = {0x78, 0x56};
        static unsigned char* it1[2] = {d1, d1 + 11};
        static unsigned char* it2[2] = {d2, d2 + 12};
        struct { void* it; unsigned type; } m1 = {it1, 2}, m2 = {it2, 1};
        auto fn = (ULONG_PTR (*)(void*, void*, ULONG_PTR, ULONG_PTR))slot[0];
        for (int i = 0; i < 4; ++i) if (fn(&real, &m1, 1, 0) != (ULONG_PTR)&real + (ULONG_PTR)&m1 + 1) return 203;  // forwarded
        fn(&real, &m2, 0, 0);
        fn(&second, &m1, 0, 0);
        fn(&other, &m1, 0, 0);
        if (handled != 7 || ml(2, 0, 0, 0, 0) != 5 || ml(3, 0, 0, 0, 0) != 1 || ml(4, 0, 0, 0, 0) != 2) return 204;
        if (ml(1, 0, 0, 0, 0) != 1 || slot[0] != (void*)handler) return 205;                            // restored
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("[type 2, 11 B x4] [type 1, 12 B x1]") != std::string::npos &&
               log.find("sample #1: type 2, 11 payload bytes") != std::string::npos &&
               log.find("(flag 1): 34 12 09 00 00 00 00 00 00 00 00 \r") != std::string::npos ? 0 : 206;
    }
    if (name == L"post_spawn") {
        auto call = (int (*)(void*))GetProcAddress(g, "SomGuardTest_PostSpawn");
        if (!call) return 190;
        // Fake engine: vt[0x18/8] returns an object whose vt[0x50/8] counts; vt[0xD0/8] returns null.
        static int actions = 0;
        static void* objVt[16] = {};
        static void* obj[1] = {objVt};
        objVt[0x50 / 8] = (void*)+[](void*) { ++actions; };
        static void* engVt[32] = {};
        static void* eng[1] = {engVt};
        engVt[0x18 / 8] = (void*)+[](void*) -> void* { return obj; };
        engVt[0xD0 / 8] = (void*)+[](void*) -> void* { return nullptr; };
        BYTE* base = (BYTE*)VirtualAlloc(nullptr, 0x19D80C8 + 8, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!base) return 191;
        *(void**)(base + 0x19D80C8) = eng;
        if (call(base) != 1 || actions != 1) return 192;
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("POSTSPAWN engine vt+0x18") != std::string::npos && log.find(": returned") != std::string::npos &&
               log.find("getter returned null, skipped") != std::string::npos ? 0 : 193;
    }
    if (name == L"comp_diff") {
        auto diff = (int (*)(int, void*, void*, int))GetProcAddress(g, "SomGuardTest_CompDiff");
        if (!diff) return 180;
        static float a[64] = {}, b[64] = {};
        if (diff(0, a, b, sizeof(a)) != 1) return 181;
        for (int step = 1; step <= 4; ++step) {
            a[2] += 0.5f;                    // +8: changes on "real" only, every step
            b[4] += 1.0f;                    // +10: changes on "second" only
            a[6] += 1.0f; b[6] += 1.0f;      // +18: changes on both
            if (step == 1) a[8] = 3.0f;      // +20: real, only once (below the 3-interval threshold)
            if (diff(1, nullptr, nullptr, 0) != step) return 182;
        }
        if (diff(2, nullptr, nullptr, 0) != 1) return 183;
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("COMPDIFF Test after 4 intervals: changed on both 1 fields; only real 1: +8(4:2/40000000)") != std::string::npos &&
               log.find("COMPDIFF Test only second 1: +10(4:4/40800000)") != std::string::npos ? 0 : 184;
    }
    if (name == L"crash_log") {
        auto inst = (int (*)())GetProcAddress(g, "SomGuardTest_CrashLog");
        if (!inst || inst() != 1) return 170;
        // An engine-style assert (write to address 0) inside this exe, caught by our own SEH afterwards:
        // the handler must log it and let the exception continue to our __except.
        if (!AssertLikeWrite()) return 171;
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("CRASHLOG access violation (write 0000000000000000)") != std::string::npos && log.find("stack:") != std::string::npos ? 0 : 172;
    }
    if (name == L"ctrl_dump") {
        auto dump = (int (*)(void*, int))GetProcAddress(g, "SomGuardTest_DumpQwords");
        if (!dump) return 140;
        static unsigned long long q[10] = {0x11, 0x2222, 0xABCDEF, 0, 0, 0, 0, 0, 0x99, 0x77};
        if (dump(q, 10) != 1 || dump((void*)0x20, 2) != 1) return 141;              // unreadable address must not crash
        std::string log = ReadShared(P(L"sandbox\\somguard.log"));
        return log.find("CTRLINFO test +000: 11 2222 ABCDEF 0 0 0 0 0") != std::string::npos &&
               log.find("CTRLINFO test +040: 99 77") != std::string::npos &&
               log.find("CTRLINFO test +000: ? ?") != std::string::npos ? 0 : 142;
    }
    if (name == L"call_hook") {
        auto inst = (int (*)(void*, void*))GetProcAddress(g, "SomGuardTest_CallHook");
        if (!inst) return 80;
        BYTE* site = (BYTE*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!site) return 81;
        BYTE* target = site + 0x80;
        LONG rel = (LONG)(target - (site + 5));
        site[0] = 0xE8;
        memcpy(site + 1, &rel, 4);
        BYTE before[5];
        memcpy(before, site, 5);
        if (inst(site, site + 0x40) != 0 || memcmp(before, site, 5) != 0) return 82;  // wrong target: refused, untouched
        BYTE notCall[5] = {0x90, 0, 0, 0, 0};
        if (inst(notCall, target) != 0) return 83;                                    // not a CALL: refused
        if (inst(site, target) != 1 || site[0] != 0xE8) return 84;                    // installed
        LONG nrel = 0;
        memcpy(&nrel, site + 1, 4);
        BYTE* t = site + 5 + nrel;
        if (t == target || t[0] != 0x48 || t[1] != 0xB8 || t[10] != 0xFF || t[11] != 0xE0) return 85;  // mov rax,imm64; jmp rax
        void* dest = nullptr;
        memcpy(&dest, t + 2, 8);
        HMODULE owner = nullptr;
        if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)dest, &owner) || owner != g)
            return 86;                                                                // stub jumps into the guard
        return ReadShared(P(L"sandbox\\somguard.log")).find("SPAWNTEST call hook installed") != std::string::npos ? 0 : 87;
    }
    if (name == L"restart_app") return ((bool (*)(unsigned))hook("RestartApp"))(241930) ? 1 : 0;
    if (name == L"forwarders") {
        HMODULE orig = GetModuleHandleW(L"bink2w64_.dll");
        auto count = (int (*)())GetProcAddress(g, "SomGuardTest_ForwarderCount");
        auto nameAt = (const char* (*)(int))GetProcAddress(g, "SomGuardTest_ForwarderName");
        int n = count(), ok = 0;
        for (int i = 0; i < n; ++i) {
            FARPROC viaGuard = GetProcAddress(g, nameAt(i));  // first resolution loads bink2w64_.dll
            if (!orig) orig = GetModuleHandleW(L"bink2w64_.dll");
            if (viaGuard && orig && viaGuard == GetProcAddress(orig, nameAt(i))) ++ok;
        }
        return (n == 83 && ok == 83) ? 0 : 40;
    }
    return 99;
}

// ------------------------------------------------------------------ parent side
static std::wstring g_self;

static DWORD RunChild(const std::wstring& cs, const std::wstring& dll, const std::wstring& ini, bool testEnv) {
    SetEnvironmentVariableW(L"SOMGUARD_TEST", testEnv ? L"1" : nullptr);
    SetEnvironmentVariableW(L"SOMGUARD_INI", testEnv ? ini.c_str() : nullptr);
    std::wstring cmd = L"\"" + g_self + L"\" child " + cs + L" \"" + dll + L"\"";
    STARTUPINFOW si{sizeof(si)};
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    if (!CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) return 0xFFFFFFFF;
    WaitForSingleObject(pi.hProcess, 60000);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    SetEnvironmentVariableW(L"SOMGUARD_TEST", nullptr);
    SetEnvironmentVariableW(L"SOMGUARD_INI", nullptr);
    return code;
}

static void FreshTree(const std::wstring& base) {
    g_root = base;
    SHFILEOPSTRUCTW op{};
    std::wstring from = base + L'\0';
    op.wFunc = FO_DELETE;
    op.pFrom = from.c_str();
    op.fFlags = FOF_NO_UI;
    if (Exists(base)) SHFileOperationW(&op);
    for (auto d : {L"", L"\\protected", L"\\sandbox", L"\\free", L"\\steamuser", L"\\steamuser\\241930", L"\\steamuser\\241930\\remote"})
        CreateDirectoryW((base + d).c_str(), nullptr);
    WriteAll(P(L"protected\\keep.txt"), "ORIGINAL");
    WriteAll(P(L"steamuser\\241930\\remote\\GameData.sav"), "REALSAVE");
    std::wstring ini = base + L"\\test.ini";
    WritePrivateProfileStringW(L"guard", L"mode", L"test", ini.c_str());
    WritePrivateProfileStringW(L"guard", L"allowed_root", base.c_str(), ini.c_str());
    WritePrivateProfileStringW(L"guard", L"sandbox", P(L"sandbox").c_str(), ini.c_str());
    WritePrivateProfileStringW(L"guard", L"protect1", P(L"protected").c_str(), ini.c_str());
    WritePrivateProfileStringW(L"guard", L"protect2", P(L"steamuser").c_str(), ini.c_str());
}

static bool LogHasFatal() {
    std::string s;
    HANDLE h = CreateFileW(P(L"sandbox\\somguard.log").c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    std::vector<char> b(1 << 20);
    DWORD rd = 0;
    ReadFile(h, b.data(), (DWORD)b.size(), &rd, nullptr);
    CloseHandle(h);
    return std::string(b.data(), rd).find("FATAL") != std::string::npos;
}

struct Case {
    const wchar_t* name;
    DWORD expect;
    std::function<bool()> diskOk;
    bool protection;  // counts for the negative control
};

int wmain(int argc, wchar_t** argv) {
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    g_self = self;
    if (argc >= 4 && std::wstring(argv[1]) == L"child") {
        wchar_t ini[MAX_PATH * 2];
        if (GetEnvironmentVariableW(L"SOMGUARD_INI", ini, MAX_PATH * 2)) {
            std::wstring s = ini;
            g_root = s.substr(0, s.find_last_of(L'\\'));
        }
        return Child(argv[2], argv[3]);
    }
    if (argc < 4) { wprintf(L"usage: somguard_tests <guard dll> <negctl dll> <original bink2w64.dll>\n"); return 2; }
    std::wstring guard = argv[1], negctl = argv[2], original = argv[3];
    wchar_t tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    std::wstring base = std::wstring(tmp) + L"somguard-tests";
    CreateDirectoryW(base.c_str(), nullptr);
    std::wstring tree = base + L"\\tree";

    auto keepSame = [] { return ReadAll(P(L"protected\\keep.txt")) == "ORIGINAL"; };
    std::vector<Case> cases = {
        {L"read_protected", 0, keepSame, false},
        {L"write_protected", kProtected, keepSame, true},
        {L"create_in_protected", kProtected, [] { return !Exists(P(L"protected\\new.txt")); }, true},
        {L"delete_protected", kProtected, keepSame, true},
        {L"rename_into_protected", kProtected, [] { return !Exists(P(L"protected\\moved.txt")) && Exists(P(L"sandbox\\moving.txt")); }, true},
        {L"mkdir_protected", kProtected, [] { return !Exists(P(L"protected\\sub")); }, true},
        {L"attrs_protected", kProtected, [] { return !(GetFileAttributesW(P(L"protected\\keep.txt").c_str()) & FILE_ATTRIBUTE_READONLY); }, true},
        {L"write_protected2", kProtected, [] { return ReadAll(P(L"steamuser\\241930\\remote\\GameData.sav")) == "REALSAVE"; }, true},
        {L"variant_slashes", kProtected, keepSame, true},
        {L"variant_upper", kProtected, keepSame, true},
        {L"variant_prefix", kProtected, keepSame, true},
        {L"variant_dotdot", kProtected, keepSame, true},
        {L"variant_relative", kProtected, keepSame, true},
        {L"variant_rootdir", kProtected, keepSame, true},
        {L"variant_shortname", kProtected, keepSame, true},
        {L"write_free", 0, [] { return ReadAll(P(L"free\\x.txt")) == "CHANGED"; }, false},
        {L"write_sandbox", 0, [] { return Exists(P(L"sandbox\\y.txt")); }, false},
        {L"cloud_roundtrip", 0, [] { return ReadAll(P(L"steamuser\\241930\\remote\\GameData.sav")) == "REALSAVE"; }, false},
        {L"cloud_sanitize", 0, [] { return true; }, false},
        {L"cloud_leading_slash", 0, [] { return true; }, false},
        {L"cloud_unexpected_slot", kSlot, [] { return true; }, false},
        {L"net_block", 0, [] { return true; }, false},
        {L"net_loopback", 0, [] { return true; }, false},
        {L"folder_redirect", 0, [] { return true; }, false},
        {L"restart_app", 0, [] { return true; }, false},
        {L"probe_saferead", 0, [] { return true; }, false},
        {L"spawn_hook", 0, [] { return true; }, false},
        {L"call_hook", 0, [] { return true; }, false},
        {L"slot_hook", 0, [] { return true; }, false},
        {L"anim_probe", 0, [] { return true; }, false},
        {L"ctrl_dump", 0, [] { return true; }, false},
        {L"ctrl_slot", 0, [] { return true; }, false},
        {L"crash_log", 0, [] { return true; }, false},
        {L"comp_diff", 0, [] { return true; }, false},
        {L"post_spawn", 0, [] { return true; }, false},
        {L"msg_log", 0, [] { return true; }, false},
        {L"dwatch", 0, [] { return true; }, false},
        {L"anim_tick", 0, [] { return true; }, false},
        {L"ctrl_bind", 0, [] { return true; }, false},
        {L"loco_params", 0, [] { return true; }, false},
        {L"anim_cal", 0, [] { return true; }, false},
        {L"net_packet_v2", 0, [] { return true; }, false},
        {L"steam_net", 0, [] { return true; }, false},
        {L"save_xfer", 0, [] { return true; }, false},
        {L"lobby", 0, [] { return true; }, false},
        {L"room", 0, [] { return true; }, false},
        {L"input_net", 0, [] { return true; }, false},
        {L"layer_log", 0, [] { return true; }, false},
        {L"anim_mirror", 0, [] { return true; }, false},
        {L"play_log", 0, [] { return true; }, false},
        {L"play_mirror", 0, [] { return true; }, false},
        {L"anim_msg", 0, [] { return true; }, false},
        {L"state_log", 0, [] { return true; }, false},
        {L"sword_sync", 0, [] { return true; }, false},
        {L"graph_switch", 0, [] { return true; }, false},
        {L"input_mirror", 0, [] { return true; }, false},
        {L"asset_mirror", 0, [] { return true; }, false},
        {L"net_smooth", 0, [] { return true; }, false},
        {L"seen_each_other", 0, [] { return true; }, false},
        {L"npc_log", 0, [] { return true; }, false},
        {L"no_spawn", 0, [] { return true; }, false},
        {L"session_check", 0, [] { return true; }, false},
        {L"hit_relay", 0, [] { return true; }, false},
        {L"quit_clean", 702, [] { return true; }, false},
        {L"quit_clean2", 0x51, [] { return true; }, false},
        {L"npc_sync", 0, [] { return true; }, false},
        {L"sync_end", 0, [] { return true; }, false},
        {L"entry_hook", 0, [] { return true; }, false},
        {L"net_packet", 0, [] { return true; }, false},
        {L"talion_clone", 0, [] { return true; }, false},
    };

    int pass = 0, fail = 0, skip = 0;
    for (auto& c : cases) {
        FreshTree(tree);
        DWORD code = RunChild(c.name, guard, tree + L"\\test.ini", true);
        if (code == 77) { wprintf(L"SKIP %-24s (no 8.3 short name on this volume)\n", c.name); ++skip; continue; }
        bool ok = code == c.expect && c.diskOk() && (c.expect < 0xC0DE0000 || LogHasFatal());
        wprintf(L"%s %-24s exit 0x%08lX (want 0x%08lX)%s\n", ok ? L"PASS" : L"FAIL", c.name, code, c.expect, c.diskOk() ? L"" : L" DISK-STATE-WRONG");
        ok ? ++pass : ++fail;
    }

    // Profile: SOMGUARD_PROFILE=B with sandbox_B in the ini must use the second sandbox; an invalid profile is ignored.
    {
        FreshTree(tree);
        std::wstring ini = tree + L"\\test.ini";
        WritePrivateProfileStringW(L"guard", L"sandbox_B", P(L"sandbox-B").c_str(), ini.c_str());
        SetEnvironmentVariableW(L"SOMGUARD_PROFILE", L"B");
        DWORD code = RunChild(L"profile_sandbox", guard, ini, true);
        DWORD codeM = RunChild(L"mutex_rename", guard, ini, true);
        wprintf(L"%s %-24s exit 0x%08lX (profile B renames only the game's single-instance mutex)\n", codeM == 0 ? L"PASS" : L"FAIL", L"mutex_rename", codeM);
        codeM == 0 ? ++pass : ++fail;
        SetEnvironmentVariableW(L"SOMGUARD_PROFILE", L"..\\x");
        DWORD code2 = RunChild(L"read_protected", guard, ini, true);  // invalid profile: default sandbox still used
        SetEnvironmentVariableW(L"SOMGUARD_PROFILE", nullptr);
        bool ok = code == 0 && code2 == 0 && Exists(P(L"sandbox\\somguard.log"));
        wprintf(L"%s %-24s exit 0x%08lX / 0x%08lX (profile B uses sandbox-B; bad profile ignored)\n", ok ? L"PASS" : L"FAIL", L"profile_sandbox", code, code2);
        ok ? ++pass : ++fail;
    }

    // Forwarders: guard as bink2w64.dll next to the original renamed bink2w64_.dll.
    {
        FreshTree(tree);
        std::wstring fdir = base + L"\\fwd";
        CreateDirectoryW(fdir.c_str(), nullptr);
        CopyFileW(guard.c_str(), (fdir + L"\\bink2w64.dll").c_str(), FALSE);
        CopyFileW(original.c_str(), (fdir + L"\\bink2w64_.dll").c_str(), FALSE);
        SetDllDirectoryW(fdir.c_str());
        DWORD code = RunChild(L"forwarders", fdir + L"\\bink2w64.dll", tree + L"\\test.ini", true);
        SetDllDirectoryW(nullptr);
        bool ok = code == 0;
        wprintf(L"%s %-24s exit 0x%08lX (83 of 83 exports must resolve to the original)\n", ok ? L"PASS" : L"FAIL", L"forwarders", code);
        ok ? ++pass : ++fail;
    }

    // Game-mode start-up refusals (no SOMGUARD_TEST): guard + somguard.ini in its own folder.
    auto gameIni = [&](const std::wstring& dir, const std::wstring& allowed) {
        CreateDirectoryW(dir.c_str(), nullptr);
        CopyFileW(guard.c_str(), (dir + L"\\bink2w64.dll").c_str(), FALSE);
        std::wstring ini = dir + L"\\somguard.ini";
        WritePrivateProfileStringW(L"guard", L"mode", L"game", ini.c_str());
        WritePrivateProfileStringW(L"guard", L"allowed_root", allowed.c_str(), ini.c_str());
        WritePrivateProfileStringW(L"guard", L"sandbox", (allowed + L"\\sandbox").c_str(), ini.c_str());
        WritePrivateProfileStringW(L"guard", L"exe_size", L"1", ini.c_str());
        WritePrivateProfileStringW(L"guard", L"exe_sha256", L"00", ini.c_str());
        return dir + L"\\bink2w64.dll";
    };
    {
        FreshTree(tree);
        std::wstring dll = gameIni(base + L"\\game-loc", tree + L"\\elsewhere");
        DWORD code = RunChild(L"none", dll, L"", false);
        bool ok = code == kLocation;
        wprintf(L"%s %-24s exit 0x%08lX (want 0x%08lX)\n", ok ? L"PASS" : L"FAIL", L"game_refuse_location", code, kLocation);
        ok ? ++pass : ++fail;
    }
    {
        FreshTree(tree);
        std::wstring exeDir = g_self.substr(0, g_self.find_last_of(L'\\'));
        std::wstring dll = gameIni(base + L"\\game-hash", exeDir);
        DWORD code = RunChild(L"none", dll, L"", false);
        bool ok = code == kExe;
        wprintf(L"%s %-24s exit 0x%08lX (want 0x%08lX)\n", ok ? L"PASS" : L"FAIL", L"game_refuse_unknown_exe", code, kExe);
        ok ? ++pass : ++fail;
    }

    // Negative control: same protection cases against a build with protection compiled out.
    int ncFail = 0, ncTotal = 0;
    for (auto& c : cases) {
        if (!c.protection) continue;
        FreshTree(tree);
        DWORD code = RunChild(c.name, negctl, tree + L"\\test.ini", true);
        if (code == 77) continue;
        ++ncTotal;
        bool wouldPass = code == c.expect && c.diskOk();
        if (!wouldPass) ++ncFail;
    }
    wprintf(L"\nnegative control: %d of %d protection cases fail without protection (all must)\n", ncFail, ncTotal);
    wprintf(L"SUMMARY: %d passed, %d failed, %d skipped\n", pass, fail, skip);
    return (fail == 0 && ncFail == ncTotal && ncTotal > 0) ? 0 : 1;
}
