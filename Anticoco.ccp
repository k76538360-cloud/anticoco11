// Язык: C++17, файл: Anticoco.cpp
// Сборка: g++ -std=c++17 -static -municode Anticoco.cpp -o Anticoco.exe -lshell32 -ladvapi32 -lpsapi -lwininet -liphlpapi -lws2_32

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <wininet.h>
#include <iphlpapi.h>
#include <string>
#include <vector>
#include <fstream>
#include <iostream>
#include <algorithm>
#include <cstdio>

// ── XOR-обфускация строк ─────────────────────────────────────────────
static const unsigned char K = 0x5A;

std::string dec(const unsigned char* data, size_t len) {
    std::string out(len, '\0');
    for (size_t i = 0; i < len; ++i) out[i] = (char)(data[i] ^ K);
    return out;
}

// Обфусцированные сигнатуры
static const unsigned char S_POWERSHELL[] = {0x2A,0x3E,0x24,0x3F,0x28,0x3C,0x33,0x3F,0x37,0x37};
static const unsigned char S_WSCRIPT[]   = {0x0D,0x08,0x28,0x39,0x30,0x2A,0x39,0x79,0x08,0x3F,0x37,0x37};
static const unsigned char S_CREATEOBJ[]  = {0x09,0x29,0x3F,0x2B,0x2A,0x3F,0x1F,0x39,0x2D,0x3F,0x28,0x2A};
static const unsigned char S_HTTP[]       = {0x32,0x2A,0x2A,0x2A,0x75,0x75};
static const unsigned char S_HTTPS[]      = {0x32,0x2A,0x2A,0x2A,0x29,0x75,0x75};
static const unsigned char S_CRYPTO[]     = {0x09,0x28,0x33,0x2A,0x2A,0x35};
static const unsigned char S_RANSOM[]     = {0x28,0x3F,0x34,0x29,0x35,0x37};
static const unsigned char S_ENCRYPT[]    = {0x3F,0x34,0x29,0x28,0x33,0x2A,0x2A};
static const unsigned char S_STRATUM[]    = {0x29,0x2A,0x28,0x3F,0x2A,0x2F,0x37};
static const unsigned char S_XMRIG[]      = {0x32,0x37,0x28,0x33,0x3D};
static const unsigned char S_LOCK[]       = {0x36,0x35,0x39,0x31};
static const unsigned char S_MINER[]      = {0x37,0x33,0x34,0x3F,0x28};

// ── утилиты ──────────────────────────────────────────────────────────
std::string wide_to_narrow(const std::wstring& w) {
    int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string s(len - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, &s[0], len, nullptr, nullptr);
    return s;
}

bool is_admin() {
    BOOL admin = FALSE;
    PSID g = nullptr;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID,
        DOMAIN_ALIAS_RID_ADMINS, 0,0,0,0,0,0, &g)) {
        CheckTokenMembership(nullptr, g, &admin);
        FreeSid(g);
    }
    return admin != FALSE;
}

// ── NtTerminateProcess через ntdll ───────────────────────────────────
typedef LONG (NTAPI *pNtTerminateProcess)(HANDLE, LONG);
pNtTerminateProcess get_nt_terminate() {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return nullptr;
    return (pNtTerminateProcess)GetProcAddress(ntdll, "NtTerminateProcess");
}

bool kill_process(DWORD pid) {
    HANDLE hp = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hp) return false;
    auto fn = get_nt_terminate();
    bool ok = false;
    if (fn) ok = fn(hp, 1) == 0;
    else ok = TerminateProcess(hp, 1) != 0;
    CloseHandle(hp);
    return ok;
}

// ── эвристика файла ──────────────────────────────────────────────────
bool suspicious_file(const std::wstring& path) {
    std::string narrow = wide_to_narrow(path);
    std::ifstream f(narrow, std::ios::binary);
    if (!f) return false;
    char hdr[2];
    f.read(hdr, 2);
    if (!f) return false;
    if (hdr[0] == 'M' && hdr[1] == 'Z') return true;
    f.seekg(0);
    std::string content;
    content.resize(65536);
    f.read(&content[0], 65536);
    content.resize((size_t)f.gcount());

    std::string sigs[] = {
        dec(S_POWERSHELL, sizeof(S_POWERSHELL)),
        dec(S_WSCRIPT, sizeof(S_WSCRIPT)),
        dec(S_CREATEOBJ, sizeof(S_CREATEOBJ)),
        dec(S_HTTP, sizeof(S_HTTP)),
        dec(S_HTTPS, sizeof(S_HTTPS)),
        dec(S_CRYPTO, sizeof(S_CRYPTO)),
        dec(S_RANSOM, sizeof(S_RANSOM)),
        dec(S_ENCRYPT, sizeof(S_ENCRYPT)),
        dec(S_STRATUM, sizeof(S_STRATUM)),
        dec(S_XMRIG, sizeof(S_XMRIG))
    };
    for (auto& s : sigs)
        if (content.find(s) != std::string::npos) return true;
    return false;
}

// ── скан системы ─────────────────────────────────────────────────────
struct ScanResult { int files = 0; int threats = 0; std::vector<std::wstring> paths; };

void scan_dir(const std::wstring& dir, ScanResult& r) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        std::wstring full = dir + name;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) scan_dir(full + L"\\", r);
        else {
            ++r.files;
            if (suspicious_file(full)) { ++r.threats; r.paths.push_back(full); }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

ScanResult scan_system() {
    ScanResult r;
    wchar_t drives[512];
    DWORD len = GetLogicalDriveStringsW(512, drives);
    if (len == 0 || len >= 512) return r;
    for (wchar_t* d = drives; *d; d += wcslen(d) + 1)
        if (GetDriveTypeW(d) == DRIVE_FIXED) {
            std::wcout << L"[Anticoco] Скан " << d << L"...\n";
            scan_dir(std::wstring(d), r);
        }
    return r;
}

// ── проверка файла ───────────────────────────────────────────────────
void check_file(const std::wstring& path) {
    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        std::wcout << L"Файл не найден\n"; return;
    }
    std::wcout << L"[Anticoco] Файл: " << path << L"\n";
    std::wcout << L"[Anticoco] Вердикт: "
               << (suspicious_file(path) ? L"ПОДОЗРИТЕЛЬНО" : L"чисто") << L"\n";
}

// ── атрибуция процесса ───────────────────────────────────────────────
void attribute_pid(DWORD pid) {
    HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!p) { std::wcout << L"Нет доступа к PID\n"; return; }
    wchar_t path[MAX_PATH]; DWORD sz = MAX_PATH;
    if (QueryFullProcessImageNameW(p, 0, path, &sz))
        std::wcout << L"[Anticoco] Путь: " << path << L"\n";
    CloseHandle(p);

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ProcessID == pid) {
                    std::wcout << L"[Anticoco] Имя: " << pe.szExeFile
                               << L", родитель PID: " << pe.th32ParentProcessID << L"\n";
                    break;
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
}

// ── сетевой модуль (вынесен отдельно) ────────────────────────────────
void attribute_network(DWORD pid) {
    DWORD size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (size == 0) return;
    std::vector<BYTE> buf(size);
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR) return;
    auto* table = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        auto& row = table->table[i];
        if (row.dwOwningPid != pid) continue;
        IN_ADDR addr{}; addr.S_un.S_addr = row.dwRemoteAddr;
        wchar_t ip[64];
        InetNtopW(AF_INET, &addr, ip, 64);
        std::wcout << L"[Anticoco] IP: " << ip << L"\n";
    }
}

// ── фоновая защита ───────────────────────────────────────────────────
void realtime_shield() {
    std::wcout << L"[Anticoco] Фоновая защита. Ctrl+C — стоп.\n";
    std::string s_lock  = dec(S_LOCK, sizeof(S_LOCK));
    std::string s_ransom = dec(S_RANSOM, sizeof(S_RANSOM));
    std::string s_miner = dec(S_MINER, sizeof(S_MINER));
    std::string s_xmrig = dec(S_XMRIG, sizeof(S_XMRIG));
    std::wstring w_lock(s_lock.begin(), s_lock.end());
    std::wstring w_ransom(s_ransom.begin(), s_ransom.end());
    std::wstring w_miner(s_miner.begin(), s_miner.end());
    std::wstring w_xmrig(s_xmrig.begin(), s_xmrig.end());

    while (true) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
            if (Process32FirstW(snap, &pe)) {
                do {
                    std::wstring name = pe.szExeFile;
                    std::transform(name.begin(), name.end(), name.begin(), ::towlower);
                    if (name.find(w_ransom) != std::wstring::npos ||
                        name.find(w_lock)   != std::wstring::npos ||
                        name.find(w_miner)  != std::wstring::npos ||
                        name.find(w_xmrig)  != std::wstring::npos) {
                        std::wcout << L"[!] Блокировка: " << pe.szExeFile << L"\n";
                        kill_process(pe.th32ProcessID);
                    }
                } while (Process32NextW(snap, &pe));
            }
            CloseHandle(snap);
        }
        Sleep(2000);
    }
}

// ── точка входа ──────────────────────────────────────────────────────
int wmain(int argc, wchar_t** argv) {
    SetConsoleOutputCP(CP_UTF8);
    if (argc > 1) {
        std::wstring cmd = argv[1];
        if (cmd == L"--scan") { auto r = scan_system();
            std::wcout << L"Файлов: " << r.files << L", угроз: " << r.threats << L"\n"; return 0; }
        if (cmd == L"--check" && argc > 2) { check_file(argv[2]); return 0; }
        if (cmd == L"--shield") { realtime_shield(); return 0; }
        if (cmd == L"--pid" && argc > 2) {
            DWORD id = wcstoul(argv[2], nullptr, 10);
            attribute_pid(id);
            if (argc > 3 && std::wstring(argv[3]) == L"--net") attribute_network(id);
            return 0;
        }
        if (cmd == L"--elevate") {
            if (is_admin()) { std::wcout << L"Уже админ\n"; return 0; }
            wchar_t exe[MAX_PATH]; GetModuleFileNameW(nullptr, exe, MAX_PATH);
            SHELLEXECUTEINFOW sei{}; sei.cbSize = sizeof(sei);
            sei.fMask = SEE_MASK_NOCLOSEPROCESS; sei.lpVerb = L"runas";
            sei.lpFile = exe; sei.nShow = SW_NORMAL;
            if (ShellExecuteExW(&sei) && sei.hProcess) {
                WaitForSingleObject(sei.hProcess, INFINITE);
                CloseHandle(sei.hProcess);
            }
            return 0;
        }
    }
    std::wcout << L"\n  Anticoco\n"
               << L"  1. Сканировать систему\n"
               << L"  2. Проверить файл\n"
               << L"  3. Атрибуция PID\n"
               << L"  4. Фоновая защита\n"
               << L"  5. Выход\n";
    int c = 0; std::wcin >> c;
    switch (c) {
        case 1: { auto r = scan_system();
                  std::wcout << L"Файлов: " << r.files << L", угроз: " << r.threats << L"\n"; break; }
        case 2: { std::wstring p; std::wcout << L"Путь: "; std::wcin >> p; check_file(p); break; }
        case 3: { DWORD id = 0; std::wcout << L"PID: "; std::wcin >> id;
                  attribute_pid(id);
                  std::wcout << L"Показать сеть? (1/0): "; int n = 0; std::wcin >> n;
                  if (n == 1) attribute_network(id);
                  break; }
        case 4: realtime_shield(); break;
        case 5: return 0;
    }
    std::wcin.get();
    return 0;
}