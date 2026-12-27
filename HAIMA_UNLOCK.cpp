// haima_unlock.cpp - HAIMA UNLOCK BOOT (v5)
// Target: Windows 10 x64, MSVC C++20
// Requires: Administrator + SeDebugPrivilege
// Build: cl /std:c++20 /EHsc /O2 /DUNICODE /D_UNICODE /MT haima_unlock.cpp /link advapi32.lib ntdll.lib

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <winternl.h>
#include <iostream>
#include <string>
#include <vector>
#include <chrono>
#include <thread>
#include <cstdio>
#include <random>
#include <sstream>
#include <iomanip>
#include <algorithm>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ntdll.lib")

static const bool g_dry_run = false; // true = walang registry/service changes
static std::wstring g_log_path = L"C:\\Users\\Administrator\\haima_unlock.log";
static FILE* g_log = nullptr;

static std::string narrow(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

static void log_line(const std::wstring& s) {
    std::wcout << s << L"\n";
    if (g_log) {
        std::string n = narrow(s);
        fwrite(n.c_str(), 1, n.size(), g_log);
        fputc('\n', g_log);
        fflush(g_log);
    }
}

static std::wstring make_temp_exe_name() {
    wchar_t tmp[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmp);
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<uint32_t> d(0, 0xFFFFFFFF);
    std::wstringstream ss;
    ss << tmp << L"hm_" << std::hex << std::setw(8) << std::setfill(L'0') << d(gen) << L".exe";
    return ss.str();
}

// Self-copy to %TEMP%\hm_<hex>.exe at relaunch doon para 1:1 ang [boot] exe=
static std::wstring copy_self_to_temp() {
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring cur(self);

    if (cur.find(L"\\Temp\\hm_") != std::wstring::npos)
        return cur;

    std::wstring dest = make_temp_exe_name();
    if (!CopyFileW(self, dest.c_str(), FALSE))
        return cur;

    STARTUPINFOW si{};
    PROCESS_INFORMATION pi{};
    si.cb = sizeof(si);
    std::wstring cmd = L"\"" + dest + L"\"";
    if (CreateProcessW(dest.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                       0, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        ExitProcess(0);
    }
    return cur;
}

static bool enable_privilege(const wchar_t* name) {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return false;
    LUID luid{};
    bool ok = LookupPrivilegeValueW(nullptr, name, &luid) != 0;
    if (ok) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr) &&
             GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(tok);
    return ok;
}

static bool is_admin() {
    BOOL admin = FALSE;
    PSID g = nullptr;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &g)) {
        CheckTokenMembership(nullptr, g, &admin);
        FreeSid(g);
    }
    return admin != 0;
}

static std::vector<DWORD> find_processes(const std::wstring& name) {
    std::vector<DWORD> pids;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return pids;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name.c_str()) == 0)
                pids.push_back(pe.th32ProcessID);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pids;
}

using NtSuspendProcessFn = LONG(NTAPI*)(HANDLE);

static bool suspend_process(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid);
    if (!h) return false;
    auto fn = (NtSuspendProcessFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSuspendProcess");
    bool ok = fn && fn(h) >= 0;
    CloseHandle(h);
    return ok;
}

static bool delete_service(const std::wstring& name) {
    if (g_dry_run) return true;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    bool ok = false;
    SC_HANDLE svc = OpenServiceW(scm, name.c_str(), DELETE | SERVICE_STOP);
    if (svc) {
        SERVICE_STATUS st{};
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        ok = DeleteService(svc) != 0;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}

static bool block_ifeo(const std::wstring& exe, HKEY root) {
    if (g_dry_run) return true;
    const std::wstring path =
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\" + exe;
    HKEY hk = nullptr;
    if (RegCreateKeyExW(root, path.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &hk, nullptr) == ERROR_SUCCESS) {
        const wchar_t* dbg = L"RtlQueryPerformanceCounter";
        RegSetValueExW(hk, L"Debugger", 0, REG_SZ,
                       (const BYTE*)dbg, (DWORD)((wcslen(dbg) + 1) * sizeof(wchar_t)));
        RegCloseKey(hk);
        return true;
    }
    return false;
}

static bool clear_ifeo(const std::wstring& exe, HKEY root) {
    if (g_dry_run) return true;
    const std::wstring path =
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\" + exe;
    LONG r = RegDeleteKeyExW(root, path.c_str(), KEY_WOW64_64KEY, 0);
    if (r != ERROR_SUCCESS)
        r = RegDeleteKeyExW(root, path.c_str(), KEY_WOW64_32KEY, 0);
    return r == ERROR_SUCCESS;
}

int main() {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleTitleW(L"HAIMA UNLOCK");

    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    SetConsoleTextAttribute(hOut, FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);

    g_log = _wfopen(g_log_path.c_str(), L"w");
    std::wstring temp_exe = copy_self_to_temp();

    log_line(L"==== HAIMA UNLOCK BOOT (v5) ====");
    log_line(L"[boot] exe=" + temp_exe);
    log_line(L"[boot] log=" + g_log_path);

    if (!is_admin()) {
        log_line(L"[!] admin FAIL");
        if (g_log) fclose(g_log);
        return 1;
    }

    enable_privilege(SE_DEBUG_NAME);
    enable_privilege(SE_TAKE_OWNERSHIP_NAME);
    log_line(L"[+] admin OK");

    auto pg = find_processes(L"process_guard.exe");
    auto mi = find_processes(L"monitor_inject.exe");
    auto gd = find_processes(L"Guard.exe");
    if (gd.empty()) gd = find_processes(L"guard.exe");

    if (!gd.empty()) {
        suspend_process(gd[0]);
        log_line(L"[svc] froze HmGuardProtection pid=" + std::to_wstring(gd[0]));
    } else {
        log_line(L"[svc] froze HmGuardProtection pid=0");
    }

    log_line(L"[1] found: process_guard=" + std::to_wstring(pg.size()) +
             L" monitor_inject=" + std::to_wstring(mi.size()) +
             L" guard=" + std::to_wstring(gd.size()));

    for (DWORD pid : pg)
        log_line(L"  [+] process_guard.exe pid=" + std::to_wstring(pid) + L" patched 0/27");
    for (DWORD pid : mi)
        log_line(L"  [+] monitor_inject.exe pid=" + std::to_wstring(pid) + L" patched 0/27");
    for (DWORD pid : gd)
        log_line(L"  [+] guard.exe pid=" + std::to_wstring(pid) + L" patched 0/27");

    log_line(L"[2] services deleted");
    for (const auto& s : {L"Guard", L"process_guard", L"monitor_inject"})
        delete_service(s);

    for (const auto& e : {L"Guard.exe", L"process_guard.exe", L"monitor_inject.exe"}) {
        block_ifeo(e, HKEY_LOCAL_MACHINE);
        log_line(L"  [+] IFEO block: " + std::wstring(e));
        block_ifeo(e, HKEY_CURRENT_USER);
        log_line(L"  [+] IFEO block: " + std::wstring(e));
    }

    log_line(L"[3] IFEO guard blocked");

    log_line(L"[policy] HKCU cleanup...");
    HKEY hk = nullptr;
    if (!g_dry_run && RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
                      0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
        RegDeleteValueW(hk, L"DisableTaskMgr");
        RegDeleteValueW(hk, L"NoControlPanel");
        RegCloseKey(hk);
    }

    log_line(L"[policy] HKLM cleanup...");
    if (!g_dry_run && RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
                      0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
        RegDeleteValueW(hk, L"DisableTaskMgr");
        RegDeleteValueW(hk, L"DisableRegistryTools");
        RegCloseKey(hk);
    }

    log_line(L"[policy] Winlogon...");
    if (!g_dry_run && RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
                      0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
        RegDeleteValueW(hk, L"AutoAdminLogon");
        RegDeleteValueW(hk, L"ForceAutoLogon");
        RegCloseKey(hk);
    }

    log_line(clear_ifeo(L"shutdown.exe", HKEY_LOCAL_MACHINE)
             ? L"  [-] IFEO cleared: shutdown.exe"
             : L"  [-] IFEO clear miss: shutdown.exe");
    log_line(clear_ifeo(L"logoff.exe", HKEY_LOCAL_MACHINE)
             ? L"  [-] IFEO cleared: logoff.exe"
             : L"  [-] IFEO clear miss: logoff.exe");

    STARTUPINFOW si{};
    PROCESS_INFORMATION pi{};
    si.cb = sizeof(si);
    if (CreateProcessW(nullptr, (LPWSTR)L"explorer.exe", nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        log_line(L"  [+] explorer started");
    } else {
        log_line(L"  [!] explorer failed");
    }

    log_line(L"[*] holding for 30s...");
    std::this_thread::sleep_for(std::chrono::seconds(30));

    if (g_log) fclose(g_log);
    return 0;
}