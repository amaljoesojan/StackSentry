#include "injector.hpp"
#include "telemetry.hpp"

#include <tlhelp32.h>

#include <cstdio>
#include <iostream>
#include <mutex>
#include <thread>

namespace StackSentry {

    namespace {

        std::mutex g_stdout_mutex;

        std::string FormatLastError(DWORD err) {
            char buf[256] = {};
            DWORD len = FormatMessageA(
                FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                nullptr,
                err,
                MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                buf,
                sizeof(buf),
                nullptr
            );
            while (len > 0 && (buf[len - 1] == '\r' || buf[len - 1] == '\n')) {
                buf[--len] = '\0';
            }
            return std::string(buf) + " (err=" + std::to_string(err) + ")";
        }

        void HandlePipeClient(HANDLE pipe_handle, bool json_output) {
            std::string pending;
            char buffer[4096];

            for (;;) {
                DWORD bytes_read = 0;
                BOOL ok = ReadFile(pipe_handle, buffer, sizeof(buffer), &bytes_read, nullptr);
                if (!ok || bytes_read == 0) {
                    break;
                }

                pending.append(buffer, bytes_read);
                size_t pos = 0;
                while ((pos = pending.find('\n')) != std::string::npos) {
                    std::string line = pending.substr(0, pos);
                    pending.erase(0, pos + 1);
                    if (line.empty()) continue;

                    std::lock_guard<std::mutex> lock(g_stdout_mutex);
                    if (json_output) {
                        std::cout << line << "\n";
                    } else {
                        std::cout << "[HookEvent] " << line << "\n";
                    }
                    std::cout.flush();
                }
            }

            DisconnectNamedPipe(pipe_handle);
            CloseHandle(pipe_handle);
        }

    } // namespace

    std::vector<uint32_t> FindPidsByName(const std::wstring& process_name) {
        std::vector<uint32_t> pids;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) {
            return pids;
        }

        PROCESSENTRY32W pe = {};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (_wcsicmp(pe.szExeFile, process_name.c_str()) == 0) {
                    pids.push_back(pe.th32ProcessID);
                }
            } while (Process32NextW(snap, &pe));
        }

        CloseHandle(snap);
        return pids;
    }

    std::wstring GetDefaultHookDllPath() {
        wchar_t exe_path[MAX_PATH] = {};
        DWORD len = GetModuleFileNameW(nullptr, exe_path, MAX_PATH);
        if (len == 0) {
            return L"stacksentry_hook_x64.dll";
        }
        std::wstring path(exe_path, len);
        const size_t slash = path.find_last_of(L"\\/");
        if (slash != std::wstring::npos) {
            return path.substr(0, slash + 1) + L"stacksentry_hook_x64.dll";
        }
        return L"stacksentry_hook_x64.dll";
    }

    bool InjectDllIntoProcess(uint32_t pid, const std::wstring& dll_path, std::string& out_error) {
        out_error.clear();

        if (GetFileAttributesW(dll_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
            out_error = "Hook DLL not found at: " + WideToUtf8(dll_path);
            return false;
        }

        wchar_t full_dll_path[MAX_PATH] = {};
        DWORD full_len = GetFullPathNameW(dll_path.c_str(), MAX_PATH, full_dll_path, nullptr);
        if (full_len == 0 || full_len >= MAX_PATH) {
            out_error = "Failed to resolve full DLL path: " + FormatLastError(GetLastError());
            return false;
        }

        HANDLE process = OpenProcess(
            PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
            PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
            FALSE,
            pid
        );
        if (!process) {
            out_error = "OpenProcess failed: " + FormatLastError(GetLastError());
            return false;
        }

        BOOL is_wow64 = FALSE;
        if (IsWow64Process(process, &is_wow64) && is_wow64) {
            CloseHandle(process);
            out_error = "Target process is 32-bit (WOW64); StackSentry hook DLL requires x64 target.";
            return false;
        }

        const SIZE_T bytes_needed = (static_cast<SIZE_T>(full_len) + 1) * sizeof(wchar_t);
        LPVOID remote_buf = VirtualAllocEx(
            process,
            nullptr,
            bytes_needed,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE
        );
        if (!remote_buf) {
            out_error = "VirtualAllocEx failed: " + FormatLastError(GetLastError());
            CloseHandle(process);
            return false;
        }

        SIZE_T written = 0;
        if (!WriteProcessMemory(process, remote_buf, full_dll_path, bytes_needed, &written) ||
            written != bytes_needed) {
            out_error = "WriteProcessMemory failed: " + FormatLastError(GetLastError());
            VirtualFreeEx(process, remote_buf, 0, MEM_RELEASE);
            CloseHandle(process);
            return false;
        }

        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        auto load_library_w = reinterpret_cast<LPTHREAD_START_ROUTINE>(
            GetProcAddress(k32, "LoadLibraryW")
        );
        if (!load_library_w) {
            out_error = "Failed to locate kernel32!LoadLibraryW";
            VirtualFreeEx(process, remote_buf, 0, MEM_RELEASE);
            CloseHandle(process);
            return false;
        }

        HANDLE remote_thread = CreateRemoteThread(
            process,
            nullptr,
            0,
            load_library_w,
            remote_buf,
            0,
            nullptr
        );
        if (!remote_thread) {
            out_error = "CreateRemoteThread failed: " + FormatLastError(GetLastError());
            VirtualFreeEx(process, remote_buf, 0, MEM_RELEASE);
            CloseHandle(process);
            return false;
        }

        const DWORD wait_rc = WaitForSingleObject(remote_thread, 5000);
        DWORD exit_code = 0;
        if (wait_rc == WAIT_OBJECT_0) {
            GetExitCodeThread(remote_thread, &exit_code);
        }

        CloseHandle(remote_thread);
        VirtualFreeEx(process, remote_buf, 0, MEM_RELEASE);
        CloseHandle(process);

        if (wait_rc != WAIT_OBJECT_0) {
            out_error = "Remote LoadLibraryW thread timed out";
            return false;
        }
        if (exit_code == 0) {
            out_error = "Remote LoadLibraryW returned NULL (failed to load DLL in target)";
            return false;
        }

        return true;
    }

    int RunTelemetryPipeServer(std::atomic<bool>& stop_flag, bool json_output) {
        std::vector<std::thread> workers;

        while (!stop_flag.load(std::memory_order_acquire)) {
            HANDLE pipe = CreateNamedPipeW(
                kTelemetryPipeName,
                PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                4096,
                65536,
                0,
                nullptr
            );
            if (pipe == INVALID_HANDLE_VALUE) {
                std::cerr << "[StackSentry] CreateNamedPipeW failed: "
                          << FormatLastError(GetLastError()) << "\n";
                return 1;
            }

            OVERLAPPED ov = {};
            ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!ov.hEvent) {
                CloseHandle(pipe);
                return 1;
            }

            BOOL connected = ConnectNamedPipe(pipe, &ov);
            if (!connected) {
                const DWORD err = GetLastError();
                if (err == ERROR_IO_PENDING) {
                    while (!stop_flag.load(std::memory_order_acquire)) {
                        const DWORD w = WaitForSingleObject(ov.hEvent, 200);
                        if (w == WAIT_OBJECT_0) {
                            connected = TRUE;
                            break;
                        }
                    }
                    if (!connected) {
                        CancelIoEx(pipe, &ov);
                    }
                } else if (err == ERROR_PIPE_CONNECTED) {
                    connected = TRUE;
                }
            }

            CloseHandle(ov.hEvent);

            if (connected) {
                workers.emplace_back(HandlePipeClient, pipe, json_output);
            } else {
                CloseHandle(pipe);
            }
        }

        for (auto& t : workers) {
            if (t.joinable()) {
                t.detach();
            }
        }

        return 0;
    }

} // namespace StackSentry
