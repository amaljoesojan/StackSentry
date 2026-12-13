#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

namespace StackSentry {

    constexpr wchar_t kTelemetryPipeName[] = L"\\\\.\\pipe\\StackSentryTelemetry";

    // Find all PIDs whose executable name matches `process_name` (case-insensitive, e.g. L"notepad.exe").
    std::vector<uint32_t> FindPidsByName(const std::wstring& process_name);

    // Resolve the default path to stacksentry_hook_x64.dll next to the current executable.
    std::wstring GetDefaultHookDllPath();

    // Inject a DLL into `pid` using VirtualAllocEx + WriteProcessMemory + CreateRemoteThread(LoadLibraryW).
    bool InjectDllIntoProcess(uint32_t pid, const std::wstring& dll_path, std::string& out_error);

    // Runs a multi-client Named Pipe server on kTelemetryPipeName that prints received
    // NDJSON telemetry lines from injected Hook DLLs until `stop_flag` becomes true.
    int RunTelemetryPipeServer(std::atomic<bool>& stop_flag, bool json_output);

} // namespace StackSentry
