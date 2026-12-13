#include "injector.hpp"
#include "telemetry.hpp"
#include "unwinder.hpp"

#include <atomic>
#include <cstdlib>
#include <cwchar>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

    std::atomic<bool> g_stop_requested{ false };

    BOOL WINAPI ConsoleCtrlHandler(DWORD ctrl_type) {
        if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT || ctrl_type == CTRL_CLOSE_EVENT) {
            g_stop_requested.store(true, std::memory_order_release);
            return TRUE;
        }
        return FALSE;
    }

    void PrintUsage() {
        std::cout
            << "StackSentry Windows x64 Sensor\n"
            << "Usage:\n"
            << "  stacksentry_sensor_x64.exe [options]\n\n"
            << "Modes:\n"
            << "  --self-test                 Capture and verify current thread stack (default)\n"
            << "  --pid <PID>                 Inspect all threads of target PID externally\n"
            << "  --process <name.exe>        Inspect all threads of processes matching name\n"
            << "  --inject <PID>              Inject Hook DLL into PID and stream syscall/API telemetry\n"
            << "  --inject-name <name.exe>    Inject Hook DLL into matching process(es) and stream telemetry\n"
            << "  --listen                    Run telemetry named-pipe server without injecting\n\n"
            << "Options:\n"
            << "  --dll <path>                Override Hook DLL path (default: stacksentry_hook_x64.dll)\n"
            << "  --watch                     Continuously poll (--pid / --process)\n"
            << "  --interval <ms>             Poll interval in milliseconds for --watch (default: 1000)\n"
            << "  --only-anomalies            Suppress CLEAN stacks; print only SUSPICIOUS or SPOOFED\n"
            << "  --json                      Emit NDJSON telemetry (one JSON object per line)\n"
            << "  --help, -h                  Show this help message\n";
    }

    void EmitSnapshot(const StackSentry::StackSnapshot& snap, bool json_output, bool only_anomalies) {
        if (only_anomalies && snap.verdict == StackSentry::StackVerdict::Clean) {
            return;
        }
        if (json_output) {
            std::cout << StackSentry::SnapshotToJson(snap) << "\n";
            std::cout.flush();
        } else {
            StackSentry::PrintSnapshotHuman(snap);
        }
    }

    bool ParseUint32(const wchar_t* text, uint32_t& out_val) {
        if (!text || *text == L'\0') return false;
        wchar_t* end = nullptr;
        unsigned long val = std::wcstoul(text, &end, 10);
        if (end == text || *end != L'\0') return false;
        out_val = static_cast<uint32_t>(val);
        return true;
    }

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);

    enum class Mode {
        SelfTest,
        InspectPid,
        InspectName,
        InjectPid,
        InjectName,
        ListenOnly,
    };

    Mode mode = Mode::SelfTest;
    uint32_t target_pid = 0;
    std::wstring target_name;
    std::wstring dll_path = StackSentry::GetDefaultHookDllPath();
    bool watch = false;
    uint32_t interval_ms = 1000;
    bool only_anomalies = false;
    bool json_output = false;

    for (int i = 1; i < argc; ++i) {
        const std::wstring arg = argv[i];
        if (arg == L"--help" || arg == L"-h") {
            PrintUsage();
            return 0;
        } else if (arg == L"--self-test") {
            mode = Mode::SelfTest;
        } else if (arg == L"--json") {
            json_output = true;
        } else if (arg == L"--watch") {
            watch = true;
        } else if (arg == L"--only-anomalies") {
            only_anomalies = true;
        } else if (arg == L"--listen") {
            mode = Mode::ListenOnly;
        } else if (arg == L"--pid" && i + 1 < argc) {
            mode = Mode::InspectPid;
            if (!ParseUint32(argv[++i], target_pid)) {
                std::cerr << "[StackSentry] Invalid PID\n";
                return 2;
            }
        } else if (arg == L"--process" && i + 1 < argc) {
            mode = Mode::InspectName;
            target_name = argv[++i];
        } else if (arg == L"--inject" && i + 1 < argc) {
            mode = Mode::InjectPid;
            if (!ParseUint32(argv[++i], target_pid)) {
                std::cerr << "[StackSentry] Invalid PID for --inject\n";
                return 2;
            }
        } else if (arg == L"--inject-name" && i + 1 < argc) {
            mode = Mode::InjectName;
            target_name = argv[++i];
        } else if (arg == L"--dll" && i + 1 < argc) {
            dll_path = argv[++i];
        } else if (arg == L"--interval" && i + 1 < argc) {
            if (!ParseUint32(argv[++i], interval_ms) || interval_ms == 0) {
                std::cerr << "[StackSentry] Invalid interval\n";
                return 2;
            }
        } else {
            std::cerr << "[StackSentry] Unknown or incomplete argument: "
                      << StackSentry::WideToUtf8(arg) << "\n";
            PrintUsage();
            return 2;
        }
    }

    StackSentry::StackUnwinder unwinder;

    if (mode == Mode::SelfTest) {
        auto snap = unwinder.CaptureCurrentStack("self_test", "wmain");
        EmitSnapshot(snap, json_output, only_anomalies);
        return (snap.verdict == StackSentry::StackVerdict::Spoofed) ? 1 : 0;
    }

    if (mode == Mode::InspectPid || mode == Mode::InspectName) {
        do {
            std::vector<uint32_t> pids;
            if (mode == Mode::InspectPid) {
                pids.push_back(target_pid);
            } else {
                pids = StackSentry::FindPidsByName(target_name);
                if (pids.empty() && !watch) {
                    std::cerr << "[StackSentry] No process found matching: "
                              << StackSentry::WideToUtf8(target_name) << "\n";
                    return 1;
                }
            }

            for (uint32_t pid : pids) {
                auto snaps = unwinder.InspectRemoteProcess(pid);
                if (snaps.empty() && !watch) {
                    std::cerr << "[StackSentry] Failed to inspect PID " << pid
                              << " (check permissions / architecture)\n";
                }
                for (const auto& snap : snaps) {
                    EmitSnapshot(snap, json_output, only_anomalies);
                }
            }

            if (watch && !g_stop_requested.load(std::memory_order_acquire)) {
                Sleep(interval_ms);
            }
        } while (watch && !g_stop_requested.load(std::memory_order_acquire));

        return 0;
    }

    if (mode == Mode::ListenOnly) {
        if (!json_output) {
            std::cout << "[StackSentry] Listening on telemetry pipe (Ctrl+C to stop)...\n";
        }
        return StackSentry::RunTelemetryPipeServer(g_stop_requested, json_output);
    }

    // Mode::InjectPid or Mode::InjectName
    std::vector<uint32_t> inject_pids;
    if (mode == Mode::InjectPid) {
        inject_pids.push_back(target_pid);
    } else {
        inject_pids = StackSentry::FindPidsByName(target_name);
        if (inject_pids.empty()) {
            std::cerr << "[StackSentry] No process found matching: "
                      << StackSentry::WideToUtf8(target_name) << "\n";
            return 1;
        }
    }

    // Start Named Pipe server before injecting so initial Hook DLL events are captured immediately
    std::thread server_thread([&]() {
        StackSentry::RunTelemetryPipeServer(g_stop_requested, json_output);
    });
    Sleep(150);

    bool any_injected = false;
    for (uint32_t pid : inject_pids) {
        std::string err;
        if (StackSentry::InjectDllIntoProcess(pid, dll_path, err)) {
            any_injected = true;
            if (!json_output) {
                std::cout << "[StackSentry] Injected " << StackSentry::WideToUtf8(dll_path)
                          << " into PID " << pid << "\n";
            }
        } else {
            std::cerr << "[StackSentry] Injection failed for PID " << pid << ": " << err << "\n";
        }
    }

    if (!any_injected) {
        g_stop_requested.store(true, std::memory_order_release);
        if (server_thread.joinable()) server_thread.join();
        return 1;
    }

    if (!json_output) {
        std::cout << "[StackSentry] Streaming real-time hook telemetry (Ctrl+C to stop)...\n";
    }
    if (server_thread.joinable()) {
        server_thread.join();
    }
    return 0;
}
