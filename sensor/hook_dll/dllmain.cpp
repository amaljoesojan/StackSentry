#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winternl.h>

#include "call_decoder.hpp"
#include "iat_hook.hpp"
#include "ic_frame.hpp"
#include "injector.hpp"
#include "telemetry.hpp"
#include "unwinder.hpp"

#include <atomic>
#include <cstring>
#include <string>

namespace {

    struct ProcessInstrumentationCallbackInfo {
        ULONG Version;
        ULONG Reserved;
        PVOID Callback;
    };

    using NtSetInformationProcessFn = NTSTATUS(NTAPI*)(
        HANDLE ProcessHandle,
        ULONG ProcessInformationClass,
        PVOID ProcessInformation,
        ULONG ProcessInformationLength
    );

    constexpr ULONG kProcessInstrumentationCallback = 40;
    constexpr size_t kThreadGuardSlots = 512;

    std::atomic<uint32_t> g_active_tids[kThreadGuardSlots] = {};
    std::atomic<bool> g_shutting_down{ false };
    std::atomic<bool> g_ic_installed{ false };
    HMODULE g_ntdll_base = nullptr;
    HMODULE g_win32u_base = nullptr;

    StackSentry::StackUnwinder* g_unwinder = nullptr;
    StackSentry::IatHookManager g_iat_hooks;

    SRWLOCK g_pipe_lock = SRWLOCK_INIT;
    HANDLE g_pipe_handle = INVALID_HANDLE_VALUE;

    // Lock-free, allocation-free, syscall-free recursion guard.
    // Avoids TlsAlloc/TlsSetValue (which can trigger RtlAllocateHeap when slot >= 64).
    class ScopedRecursionGuard {
    public:
        ScopedRecursionGuard()
            : saved_gle_(GetLastError()),
              tid_(GetCurrentThreadId()) {
            if (tid_ == 0) return;

            for (size_t i = 0; i < kThreadGuardSlots; ++i) {
                if (g_active_tids[i].load(std::memory_order_relaxed) == tid_) {
                    return; // Already inside hook/IC on this thread
                }
            }

            const size_t start = (static_cast<size_t>(tid_) * 2654435761u) % kThreadGuardSlots;
            for (size_t probe = 0; probe < kThreadGuardSlots; ++probe) {
                const size_t idx = (start + probe) % kThreadGuardSlots;
                uint32_t expected = 0;
                if (g_active_tids[idx].compare_exchange_strong(
                        expected, tid_, std::memory_order_acquire, std::memory_order_relaxed)) {
                    slot_index_ = idx;
                    entered_ = true;
                    return;
                }
            }
        }

        ~ScopedRecursionGuard() {
            if (entered_) {
                g_active_tids[slot_index_].store(0, std::memory_order_release);
            }
            SetLastError(saved_gle_);
        }

        bool Entered() const { return entered_; }

    private:
        DWORD saved_gle_ = 0;
        uint32_t tid_ = 0;
        size_t slot_index_ = 0;
        bool entered_ = false;
    };

    void SendTelemetryJson(const std::string& json) {
        std::string line = json + "\n";

        AcquireSRWLockExclusive(&g_pipe_lock);
        if (g_pipe_handle == INVALID_HANDLE_VALUE) {
            g_pipe_handle = CreateFileW(
                StackSentry::kTelemetryPipeName,
                GENERIC_WRITE,
                0,
                nullptr,
                OPEN_EXISTING,
                0,
                nullptr
            );
        }

        if (g_pipe_handle != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            if (!WriteFile(
                    g_pipe_handle,
                    line.data(),
                    static_cast<DWORD>(line.size()),
                    &written,
                    nullptr)) {
                CloseHandle(g_pipe_handle);
                g_pipe_handle = INVALID_HANDLE_VALUE;
            }
        } else {
            OutputDebugStringA(line.c_str());
        }
        ReleaseSRWLockExclusive(&g_pipe_lock);
    }

    bool SafeReadLocal(void*, uint64_t addr, void* out_buf, size_t size) {
        if (!addr || !out_buf || size == 0) return false;
        MEMORY_BASIC_INFORMATION mbi = {};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0) {
            return false;
        }
        if (mbi.State != MEM_COMMIT || (mbi.Protect & PAGE_NOACCESS) || (mbi.Protect & PAGE_GUARD)) {
            return false;
        }
        const uint64_t region_end = reinterpret_cast<uint64_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (addr + size > region_end) return false;
        std::memcpy(out_buf, reinterpret_cast<const void*>(addr), size);
        return true;
    }

    bool IsExecutableProtect(DWORD protect) {
        const DWORD base = protect & 0xFF;
        return base == PAGE_EXECUTE ||
               base == PAGE_EXECUTE_READ ||
               base == PAGE_EXECUTE_READWRITE ||
               base == PAGE_EXECUTE_WRITECOPY;
    }

    bool IsNtdllOrWin32u(HMODULE mod) {
        return mod != nullptr &&
               ((g_ntdll_base != nullptr && mod == g_ntdll_base) ||
                (g_win32u_base != nullptr && mod == g_win32u_base));
    }

    // Zero-allocation fast integrity screen for syscall returns.
    // Returns true if an anomaly is detected and full capture/reporting is needed.
    bool QuickCheckSyscallContext(const CONTEXT& initial_ctx) {
        CONTEXT ctx = initial_ctx;
        if (ctx.Rip == 0) return false;

        // 1. Check syscall return RIP: must be MEM_IMAGE, executable, in ntdll/win32u, and preceded by 0F 05
        MEMORY_BASIC_INFORMATION mbi = {};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(ctx.Rip), &mbi, sizeof(mbi)) == 0 ||
            mbi.State != MEM_COMMIT ||
            mbi.Type != MEM_IMAGE ||
            !IsExecutableProtect(mbi.Protect)) {
            return true;
        }

        if (!IsNtdllOrWin32u(reinterpret_cast<HMODULE>(mbi.AllocationBase))) {
            return true;
        }

        uint8_t sc_bytes[2] = {};
        if (!SafeReadLocal(nullptr, ctx.Rip - 2, sc_bytes, 2) ||
            sc_bytes[0] != 0x0F || sc_bytes[1] != 0x05) {
            return true;
        }

        // 2. Fast unwind up to 16 frames without heap allocation
        UNWIND_HISTORY_TABLE history = {};
        for (size_t step = 0; step < 16; ++step) {
            if (ctx.Rip == 0) break;

            if (step >= 1) {
                MEMORY_BASIC_INFORMATION frame_mbi = {};
                if (VirtualQuery(reinterpret_cast<LPCVOID>(ctx.Rip), &frame_mbi, sizeof(frame_mbi)) == 0 ||
                    frame_mbi.State != MEM_COMMIT ||
                    frame_mbi.Type != MEM_IMAGE ||
                    !IsExecutableProtect(frame_mbi.Protect)) {
                    return true;
                }

                uint8_t pre[16] = {};
                uint8_t at[8] = {};
                if (!SafeReadLocal(nullptr, ctx.Rip - 16, pre, sizeof(pre)) ||
                    !SafeReadLocal(nullptr, ctx.Rip, at, sizeof(at))) {
                    return true;
                }

                const auto call_res = StackSentry::AnalyzeCallSite(ctx.Rip, pre, at);
                if (!call_res.valid_call || call_res.is_jmp_gadget || call_res.is_return_gadget) {
                    return true;
                }
            }

            DWORD64 image_base = 0;
            PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(ctx.Rip, &image_base, &history);
            if (rf == nullptr) {
                if (step >= 1) {
                    // Non-top return address missing .pdata entry
                    return true;
                }
                uint64_t next_rip = 0;
                if (!SafeReadLocal(nullptr, ctx.Rsp, &next_rip, sizeof(next_rip))) break;
                ctx.Rip = next_rip;
                ctx.Rsp += sizeof(uint64_t);
            } else {
                PVOID handler_data = nullptr;
                DWORD64 establisher_frame = 0;
                RtlVirtualUnwind(
                    UNW_FLAG_NHANDLER,
                    image_base,
                    ctx.Rip,
                    rf,
                    &ctx,
                    &handler_data,
                    &establisher_frame,
                    nullptr
                );
            }
        }

        return false;
    }

    CONTEXT BuildContextFromIcFrame(const StackSentry::IcRegisterFrame* f) {
        CONTEXT ctx = {};
        ctx.ContextFlags = CONTEXT_FULL;
        ctx.Rip = f->orig_rip;
        ctx.Rsp = f->orig_rsp;
        ctx.Rax = f->orig_rax;
        ctx.Rbx = f->rbx;
        ctx.Rbp = f->rbp;
        ctx.Rsi = f->rsi;
        ctx.Rdi = f->rdi;
        ctx.R12 = f->r12;
        ctx.R13 = f->r13;
        ctx.R14 = f->r14;
        ctx.R15 = f->r15;
        ctx.EFlags = static_cast<DWORD>(f->rflags);
        return ctx;
    }

    void CaptureAndEmitApiEvent(const char* api_name) {
        if (g_shutting_down.load(std::memory_order_acquire) || !g_unwinder) return;
        ScopedRecursionGuard guard;
        if (!guard.Entered()) return;

        auto snapshot = g_unwinder->CaptureCurrentStack("iat_hook", api_name);
        SendTelemetryJson(StackSentry::SnapshotToJson(snapshot));
    }

    // Original Win32 function pointers & IAT hook wrappers
    using VirtualAllocFn = LPVOID(WINAPI*)(LPVOID, SIZE_T, DWORD, DWORD);
    using VirtualAllocExFn = LPVOID(WINAPI*)(HANDLE, LPVOID, SIZE_T, DWORD, DWORD);
    using VirtualProtectFn = BOOL(WINAPI*)(LPVOID, SIZE_T, DWORD, PDWORD);
    using WriteProcessMemoryFn = BOOL(WINAPI*)(HANDLE, LPVOID, LPCVOID, SIZE_T, SIZE_T*);
    using CreateRemoteThreadFn = HANDLE(WINAPI*)(HANDLE, LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD);

    VirtualAllocFn       g_orig_VirtualAlloc = nullptr;
    VirtualAllocExFn     g_orig_VirtualAllocEx = nullptr;
    VirtualProtectFn     g_orig_VirtualProtect = nullptr;
    WriteProcessMemoryFn g_orig_WriteProcessMemory = nullptr;
    CreateRemoteThreadFn g_orig_CreateRemoteThread = nullptr;

    LPVOID WINAPI Hook_VirtualAlloc(LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect) {
        CaptureAndEmitApiEvent("VirtualAlloc");
        return g_orig_VirtualAlloc(lpAddress, dwSize, flAllocationType, flProtect);
    }

    LPVOID WINAPI Hook_VirtualAllocEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect) {
        CaptureAndEmitApiEvent("VirtualAllocEx");
        return g_orig_VirtualAllocEx(hProcess, lpAddress, dwSize, flAllocationType, flProtect);
    }

    BOOL WINAPI Hook_VirtualProtect(LPVOID lpAddress, SIZE_T dwSize, DWORD flNewProtect, PDWORD lpflOldProtect) {
        CaptureAndEmitApiEvent("VirtualProtect");
        return g_orig_VirtualProtect(lpAddress, dwSize, flNewProtect, lpflOldProtect);
    }

    BOOL WINAPI Hook_WriteProcessMemory(HANDLE hProcess, LPVOID lpBaseAddress, LPCVOID lpBuffer, SIZE_T nSize, SIZE_T* lpNumberOfBytesWritten) {
        CaptureAndEmitApiEvent("WriteProcessMemory");
        return g_orig_WriteProcessMemory(hProcess, lpBaseAddress, lpBuffer, nSize, lpNumberOfBytesWritten);
    }

    HANDLE WINAPI Hook_CreateRemoteThread(
        HANDLE hProcess,
        LPSECURITY_ATTRIBUTES lpThreadAttributes,
        SIZE_T dwStackSize,
        LPTHREAD_START_ROUTINE lpStartAddress,
        LPVOID lpParameter,
        DWORD dwCreationFlags,
        LPDWORD lpThreadId
    ) {
        CaptureAndEmitApiEvent("CreateRemoteThread");
        return g_orig_CreateRemoteThread(
            hProcess, lpThreadAttributes, dwStackSize,
            lpStartAddress, lpParameter, dwCreationFlags, lpThreadId
        );
    }

    bool SetProcessInstrumentation(PVOID callback) {
        static auto nt_set_info = reinterpret_cast<NtSetInformationProcessFn>(
            GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetInformationProcess")
        );
        if (!nt_set_info) return false;

        ProcessInstrumentationCallbackInfo info = {};
        info.Version = 0;
        info.Reserved = 0;
        info.Callback = callback;

        NTSTATUS status = nt_set_info(
            GetCurrentProcess(),
            kProcessInstrumentationCallback,
            &info,
            sizeof(info)
        );
        return status >= 0;
    }

    DWORD WINAPI InitWorkerThread(LPVOID) {
        if (g_shutting_down.load(std::memory_order_acquire)) return 0;

        g_ntdll_base = GetModuleHandleW(L"ntdll.dll");
        g_win32u_base = GetModuleHandleW(L"win32u.dll");
        g_unwinder = new StackSentry::StackUnwinder(false);

        // Install IAT hooks on the main executable
        HMODULE main_exe = GetModuleHandleW(nullptr);
        if (main_exe) {
            std::vector<StackSentry::IatHookEntry> entries = {
                { "VirtualAlloc",       reinterpret_cast<void*>(&Hook_VirtualAlloc),       reinterpret_cast<void**>(&g_orig_VirtualAlloc) },
                { "VirtualAllocEx",     reinterpret_cast<void*>(&Hook_VirtualAllocEx),     reinterpret_cast<void**>(&g_orig_VirtualAllocEx) },
                { "VirtualProtect",     reinterpret_cast<void*>(&Hook_VirtualProtect),     reinterpret_cast<void**>(&g_orig_VirtualProtect) },
                { "WriteProcessMemory", reinterpret_cast<void*>(&Hook_WriteProcessMemory), reinterpret_cast<void**>(&g_orig_WriteProcessMemory) },
                { "CreateRemoteThread", reinterpret_cast<void*>(&Hook_CreateRemoteThread), reinterpret_cast<void**>(&g_orig_CreateRemoteThread) },
            };
            g_iat_hooks.InstallOnModule(main_exe, entries);
        }

        // Install x64 ProcessInstrumentationCallback to intercept direct & indirect syscalls
        if (SetProcessInstrumentation(reinterpret_cast<PVOID>(&StackSentryIcStub))) {
            g_ic_installed.store(true, std::memory_order_release);
        }

        return 0;
    }

} // namespace

extern "C" void StackSentryIcDispatch(StackSentry::IcRegisterFrame* frame) {
    if (!frame || g_shutting_down.load(std::memory_order_acquire) || !g_unwinder) {
        return;
    }

    ScopedRecursionGuard guard;
    if (!guard.Entered()) {
        return;
    }

    const CONTEXT ctx = BuildContextFromIcFrame(frame);
    if (!QuickCheckSyscallContext(ctx)) {
        return;
    }

    auto snapshot = g_unwinder->CaptureLocalFromContext(
        ctx,
        "instrumentation_cb",
        "syscall_return_anomaly",
        true
    );
    SendTelemetryJson(StackSentry::SnapshotToJson(snapshot));
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        HANDLE worker = CreateThread(nullptr, 0, InitWorkerThread, nullptr, 0, nullptr);
        if (worker) {
            CloseHandle(worker);
        }
    } else if (ul_reason_for_call == DLL_PROCESS_DETACH) {
        g_shutting_down.store(true, std::memory_order_release);

        if (g_ic_installed.load(std::memory_order_acquire)) {
            SetProcessInstrumentation(nullptr);
            g_ic_installed.store(false, std::memory_order_release);
        }

        if (lpReserved == nullptr) {
            g_iat_hooks.RestoreAll();

            AcquireSRWLockExclusive(&g_pipe_lock);
            if (g_pipe_handle != INVALID_HANDLE_VALUE) {
                CloseHandle(g_pipe_handle);
                g_pipe_handle = INVALID_HANDLE_VALUE;
            }
            ReleaseSRWLockExclusive(&g_pipe_lock);

            delete g_unwinder;
            g_unwinder = nullptr;
        }
    }
    return TRUE;
}
