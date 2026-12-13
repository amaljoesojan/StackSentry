#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>

namespace {

    using UnbackedCallFn = LPVOID (*)(LPVOID virtual_alloc_fn);
    using GadgetSpoofCallFn = LPVOID (*)(LPVOID virtual_alloc_fn, LPVOID gadget_addr);

    void RunCleanBaseline() {
        std::cout << "[Harness] 1. Clean baseline VirtualAlloc call...\n";
        LPVOID mem = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (mem) {
            VirtualFree(mem, 0, MEM_RELEASE);
        }
    }

    void RunUnbackedCallerTest(LPVOID virtual_alloc_addr) {
        std::cout << "[Harness] 2. Unbacked MEM_PRIVATE stub calling VirtualAlloc...\n";

        // sub rsp, 28h; mov rax, rcx; xor ecx, ecx; mov edx, 1000h;
        // mov r8d, 3000h; mov r9d, 4; call rax; add rsp, 28h; ret
        static const uint8_t kStub[] = {
            0x48, 0x83, 0xEC, 0x28,
            0x48, 0x89, 0xC8,
            0x31, 0xC9,
            0xBA, 0x00, 0x10, 0x00, 0x00,
            0x41, 0xB8, 0x00, 0x30, 0x00, 0x00,
            0x41, 0xB9, 0x04, 0x00, 0x00, 0x00,
            0xFF, 0xD0,
            0x48, 0x83, 0xC4, 0x28,
            0xC3
        };

        auto* page = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
        );
        if (!page) return;

        std::memcpy(page, kStub, sizeof(kStub));
        DWORD old_prot = 0;
        if (VirtualProtect(page, 4096, PAGE_EXECUTE_READ, &old_prot)) {
            FlushInstructionCache(GetCurrentProcess(), page, 4096);
            auto fn = reinterpret_cast<UnbackedCallFn>(page);
            LPVOID res = fn(virtual_alloc_addr);
            if (res) {
                VirtualFree(res, 0, MEM_RELEASE);
            }
        }
        VirtualFree(page, 0, MEM_RELEASE);
    }

    void RunGadgetSpoofTest(LPVOID virtual_alloc_addr) {
        std::cout << "[Harness] 3. JMP-to-API with forged `add rsp, 38h; ret` gadget frame...\n";

        // Stub at offset 0x00:
        //   sub rsp, 38h
        //   push rdx (gadget_addr)
        //   mov rax, rcx
        //   xor ecx, ecx
        //   mov edx, 1000h
        //   mov r8d, 3000h
        //   mov r9d, 4
        //   jmp rax  (NO CALL instruction; forged return address points to gadget!)
        static const uint8_t kJumpStub[] = {
            0x48, 0x83, 0xEC, 0x38,
            0x52,
            0x48, 0x89, 0xC8,
            0x31, 0xC9,
            0xBA, 0x00, 0x10, 0x00, 0x00,
            0x41, 0xB8, 0x00, 0x30, 0x00, 0x00,
            0x41, 0xB9, 0x04, 0x00, 0x00, 0x00,
            0xFF, 0xE0
        };

        // Gadget at offset 0x40: add rsp, 38h; ret
        static const uint8_t kGadget[] = {
            0x48, 0x83, 0xC4, 0x38,
            0xC3
        };

        auto* page = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
        );
        if (!page) return;

        std::memcpy(page, kJumpStub, sizeof(kJumpStub));
        std::memcpy(page + 0x40, kGadget, sizeof(kGadget));

        DWORD old_prot = 0;
        if (VirtualProtect(page, 4096, PAGE_EXECUTE_READ, &old_prot)) {
            FlushInstructionCache(GetCurrentProcess(), page, 4096);
            auto fn = reinterpret_cast<GadgetSpoofCallFn>(page);
            LPVOID res = fn(virtual_alloc_addr, page + 0x40);
            if (res) {
                VirtualFree(res, 0, MEM_RELEASE);
            }
        }
        VirtualFree(page, 0, MEM_RELEASE);
    }

    std::wstring GetDefaultHookDllPath() {
        wchar_t exe_path[MAX_PATH] = {};
        DWORD len = GetModuleFileNameW(nullptr, exe_path, MAX_PATH);
        if (len == 0) return L"stacksentry_hook_x64.dll";
        std::wstring path(exe_path, len);
        size_t pos = path.find_last_of(L"\\/");
        if (pos != std::wstring::npos) {
            return path.substr(0, pos + 1) + L"stacksentry_hook_x64.dll";
        }
        return L"stacksentry_hook_x64.dll";
    }

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    bool self_hook = false;
    bool wait_for_inject = false;
    bool loop_tests = false;

    for (int i = 1; i < argc; ++i) {
        std::wstring arg = argv[i];
        if (arg == L"--self-hook") {
            self_hook = true;
        } else if (arg == L"--wait") {
            wait_for_inject = true;
        } else if (arg == L"--loop") {
            loop_tests = true;
        }
    }

    std::cout << "StackSentry Adversarial Test Harness PID=" << GetCurrentProcessId() << "\n";

    HMODULE hook_mod = nullptr;
    if (self_hook) {
        std::wstring dll_path = GetDefaultHookDllPath();
        hook_mod = LoadLibraryW(dll_path.c_str());
        if (!hook_mod) {
            std::cerr << "[Harness] Failed to load stacksentry_hook_x64.dll (err="
                      << GetLastError() << ")\n";
            return 1;
        }
        std::cout << "[Harness] Loaded Hook DLL. Waiting briefly for hooks to initialize...\n";
        Sleep(300);
    }

    if (wait_for_inject) {
        std::cout << "[Harness] Ready for --inject " << GetCurrentProcessId()
                  << ". Press ENTER to execute test cases...\n";
        std::cin.get();
    }

    LPVOID va_addr = reinterpret_cast<LPVOID>(&VirtualAlloc);

    do {
        RunCleanBaseline();
        RunUnbackedCallerTest(va_addr);
        RunGadgetSpoofTest(va_addr);

        if (loop_tests) {
            std::cout << "[Harness] Sleeping 2000ms before next iteration (Ctrl+C to stop)...\n";
            Sleep(2000);
        }
    } while (loop_tests);

    if (hook_mod) {
        FreeLibrary(hook_mod);
    }

    std::cout << "[Harness] Done.\n";
    return 0;
}
