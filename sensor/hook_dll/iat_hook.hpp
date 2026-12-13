#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <string>
#include <vector>

namespace StackSentry {

    struct IatHookEntry {
        const char* function_name = nullptr;
        void* replacement = nullptr;
        void** original_out = nullptr;
    };

    class IatHookManager {
    public:
        ~IatHookManager();

        bool InstallOnModule(HMODULE module, const std::vector<IatHookEntry>& hooks);
        void RestoreAll();

    private:
        struct PatchedSlot {
            void** slot = nullptr;
            void* original = nullptr;
        };

        std::vector<PatchedSlot> patched_slots_;
    };

} // namespace StackSentry
