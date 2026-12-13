#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdint>
#include <unordered_map>
#include <vector>

namespace StackSentry {

    struct RuntimeFunctionInfo {
        uint32_t begin_rva = 0;
        uint32_t end_rva = 0;
        uint32_t unwind_info_rva = 0;
        uint8_t  version = 0;
        uint8_t  flags = 0;
        uint8_t  prolog_size = 0;
        uint8_t  unwind_code_count = 0;
        uint8_t  frame_register = 0;
        uint8_t  frame_offset = 0;
        bool     valid = false;
    };

    // Parses and caches x64 PE .pdata (IMAGE_DIRECTORY_ENTRY_EXCEPTION) entries
    // for local or remote processes so frame integrity does not rely solely on DbgHelp.
    class PeUnwindCache {
    public:
        explicit PeUnwindCache(HANDLE process_handle);

        bool LookupFunction(uint64_t module_base, uint32_t rva, RuntimeFunctionInfo& out_info);
        bool IsCfgTarget(uint64_t caller_module_base, uint64_t target_address);
        void Clear();

    private:
        struct CachedModulePdata {
            bool parsed = false;
            bool has_pdata = false;
            uint32_t image_size = 0;
            uint64_t cfg_check_target = 0;
            uint64_t cfg_dispatch_target = 0;
            std::vector<IMAGE_RUNTIME_FUNCTION_ENTRY> entries;
        };

        bool LoadModulePdata(uint64_t module_base, CachedModulePdata& out_module);
        bool ReadMemory(uint64_t address, void* buffer, size_t size) const;

        HANDLE process_handle_ = nullptr;
        bool is_current_process_ = false;
        mutable SRWLOCK lock_ = SRWLOCK_INIT;
        std::unordered_map<uint64_t, CachedModulePdata> cache_;
    };

} // namespace StackSentry
