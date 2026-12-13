#include "iat_hook.hpp"

#include <cstdint>
#include <cstring>

namespace StackSentry {

    IatHookManager::~IatHookManager() {
        RestoreAll();
    }

    bool IatHookManager::InstallOnModule(HMODULE module, const std::vector<IatHookEntry>& hooks) {
        if (!module || hooks.empty()) return false;

        auto* base = reinterpret_cast<uint8_t*>(module);
        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;

        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE ||
            nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            return false;
        }

        const auto& imp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (imp_dir.VirtualAddress == 0 || imp_dir.Size == 0) {
            return false;
        }

        bool any_installed = false;
        auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + imp_dir.VirtualAddress);

        for (; desc->Name != 0; ++desc) {
            if (desc->FirstThunk == 0) continue;

            const DWORD orig_rva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
            auto* orig_thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + orig_rva);
            auto* iat_thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + desc->FirstThunk);

            for (; orig_thunk->u1.AddressOfData != 0; ++orig_thunk, ++iat_thunk) {
                if (orig_thunk->u1.Ordinal & IMAGE_ORDINAL_FLAG64) {
                    continue;
                }

                auto* import_by_name = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
                    base + orig_thunk->u1.AddressOfData
                );
                const char* fn_name = import_by_name->Name;

                for (const auto& hook : hooks) {
                    if (!hook.function_name || !hook.replacement) continue;
                    if (_stricmp(fn_name, hook.function_name) != 0) continue;

                    void** slot = reinterpret_cast<void**>(&iat_thunk->u1.Function);
                    void* original = *slot;
                    if (original == hook.replacement) continue;

                    DWORD old_protect = 0;
                    if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old_protect)) {
                        continue;
                    }

                    if (hook.original_out && *hook.original_out == nullptr) {
                        *hook.original_out = original;
                    }
                    *slot = hook.replacement;

                    DWORD dummy = 0;
                    VirtualProtect(slot, sizeof(void*), old_protect, &dummy);

                    patched_slots_.push_back({ slot, original });
                    any_installed = true;
                    break;
                }
            }
        }

        return any_installed;
    }

    void IatHookManager::RestoreAll() {
        for (auto it = patched_slots_.rbegin(); it != patched_slots_.rend(); ++it) {
            if (!it->slot || !it->original) continue;
            DWORD old_protect = 0;
            if (VirtualProtect(it->slot, sizeof(void*), PAGE_READWRITE, &old_protect)) {
                *it->slot = it->original;
                DWORD dummy = 0;
                VirtualProtect(it->slot, sizeof(void*), old_protect, &dummy);
            }
        }
        patched_slots_.clear();
    }

} // namespace StackSentry
