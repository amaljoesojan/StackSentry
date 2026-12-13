#include "pe_unwind.hpp"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <iterator>

namespace StackSentry {

    namespace {

        struct UnwindInfoHeader {
            uint8_t version_and_flags;
            uint8_t size_of_prolog;
            uint8_t count_of_codes;
            uint8_t frame_reg_and_offset;
        };

    } // namespace

    PeUnwindCache::PeUnwindCache(HANDLE process_handle)
        : process_handle_(process_handle),
          is_current_process_(process_handle == nullptr || process_handle == GetCurrentProcess()) {}

    void PeUnwindCache::Clear() {
        AcquireSRWLockExclusive(&lock_);
        cache_.clear();
        ReleaseSRWLockExclusive(&lock_);
    }

    bool PeUnwindCache::ReadMemory(uint64_t address, void* buffer, size_t size) const {
        if (!address || !buffer || size == 0) return false;

        if (is_current_process_) {
            MEMORY_BASIC_INFORMATION mbi = {};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == 0) {
                return false;
            }
            if (mbi.State != MEM_COMMIT || (mbi.Protect & PAGE_NOACCESS) || (mbi.Protect & PAGE_GUARD)) {
                return false;
            }
            uint64_t region_end = reinterpret_cast<uint64_t>(mbi.BaseAddress) + mbi.RegionSize;
            if (address + size > region_end) {
                return false;
            }
            std::memcpy(buffer, reinterpret_cast<const void*>(address), size);
            return true;
        }

        SIZE_T bytes_read = 0;
        if (!ReadProcessMemory(
                process_handle_,
                reinterpret_cast<LPCVOID>(address),
                buffer,
                size,
                &bytes_read)) {
            return false;
        }
        return bytes_read == size;
    }

    bool PeUnwindCache::LoadModulePdata(uint64_t module_base, CachedModulePdata& out_module) {
        out_module.parsed = true;
        out_module.has_pdata = false;

        IMAGE_DOS_HEADER dos = {};
        if (!ReadMemory(module_base, &dos, sizeof(dos))) return false;
        if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 || dos.e_lfanew > 0x100000) {
            return false;
        }

        IMAGE_NT_HEADERS64 nt = {};
        if (!ReadMemory(module_base + static_cast<uint64_t>(dos.e_lfanew), &nt, sizeof(nt))) {
            return false;
        }
        if (nt.Signature != IMAGE_NT_SIGNATURE ||
            nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            return false;
        }

        out_module.image_size = nt.OptionalHeader.SizeOfImage;

        // Extract Control Flow Guard (CFG) check/dispatch targets from Load Config Directory if present
        const auto& lc_dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
        if (lc_dir.VirtualAddress != 0 && lc_dir.Size >= sizeof(DWORD)) {
            IMAGE_LOAD_CONFIG_DIRECTORY64 lc = {};
            const size_t to_read = (std::min)(static_cast<size_t>(lc_dir.Size), sizeof(lc));
            if (ReadMemory(module_base + lc_dir.VirtualAddress, &lc, to_read)) {
                const uint64_t mod_end = module_base + out_module.image_size;
                auto resolve_cfg_slot = [&](ULONGLONG slot_va) -> uint64_t {
                    if (slot_va >= module_base && slot_va + sizeof(uint64_t) <= mod_end) {
                        uint64_t target = 0;
                        if (ReadMemory(slot_va, &target, sizeof(target))) {
                            return target;
                        }
                    }
                    return 0;
                };

                if (lc.Size >= offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardCFCheckFunctionPointer) + sizeof(ULONGLONG) &&
                    to_read >= offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardCFCheckFunctionPointer) + sizeof(ULONGLONG)) {
                    out_module.cfg_check_target = resolve_cfg_slot(lc.GuardCFCheckFunctionPointer);
                }
                if (lc.Size >= offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardCFDispatchFunctionPointer) + sizeof(ULONGLONG) &&
                    to_read >= offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardCFDispatchFunctionPointer) + sizeof(ULONGLONG)) {
                    out_module.cfg_dispatch_target = resolve_cfg_slot(lc.GuardCFDispatchFunctionPointer);
                }
            }
        }

        const auto& ex_dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (ex_dir.VirtualAddress == 0 || ex_dir.Size < sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)) {
            return true; // Valid PE64, simply has no exception directory
        }

        const size_t entry_count = ex_dir.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
        if (entry_count > 250000) {
            return false;
        }

        out_module.entries.resize(entry_count);
        if (!ReadMemory(
                module_base + ex_dir.VirtualAddress,
                out_module.entries.data(),
                entry_count * sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY))) {
            out_module.entries.clear();
            return false;
        }

        // Ensure entries are sorted by BeginAddress for binary search
        std::sort(
            out_module.entries.begin(),
            out_module.entries.end(),
            [](const IMAGE_RUNTIME_FUNCTION_ENTRY& a, const IMAGE_RUNTIME_FUNCTION_ENTRY& b) {
                return a.BeginAddress < b.BeginAddress;
            }
        );

        out_module.has_pdata = true;
        return true;
    }

    bool PeUnwindCache::LookupFunction(uint64_t module_base, uint32_t rva, RuntimeFunctionInfo& out_info) {
        out_info = {};
        if (!module_base) return false;

        AcquireSRWLockExclusive(&lock_);
        auto it = cache_.find(module_base);
        if (it == cache_.end()) {
            CachedModulePdata mod;
            LoadModulePdata(module_base, mod);
            it = cache_.emplace(module_base, std::move(mod)).first;
        }

        const CachedModulePdata& mod = it->second;
        if (!mod.has_pdata || mod.entries.empty()) {
            ReleaseSRWLockExclusive(&lock_);
            return false;
        }

        // Binary search for the last entry with BeginAddress <= rva
        auto upper = std::upper_bound(
            mod.entries.begin(),
            mod.entries.end(),
            rva,
            [](uint32_t target_rva, const IMAGE_RUNTIME_FUNCTION_ENTRY& entry) {
                return target_rva < entry.BeginAddress;
            }
        );

        if (upper == mod.entries.begin()) {
            ReleaseSRWLockExclusive(&lock_);
            return false;
        }

        const auto& rf = *std::prev(upper);
        if (rva < rf.BeginAddress || rva >= rf.EndAddress) {
            ReleaseSRWLockExclusive(&lock_);
            return false;
        }

        out_info.begin_rva = rf.BeginAddress;
        out_info.end_rva = rf.EndAddress;
        out_info.unwind_info_rva = rf.UnwindData;
        out_info.valid = true;

        // Read UNWIND_INFO header (skip chained lowest bit if ever set, though UnwindData is RVA)
        uint32_t unwind_rva = rf.UnwindData & ~1u;
        ReleaseSRWLockExclusive(&lock_);

        UnwindInfoHeader hdr = {};
        if (unwind_rva != 0 && ReadMemory(module_base + unwind_rva, &hdr, sizeof(hdr))) {
            out_info.version = static_cast<uint8_t>(hdr.version_and_flags & 0x7);
            out_info.flags = static_cast<uint8_t>((hdr.version_and_flags >> 3) & 0x1F);
            out_info.prolog_size = hdr.size_of_prolog;
            out_info.unwind_code_count = hdr.count_of_codes;
            out_info.frame_register = static_cast<uint8_t>(hdr.frame_reg_and_offset & 0xF);
            out_info.frame_offset = static_cast<uint8_t>((hdr.frame_reg_and_offset >> 4) & 0xF);
        }

        return true;
    }

    bool PeUnwindCache::IsCfgTarget(uint64_t caller_module_base, uint64_t target_address) {
        if (!target_address) return false;

        AcquireSRWLockExclusive(&lock_);
        if (caller_module_base != 0 && cache_.find(caller_module_base) == cache_.end()) {
            CachedModulePdata mod;
            LoadModulePdata(caller_module_base, mod);
            cache_.emplace(caller_module_base, std::move(mod));
        }

        bool match = false;
        for (const auto& kv : cache_) {
            const auto& mod = kv.second;
            if (target_address == mod.cfg_dispatch_target ||
                target_address == mod.cfg_check_target) {
                match = true;
                break;
            }
        }
        ReleaseSRWLockExclusive(&lock_);
        return match;
    }

} // namespace StackSentry
