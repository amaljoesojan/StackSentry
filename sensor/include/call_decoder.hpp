#pragma once

#include "telemetry.hpp"
#include <cstddef>
#include <cstdint>

namespace StackSentry {

    struct CallDecodeResult {
        bool     valid_call = false;
        bool     is_jmp_gadget = false;
        bool     is_return_gadget = false;
        bool     target_resolved = false;
        CallKind kind = CallKind::None;
        uint8_t  instruction_length = 0;
        uint64_t target_address = 0;
    };

    // Decodes the machine code ending right before `return_address` (up to 15 bytes)
    // and inspects bytes at `return_address` for ROP/desync spoofing gadgets.
    // `preceding_bytes` must contain the 16 bytes at [return_address - 16, return_address).
    // `at_return_bytes` must contain 8 bytes at [return_address, return_address + 8).
    // If `read_mem` is provided and the instruction is CALL [rip+disp32] (FF 15),
    // it dereferences the IAT pointer to populate `target_address`.
    using MemoryReadFn = bool (*)(void* ctx, uint64_t address, void* out_buf, size_t size);

    CallDecodeResult AnalyzeCallSite(
        uint64_t return_address,
        const uint8_t preceding_bytes[16],
        const uint8_t at_return_bytes[8],
        MemoryReadFn read_mem = nullptr,
        void* read_ctx = nullptr
    );

    // Checks whether `target_address` is a direct JMP stub (`FF 25 disp32` or `E9 rel32`)
    // and follows up to 2 hops so IAT/CFG thunks resolve cleanly to the real callee.
    uint64_t ResolveThunkTarget(
        uint64_t target_address,
        MemoryReadFn read_mem,
        void* read_ctx
    );

} // namespace StackSentry
