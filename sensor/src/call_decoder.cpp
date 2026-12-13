#include "call_decoder.hpp"

#include <cstring>

namespace StackSentry {

    namespace {

        int32_t ReadLe32(const uint8_t* p) {
            uint32_t v = static_cast<uint32_t>(p[0]) |
                         (static_cast<uint32_t>(p[1]) << 8) |
                         (static_cast<uint32_t>(p[2]) << 16) |
                         (static_cast<uint32_t>(p[3]) << 24);
            return static_cast<int32_t>(v);
        }

        bool IsLegacyPrefix(uint8_t b) {
            switch (b) {
                case 0x26: case 0x2E: case 0x36: case 0x3E:
                case 0x64: case 0x65: case 0x66: case 0x67:
                case 0xF2: case 0xF3:
                    return true;
                default:
                    return false;
            }
        }

        bool IsRexPrefix(uint8_t b) {
            return b >= 0x40 && b <= 0x4F;
        }

        // Computes total ModR/M + SIB + disp byte length AFTER the ModR/M byte.
        bool GetModRmTailLength(const uint8_t* modrm_ptr, size_t max_avail, bool addr_size_32, size_t& out_tail, bool& out_rip_rel, int32_t& out_disp32) {
            (void)addr_size_32;
            if (max_avail < 1) return false;

            const uint8_t modrm = modrm_ptr[0];
            const uint8_t mod = (modrm >> 6) & 3;
            const uint8_t rm  = modrm & 7;

            out_rip_rel = false;
            out_disp32 = 0;

            size_t tail = 0;
            bool has_sib = (mod != 3 && rm == 4);
            if (has_sib) {
                if (max_avail < 2) return false;
                tail += 1;
                const uint8_t sib = modrm_ptr[1];
                const uint8_t base = sib & 7;
                if (mod == 0 && base == 5) {
                    if (max_avail < 1 + tail + 4) return false;
                    tail += 4;
                }
            }

            if (mod == 0 && rm == 5) {
                if (max_avail < 1 + tail + 4) return false;
                out_rip_rel = true;
                out_disp32 = ReadLe32(modrm_ptr + 1 + tail);
                tail += 4;
            } else if (mod == 1) {
                if (max_avail < 1 + tail + 1) return false;
                tail += 1;
            } else if (mod == 2) {
                if (max_avail < 1 + tail + 4) return false;
                tail += 4;
            }

            out_tail = tail;
            return true;
        }

        bool TryDecodeCallAt(
            const uint8_t code[16],
            size_t start,
            bool allow_prefixes,
            uint64_t return_address,
            MemoryReadFn read_mem,
            void* read_ctx,
            CallDecodeResult& out_res
        ) {
            size_t p = start;
            bool addr_32 = false;

            if (allow_prefixes) {
                size_t legacy_count = 0;
                while (p < 16 && legacy_count < 4 && IsLegacyPrefix(code[p])) {
                    if (code[p] == 0x67) addr_32 = true;
                    ++p;
                    ++legacy_count;
                }
                if (p < 16 && IsRexPrefix(code[p])) {
                    ++p;
                }
            }

            if (p >= 16) return false;
            const uint8_t opcode = code[p];

            // 1. Direct relative CALL: E8 rel32
            if (opcode == 0xE8) {
                if (p + 5 != 16) return false;
                if (16 - start > 15) return false;

                int32_t rel = ReadLe32(&code[p + 1]);
                out_res.valid_call = true;
                out_res.kind = CallKind::DirectRel32;
                out_res.instruction_length = static_cast<uint8_t>(16 - start);
                out_res.target_resolved = true;
                out_res.target_address = static_cast<uint64_t>(
                    static_cast<int64_t>(return_address) + static_cast<int64_t>(rel)
                );
                return true;
            }

            // 2. Indirect CALL: FF /2 (or JMP FF /4)
            if (opcode == 0xFF) {
                if (p + 2 > 16) return false;
                const uint8_t modrm = code[p + 1];
                const uint8_t mod = (modrm >> 6) & 3;
                const uint8_t reg = (modrm >> 3) & 7;

                if (reg != 2 && reg != 4) return false;

                size_t tail = 0;
                bool rip_rel = false;
                int32_t disp32 = 0;
                if (!GetModRmTailLength(&code[p + 1], 16 - (p + 1), addr_32, tail, rip_rel, disp32)) {
                    return false;
                }

                if (p + 2 + tail != 16) return false;
                if (16 - start > 15) return false;

                out_res.instruction_length = static_cast<uint8_t>(16 - start);

                if (reg == 4) {
                    // FF /4 is JMP r/m64 — not a CALL! Classic spoofing gadget indicator.
                    out_res.valid_call = false;
                    out_res.is_jmp_gadget = true;
                    out_res.kind = CallKind::JmpGadget;
                    return true;
                }

                out_res.valid_call = true;
                out_res.kind = (mod == 3) ? CallKind::IndirectRegister : CallKind::IndirectMemory;

                // For CALL qword ptr [rip + disp32] (FF 15 disp32), dereference the IAT slot
                if (rip_rel && read_mem != nullptr) {
                    uint64_t iat_slot = static_cast<uint64_t>(
                        static_cast<int64_t>(return_address) + static_cast<int64_t>(disp32)
                    );
                    uint64_t iat_target = 0;
                    if (read_mem(read_ctx, iat_slot, &iat_target, sizeof(iat_target)) && iat_target != 0) {
                        out_res.target_resolved = true;
                        out_res.target_address = iat_target;
                    }
                }
                return true;
            }

            // 3. Direct JMP E9 rel32 or short JMP EB rel8 (if someone forged return after JMP)
            if (!allow_prefixes && opcode == 0xE9 && p + 5 == 16) {
                out_res.valid_call = false;
                out_res.is_jmp_gadget = true;
                out_res.kind = CallKind::JmpGadget;
                out_res.instruction_length = 5;
                return true;
            }

            return false;
        }

        bool CheckReturnSiteGadget(const uint8_t at_ret[8]) {
            // Immediate RET / RETN imm16
            if (at_ret[0] == 0xC3 || at_ret[0] == 0xC2) {
                return true;
            }
            // ADD RSP, imm8; RET  (48 83 C4 xx C3)
            if (at_ret[0] == 0x48 && at_ret[1] == 0x83 && at_ret[2] == 0xC4 && at_ret[4] == 0xC3) {
                return true;
            }
            // ADD RSP, imm32; RET (48 81 C4 xx xx xx xx C3)
            if (at_ret[0] == 0x48 && at_ret[1] == 0x81 && at_ret[2] == 0xC4 && at_ret[7] == 0xC3) {
                return true;
            }
            // JMP r/m64 gadget right at return_address (e.g. FF 23 -> jmp qword ptr [rbx], FF E3 -> jmp rbx)
            if (at_ret[0] == 0xFF && (((at_ret[1] >> 3) & 7) == 4)) {
                return true;
            }
            if (IsRexPrefix(at_ret[0]) && at_ret[1] == 0xFF && (((at_ret[2] >> 3) & 7) == 4)) {
                return true;
            }
            return false;
        }

    } // namespace

    CallDecodeResult AnalyzeCallSite(
        uint64_t return_address,
        const uint8_t preceding_bytes[16],
        const uint8_t at_return_bytes[8],
        MemoryReadFn read_mem,
        void* read_ctx
    ) {
        CallDecodeResult result;
        if (!return_address) return result;

        result.is_return_gadget = CheckReturnSiteGadget(at_return_bytes);

        // Pass 1: Look for canonical unprefixed CALLs (E8 rel32 or FF /2) from shortest to longest
        for (size_t len = 2; len <= 15; ++len) {
            const size_t start = 16 - len;
            CallDecodeResult candidate;
            if (TryDecodeCallAt(preceding_bytes, start, false, return_address, read_mem, read_ctx, candidate)) {
                if (candidate.valid_call) {
                    candidate.is_return_gadget = result.is_return_gadget;
                    return candidate;
                }
            }
        }

        // Pass 2: Look for prefixed CALLs (REX + FF /2, segment/addr prefixes) from shortest to longest
        for (size_t len = 2; len <= 15; ++len) {
            const size_t start = 16 - len;
            CallDecodeResult candidate;
            if (TryDecodeCallAt(preceding_bytes, start, true, return_address, read_mem, read_ctx, candidate)) {
                if (candidate.valid_call) {
                    candidate.is_return_gadget = result.is_return_gadget;
                    return candidate;
                }
            }
        }

        // Pass 3: No valid CALL found; check if a JMP gadget (FF /4 or E9) precedes return_address
        for (size_t len = 2; len <= 15; ++len) {
            const size_t start = 16 - len;
            CallDecodeResult candidate;
            if (TryDecodeCallAt(preceding_bytes, start, true, return_address, read_mem, read_ctx, candidate)) {
                if (candidate.is_jmp_gadget) {
                    candidate.is_return_gadget = result.is_return_gadget;
                    return candidate;
                }
            }
        }

        return result;
    }

    uint64_t ResolveThunkTarget(
        uint64_t target_address,
        MemoryReadFn read_mem,
        void* read_ctx
    ) {
        if (!target_address || !read_mem) return target_address;

        uint64_t current = target_address;
        for (int hop = 0; hop < 3; ++hop) {
            uint8_t bytes[8] = {};
            if (!read_mem(read_ctx, current, bytes, sizeof(bytes))) {
                break;
            }
            // E9 rel32 (JMP rel32)
            if (bytes[0] == 0xE9) {
                int32_t rel = ReadLe32(&bytes[1]);
                current = static_cast<uint64_t>(static_cast<int64_t>(current + 5) + rel);
                continue;
            }
            // FF 25 disp32 (JMP qword ptr [rip + disp32])
            if (bytes[0] == 0xFF && bytes[1] == 0x25) {
                int32_t disp = ReadLe32(&bytes[2]);
                uint64_t slot = static_cast<uint64_t>(static_cast<int64_t>(current + 6) + disp);
                uint64_t next_addr = 0;
                if (read_mem(read_ctx, slot, &next_addr, sizeof(next_addr)) && next_addr != 0) {
                    current = next_addr;
                    continue;
                }
            }
            // 48 FF 25 disp32 (REX.W JMP qword ptr [rip + disp32])
            if (bytes[0] == 0x48 && bytes[1] == 0xFF && bytes[2] == 0x25) {
                int32_t disp = ReadLe32(&bytes[3]);
                uint64_t slot = static_cast<uint64_t>(static_cast<int64_t>(current + 7) + disp);
                uint64_t next_addr = 0;
                if (read_mem(read_ctx, slot, &next_addr, sizeof(next_addr)) && next_addr != 0) {
                    current = next_addr;
                    continue;
                }
            }
            break;
        }
        return current;
    }

} // namespace StackSentry
