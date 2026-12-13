#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace StackSentry {

    // Bitmask of integrity anomalies detected on an individual frame or whole stack.
    enum class AnomalyFlag : uint32_t {
        None                  = 0,
        UnbackedFrame         = 1u << 0,  // Return address not in MEM_COMMIT + MEM_IMAGE
        NonExecutableFrame    = 1u << 1,  // Memory protection is not executable
        MissingPdata          = 1u << 2,  // No RUNTIME_FUNCTION entry in module .pdata
        ReturnInPrologue      = 1u << 3,  // Return address lies inside function prologue
        NoPrecedingCall       = 1u << 4,  // Bytes before return_address are not a valid x64 CALL
        PrecededByJmpGadget   = 1u << 5,  // Preceding instruction is JMP (FF /4) instead of CALL (FF /2)
        ReturnToGadget        = 1u << 6,  // Return address points to RET / ADD RSP,x; RET / JMP [reg]
        CallTargetMismatch    = 1u << 7,  // Decoded CALL target does not match callee frame
        NonMonotonicStack     = 1u << 8,  // Unwound RSP regressed or jumped outside thread stack bounds
        UnbackedThreadStart   = 1u << 9,  // Thread Win32 start address is not MEM_IMAGE
        IndirectSyscallReturn = 1u << 10, // Syscall return RIP is not immediately after a valid syscall stub
    };

    inline AnomalyFlag operator|(AnomalyFlag a, AnomalyFlag b) {
        return static_cast<AnomalyFlag>(static_cast<uint32_t>(a) | static_cast<uint32_t>(b));
    }

    inline AnomalyFlag& operator|=(AnomalyFlag& a, AnomalyFlag b) {
        a = a | b;
        return a;
    }

    inline bool HasFlag(AnomalyFlag mask, AnomalyFlag flag) {
        return (static_cast<uint32_t>(mask) & static_cast<uint32_t>(flag)) != 0;
    }

    enum class CallKind {
        None = 0,
        DirectRel32,      // E8 rel32
        IndirectRegister, // FF /2 reg (e.g., call rax)
        IndirectMemory,   // FF /2 [mem] (e.g., call [rip+disp32], call [rbx+8])
        IndirectCfg,      // E8 rel32 -> Control Flow Guard dispatch/check stub
        JmpGadget,        // FF /4 (spoofing gadget masquerading as call)
    };

    enum class StackVerdict {
        Clean = 0,
        Suspicious,
        Spoofed,
    };

    struct StackFrameInfo {
        uint32_t index = 0;
        uint64_t return_address = 0;
        uint64_t stack_pointer = 0;
        uint64_t module_base = 0;
        uint64_t function_start = 0;
        uint64_t function_end = 0;
        uint64_t call_target = 0;         // Resolved target when determinable (E8 rel32 or FF 15 IAT)
        uint32_t module_rva = 0;
        uint32_t memory_protect = 0;
        uint32_t memory_type = 0;
        uint8_t  prolog_size = 0;
        uint8_t  unwind_flags = 0;
        uint8_t  call_length = 0;
        CallKind call_kind = CallKind::None;
        bool     is_backed_by_file = false;
        bool     is_executable = false;
        bool     has_pdata_entry = false;
        bool     preceded_by_call_instruction = false;
        bool     call_target_resolved = false;
        bool     call_target_matches_callee = true;
        uint8_t  preceding_bytes[16] = {};
        uint8_t  at_return_bytes[8] = {};
        std::wstring module_name;
        AnomalyFlag anomalies = AnomalyFlag::None;
    };

    struct StackSnapshot {
        uint64_t timestamp_ms = 0;
        uint32_t process_id = 0;
        uint32_t thread_id = 0;
        std::wstring process_name;
        std::string source;               // "external_unwind", "local_unwind", "instrumentation_cb", "iat_hook"
        std::string trigger_api;          // API/syscall context if captured from a hook
        uint64_t thread_start_address = 0;
        bool     thread_start_backed = true;
        uint64_t stack_base = 0;
        uint64_t stack_limit = 0;
        uint32_t risk_score = 0;
        StackVerdict verdict = StackVerdict::Clean;
        AnomalyFlag combined_anomalies = AnomalyFlag::None;
        std::vector<StackFrameInfo> frames;
    };

    const char* CallKindToString(CallKind kind);
    const char* VerdictToString(StackVerdict verdict);
    std::vector<std::string> AnomalyFlagsToStrings(AnomalyFlag flags);
    std::string WideToUtf8(const std::wstring& wide);
    std::string SnapshotToJson(const StackSnapshot& snapshot);
    void PrintSnapshotHuman(const StackSnapshot& snapshot);

} // namespace StackSentry
