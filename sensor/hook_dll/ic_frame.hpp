#pragma once

#include <cstdint>

namespace StackSentry {

    // Must match the exact layout constructed in ic_stub.asm.
    struct IcRegisterFrame {
        uint64_t orig_rip; // +0x00 (from R10)
        uint64_t orig_rsp; // +0x08
        uint64_t orig_rax; // +0x10
        uint64_t rbx;      // +0x18
        uint64_t rbp;      // +0x20
        uint64_t rsi;      // +0x28
        uint64_t rdi;      // +0x30
        uint64_t r12;      // +0x38
        uint64_t r13;      // +0x40
        uint64_t r14;      // +0x48
        uint64_t r15;      // +0x50
        uint64_t rflags;   // +0x58
    };

    static_assert(sizeof(IcRegisterFrame) == 96, "IcRegisterFrame size must match ic_stub.asm");

} // namespace StackSentry

extern "C" {
    void StackSentryIcStub();
    void StackSentryIcDispatch(StackSentry::IcRegisterFrame* frame);
}
