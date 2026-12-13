#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "pe_unwind.hpp"
#include "telemetry.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace StackSentry {

    class StackUnwinder {
    public:
        explicit StackUnwinder(bool init_local_symbols = true);
        ~StackUnwinder();

        StackUnwinder(const StackUnwinder&) = delete;
        StackUnwinder& operator=(const StackUnwinder&) = delete;

        // Capture and verify the current thread's call stack using RtlCaptureContext + RtlVirtualUnwind.
        StackSnapshot CaptureCurrentStack(
            const std::string& source = "local_unwind",
            const std::string& trigger_api = ""
        );

        // Unwind and verify a local thread starting from a caller-supplied CPU context
        // (used by the x64 ProcessInstrumentationCallback handler).
        StackSnapshot CaptureLocalFromContext(
            const CONTEXT& initial_context,
            const std::string& source,
            const std::string& trigger_api,
            bool check_syscall_stub = false
        );

        // External inspection: snapshot all threads of a remote process PID.
        std::vector<StackSnapshot> InspectRemoteProcess(uint32_t pid);

        // External inspection of a single thread in an already-opened remote process.
        bool InspectRemoteThread(
            HANDLE process_handle,
            uint32_t pid,
            const std::wstring& process_name,
            uint32_t thread_id,
            StackSnapshot& out_snapshot
        );

    private:
        struct ProcessContext {
            HANDLE process_handle = nullptr;
            bool is_local = false;
            PeUnwindCache* unwind_cache = nullptr;
        };

        void AnalyzeFramesAndScore(
            const ProcessContext& proc,
            StackSnapshot& snapshot,
            bool check_syscall_stub
        );

        bool QueryFrameMemory(
            const ProcessContext& proc,
            uint64_t address,
            StackFrameInfo& frame
        ) const;

        bool ReadProcessBytes(
            const ProcessContext& proc,
            uint64_t address,
            void* buffer,
            size_t size
        ) const;

        void QueryThreadMetadata(
            HANDLE process_handle,
            HANDLE thread_handle,
            bool is_local,
            StackSnapshot& snapshot
        ) const;

        PeUnwindCache local_cache_;
        bool sym_initialized_ = false;
    };

} // namespace StackSentry
