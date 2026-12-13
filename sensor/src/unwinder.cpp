#include "unwinder.hpp"
#include "call_decoder.hpp"

#include <dbghelp.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <winternl.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <utility>

#pragma comment(lib, "Dbghelp.lib")
#pragma comment(lib, "Psapi.lib")

namespace StackSentry {

    namespace {

        constexpr size_t kMaxWalkFrames = 64;

        struct ThreadBasicInformationRaw {
            NTSTATUS ExitStatus;
            PVOID TebBaseAddress;
            CLIENT_ID ClientId;
            ULONG_PTR AffinityMask;
            LONG Priority;
            LONG BasePriority;
        };

        using NtQueryInformationThreadFn = NTSTATUS(NTAPI*)(
            HANDLE ThreadHandle,
            ULONG ThreadInformationClass,
            PVOID ThreadInformation,
            ULONG ThreadInformationLength,
            PULONG ReturnLength
        );

        uint64_t GetTimestampMs() {
            const auto now = std::chrono::system_clock::now().time_since_epoch();
            return static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(now).count()
            );
        }

        bool IsExecutableProtect(DWORD protect) {
            const DWORD base = protect & 0xFF;
            return base == PAGE_EXECUTE ||
                   base == PAGE_EXECUTE_READ ||
                   base == PAGE_EXECUTE_READWRITE ||
                   base == PAGE_EXECUTE_WRITECOPY;
        }

        std::wstring ExtractFileName(const std::wstring& full_path) {
            const size_t pos = full_path.find_last_of(L"\\/");
            if (pos == std::wstring::npos) return full_path;
            return full_path.substr(pos + 1);
        }

        std::wstring GetProcessImageName(HANDLE process_handle) {
            wchar_t buf[MAX_PATH] = {};
            DWORD size = MAX_PATH;
            if (QueryFullProcessImageNameW(process_handle, 0, buf, &size)) {
                return ExtractFileName(buf);
            }
            return L"UNKNOWN";
        }

        struct RemoteReadAdapterCtx {
            HANDLE process_handle = nullptr;
            bool is_local = false;
        };

        bool ReadAdapterCallback(void* ctx, uint64_t address, void* out_buf, size_t size) {
            const auto* rc = static_cast<const RemoteReadAdapterCtx*>(ctx);
            if (!rc || !address || !out_buf || size == 0) return false;

            if (rc->is_local) {
                MEMORY_BASIC_INFORMATION mbi = {};
                if (VirtualQuery(reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == 0) {
                    return false;
                }
                if (mbi.State != MEM_COMMIT || (mbi.Protect & PAGE_NOACCESS) || (mbi.Protect & PAGE_GUARD)) {
                    return false;
                }
                const uint64_t region_end = reinterpret_cast<uint64_t>(mbi.BaseAddress) + mbi.RegionSize;
                if (address + size > region_end) return false;
                std::memcpy(out_buf, reinterpret_cast<const void*>(address), size);
                return true;
            }

            SIZE_T bytes_read = 0;
            return ReadProcessMemory(
                rc->process_handle,
                reinterpret_cast<LPCVOID>(address),
                out_buf,
                size,
                &bytes_read
            ) && bytes_read == size;
        }

        BOOL CALLBACK RemoteReadProcessMemory64(
            HANDLE hProcess,
            DWORD64 qwBaseAddress,
            PVOID lpBuffer,
            DWORD nSize,
            LPDWORD lpNumberOfBytesRead
        ) {
            SIZE_T bytes_read = 0;
            BOOL ok = ReadProcessMemory(
                hProcess,
                reinterpret_cast<LPCVOID>(qwBaseAddress),
                lpBuffer,
                nSize,
                &bytes_read
            );
            if (lpNumberOfBytesRead) {
                *lpNumberOfBytesRead = static_cast<DWORD>(bytes_read);
            }
            return ok;
        }

        uint32_t ScoreFrame(const StackFrameInfo& frame, bool is_top_ip) {
            uint32_t score = 0;
            if (HasFlag(frame.anomalies, AnomalyFlag::UnbackedFrame))         score += 50;
            if (HasFlag(frame.anomalies, AnomalyFlag::NonExecutableFrame))    score += 30;
            if (HasFlag(frame.anomalies, AnomalyFlag::PrecededByJmpGadget))   score += 45;
            if (HasFlag(frame.anomalies, AnomalyFlag::ReturnToGadget))        score += 40;
            if (HasFlag(frame.anomalies, AnomalyFlag::CallTargetMismatch))    score += 35;
            if (HasFlag(frame.anomalies, AnomalyFlag::IndirectSyscallReturn)) score += 45;
            if (HasFlag(frame.anomalies, AnomalyFlag::ReturnInPrologue))      score += 20;
            if (HasFlag(frame.anomalies, AnomalyFlag::MissingPdata))          score += (is_top_ip ? 5 : 15);
            if (HasFlag(frame.anomalies, AnomalyFlag::NoPrecedingCall))       score += 25;
            return score;
        }

    } // namespace

    StackUnwinder::StackUnwinder(bool init_local_symbols)
        : local_cache_(GetCurrentProcess()) {
        if (init_local_symbols) {
            SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS);
            sym_initialized_ = (SymInitialize(GetCurrentProcess(), nullptr, TRUE) == TRUE);
        }
    }

    StackUnwinder::~StackUnwinder() {
        if (sym_initialized_) {
            SymCleanup(GetCurrentProcess());
        }
    }

    bool StackUnwinder::ReadProcessBytes(
        const ProcessContext& proc,
        uint64_t address,
        void* buffer,
        size_t size
    ) const {
        RemoteReadAdapterCtx ctx{ proc.process_handle, proc.is_local };
        return ReadAdapterCallback(&ctx, address, buffer, size);
    }

    bool StackUnwinder::QueryFrameMemory(
        const ProcessContext& proc,
        uint64_t address,
        StackFrameInfo& frame
    ) const {
        MEMORY_BASIC_INFORMATION mbi = {};
        SIZE_T q = proc.is_local
            ? VirtualQuery(reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi))
            : VirtualQueryEx(proc.process_handle, reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi));

        if (q == 0) {
            frame.module_name = L"INVALID_MEMORY";
            frame.is_backed_by_file = false;
            frame.is_executable = false;
            return false;
        }

        frame.memory_protect = mbi.Protect;
        frame.memory_type = mbi.Type;
        frame.is_executable = (mbi.State == MEM_COMMIT) && IsExecutableProtect(mbi.Protect);

        if (mbi.State != MEM_COMMIT || mbi.Type != MEM_IMAGE) {
            frame.module_base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
            frame.module_rva = static_cast<uint32_t>(address - frame.module_base);
            frame.module_name = (mbi.Type == MEM_MAPPED) ? L"MAPPED_NON_IMAGE" : L"UNBACKED_PRIVATE";
            frame.is_backed_by_file = false;
            return false;
        }

        frame.is_backed_by_file = true;
        frame.module_base = reinterpret_cast<uint64_t>(mbi.AllocationBase);
        frame.module_rva = static_cast<uint32_t>(address - frame.module_base);

        wchar_t path_buf[MAX_PATH] = {};
        const HANDLE target_proc = proc.is_local ? GetCurrentProcess() : proc.process_handle;
        DWORD len = GetMappedFileNameW(
            target_proc,
            reinterpret_cast<LPVOID>(frame.module_base),
            path_buf,
            MAX_PATH
        );
        if (len == 0 && proc.is_local) {
            len = GetModuleFileNameW(reinterpret_cast<HMODULE>(frame.module_base), path_buf, MAX_PATH);
        }

        if (len > 0) {
            frame.module_name = ExtractFileName(path_buf);
        } else {
            frame.module_name = L"UNKNOWN_IMAGE";
        }
        return true;
    }

    void StackUnwinder::QueryThreadMetadata(
        HANDLE process_handle,
        HANDLE thread_handle,
        bool is_local,
        StackSnapshot& snapshot
    ) const {
        static auto nt_query_thread = reinterpret_cast<NtQueryInformationThreadFn>(
            GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread")
        );
        if (!nt_query_thread) return;

        PVOID start_addr = nullptr;
        constexpr ULONG kThreadQuerySetWin32StartAddress = 9;
        if (nt_query_thread(
                thread_handle,
                kThreadQuerySetWin32StartAddress,
                &start_addr,
                sizeof(start_addr),
                nullptr) == 0 && start_addr != nullptr) {
            snapshot.thread_start_address = reinterpret_cast<uint64_t>(start_addr);

            MEMORY_BASIC_INFORMATION mbi = {};
            SIZE_T q = is_local
                ? VirtualQuery(start_addr, &mbi, sizeof(mbi))
                : VirtualQueryEx(process_handle, start_addr, &mbi, sizeof(mbi));
            snapshot.thread_start_backed = (q != 0 && mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE);
        }

        ThreadBasicInformationRaw tbi = {};
        constexpr ULONG kThreadBasicInformation = 0;
        if (nt_query_thread(thread_handle, kThreadBasicInformation, &tbi, sizeof(tbi), nullptr) == 0 &&
            tbi.TebBaseAddress != nullptr) {
            NT_TIB tib = {};
            ProcessContext ctx{ process_handle, is_local, nullptr };
            if (ReadProcessBytes(ctx, reinterpret_cast<uint64_t>(tbi.TebBaseAddress), &tib, sizeof(tib))) {
                snapshot.stack_base = reinterpret_cast<uint64_t>(tib.StackBase);
                snapshot.stack_limit = reinterpret_cast<uint64_t>(tib.StackLimit);
            }
        }
    }

    void StackUnwinder::AnalyzeFramesAndScore(
        const ProcessContext& proc,
        StackSnapshot& snapshot,
        bool check_syscall_stub
    ) {
        RemoteReadAdapterCtx read_ctx{ proc.process_handle, proc.is_local };
        uint64_t prev_rsp = 0;

        for (size_t i = 0; i < snapshot.frames.size(); ++i) {
            auto& f = snapshot.frames[i];
            f.index = static_cast<uint32_t>(i);
            const bool is_top_ip = (i == 0);

            QueryFrameMemory(proc, f.return_address, f);

            if (!f.is_backed_by_file) {
                f.anomalies |= AnomalyFlag::UnbackedFrame;
            }
            if (!f.is_executable) {
                f.anomalies |= AnomalyFlag::NonExecutableFrame;
            }

            // Stack pointer monotonicity & TEB bounds check
            if (i > 0 && f.stack_pointer != 0 && prev_rsp != 0) {
                if (f.stack_pointer < prev_rsp) {
                    f.anomalies |= AnomalyFlag::NonMonotonicStack;
                }
            }
            if (snapshot.stack_base != 0 && snapshot.stack_limit != 0 && f.stack_pointer != 0) {
                if (f.stack_pointer < snapshot.stack_limit || f.stack_pointer > snapshot.stack_base) {
                    f.anomalies |= AnomalyFlag::NonMonotonicStack;
                }
            }
            prev_rsp = f.stack_pointer;

            // PE .pdata validation
            if (f.is_backed_by_file && proc.unwind_cache != nullptr) {
                RuntimeFunctionInfo rf;
                if (proc.unwind_cache->LookupFunction(f.module_base, f.module_rva, rf)) {
                    f.has_pdata_entry = true;
                    f.function_start = f.module_base + rf.begin_rva;
                    f.function_end = f.module_base + rf.end_rva;
                    f.prolog_size = rf.prolog_size;
                    f.unwind_flags = rf.flags;

                    if (!is_top_ip && rf.prolog_size > 0 && f.module_rva < rf.begin_rva + rf.prolog_size) {
                        f.anomalies |= AnomalyFlag::ReturnInPrologue;
                    }
                } else if (!is_top_ip) {
                    f.anomalies |= AnomalyFlag::MissingPdata;
                }
            }

            // Read instruction bytes around return_address
            if (f.return_address > 16) {
                ReadProcessBytes(proc, f.return_address - 16, f.preceding_bytes, sizeof(f.preceding_bytes));
            }
            ReadProcessBytes(proc, f.return_address, f.at_return_bytes, sizeof(f.at_return_bytes));

            if (is_top_ip) {
                if (check_syscall_stub) {
                    // For ProcessInstrumentationCallback, RIP (R10) must immediately follow `syscall` (0F 05)
                    // and live inside ntdll.dll (or win32u.dll for GUI syscalls).
                    const bool has_syscall_opcode = (f.preceding_bytes[14] == 0x0F && f.preceding_bytes[15] == 0x05);
                    const bool in_syscall_dll =
                        (_wcsicmp(f.module_name.c_str(), L"ntdll.dll") == 0) ||
                        (_wcsicmp(f.module_name.c_str(), L"win32u.dll") == 0);
                    if (!has_syscall_opcode || !in_syscall_dll) {
                        f.anomalies |= AnomalyFlag::IndirectSyscallReturn;
                    }
                }
            } else {
                const CallDecodeResult call_res = AnalyzeCallSite(
                    f.return_address,
                    f.preceding_bytes,
                    f.at_return_bytes,
                    ReadAdapterCallback,
                    &read_ctx
                );

                f.preceded_by_call_instruction = call_res.valid_call;
                f.call_kind = call_res.kind;
                f.call_length = call_res.instruction_length;
                f.call_target_resolved = call_res.target_resolved;
                f.call_target = call_res.target_address;

                if (call_res.is_jmp_gadget) {
                    f.anomalies |= AnomalyFlag::PrecededByJmpGadget;
                } else if (!call_res.valid_call) {
                    f.anomalies |= AnomalyFlag::NoPrecedingCall;
                }

                if (call_res.is_return_gadget) {
                    f.anomalies |= AnomalyFlag::ReturnToGadget;
                }

                // Direct CALL rel32 target vs callee frame consistency
                if (call_res.valid_call &&
                    call_res.kind == CallKind::DirectRel32 &&
                    call_res.target_resolved) {
                    const uint64_t resolved = ResolveThunkTarget(call_res.target_address, ReadAdapterCallback, &read_ctx);
                    f.call_target = resolved;

                    if (proc.unwind_cache != nullptr &&
                        proc.unwind_cache->IsCfgTarget(f.module_base, resolved)) {
                        f.call_kind = CallKind::IndirectCfg;
                        f.call_target_matches_callee = true;
                    } else {
                        const auto& callee = snapshot.frames[i - 1];
                        if (callee.is_backed_by_file) {
                            bool matches = false;
                            if (callee.has_pdata_entry &&
                                resolved >= callee.function_start &&
                                resolved < callee.function_end) {
                                matches = true;
                            } else if (resolved >= callee.module_base &&
                                       callee.module_base != 0) {
                                // Allow same-module tail calls if resolved target resides in callee's module
                                MEMORY_BASIC_INFORMATION mbi = {};
                                SIZE_T q = proc.is_local
                                    ? VirtualQuery(reinterpret_cast<LPCVOID>(resolved), &mbi, sizeof(mbi))
                                    : VirtualQueryEx(proc.process_handle, reinterpret_cast<LPCVOID>(resolved), &mbi, sizeof(mbi));
                                if (q != 0 && mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE &&
                                    reinterpret_cast<uint64_t>(mbi.AllocationBase) == callee.module_base) {
                                    matches = true;
                                }
                            }

                            f.call_target_matches_callee = matches;
                            if (!matches) {
                                f.anomalies |= AnomalyFlag::CallTargetMismatch;
                            }
                        }
                    }
                }
            }

            snapshot.combined_anomalies |= f.anomalies;
            snapshot.risk_score += ScoreFrame(f, is_top_ip);
        }

        if (!snapshot.thread_start_backed) {
            snapshot.combined_anomalies |= AnomalyFlag::UnbackedThreadStart;
            snapshot.risk_score += 40;
        }

        if (snapshot.risk_score >= 45 ||
            HasFlag(snapshot.combined_anomalies, AnomalyFlag::UnbackedFrame) ||
            HasFlag(snapshot.combined_anomalies, AnomalyFlag::PrecededByJmpGadget) ||
            HasFlag(snapshot.combined_anomalies, AnomalyFlag::ReturnToGadget) ||
            HasFlag(snapshot.combined_anomalies, AnomalyFlag::IndirectSyscallReturn)) {
            snapshot.verdict = StackVerdict::Spoofed;
        } else if (snapshot.risk_score >= 15) {
            snapshot.verdict = StackVerdict::Suspicious;
        } else {
            snapshot.verdict = StackVerdict::Clean;
        }
    }

    StackSnapshot StackUnwinder::CaptureCurrentStack(
        const std::string& source,
        const std::string& trigger_api
    ) {
        CONTEXT context = {};
        context.ContextFlags = CONTEXT_FULL;
        RtlCaptureContext(&context);
        return CaptureLocalFromContext(context, source, trigger_api, false);
    }

    StackSnapshot StackUnwinder::CaptureLocalFromContext(
        const CONTEXT& initial_context,
        const std::string& source,
        const std::string& trigger_api,
        bool check_syscall_stub
    ) {
        CONTEXT context = initial_context;
        StackSnapshot snapshot;
        snapshot.timestamp_ms = GetTimestampMs();
        snapshot.process_id = GetCurrentProcessId();
        snapshot.thread_id = GetCurrentThreadId();
        snapshot.process_name = GetProcessImageName(GetCurrentProcess());
        snapshot.source = source;
        snapshot.trigger_api = trigger_api;

        QueryThreadMetadata(GetCurrentProcess(), GetCurrentThread(), true, snapshot);

        UNWIND_HISTORY_TABLE history = {};
        for (size_t step = 0; step < kMaxWalkFrames; ++step) {
            if (context.Rip == 0) break;

            StackFrameInfo frame;
            frame.return_address = context.Rip;
            frame.stack_pointer = context.Rsp;
            snapshot.frames.push_back(std::move(frame));

            DWORD64 image_base = 0;
            PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(context.Rip, &image_base, &history);
            if (rf == nullptr) {
                // Leaf function: return address sits at [RSP]
                uint64_t next_rip = 0;
                ProcessContext local_proc{ GetCurrentProcess(), true, &local_cache_ };
                if (!ReadProcessBytes(local_proc, context.Rsp, &next_rip, sizeof(next_rip))) {
                    break;
                }
                context.Rip = next_rip;
                context.Rsp += sizeof(uint64_t);
            } else {
                PVOID handler_data = nullptr;
                DWORD64 establisher_frame = 0;
                RtlVirtualUnwind(
                    UNW_FLAG_NHANDLER,
                    image_base,
                    context.Rip,
                    rf,
                    &context,
                    &handler_data,
                    &establisher_frame,
                    nullptr
                );
            }
        }

        ProcessContext proc{ GetCurrentProcess(), true, &local_cache_ };
        AnalyzeFramesAndScore(proc, snapshot, check_syscall_stub);
        return snapshot;
    }

    bool StackUnwinder::InspectRemoteThread(
        HANDLE process_handle,
        uint32_t pid,
        const std::wstring& process_name,
        uint32_t thread_id,
        StackSnapshot& out_snapshot
    ) {
        out_snapshot = {};
        out_snapshot.timestamp_ms = GetTimestampMs();
        out_snapshot.process_id = pid;
        out_snapshot.thread_id = thread_id;
        out_snapshot.process_name = process_name;
        out_snapshot.source = "external_unwind";

        HANDLE thread_handle = OpenThread(
            THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
            FALSE,
            thread_id
        );
        if (!thread_handle) {
            return false;
        }

        QueryThreadMetadata(process_handle, thread_handle, false, out_snapshot);

        if (SuspendThread(thread_handle) == static_cast<DWORD>(-1)) {
            CloseHandle(thread_handle);
            return false;
        }

        CONTEXT ctx = {};
        ctx.ContextFlags = CONTEXT_FULL;
        const BOOL got_ctx = GetThreadContext(thread_handle, &ctx);

        if (got_ctx) {
            STACKFRAME64 sf = {};
            sf.AddrPC.Offset    = ctx.Rip;
            sf.AddrPC.Mode      = AddrModeFlat;
            sf.AddrFrame.Offset = ctx.Rbp;
            sf.AddrFrame.Mode   = AddrModeFlat;
            sf.AddrStack.Offset = ctx.Rsp;
            sf.AddrStack.Mode   = AddrModeFlat;

            for (size_t step = 0; step < kMaxWalkFrames; ++step) {
                if (!StackWalk64(
                        IMAGE_FILE_MACHINE_AMD64,
                        process_handle,
                        thread_handle,
                        &sf,
                        &ctx,
                        RemoteReadProcessMemory64,
                        SymFunctionTableAccess64,
                        SymGetModuleBase64,
                        nullptr)) {
                    break;
                }
                if (sf.AddrPC.Offset == 0) break;

                StackFrameInfo frame;
                frame.return_address = sf.AddrPC.Offset;
                frame.stack_pointer = sf.AddrStack.Offset;
                out_snapshot.frames.push_back(std::move(frame));
            }
        }

        ResumeThread(thread_handle);
        CloseHandle(thread_handle);

        if (!got_ctx || out_snapshot.frames.empty()) {
            return false;
        }

        PeUnwindCache remote_cache(process_handle);
        ProcessContext proc{ process_handle, false, &remote_cache };
        AnalyzeFramesAndScore(proc, out_snapshot, false);
        return true;
    }

    std::vector<StackSnapshot> StackUnwinder::InspectRemoteProcess(uint32_t pid) {
        std::vector<StackSnapshot> results;

        HANDLE process_handle = OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
            FALSE,
            pid
        );
        if (!process_handle) {
            return results;
        }

        const std::wstring proc_name = GetProcessImageName(process_handle);
        const bool sym_ok = (SymInitialize(process_handle, nullptr, TRUE) == TRUE);

        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            THREADENTRY32 te = {};
            te.dwSize = sizeof(te);
            if (Thread32First(snap, &te)) {
                do {
                    if (te.th32OwnerProcessID == pid) {
                        StackSnapshot thread_snap;
                        if (InspectRemoteThread(process_handle, pid, proc_name, te.th32ThreadID, thread_snap)) {
                            results.push_back(std::move(thread_snap));
                        }
                    }
                } while (Thread32Next(snap, &te));
            }
            CloseHandle(snap);
        }

        if (sym_ok) {
            SymCleanup(process_handle);
        }
        CloseHandle(process_handle);
        return results;
    }

} // namespace StackSentry
