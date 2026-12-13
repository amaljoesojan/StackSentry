#include "telemetry.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdio>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace StackSentry {

    const char* CallKindToString(CallKind kind) {
        switch (kind) {
            case CallKind::DirectRel32:      return "direct_rel32";
            case CallKind::IndirectRegister: return "indirect_reg";
            case CallKind::IndirectMemory:   return "indirect_mem";
            case CallKind::IndirectCfg:      return "indirect_cfg";
            case CallKind::JmpGadget:        return "jmp_gadget";
            case CallKind::None:
            default:                         return "none";
        }
    }

    const char* VerdictToString(StackVerdict verdict) {
        switch (verdict) {
            case StackVerdict::Clean:      return "CLEAN";
            case StackVerdict::Suspicious: return "SUSPICIOUS";
            case StackVerdict::Spoofed:    return "SPOOFED";
            default:                       return "UNKNOWN";
        }
    }

    std::vector<std::string> AnomalyFlagsToStrings(AnomalyFlag flags) {
        std::vector<std::string> out;
        if (HasFlag(flags, AnomalyFlag::UnbackedFrame))         out.emplace_back("UNBACKED_FRAME");
        if (HasFlag(flags, AnomalyFlag::NonExecutableFrame))    out.emplace_back("NON_EXECUTABLE_FRAME");
        if (HasFlag(flags, AnomalyFlag::MissingPdata))          out.emplace_back("MISSING_PDATA");
        if (HasFlag(flags, AnomalyFlag::ReturnInPrologue))      out.emplace_back("RETURN_IN_PROLOGUE");
        if (HasFlag(flags, AnomalyFlag::NoPrecedingCall))       out.emplace_back("NO_PRECEDING_CALL");
        if (HasFlag(flags, AnomalyFlag::PrecededByJmpGadget))   out.emplace_back("PRECEDED_BY_JMP_GADGET");
        if (HasFlag(flags, AnomalyFlag::ReturnToGadget))        out.emplace_back("RETURN_TO_GADGET");
        if (HasFlag(flags, AnomalyFlag::CallTargetMismatch))    out.emplace_back("CALL_TARGET_MISMATCH");
        if (HasFlag(flags, AnomalyFlag::NonMonotonicStack))     out.emplace_back("NON_MONOTONIC_STACK");
        if (HasFlag(flags, AnomalyFlag::UnbackedThreadStart))   out.emplace_back("UNBACKED_THREAD_START");
        if (HasFlag(flags, AnomalyFlag::IndirectSyscallReturn)) out.emplace_back("INDIRECT_SYSCALL_ANOMALY");
        return out;
    }

    std::string WideToUtf8(const std::wstring& wide) {
        if (wide.empty()) return {};
        int needed = WideCharToMultiByte(
            CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
            nullptr, 0, nullptr, nullptr
        );
        if (needed <= 0) return {};
        std::string utf8(static_cast<size_t>(needed), '\0');
        WideCharToMultiByte(
            CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
            utf8.data(), needed, nullptr, nullptr
        );
        return utf8;
    }

    namespace {

        std::string EscapeJson(const std::string& input) {
            std::string out;
            out.reserve(input.size() + 8);
            for (unsigned char c : input) {
                switch (c) {
                    case '"':  out += "\\\""; break;
                    case '\\': out += "\\\\"; break;
                    case '\b': out += "\\b";  break;
                    case '\f': out += "\\f";  break;
                    case '\n': out += "\\n";  break;
                    case '\r': out += "\\r";  break;
                    case '\t': out += "\\t";  break;
                    default:
                        if (c < 0x20) {
                            char buf[8];
                            std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
                            out += buf;
                        } else {
                            out.push_back(static_cast<char>(c));
                        }
                        break;
                }
            }
            return out;
        }

        std::string HexAddr(uint64_t val) {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(val));
            return buf;
        }

        std::string BytesToHex(const uint8_t* bytes, size_t len) {
            static constexpr char kHex[] = "0123456789abcdef";
            std::string out;
            out.reserve(len * 2);
            for (size_t i = 0; i < len; ++i) {
                out.push_back(kHex[(bytes[i] >> 4) & 0xF]);
                out.push_back(kHex[bytes[i] & 0xF]);
            }
            return out;
        }

        void AppendStringArray(std::ostringstream& os, const std::vector<std::string>& items) {
            os << "[";
            for (size_t i = 0; i < items.size(); ++i) {
                if (i > 0) os << ",";
                os << "\"" << EscapeJson(items[i]) << "\"";
            }
            os << "]";
        }

    } // namespace

    std::string SnapshotToJson(const StackSnapshot& snapshot) {
        std::ostringstream os;
        os << "{";
        os << "\"timestamp_ms\":" << snapshot.timestamp_ms << ",";
        os << "\"pid\":" << snapshot.process_id << ",";
        os << "\"tid\":" << snapshot.thread_id << ",";
        os << "\"process_name\":\"" << EscapeJson(WideToUtf8(snapshot.process_name)) << "\",";
        os << "\"source\":\"" << EscapeJson(snapshot.source) << "\",";
        os << "\"trigger_api\":\"" << EscapeJson(snapshot.trigger_api) << "\",";
        os << "\"thread_start_address\":\"" << HexAddr(snapshot.thread_start_address) << "\",";
        os << "\"thread_start_backed\":" << (snapshot.thread_start_backed ? "true" : "false") << ",";
        os << "\"stack_base\":\"" << HexAddr(snapshot.stack_base) << "\",";
        os << "\"stack_limit\":\"" << HexAddr(snapshot.stack_limit) << "\",";
        os << "\"risk_score\":" << snapshot.risk_score << ",";
        os << "\"verdict\":\"" << VerdictToString(snapshot.verdict) << "\",";
        os << "\"anomalies\":";
        AppendStringArray(os, AnomalyFlagsToStrings(snapshot.combined_anomalies));
        os << ",\"frames\":[";

        for (size_t i = 0; i < snapshot.frames.size(); ++i) {
            const auto& f = snapshot.frames[i];
            if (i > 0) os << ",";
            os << "{";
            os << "\"index\":" << f.index << ",";
            os << "\"return_address\":\"" << HexAddr(f.return_address) << "\",";
            os << "\"rsp\":\"" << HexAddr(f.stack_pointer) << "\",";
            os << "\"module_base\":\"" << HexAddr(f.module_base) << "\",";
            os << "\"module_rva\":\"" << HexAddr(f.module_rva) << "\",";
            os << "\"module_name\":\"" << EscapeJson(WideToUtf8(f.module_name)) << "\",";
            os << "\"function_start\":\"" << HexAddr(f.function_start) << "\",";
            os << "\"function_end\":\"" << HexAddr(f.function_end) << "\",";
            os << "\"is_backed\":" << (f.is_backed_by_file ? "true" : "false") << ",";
            os << "\"is_executable\":" << (f.is_executable ? "true" : "false") << ",";
            os << "\"has_pdata\":" << (f.has_pdata_entry ? "true" : "false") << ",";
            os << "\"prolog_size\":" << static_cast<unsigned int>(f.prolog_size) << ",";
            os << "\"preceded_by_call\":" << (f.preceded_by_call_instruction ? "true" : "false") << ",";
            os << "\"call_kind\":\"" << CallKindToString(f.call_kind) << "\",";
            os << "\"call_length\":" << static_cast<unsigned int>(f.call_length) << ",";
            os << "\"call_target\":\"" << HexAddr(f.call_target) << "\",";
            os << "\"call_target_resolved\":" << (f.call_target_resolved ? "true" : "false") << ",";
            os << "\"call_target_matches_callee\":" << (f.call_target_matches_callee ? "true" : "false") << ",";
            os << "\"preceding_bytes\":\"" << BytesToHex(f.preceding_bytes, sizeof(f.preceding_bytes)) << "\",";
            os << "\"at_return_bytes\":\"" << BytesToHex(f.at_return_bytes, sizeof(f.at_return_bytes)) << "\",";
            os << "\"anomalies\":";
            AppendStringArray(os, AnomalyFlagsToStrings(f.anomalies));
            os << "}";
        }

        os << "]}";
        return os.str();
    }

    void PrintSnapshotHuman(const StackSnapshot& snapshot) {
        std::cout << "[StackSentry] PID=" << snapshot.process_id
                  << " TID=" << snapshot.thread_id
                  << " Process=" << WideToUtf8(snapshot.process_name)
                  << " Source=" << snapshot.source;
        if (!snapshot.trigger_api.empty()) {
            std::cout << " API=" << snapshot.trigger_api;
        }
        std::cout << " Verdict=" << VerdictToString(snapshot.verdict)
                  << " Risk=" << snapshot.risk_score << "\n";

        auto overall = AnomalyFlagsToStrings(snapshot.combined_anomalies);
        if (!overall.empty()) {
            std::cout << "  Stack Anomalies: ";
            for (size_t i = 0; i < overall.size(); ++i) {
                if (i > 0) std::cout << ", ";
                std::cout << overall[i];
            }
            std::cout << "\n";
        }

        for (const auto& f : snapshot.frames) {
            std::cout << "  #" << f.index
                      << " RIP=0x" << std::hex << f.return_address
                      << " RSP=0x" << f.stack_pointer << std::dec
                      << " [" << WideToUtf8(f.module_name) << "+0x"
                      << std::hex << f.module_rva << std::dec << "]\n";
            std::cout << "      Backing=" << (f.is_backed_by_file ? "MEM_IMAGE" : "UNBACKED")
                      << " Exec=" << (f.is_executable ? "YES" : "NO")
                      << " PDATA=" << (f.has_pdata_entry ? "YES" : "NO")
                      << " Call=" << CallKindToString(f.call_kind);
            if (f.call_target_resolved) {
                std::cout << " Target=0x" << std::hex << f.call_target << std::dec
                          << " CalleeMatch=" << (f.call_target_matches_callee ? "YES" : "MISMATCH");
            }
            std::cout << "\n";

            auto frame_anoms = AnomalyFlagsToStrings(f.anomalies);
            if (!frame_anoms.empty()) {
                std::cout << "      Flags: ";
                for (size_t i = 0; i < frame_anoms.size(); ++i) {
                    if (i > 0) std::cout << ", ";
                    std::cout << frame_anoms[i];
                }
                std::cout << "\n";
            }
        }
        std::cout << "-------------------------------------------------------\n";
    }

} // namespace StackSentry
