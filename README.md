# StackSentry: Dynamic Call-Stack Graph Integrity Verification (Windows x64)

StackSentry is a host-based Endpoint Detection & Response (EDR) engine designed to detect in-memory evasion tactics—specifically synthetic call-stack spoofing and indirect system calls—on Windows x64 platforms.

## Architecture & Mechanics
1. **Native Sensor (`/sensor`):** Built with C++20 for x86_64 Windows. Intercepts execution points, walks thread stacks via Win32 `DbgHelp` / `RtlVirtualUnwind`, verifies preceding `CALL` opcodes (`0xE8`, `0xFF`), and checks memory backing (`MEM_IMAGE` vs `MEM_PRIVATE`).
2. **Verification Engine (`/engine`):** Python 3.11+ NDJSON analyzer using `pefile` and `capstone` to index executable PE sections, construct static control-flow and direct-call graphs, and compare stack return RVAs with decoded call sites and x64 function ranges. It reports static findings separately from the sensor verdict; missing images or ambiguous code are not treated as proof of spoofing.
3. **Adversarial Harness (`/test_harness`):** Generates legitimate multithreaded stack traces and synthetic stack spoofing payloads for TPR/FPR benchmarking.

## Cloud Build Engine
Compiled automatically via GitHub Actions using the MSVC x64 toolchain (`cl.exe`). Native binaries are published as downloadable workflow artifacts.

## Python Verification Engine

Install the engine dependencies and feed it the sensor's NDJSON output:

```powershell
py -m pip install -r engine/requirements.txt
stacksentry_sensor_x64.exe --inject <PID> --json |
  py engine/analyzer.py --module-dir C:\Windows\System32
```

The engine resolves images first from `--module-dir`, then from the target process's mapped modules when process access permits. It emits one JSON analysis result per input snapshot. It can also read a saved telemetry file:

```powershell
py engine/analyzer.py --module-dir C:\Windows\System32 < telemetry.ndjson
```

The sensor verdict is preserved as `sensor_verdict`; `engine_assessment` is `NO_STATIC_ANOMALY`, `STATIC_ANOMALY`, or `INDETERMINATE`. This is a conservative static cross-check, not a standalone detector for code obfuscation.