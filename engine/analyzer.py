#!/usr/bin/env python3
"""Analyze StackSentry NDJSON snapshots against their on-disk PE images."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

import capstone
import pefile
import psutil
from capstone import x86_const


LOG = logging.getLogger("stacksentry")
AMD64_MACHINE = 0x8664
PE32_PLUS = 0x20B


def parse_address(value: Any, field: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{field} must be an integer or address string")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        text = value.strip()
        try:
            parsed = int(text, 16 if text.lower().startswith("0x") else 10)
        except ValueError as exc:
            raise ValueError(f"{field} is not a valid address: {value!r}") from exc
    else:
        raise ValueError(f"{field} must be an integer or address string")
    if parsed < 0:
        raise ValueError(f"{field} cannot be negative")
    return parsed


@dataclass(frozen=True)
class Instruction:
    rva: int
    size: int
    mnemonic: str
    is_call: bool
    is_jump: bool
    is_conditional_jump: bool
    is_return: bool
    direct_target_rva: int | None

    @property
    def end_rva(self) -> int:
        return self.rva + self.size


class ModuleImage:
    """A PE's executable-section instruction and control-flow index."""

    def __init__(self, path: Path):
        self.path = path
        self.image_base = 0
        self.image_size = 0
        self.instructions: dict[int, Instruction] = {}
        self.instructions_ending_at: dict[int, list[Instruction]] = {}
        self.edges: set[tuple[int, int]] = set()
        self.call_edges: set[tuple[int, int]] = set()
        self.function_ranges: list[tuple[int, int]] = []
        self.executable_ranges: list[tuple[int, int]] = []
        self._load()

    def _load(self) -> None:
        try:
            pe = pefile.PE(str(self.path), fast_load=True)
        except (OSError, pefile.PEFormatError) as exc:
            raise ValueError(f"cannot parse PE image {self.path}: {exc}") from exc

        with pe:
            if pe.FILE_HEADER.Machine != AMD64_MACHINE or pe.OPTIONAL_HEADER.Magic != PE32_PLUS:
                raise ValueError(f"{self.path} is not a Windows x64 PE image")
            self.image_base = int(pe.OPTIONAL_HEADER.ImageBase)
            self.image_size = int(pe.OPTIONAL_HEADER.SizeOfImage)
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]]
            )

            decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            decoder.detail = True
            for section in pe.sections:
                if not section.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                    continue
                data = section.get_data()
                if not data:
                    continue
                section_rva = int(section.VirtualAddress)
                self.executable_ranges.append((section_rva, section_rva + len(data)))
                section_address = self.image_base + section_rva
                for decoded in decoder.disasm(data, section_address):
                    groups = set(decoded.groups)
                    is_call = capstone.CS_GRP_CALL in groups
                    is_jump = capstone.CS_GRP_JUMP in groups
                    is_return = capstone.CS_GRP_RET in groups
                    direct_target = None
                    if decoded.operands and decoded.operands[0].type == x86_const.X86_OP_IMM:
                        direct_target = int(decoded.operands[0].imm) - self.image_base
                    is_conditional = is_jump and decoded.mnemonic.lower() != "jmp"
                    instruction = Instruction(
                        rva=int(decoded.address - self.image_base),
                        size=int(decoded.size),
                        mnemonic=decoded.mnemonic,
                        is_call=is_call,
                        is_jump=is_jump,
                        is_conditional_jump=is_conditional,
                        is_return=is_return,
                        direct_target_rva=direct_target,
                    )
                    self.instructions[instruction.rva] = instruction
                    self.instructions_ending_at.setdefault(instruction.end_rva, []).append(instruction)

            self._build_graph()
            exception_dir = getattr(pe, "DIRECTORY_ENTRY_EXCEPTION", [])
            for entry in exception_dir:
                begin = int(entry.struct.BeginAddress)
                end = int(entry.struct.EndAddress)
                if begin < end <= self.image_size:
                    self.function_ranges.append((begin, end))
        self.function_ranges.sort()

    def _build_graph(self) -> None:
        for instruction in self.instructions.values():
            fallthrough = instruction.end_rva
            target = instruction.direct_target_rva
            if instruction.is_call:
                if target in self.instructions:
                    self.call_edges.add((instruction.rva, target))
                if fallthrough in self.instructions:
                    self.edges.add((instruction.rva, fallthrough))
            elif instruction.is_jump:
                if target in self.instructions:
                    self.edges.add((instruction.rva, target))
                if instruction.is_conditional_jump and fallthrough in self.instructions:
                    self.edges.add((instruction.rva, fallthrough))
            elif not instruction.is_return and fallthrough in self.instructions:
                self.edges.add((instruction.rva, fallthrough))

    def is_executable_rva(self, rva: int) -> bool:
        return any(start <= rva < end for start, end in self.executable_ranges)

    def function_containing(self, rva: int) -> tuple[int, int] | None:
        return next((bounds for bounds in self.function_ranges if bounds[0] <= rva < bounds[1]), None)

    def summary(self) -> dict[str, int]:
        return {
            "instructions": len(self.instructions),
            "control_flow_edges": len(self.edges),
            "direct_call_edges": len(self.call_edges),
            "functions": len(self.function_ranges),
        }


class ModuleResolver:
    def __init__(self, module_dir: Path | None):
        self.module_dir = module_dir
        self._directory_index: dict[str, Path] | None = None
        self._process_modules: dict[tuple[int, str], Path | None] = {}
        self._images: dict[Path, ModuleImage | ValueError] = {}

    def _from_directory(self, module_name: str) -> Path | None:
        if self.module_dir is None:
            return None
        direct = self.module_dir / module_name
        if direct.is_file():
            return direct
        if self._directory_index is None:
            self._directory_index = {}
            for candidate in self.module_dir.rglob("*"):
                if candidate.is_file():
                    self._directory_index.setdefault(candidate.name.casefold(), candidate)
        return self._directory_index.get(Path(module_name).name.casefold())

    def _from_process(self, pid: int, module_name: str) -> Path | None:
        key = (pid, module_name.casefold())
        if key in self._process_modules:
            return self._process_modules[key]
        found = None
        if pid > 0:
            try:
                for mapping in psutil.Process(pid).memory_maps(grouped=False):
                    if mapping.path and Path(mapping.path).name.casefold() == module_name.casefold():
                        candidate = Path(mapping.path)
                        if candidate.is_file():
                            found = candidate
                            break
            except (psutil.Error, OSError):
                LOG.debug("Could not enumerate mapped images for PID %d", pid, exc_info=True)
        self._process_modules[key] = found
        return found

    def get(self, pid: int, module_name: str) -> ModuleImage | None:
        path = self._from_directory(module_name) or self._from_process(pid, module_name)
        if path is None:
            return None
        path = path.resolve()
        if path not in self._images:
            try:
                self._images[path] = ModuleImage(path)
            except ValueError as exc:
                self._images[path] = exc
        image = self._images[path]
        if isinstance(image, ValueError):
            raise image
        return image


def _validate_snapshot(snapshot: Any) -> tuple[int, list[dict[str, Any]]]:
    if not isinstance(snapshot, dict):
        raise ValueError("snapshot must be a JSON object")
    pid = parse_address(snapshot.get("pid", 0), "pid")
    frames = snapshot.get("frames")
    if not isinstance(frames, list):
        raise ValueError("snapshot.frames must be an array")
    validated = []
    for index, frame in enumerate(frames):
        if not isinstance(frame, dict):
            raise ValueError(f"snapshot.frames[{index}] must be an object")
        frame_index = parse_address(frame.get("index", index), f"frames[{index}].index")
        if frame_index != index:
            raise ValueError(f"frames[{index}].index must be {index}")
        module_name = frame.get("module_name")
        if not isinstance(module_name, str):
            raise ValueError(f"frames[{index}].module_name must be a string")
        rva = parse_address(frame.get("module_rva", 0), f"frames[{index}].module_rva")
        if rva > 0xFFFFFFFF:
            raise ValueError(f"frames[{index}].module_rva exceeds the PE RVA range")
        if "is_backed" in frame and not isinstance(frame["is_backed"], bool):
            raise ValueError(f"frames[{index}].is_backed must be a boolean")
        validated.append({**frame, "index": frame_index, "module_name": module_name, "_rva": rva})
    return pid, validated


def analyze_snapshot(snapshot: Any, resolver: ModuleResolver) -> dict[str, Any]:
    pid, frames = _validate_snapshot(snapshot)
    findings: list[dict[str, Any]] = []
    module_summaries: dict[str, dict[str, Any]] = {}
    frame_images: dict[int, ModuleImage] = {}
    missing_images = False
    checked_frames = 0

    for frame in frames:
        name = frame["module_name"]
        if not frame.get("is_backed", False):
            continue
        try:
            image = resolver.get(pid, name)
        except ValueError as exc:
            findings.append({
                "code": "MODULE_IMAGE_INVALID",
                "severity": "info",
                "frame_index": frame["index"],
                "detail": str(exc),
            })
            missing_images = True
            continue
        if image is None:
            findings.append({
                "code": "MODULE_IMAGE_UNAVAILABLE",
                "severity": "info",
                "frame_index": frame["index"],
                "detail": f"No on-disk PE image could be resolved for {name!r}",
            })
            missing_images = True
            continue
        frame_images[frame["index"]] = image
        module_summaries[name] = {"path": str(image.path), **image.summary()}

        rva = frame["_rva"]
        if not image.is_executable_rva(rva):
            checked_frames += 1
            findings.append({
                "code": "RVA_OUTSIDE_EXECUTABLE_SECTION",
                "severity": "warning",
                "frame_index": frame["index"],
                "detail": f"RVA 0x{rva:x} is not in an executable section of {name}",
            })
            continue

        if frame["index"] == 0:
            checked_frames += 1
            if rva not in image.instructions:
                findings.append({
                    "code": "IP_NOT_INSTRUCTION_BOUNDARY",
                    "severity": "info",
                    "frame_index": frame["index"],
                    "detail": f"RVA 0x{rva:x} is not a decoded instruction boundary",
                })
            continue

        checked_frames += 1
        ending = image.instructions_ending_at.get(rva, [])
        call_sites = [instruction for instruction in ending if instruction.is_call]
        if not call_sites:
            code = "STATIC_CALLSITE_NOT_FOUND" if not ending else "STATIC_CALLSITE_NOT_CALL"
            findings.append({
                "code": code,
                "severity": "warning",
                "frame_index": frame["index"],
                "detail": f"No direct or indirect call ends at return RVA 0x{rva:x} in {name}",
            })
            continue

        if len(call_sites) > 1:
            findings.append({
                "code": "AMBIGUOUS_STATIC_CALLSITE",
                "severity": "info",
                "frame_index": frame["index"],
                "detail": f"Multiple decoded call instructions end at RVA 0x{rva:x}",
            })

        callee = next((candidate for candidate in frames
                       if candidate["index"] == frame["index"] - 1), None)
        if callee is None:
            continue
        callee_image = frame_images.get(callee["index"])
        if callee_image is None or callee_image.path != image.path:
            continue
        direct_targets = [site.direct_target_rva for site in call_sites
                          if site.direct_target_rva is not None]
        if direct_targets:
            expected_functions = {
                bounds for target in direct_targets
                if (bounds := image.function_containing(target)) is not None
            }
            callee_function = image.function_containing(callee["_rva"])
            if expected_functions and callee_function and callee_function not in expected_functions:
                findings.append({
                    "code": "STATIC_TARGET_TRANSITION_MISMATCH",
                    "severity": "warning",
                    "frame_index": frame["index"],
                    "detail": (
                        f"Static direct-call target at RVA 0x{rva:x} does not match "
                        f"callee frame RVA 0x{callee['_rva']:x}"
                    ),
                })

    has_warning = any(item["severity"] == "warning" for item in findings)
    assessment = "STATIC_ANOMALY" if has_warning else (
        "INDETERMINATE" if missing_images or checked_frames == 0 else "NO_STATIC_ANOMALY"
    )
    return {
        "analysis_version": 1,
        "pid": pid,
        "tid": snapshot.get("tid"),
        "timestamp_ms": snapshot.get("timestamp_ms"),
        "source": snapshot.get("source"),
        "sensor_verdict": snapshot.get("verdict"),
        "engine_assessment": assessment,
        "modules_analyzed": module_summaries,
        "findings": findings,
    }


def _iter_input(stream: Iterable[str], resolver: ModuleResolver) -> int:
    errors = 0
    for line_number, line in enumerate(stream, start=1):
        if not line.strip():
            continue
        try:
            snapshot = json.loads(line)
            result = analyze_snapshot(snapshot, resolver)
        except (json.JSONDecodeError, ValueError) as exc:
            errors += 1
            result = {"error": str(exc), "line": line_number}
        print(json.dumps(result, separators=(",", ":"), ensure_ascii=False), flush=True)
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify StackSentry NDJSON snapshots against on-disk Windows x64 PE images."
    )
    parser.add_argument(
        "--module-dir",
        type=Path,
        help="Directory to search for module images before querying the live process",
    )
    parser.add_argument(
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        default="WARNING",
        help="Diagnostic verbosity on stderr",
    )
    args = parser.parse_args(argv)
    logging.basicConfig(level=getattr(logging, args.log_level), stream=sys.stderr)
    if args.module_dir is not None and not args.module_dir.is_dir():
        parser.error(f"--module-dir is not a directory: {args.module_dir}")
    errors = _iter_input(sys.stdin, ModuleResolver(args.module_dir))
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
