import contextlib
import io
import json
import unittest
from pathlib import Path

from engine.analyzer import Instruction, _iter_input, analyze_snapshot, parse_address


class FakeImage:
    path = Path("sample.dll")
    instructions = {0x100: object(), 0x105: object(), 0x220: object(), 0x120: object()}
    instructions_ending_at = {
        0x105: [Instruction(0x100, 5, "call", True, False, False, False, 0x200)]
    }
    executable_ranges = [(0x100, 0x300)]
    function_ranges = [(0x100, 0x180), (0x200, 0x280)]
    edges = {(0x100, 0x105)}
    call_edges = {(0x100, 0x200)}

    def is_executable_rva(self, rva):
        return any(start <= rva < end for start, end in self.executable_ranges)

    def function_containing(self, rva):
        return next((bounds for bounds in self.function_ranges if bounds[0] <= rva < bounds[1]), None)

    def summary(self):
        return {"instructions": 2, "control_flow_edges": 1, "direct_call_edges": 1, "functions": 2}


class FakeResolver:
    def __init__(self, image=None):
        self.image = image

    def get(self, pid, module_name):
        return self.image


def make_snapshot(frames):
    return {
        "pid": 42,
        "tid": 9,
        "timestamp_ms": 1,
        "source": "iat_hook",
        "verdict": "CLEAN",
        "frames": frames,
    }


def make_frame(index, rva):
    return {"index": index, "module_name": "sample.dll", "module_rva": hex(rva), "is_backed": True}


class AnalyzerTests(unittest.TestCase):
    def test_parse_address_accepts_hex_and_decimal(self):
        self.assertEqual(0x2a, parse_address("0x2a", "address"))
        self.assertEqual(42, parse_address("42", "address"))

    def test_static_call_and_callee_function_match(self):
        snapshot = make_snapshot([make_frame(0, 0x220), make_frame(1, 0x105)])
        result = analyze_snapshot(snapshot, FakeResolver(FakeImage()))
        self.assertEqual("NO_STATIC_ANOMALY", result["engine_assessment"])
        self.assertEqual([], result["findings"])

    def test_static_target_mismatch_is_reported(self):
        snapshot = make_snapshot([make_frame(0, 0x120), make_frame(1, 0x105)])
        result = analyze_snapshot(snapshot, FakeResolver(FakeImage()))
        self.assertEqual("STATIC_ANOMALY", result["engine_assessment"])
        self.assertEqual("STATIC_TARGET_TRANSITION_MISMATCH", result["findings"][0]["code"])

    def test_missing_image_is_indeterminate(self):
        result = analyze_snapshot(make_snapshot([make_frame(0, 0x120)]), FakeResolver())
        self.assertEqual("INDETERMINATE", result["engine_assessment"])
        self.assertEqual("MODULE_IMAGE_UNAVAILABLE", result["findings"][0]["code"])

    def test_empty_snapshot_is_indeterminate(self):
        result = analyze_snapshot(make_snapshot([]), FakeResolver())
        self.assertEqual("INDETERMINATE", result["engine_assessment"])

    def test_bad_ndjson_emits_error_and_returns_failure(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = _iter_input(["not json\n"], FakeResolver())
        self.assertEqual(1, status)
        self.assertIn("error", json.loads(output.getvalue()))

    def test_invalid_frame_shape_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "module_name"):
            analyze_snapshot(make_snapshot([{"index": 0}]), FakeResolver())

    def test_nonsequential_frame_indices_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "index must be 0"):
            analyze_snapshot(make_snapshot([make_frame(1, 0x120)]), FakeResolver())

    def test_backing_flag_must_be_boolean(self):
        frame = make_frame(0, 0x120)
        frame["is_backed"] = "true"
        with self.assertRaisesRegex(ValueError, "must be a boolean"):
            analyze_snapshot(make_snapshot([frame]), FakeResolver())


if __name__ == "__main__":
    unittest.main()
