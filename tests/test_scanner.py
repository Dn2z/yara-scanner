"""
Tests for yara_scanner.py.

Every sample file is generated on the fly from harmless bytes (the EICAR test
string and plain text containing API names), so nothing dangerous is stored
in the repo and nothing here can harm your machine.

Run from the project root:
    python3 -m unittest discover -s tests -v
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import yara_scanner as ys  # noqa: E402

RULES_DIR = ROOT / "rules"
SCRIPT = ROOT / "yara_scanner.py"

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
MZ = b"MZ\x90\x00"  # first bytes of every Windows PE file


def matched_rules(rules, path):
    return {m["rule"] for m in ys.scan_file(rules, path, timeout=30, max_instances=5)}


class RuleDetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = ys.compile_rules(RULES_DIR)

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, name, data):
        path = self.tmp / name
        path.write_bytes(data)
        return path

    def test_all_starter_rules_compile(self):
        self.assertIsNotNone(self.rules)

    def test_eicar_detected(self):
        path = self.write("eicar.txt", EICAR)
        self.assertEqual(matched_rules(self.rules, path), {"EICAR_Test_File"})

    def test_eicar_not_detected_when_buried_in_big_file(self):
        # The rule requires EICAR at offset 0 in a tiny file, so this must NOT match.
        path = self.write("big.bin", b"A" * 500 + EICAR)
        self.assertNotIn("EICAR_Test_File", matched_rules(self.rules, path))

    def test_injection_trio_detected_in_pe_like_file(self):
        data = MZ + b" VirtualAllocEx WriteProcessMemory CreateRemoteThread"
        path = self.write("inject.exe", data)
        self.assertIn("Process_Injection_API_Trio", matched_rules(self.rules, path))

    def test_injection_trio_needs_all_three_apis(self):
        path = self.write("two_apis.exe", MZ + b" VirtualAllocEx WriteProcessMemory")
        self.assertNotIn("Process_Injection_API_Trio", matched_rules(self.rules, path))

    def test_injection_trio_needs_mz_header(self):
        # Same strings in a plain text file (e.g. documentation) must not trigger it.
        data = b"VirtualAllocEx WriteProcessMemory CreateRemoteThread"
        path = self.write("notes.txt", data)
        self.assertNotIn("Process_Injection_API_Trio", matched_rules(self.rules, path))

    def test_upx_detected(self):
        path = self.write("packed.exe", MZ + b"\x00" * 20 + b"UPX0" + b"\x00" * 8 + b"UPX1")
        self.assertIn("UPX_Packed_PE", matched_rules(self.rules, path))

    def test_run_key_detected_ascii(self):
        data = b"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        path = self.write("ascii.txt", data)
        self.assertIn("Registry_Run_Key_Reference", matched_rules(self.rules, path))

    def test_run_key_detected_utf16(self):
        data = "Software\\Microsoft\\Windows\\CurrentVersion\\Run".encode("utf-16-le")
        path = self.write("wide.bin", data)
        self.assertIn("Registry_Run_Key_Reference", matched_rules(self.rules, path))

    def test_powershell_encoded_command_detected(self):
        data = b"powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"
        path = self.write("ps.txt", data)
        self.assertIn("PowerShell_Encoded_Command", matched_rules(self.rules, path))

    def test_plain_powershell_not_flagged(self):
        path = self.write("ps_plain.txt", b"powershell.exe Get-ChildItem")
        self.assertNotIn("PowerShell_Encoded_Command", matched_rules(self.rules, path))

    def test_clean_file_has_no_matches(self):
        path = self.write("clean.txt", b"Just an ordinary, harmless text file.")
        self.assertEqual(matched_rules(self.rules, path), set())

    def test_empty_file_has_no_matches(self):
        path = self.write("empty.bin", b"")
        self.assertEqual(matched_rules(self.rules, path), set())


class HelperTests(unittest.TestCase):
    def test_printable_replaces_nonprintable_bytes(self):
        self.assertEqual(ys.printable(b"A\x00\x01B"), "A..B")

    def test_printable_decodes_utf16(self):
        self.assertEqual(ys.printable("Run".encode("utf-16-le")), "Run")

    def test_printable_truncates(self):
        out = ys.printable(b"A" * 100, limit=10)
        self.assertEqual(out, "A" * 10 + "...")


class DirectoryScanTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        (self.tmp / "sub").mkdir()
        (self.tmp / "top_eicar.txt").write_bytes(EICAR)
        (self.tmp / "sub" / "nested_eicar.txt").write_bytes(EICAR)
        (self.tmp / "clean.txt").write_bytes(b"nothing here")
        self.rules = ys.compile_rules(RULES_DIR)

    def tearDown(self):
        self._tmp.cleanup()

    def test_non_recursive_skips_subfolders(self):
        files = ys.collect_files(self.tmp, recursive=False)
        report = ys.scan_all(self.rules, files, 30, 200, 5)
        self.assertEqual(report["files_scanned"], 2)
        self.assertEqual(report["files_with_matches"], 1)

    def test_recursive_finds_nested_files(self):
        files = ys.collect_files(self.tmp, recursive=True)
        report = ys.scan_all(self.rules, files, 30, 200, 5)
        self.assertEqual(report["files_scanned"], 3)
        self.assertEqual(report["files_with_matches"], 2)

    def test_oversized_files_are_skipped(self):
        files = ys.collect_files(self.tmp, recursive=False)
        report = ys.scan_all(self.rules, files, 30, 0, 5)  # 0 MB limit: everything too big
        self.assertEqual(report["files_scanned"], 0)
        self.assertEqual(len(report["skipped"]), 2)


class CommandLineTests(unittest.TestCase):
    """Run the real script as a subprocess to check exit codes and output."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *map(str, args)], capture_output=True, text=True
        )

    def test_exit_code_1_when_match(self):
        (self.tmp / "e.txt").write_bytes(EICAR)
        result = self.run_cli(RULES_DIR, self.tmp / "e.txt")
        self.assertEqual(result.returncode, 1)
        self.assertIn("EICAR_Test_File", result.stdout)

    def test_exit_code_0_when_clean(self):
        (self.tmp / "c.txt").write_bytes(b"clean")
        result = self.run_cli(RULES_DIR, self.tmp / "c.txt")
        self.assertEqual(result.returncode, 0)

    def test_exit_code_2_for_missing_target(self):
        result = self.run_cli(RULES_DIR, self.tmp / "nope.bin")
        self.assertEqual(result.returncode, 2)
        self.assertIn("does not exist", result.stderr)

    def test_exit_code_2_for_missing_rules(self):
        (self.tmp / "c.txt").write_bytes(b"clean")
        result = self.run_cli(self.tmp / "no_rules_here.yar", self.tmp / "c.txt")
        self.assertEqual(result.returncode, 2)

    def test_exit_code_2_for_broken_rule_file(self):
        bad = self.tmp / "bad.yar"
        bad.write_text("rule Broken { condition: this_is_not_valid }")
        (self.tmp / "c.txt").write_bytes(b"clean")
        result = self.run_cli(bad, self.tmp / "c.txt")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Could not compile rules", result.stderr)

    def test_exit_code_2_for_empty_rules_folder(self):
        empty = self.tmp / "empty_rules"
        empty.mkdir()
        (self.tmp / "c.txt").write_bytes(b"clean")
        result = self.run_cli(empty, self.tmp / "c.txt")
        self.assertEqual(result.returncode, 2)
        self.assertIn("No .yar/.yara files", result.stderr)

    def test_json_output_is_valid_and_complete(self):
        (self.tmp / "e.txt").write_bytes(EICAR)
        result = self.run_cli(RULES_DIR, self.tmp / "e.txt", "--json")
        data = json.loads(result.stdout)
        self.assertEqual(data["files_with_matches"], 1)
        match = data["results"][0]["matches"][0]
        self.assertEqual(match["rule"], "EICAR_Test_File")
        self.assertEqual(match["meta"]["severity"], "info")
        self.assertEqual(match["strings"][0]["offset"], 0)

    def test_strings_flag_shows_offsets(self):
        (self.tmp / "e.txt").write_bytes(EICAR)
        result = self.run_cli(RULES_DIR, self.tmp / "e.txt", "--strings")
        self.assertIn("$eicar @ 0x0", result.stdout)


if __name__ == "__main__":
    unittest.main()
