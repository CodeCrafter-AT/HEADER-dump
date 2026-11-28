"""Integration tests for elf-header-dump CLI and output formatters."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from elf_header_dump import __version__
from elf_header_dump.cli import main
from elf_header_dump.errors import ExitCode
from tests.elf_builder import build_elf_header_bytes, build_rich_elf64_le


class TestCliAndFormatters(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.elf64_path = self.tmp_dir / "example_binary"
        self.elf64_path.write_bytes(build_rich_elf64_le())

        self.elf32_path = self.tmp_dir / "arm32.elf"
        self.elf32_path.write_bytes(
            build_elf_header_bytes(is_64bit=False, little_endian=True, e_machine=40)
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_default_human_output(self) -> None:
        code, out, _ = self._run([str(self.elf64_path)])
        self.assertEqual(code, ExitCode.SUCCESS)
        self.assertIn("ELF Binary Analysis", out)
        self.assertIn("Format: ELF64", out)
        self.assertIn("Architecture: x86-64", out)
        self.assertIn("Endianness: Little Endian", out)
        self.assertIn("Type: Shared Object", out)
        self.assertIn("Entry Point: 0x0000000000401000", out)

    def test_verbose_and_hex_output(self) -> None:
        code, out, _ = self._run([str(self.elf64_path), "--verbose", "--hex"])
        self.assertEqual(code, ExitCode.SUCCESS)
        self.assertIn("ELF Identification (e_ident)", out)
        self.assertIn("Program Headers (3):", out)
        self.assertIn("Section Headers (6):", out)
        self.assertIn("Dynamic Linking Overview:", out)
        self.assertIn("libc.so.6", out)
        self.assertIn("Raw ELF Header Hex Dump (64 bytes, ELF64):", out)

        # ELF32 hex dump must show exact 52 bytes
        code32, out32, _ = self._run([str(self.elf32_path), "--hex"])
        self.assertEqual(code32, ExitCode.SUCCESS)
        self.assertIn("Raw ELF Header Hex Dump (52 bytes, ELF32):", out32)

    def test_json_output(self) -> None:
        code, out, _ = self._run([str(self.elf64_path), "--format", "json"])
        self.assertEqual(code, ExitCode.SUCCESS)
        data = json.loads(out)
        self.assertEqual(data["tool_version"], __version__)
        self.assertEqual(data["header"]["ident"]["class_name"], "ELF64")
        self.assertEqual(data["header"]["machine_name"], "x86-64")
        self.assertEqual(data["formatted"]["entry_point"], "0x0000000000401000")
        self.assertEqual(data["advanced"]["interpreter"], "/lib64/ld-linux-x86-64.so.2")

    def test_recursive_directory_scan(self) -> None:
        nested = self.tmp_dir / "nested"
        nested.mkdir()
        (nested / "inner.elf").write_bytes(
            build_elf_header_bytes(is_64bit=True, little_endian=False, e_machine=21)
        )
        code, out, _ = self._run([str(self.tmp_dir), "--recursive", "--format", "json"])
        self.assertEqual(code, ExitCode.SUCCESS)
        payload = json.loads(out)
        self.assertEqual(payload["summary"]["succeeded"], 3)
        self.assertEqual(payload["summary"]["failed"], 0)

    def test_error_exit_codes_and_version(self) -> None:
        bad = self.tmp_dir / "bad.bin"
        bad.write_bytes(b"NOT_AN_ELF_FILE_AT_ALL")
        code, _, err = self._run([str(bad)])
        self.assertEqual(code, ExitCode.INVALID_ELF_ERROR)
        self.assertIn("Invalid ELF magic", err)

        code_missing, _, _ = self._run([str(self.tmp_dir / "missing.elf")])
        self.assertEqual(code_missing, ExitCode.USAGE_OR_INPUT_ERROR)

        repo_root = Path(__file__).resolve().parent.parent
        proc = subprocess.run(
            [sys.executable, "-m", "elf_header_dump", "--version"],
            cwd=str(repo_root),
            env={"PYTHONPATH": str(repo_root / "src")},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn(__version__, proc.stdout)


if __name__ == "__main__":
    unittest.main()
