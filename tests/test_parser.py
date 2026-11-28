"""Unit tests for ELF32/ELF64 LE/BE header parsing, architectures, and error conditions."""

from __future__ import annotations

import io
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from elf_header_dump.constants import ET_CORE, ET_DYN, ET_EXEC, ET_REL
from elf_header_dump.errors import (
    InvalidMagicError,
    InvalidOffsetError,
    TruncatedHeaderError,
    UnsupportedFormatError,
)
from elf_header_dump.parser import ParseOptions, parse_elf_file, parse_elf_stream
from tests.elf_builder import build_elf_header_bytes, build_rich_elf64_le


class TestElfHeaderParser(unittest.TestCase):
    def test_elf32_little_endian_exact_52_bytes(self) -> None:
        raw = build_elf_header_bytes(
            is_64bit=False,
            little_endian=True,
            e_type=ET_EXEC,
            e_machine=3,  # x86
            e_entry=0x08048400,
            e_flags=0x0,
        )
        self.assertEqual(len(raw), 52)
        res = parse_elf_stream(io.BytesIO(raw), len(raw), "x86_32_le")
        self.assertEqual(res.header.ident.class_name, "ELF32")
        self.assertEqual(res.header.ident.encoding_name, "Little Endian")
        self.assertEqual(res.header.machine_name, "x86")
        self.assertEqual(res.header.e_machine, 3)
        self.assertEqual(res.header.type_name, "Executable")
        self.assertEqual(res.header.e_entry, 0x08048400)
        self.assertEqual(res.header.e_ehsize, 52)
        self.assertEqual(len(res.raw_header_bytes), 52)

    def test_elf32_big_endian_mips(self) -> None:
        raw = build_elf_header_bytes(
            is_64bit=False,
            little_endian=False,
            e_type=ET_REL,
            e_machine=8,  # MIPS
            e_entry=0x00000000,
            e_flags=0x50001007,
        )
        self.assertEqual(len(raw), 52)
        res = parse_elf_stream(io.BytesIO(raw), len(raw), "mips32_be.o")
        self.assertEqual(res.header.ident.class_name, "ELF32")
        self.assertEqual(res.header.ident.encoding_name, "Big Endian")
        self.assertEqual(res.header.machine_name, "MIPS")
        self.assertEqual(res.header.type_name, "Relocatable Object")
        self.assertEqual(res.header.e_flags, 0x50001007)

    def test_elf64_little_endian_aarch64_and_riscv(self) -> None:
        for machine_id, expected_name, etype, expected_type in (
            (183, "AArch64", ET_DYN, "Shared Object"),
            (243, "RISC-V", ET_CORE, "Core File"),
            (40, "ARM", ET_EXEC, "Executable"),
            (20, "PowerPC", ET_REL, "Relocatable Object"),
        ):
            raw = build_elf_header_bytes(
                is_64bit=True,
                little_endian=True,
                e_type=etype,
                e_machine=machine_id,
                e_entry=0x0000000000401234,
            )
            res = parse_elf_stream(io.BytesIO(raw), len(raw), "test_bin")
            self.assertEqual(res.header.ident.class_name, "ELF64")
            self.assertEqual(res.header.machine_name, expected_name)
            self.assertEqual(res.header.type_name, expected_type)
            self.assertTrue(res.header.machine_known)

    def test_elf64_big_endian_ppc64_and_sparc64(self) -> None:
        for machine_id, expected_name in ((21, "PowerPC64"), (43, "SPARC V9 (64-bit)")):
            raw = build_elf_header_bytes(
                is_64bit=True,
                little_endian=False,
                e_type=ET_EXEC,
                e_machine=machine_id,
                e_entry=0x10000400,
                ei_osabi=3,
            )
            self.assertEqual(len(raw), 64)
            res = parse_elf_stream(io.BytesIO(raw), len(raw), "be64")
            self.assertEqual(res.header.ident.class_name, "ELF64")
            self.assertEqual(res.header.ident.encoding_name, "Big Endian")
            self.assertEqual(res.header.machine_name, expected_name)
            self.assertEqual(res.header.e_entry, 0x10000400)

    def test_invalid_magic_rejected(self) -> None:
        raw = b"MZ\x90\x00" + b"\x00" * 60
        with self.assertRaises(InvalidMagicError):
            parse_elf_stream(io.BytesIO(raw), len(raw), "pe.exe")

    def test_truncated_headers_rejected(self) -> None:
        # Shorter than 16-byte e_ident
        with self.assertRaises(TruncatedHeaderError):
            parse_elf_stream(io.BytesIO(b"\x7fELF\x02\x01"), 6, "tiny")

        # ELF32 truncated at 40 bytes (< 52)
        elf32 = build_elf_header_bytes(is_64bit=False)[:40]
        with self.assertRaises(TruncatedHeaderError):
            parse_elf_stream(io.BytesIO(elf32), len(elf32), "trunc32")

        # ELF64 truncated at 52 bytes (< 64)
        elf64 = build_elf_header_bytes(is_64bit=True)[:52]
        with self.assertRaises(TruncatedHeaderError):
            parse_elf_stream(io.BytesIO(elf64), len(elf64), "trunc64")

    def test_unsupported_class_and_encoding_rejected(self) -> None:
        bad_class = bytearray(build_elf_header_bytes(is_64bit=True))
        bad_class[4] = 99
        with self.assertRaises(UnsupportedFormatError):
            parse_elf_stream(io.BytesIO(bytes(bad_class)), len(bad_class), "bad_cls")

        bad_enc = bytearray(build_elf_header_bytes(is_64bit=True))
        bad_enc[5] = 0
        with self.assertRaises(UnsupportedFormatError):
            parse_elf_stream(io.BytesIO(bytes(bad_enc)), len(bad_enc), "bad_enc")

    def test_unknown_architecture_and_unsupported_file_type_handled_safely(self) -> None:
        raw = build_elf_header_bytes(
            is_64bit=True,
            little_endian=True,
            e_type=0x1234,
            e_machine=0xDEAD,
        )
        res = parse_elf_stream(io.BytesIO(raw), len(raw), "exotic")
        self.assertFalse(res.header.machine_known)
        self.assertIn("Unknown", res.header.machine_name)
        self.assertEqual(res.header.e_machine, 0xDEAD)
        self.assertFalse(res.header.type_known)
        self.assertIn("Unsupported", res.header.type_name)
        self.assertGreaterEqual(len(res.validation_warnings), 2)

    def test_invalid_offsets_detected_and_strict_mode_raises(self) -> None:
        raw = build_elf_header_bytes(
            is_64bit=True,
            little_endian=True,
            e_phoff=4096,
            e_phnum=2,
            e_shoff=8192,
            e_shnum=5,
            e_shstrndx=10,
        )
        res = parse_elf_stream(io.BytesIO(raw), len(raw), "bad_offsets")
        self.assertTrue(any("Program header table" in e for e in res.offset_errors))
        self.assertTrue(any("Section header table" in e for e in res.offset_errors))
        self.assertTrue(any("e_shstrndx" in e for e in res.offset_errors))

        with self.assertRaises(InvalidOffsetError):
            parse_elf_stream(
                io.BytesIO(raw),
                len(raw),
                "bad_offsets",
                options=ParseOptions(strict_offsets=True),
            )

    @unittest.skipUnless(shutil.which("readelf"), "readelf not available on host")
    def test_compare_against_system_readelf_when_available(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "sample_elf64"
            bin_path.write_bytes(build_rich_elf64_le())
            parsed = parse_elf_file(bin_path)
            proc = subprocess.run(
                ["readelf", "-h", str(bin_path)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("ELF64", proc.stdout)
            self.assertEqual(parsed.header.ident.class_name, "ELF64")
            self.assertIn("x86-64", parsed.header.machine_name)


if __name__ == "__main__":
    unittest.main()
