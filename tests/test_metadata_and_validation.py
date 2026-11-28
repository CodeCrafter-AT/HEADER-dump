"""Tests for optional advanced ELF metadata inspection and large-file handling."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from elf_header_dump.errors import InputPathError
from elf_header_dump.parser import ParseOptions, discover_elf_files, parse_elf_file
from tests.elf_builder import build_elf_header_bytes, build_rich_elf64_le


class TestMetadataAndLargeFiles(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_advanced_metadata_phdrs_shdrs_interp_dynamic_and_symbols(self) -> None:
        elf_path = self.tmp_dir / "rich_app"
        elf_path.write_bytes(
            build_rich_elf64_le(
                interpreter="/lib64/ld-linux-x86-64.so.2",
                needed=("libc.so.6", "libpthread.so.0"),
                soname="libsample.so.1",
                runpath="/usr/local/lib",
                symbol_names=("main", "compute_hash"),
            )
        )
        res = parse_elf_file(elf_path, ParseOptions(include_advanced=True))
        self.assertEqual(res.offset_errors, [])
        self.assertIsNotNone(res.advanced)
        assert res.advanced is not None
        self.assertEqual(res.advanced.interpreter, "/lib64/ld-linux-x86-64.so.2")
        self.assertEqual(len(res.advanced.program_headers), 3)
        self.assertEqual(
            [s.name for s in res.advanced.section_headers],
            ["", ".interp", ".dynstr", ".dynamic", ".dynsym", ".shstrtab"],
        )
        self.assertIsNotNone(res.advanced.dynamic)
        assert res.advanced.dynamic is not None
        self.assertEqual(res.advanced.dynamic.soname, "libsample.so.1")
        self.assertEqual(res.advanced.dynamic.needed_libraries, ["libc.so.6", "libpthread.so.0"])
        self.assertEqual(res.advanced.dynamic.runpath, "/usr/local/lib")
        self.assertEqual(len(res.advanced.symbol_tables), 1)
        sym_names = [s.name for s in res.advanced.symbol_tables[0].displayed_symbols]
        self.assertIn("main", sym_names)
        self.assertIn("compute_hash", sym_names)

    def test_sparse_large_file_parsed_without_reading_full_body(self) -> None:
        # Create a 50 MiB sparse ELF64 file; parser should inspect header in milliseconds
        large_path = self.tmp_dir / "large_sparse.elf"
        hdr = build_elf_header_bytes(is_64bit=True, little_endian=True, e_machine=62)
        with large_path.open("wb") as fh:
            fh.write(hdr)
            fh.seek(50 * 1024 * 1024 - 1)
            fh.write(b"\x00")

        res = parse_elf_file(large_path)
        self.assertEqual(res.file_size, 50 * 1024 * 1024)
        self.assertEqual(res.header.machine_name, "x86-64")

    def test_symlink_and_recursive_discovery(self) -> None:
        sub = self.tmp_dir / "sub"
        sub.mkdir()
        real_elf = sub / "prog"
        real_elf.write_bytes(build_elf_header_bytes(is_64bit=True))
        (self.tmp_dir / "not_elf.txt").write_text("hello", encoding="utf-8")

        link = self.tmp_dir / "link_prog"
        link.symlink_to(real_elf)
        with self.assertRaises(InputPathError):
            parse_elf_file(link, ParseOptions(follow_symlinks=False))

        discovered = discover_elf_files(self.tmp_dir, recursive=True, follow_symlinks=False)
        self.assertEqual(discovered, [real_elf])


if __name__ == "__main__":
    unittest.main()
