"""Output formatters for human-readable, verbose, JSON, and raw hex ELF dumps."""

from __future__ import annotations

import json
from typing import Any

from elf_header_dump import __version__
from elf_header_dump.models import ElfAnalysisResult


def format_human(
    result: ElfAnalysisResult,
    verbose: bool = False,
    include_hex: bool = False,
) -> str:
    """Render clean human-readable ELF analysis report (and optional verbose/hex sections)."""
    h = result.header
    ident = h.ident
    addr_w = 16 if h.is_64bit else 8

    lines = [
        "ELF Binary Analysis",
        "",
        f"File: {result.file_path}",
        f"Format: {ident.class_name}",
        f"Architecture: {h.machine_name} ({h.e_machine} / 0x{h.e_machine:04x})",
        f"Endianness: {ident.encoding_name}",
        f"Type: {h.type_name}",
        f"Entry Point: 0x{h.e_entry:0{addr_w}x}",
    ]

    if result.advanced and result.advanced.interpreter:
        lines.append(f"Interpreter: {result.advanced.interpreter}")

    if verbose:
        lines.extend(
            [
                "",
                "ELF Identification (e_ident)",
                "----------------------------",
                f"  Magic Bytes     : {ident.magic_hex} (valid)",
                f"  Class           : {ident.class_name} ({ident.ei_class})",
                f"  Data Encoding   : {ident.encoding_name} ({ident.ei_data})",
                f"  Ident Version   : {ident.version_name}",
                f"  OS ABI          : {ident.osabi_name} ({ident.ei_osabi})",
                f"  ABI Version     : {ident.ei_abiversion}",
                f"  Padding (9..15) : {ident.padding_hex}",
                "",
                "ELF Header Fields",
                "-----------------",
                f"  File Size            : {result.file_size} bytes",
                f"  Type (e_type)        : {h.type_name} (0x{h.e_type:04x})",
                f"  Machine (e_machine)  : {h.machine_name} ({h.e_machine} / 0x{h.e_machine:04x})",
                f"  Version (e_version)  : {h.e_version}",
                f"  Entry Point          : 0x{h.e_entry:0{addr_w}x}",
                f"  Program Header Off   : {h.e_phoff} (0x{h.e_phoff:0{addr_w}x})",
                f"  Section Header Off   : {h.e_shoff} (0x{h.e_shoff:0{addr_w}x})",
                f"  Processor Flags      : 0x{h.e_flags:08x}",
                f"  ELF Header Size      : {h.e_ehsize} bytes (expected {h.expected_ehsize})",
                f"  Prog Header Size     : {h.e_phentsize} bytes",
                f"  Prog Header Count    : {h.e_phnum}",
                f"  Sect Header Size     : {h.e_shentsize} bytes",
                f"  Sect Header Count    : {h.e_shnum}",
                f"  Shstrndx             : {h.e_shstrndx}",
            ]
        )

    if result.validation_warnings:
        lines.extend(["", "Header Warnings:"])
        for w in result.validation_warnings:
            lines.append(f"  [!] {w}")

    if result.offset_errors:
        lines.extend(["", "Offset Validation Errors:"])
        for err in result.offset_errors:
            lines.append(f"  [ERROR] {err}")

    if verbose and result.advanced is not None:
        adv = result.advanced
        if adv.program_headers:
            lines.extend(["", f"Program Headers ({len(adv.program_headers)}):"])
            lines.append("  Idx  Type              Flags Offset             VirtAddr           FileSz   MemSz    Align")
            for ph in adv.program_headers:
                lines.append(
                    f"  {ph.index:<4} {ph.type_name:<17} {ph.flags_str:<5} "
                    f"0x{ph.p_offset:016x} 0x{ph.p_vaddr:016x} "
                    f"0x{ph.p_filesz:06x} 0x{ph.p_memsz:06x} 0x{ph.p_align:x}"
                )

        if adv.section_headers:
            lines.extend(["", f"Section Headers ({len(adv.section_headers)}):"])
            lines.append("  Idx  Name                     Type              Flags Offset             Size")
            for sh in adv.section_headers:
                lines.append(
                    f"  {sh.index:<4} {sh.name:<24} {sh.type_name:<17} "
                    f"{sh.flags_str:<5} 0x{sh.sh_offset:016x} 0x{sh.sh_size:x}"
                )

        if adv.dynamic and adv.dynamic.present:
            lines.extend(["", "Dynamic Linking Overview:"])
            if adv.dynamic.soname:
                lines.append(f"  SONAME          : {adv.dynamic.soname}")
            if adv.dynamic.needed_libraries:
                lines.append(f"  Needed Libraries: {', '.join(adv.dynamic.needed_libraries)}")
            else:
                lines.append("  Needed Libraries: (none)")
            if adv.dynamic.rpath:
                lines.append(f"  RPATH           : {adv.dynamic.rpath}")
            if adv.dynamic.runpath:
                lines.append(f"  RUNPATH         : {adv.dynamic.runpath}")
            if adv.dynamic.flags:
                lines.append(f"  Flags           : {', '.join(adv.dynamic.flags)}")

        if adv.symbol_tables:
            lines.extend(["", "Symbol Table Overview:"])
            for st in adv.symbol_tables:
                lines.append(
                    f"  {st.section_name}: {st.total_symbols} symbol(s) "
                    f"(showing {len(st.displayed_symbols)}{' [truncated]' if st.truncated else ''})"
                )
                for sym in st.displayed_symbols[:20]:
                    lines.append(
                        f"    0x{sym.value:0{addr_w}x} {sym.bind:<6} {sym.sym_type:<8} {sym.name or '<unnamed>'}"
                    )

        if adv.warnings:
            lines.extend(["", "Metadata Inspection Warnings:"])
            for w in adv.warnings:
                lines.append(f"  [!] {w}")

    if include_hex:
        lines.extend(["", format_hex_dump(result.raw_header_bytes, result.header.ident.class_name)])

    return "\n".join(lines)


def format_hex_dump(raw_bytes: bytes, class_name: str) -> str:
    """Format raw ELF header bytes as a canonical 16-byte-per-line hex + ASCII dump."""
    lines = [f"Raw ELF Header Hex Dump ({len(raw_bytes)} bytes, {class_name}):"]
    for offset in range(0, len(raw_bytes), 16):
        chunk = raw_bytes[offset : offset + 16]
        hex_left = " ".join(f"{b:02x}" for b in chunk[:8])
        hex_right = " ".join(f"{b:02x}" for b in chunk[8:])
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"  0x{offset:04x}:  {hex_left:<23}  {hex_right:<23}  |{ascii_part}|")
    return "\n".join(lines)


def format_json(result: ElfAnalysisResult, indent: int = 2) -> str:
    """Render a single ELF analysis result as JSON."""
    payload: dict[str, Any] = {
        "tool_version": __version__,
        **result.to_dict(),
    }
    return json.dumps(payload, indent=indent)


def format_batch_human(
    results: list[ElfAnalysisResult],
    failures: list[dict[str, str]],
    verbose: bool = False,
    include_hex: bool = False,
) -> str:
    """Render multiple ELF analysis results and any file errors."""
    blocks = [
        f"Batch ELF Analysis: {len(results)} succeeded, {len(failures)} failed",
        "=" * 72,
    ]
    for res in results:
        blocks.append(format_human(res, verbose=verbose, include_hex=include_hex))
        blocks.append("-" * 72)
    if failures:
        blocks.append("Failed Files:")
        for fail in failures:
            blocks.append(f"  [ERROR] {fail['file']}: {fail['error']}")
    return "\n".join(blocks)


def format_batch_json(
    results: list[ElfAnalysisResult],
    failures: list[dict[str, str]],
    indent: int = 2,
) -> str:
    """Render batch ELF analysis results as JSON."""
    payload: dict[str, Any] = {
        "tool_version": __version__,
        "summary": {
            "total": len(results) + len(failures),
            "succeeded": len(results),
            "failed": len(failures),
        },
        "results": [r.to_dict() for r in results],
        "failures": failures,
    }
    return json.dumps(payload, indent=indent)
