"""Optional bounded inspection of ELF program headers, sections, dynamic linking, and symbols."""

from __future__ import annotations

import struct
from typing import BinaryIO

from elf_header_dump.constants import (
    DT_FLAGS,
    DT_FLAGS_1,
    DT_NEEDED,
    DT_RPATH,
    DT_RUNPATH,
    DT_SONAME,
    ELF32_PHDR_SIZE,
    ELF32_SHDR_SIZE,
    ELF32_SYM_SIZE,
    ELF64_PHDR_SIZE,
    ELF64_SHDR_SIZE,
    ELF64_SYM_SIZE,
    STB_NAMES,
    STT_NAMES,
    describe_program_type,
    describe_section_type,
    format_program_flags,
    format_section_flags,
)
from elf_header_dump.models import (
    AdvancedMetadata,
    DynamicMetadata,
    ElfHeader,
    ProgramHeader,
    SectionHeader,
    SymbolEntry,
    SymbolTableOverview,
)


def inspect_advanced_metadata(
    fh: BinaryIO,
    file_size: int,
    header: ElfHeader,
    offset_errors: list[str],
    max_program_headers: int = 2048,
    max_section_headers: int = 16384,
    max_string_table_bytes: int = 16 * 1024 * 1024,
    max_symbol_entries: int = 100_000,
    display_symbol_limit: int = 50,
) -> AdvancedMetadata:
    """Safely inspect program headers, section headers, interpreter, dynamic entries, and symbols."""
    meta = AdvancedMetadata()
    endian = "<" if header.is_little_endian else ">"

    can_read_phdrs = not any("Program header" in err or "e_ph" in err for err in offset_errors)
    can_read_shdrs = not any("Section header" in err or "e_sh" in err for err in offset_errors)

    if header.e_phnum > 0 and can_read_phdrs:
        if header.e_phnum > max_program_headers:
            meta.warnings.append(
                f"Program header count ({header.e_phnum}) exceeds inspection cap ({max_program_headers}); skipped."
            )
        else:
            meta.program_headers = _read_program_headers(fh, header, endian)
            for ph in meta.program_headers:
                if ph.type_name == "PT_INTERP" and 0 < ph.p_filesz <= 4096:
                    if ph.p_offset + ph.p_filesz <= file_size:
                        fh.seek(ph.p_offset)
                        raw_interp = fh.read(ph.p_filesz)
                        meta.interpreter = raw_interp.split(b"\x00", 1)[0].decode(
                            "utf-8", errors="replace"
                        )
                        break

    if header.e_shnum > 0 and can_read_shdrs:
        if header.e_shnum > max_section_headers:
            meta.warnings.append(
                f"Section header count ({header.e_shnum}) exceeds inspection cap ({max_section_headers}); skipped."
            )
        else:
            meta.section_headers = _read_section_headers(
                fh, file_size, header, endian, max_string_table_bytes, meta.warnings
            )
            meta.dynamic = _read_dynamic_metadata(
                fh, file_size, header, endian, meta.section_headers, max_string_table_bytes
            )
            meta.symbol_tables = _read_symbol_tables(
                fh,
                file_size,
                header,
                endian,
                meta.section_headers,
                max_string_table_bytes,
                max_symbol_entries,
                display_symbol_limit,
                meta.warnings,
            )

    return meta


def _read_program_headers(
    fh: BinaryIO, header: ElfHeader, endian: str
) -> list[ProgramHeader]:
    phdrs: list[ProgramHeader] = []
    if header.is_64bit:
        fmt = f"{endian}IIQQQQQQ"
        struct_size = ELF64_PHDR_SIZE
    else:
        fmt = f"{endian}IIIIIIII"
        struct_size = ELF32_PHDR_SIZE

    for idx in range(header.e_phnum):
        fh.seek(header.e_phoff + idx * header.e_phentsize)
        raw = fh.read(struct_size)
        if len(raw) < struct_size:
            break
        if header.is_64bit:
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack(
                fmt, raw
            )
        else:
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack(
                fmt, raw
            )
        phdrs.append(
            ProgramHeader(
                index=idx,
                p_type=p_type,
                type_name=describe_program_type(p_type),
                p_flags=p_flags,
                flags_str=format_program_flags(p_flags),
                p_offset=p_offset,
                p_vaddr=p_vaddr,
                p_paddr=p_paddr,
                p_filesz=p_filesz,
                p_memsz=p_memsz,
                p_align=p_align,
            )
        )
    return phdrs


def _read_section_headers(
    fh: BinaryIO,
    file_size: int,
    header: ElfHeader,
    endian: str,
    max_string_table_bytes: int,
    warnings: list[str],
) -> list[SectionHeader]:
    fmt = f"{endian}{'IIQQQQIIQQ' if header.is_64bit else 'IIIIIIIIII'}"
    struct_size = ELF64_SHDR_SIZE if header.is_64bit else ELF32_SHDR_SIZE

    raw_rows: list[tuple[int, ...]] = []
    for idx in range(header.e_shnum):
        fh.seek(header.e_shoff + idx * header.e_shentsize)
        raw = fh.read(struct_size)
        if len(raw) < struct_size:
            break
        raw_rows.append(struct.unpack(fmt, raw))

    shstrtab = b""
    if 0 < header.e_shstrndx < len(raw_rows):
        str_row = raw_rows[header.e_shstrndx]
        str_off, str_sz = str_row[4], str_row[5]
        if str_sz > max_string_table_bytes:
            warnings.append(
                f".shstrtab size ({str_sz} bytes) exceeds limit ({max_string_table_bytes}); names omitted."
            )
        elif str_off + str_sz <= file_size:
            fh.seek(str_off)
            shstrtab = fh.read(str_sz)

    sections: list[SectionHeader] = []
    for idx, row in enumerate(raw_rows):
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = row
        sec_name = _extract_cstr(shstrtab, sh_name) if shstrtab else f"<idx:{sh_name}>"
        sections.append(
            SectionHeader(
                index=idx,
                name=sec_name,
                sh_name=sh_name,
                sh_type=sh_type,
                type_name=describe_section_type(sh_type),
                sh_flags=sh_flags,
                flags_str=format_section_flags(sh_flags),
                sh_addr=sh_addr,
                sh_offset=sh_offset,
                sh_size=sh_size,
                sh_link=sh_link,
                sh_info=sh_info,
                sh_addralign=sh_addralign,
                sh_entsize=sh_entsize,
            )
        )
    return sections


def _read_dynamic_metadata(
    fh: BinaryIO,
    file_size: int,
    header: ElfHeader,
    endian: str,
    sections: list[SectionHeader],
    max_string_table_bytes: int,
) -> DynamicMetadata | None:
    dyn_sec = next((s for s in sections if s.type_name == "SHT_DYNAMIC"), None)
    if dyn_sec is None:
        return None

    dyn = DynamicMetadata(present=True)
    if dyn_sec.sh_offset + dyn_sec.sh_size > file_size or dyn_sec.sh_size > max_string_table_bytes:
        return dyn

    dynstr = b""
    if 0 <= dyn_sec.sh_link < len(sections):
        str_sec = sections[dyn_sec.sh_link]
        if str_sec.sh_offset + str_sec.sh_size <= file_size and str_sec.sh_size <= max_string_table_bytes:
            fh.seek(str_sec.sh_offset)
            dynstr = fh.read(str_sec.sh_size)

    entry_fmt = f"{endian}{'qQ' if header.is_64bit else 'iI'}"
    entry_size = 16 if header.is_64bit else 8

    fh.seek(dyn_sec.sh_offset)
    blob = fh.read(dyn_sec.sh_size)
    for pos in range(0, len(blob) - (len(blob) % entry_size), entry_size):
        d_tag, d_val = struct.unpack_from(entry_fmt, blob, pos)
        if d_tag == 0:  # DT_NULL
            break
        if d_tag == DT_NEEDED and dynstr:
            dyn.needed_libraries.append(_extract_cstr(dynstr, d_val))
        elif d_tag == DT_SONAME and dynstr:
            dyn.soname = _extract_cstr(dynstr, d_val)
        elif d_tag == DT_RPATH and dynstr:
            dyn.rpath = _extract_cstr(dynstr, d_val)
        elif d_tag == DT_RUNPATH and dynstr:
            dyn.runpath = _extract_cstr(dynstr, d_val)
        elif d_tag == DT_FLAGS:
            if d_val & 0x8:
                dyn.flags.append("BIND_NOW")
            if d_val & 0x1:
                dyn.flags.append("ORIGIN")
        elif d_tag == DT_FLAGS_1:
            if d_val & 0x1:
                dyn.flags.append("NOW")
            if d_val & 0x08000000:
                dyn.flags.append("PIE")
    return dyn


def _read_symbol_tables(
    fh: BinaryIO,
    file_size: int,
    header: ElfHeader,
    endian: str,
    sections: list[SectionHeader],
    max_string_table_bytes: int,
    max_symbol_entries: int,
    display_symbol_limit: int,
    warnings: list[str],
) -> list[SymbolTableOverview]:
    overviews: list[SymbolTableOverview] = []
    sym_size = ELF64_SYM_SIZE if header.is_64bit else ELF32_SYM_SIZE
    sym_fmt = f"{endian}{'IBBHQQ' if header.is_64bit else 'IIIBBH'}"

    for sec in sections:
        if sec.type_name not in ("SHT_SYMTAB", "SHT_DYNSYM"):
            continue
        entsize = sec.sh_entsize or sym_size
        if entsize < sym_size or sec.sh_offset + sec.sh_size > file_size:
            warnings.append(f"Skipping symbol table {sec.name}: invalid size/offset")
            continue

        total = sec.sh_size // entsize
        if total > max_symbol_entries:
            warnings.append(
                f"Symbol table {sec.name} has {total} entries (> {max_symbol_entries}); capped."
            )
            count_to_read = display_symbol_limit
        else:
            count_to_read = min(total, display_symbol_limit)

        strtab = b""
        if 0 <= sec.sh_link < len(sections):
            str_sec = sections[sec.sh_link]
            if str_sec.sh_offset + str_sec.sh_size <= file_size and str_sec.sh_size <= max_string_table_bytes:
                fh.seek(str_sec.sh_offset)
                strtab = fh.read(str_sec.sh_size)

        entries: list[SymbolEntry] = []
        for i in range(count_to_read):
            fh.seek(sec.sh_offset + i * entsize)
            raw = fh.read(sym_size)
            if len(raw) < sym_size:
                break
            if header.is_64bit:
                st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack(sym_fmt, raw)
            else:
                st_name, st_value, st_size, st_info, _st_other, st_shndx = struct.unpack(sym_fmt, raw)
            bind = STB_NAMES.get(st_info >> 4, str(st_info >> 4))
            stype = STT_NAMES.get(st_info & 0x0F, str(st_info & 0x0F))
            sym_name = _extract_cstr(strtab, st_name) if strtab else f"<str:{st_name}>"
            entries.append(
                SymbolEntry(
                    name=sym_name,
                    value=st_value,
                    size=st_size,
                    bind=bind,
                    sym_type=stype,
                    shndx=st_shndx,
                )
            )

        overviews.append(
            SymbolTableOverview(
                section_name=sec.name,
                total_symbols=total,
                displayed_symbols=entries,
                truncated=total > len(entries),
            )
        )
    return overviews


def _extract_cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end == -1:
        end = len(blob)
    return blob[offset:end].decode("utf-8", errors="replace")
