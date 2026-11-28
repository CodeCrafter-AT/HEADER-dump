"""Independent ELF32/ELF64 binary header parser and offset validator."""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from elf_header_dump.constants import (
    EI_NIDENT,
    ELF32_EHDR_SIZE,
    ELF32_PHDR_SIZE,
    ELF32_SHDR_SIZE,
    ELF64_EHDR_SIZE,
    ELF64_PHDR_SIZE,
    ELF64_SHDR_SIZE,
    ELFCLASS32,
    ELFCLASS64,
    ELFDATA2LSB,
    ELFDATA2MSB,
    ELF_CLASSES,
    ELF_ENCODINGS,
    ELF_MAGIC,
    ELF_VERSIONS,
    EV_CURRENT,
    describe_file_type,
    describe_machine,
    describe_osabi,
)
from elf_header_dump.errors import (
    InputPathError,
    InvalidMagicError,
    InvalidOffsetError,
    TruncatedHeaderError,
    UnsupportedFormatError,
)
from elf_header_dump.metadata import inspect_advanced_metadata
from elf_header_dump.models import ElfAnalysisResult, ElfHeader, ElfIdent


@dataclass
class ParseOptions:
    """Bounds and behavior options for ELF parsing."""

    include_advanced: bool = False
    strict_offsets: bool = False
    follow_symlinks: bool = False
    max_program_headers: int = 2048
    max_section_headers: int = 16384
    max_string_table_bytes: int = 16 * 1024 * 1024
    max_symbol_entries: int = 100_000
    display_symbol_limit: int = 50


def parse_elf_file(path: Path, options: ParseOptions | None = None) -> ElfAnalysisResult:
    """Safely open and parse an ELF binary from disk without executing it."""
    opts = options or ParseOptions()
    if not path.exists():
        raise InputPathError(f"File does not exist: {path}")
    if path.is_symlink() and not opts.follow_symlinks:
        raise InputPathError(f"Refusing to follow symlink (use --follow-symlinks to allow): {path}")
    if not path.is_file():
        raise InputPathError(f"Target is not a regular file: {path}")

    try:
        file_size = path.stat().st_size
        with path.open("rb") as fh:
            return parse_elf_stream(
                fh=fh,
                file_size=file_size,
                file_path=str(path),
                options=opts,
            )
    except PermissionError as exc:
        raise InputPathError(f"Permission denied reading {path}: {exc}") from exc
    except OSError as exc:
        raise InputPathError(f"I/O error reading {path}: {exc}") from exc


def parse_elf_stream(
    fh: BinaryIO,
    file_size: int,
    file_path: str = "<stream>",
    options: ParseOptions | None = None,
) -> ElfAnalysisResult:
    """Parse an ELF header (and optional advanced tables) from a seekable binary stream."""
    opts = options or ParseOptions()

    fh.seek(0)
    ident_bytes = fh.read(EI_NIDENT)
    if len(ident_bytes) < EI_NIDENT:
        raise TruncatedHeaderError(
            f"Truncated ELF identification header in {file_path}: expected {EI_NIDENT} bytes, got {len(ident_bytes)}"
        )

    if ident_bytes[:4] != ELF_MAGIC:
        raise InvalidMagicError(
            f"Invalid ELF magic in {file_path}: expected 7f454c46, got {ident_bytes[:4].hex()}"
        )

    ei_class = ident_bytes[4]
    ei_data = ident_bytes[5]
    ei_version = ident_bytes[6]
    ei_osabi = ident_bytes[7]
    ei_abiversion = ident_bytes[8]
    padding = ident_bytes[9:16]

    if ei_class not in (ELFCLASS32, ELFCLASS64):
        cls_desc = ELF_CLASSES.get(ei_class, f"0x{ei_class:02x}")
        raise UnsupportedFormatError(
            f"Unsupported ELF class in {file_path}: {cls_desc} (EI_CLASS={ei_class})"
        )

    if ei_data not in (ELFDATA2LSB, ELFDATA2MSB):
        enc_desc = ELF_ENCODINGS.get(ei_data, f"0x{ei_data:02x}")
        raise UnsupportedFormatError(
            f"Unsupported ELF data encoding in {file_path}: {enc_desc} (EI_DATA={ei_data})"
        )

    is_64bit = ei_class == ELFCLASS64
    is_little_endian = ei_data == ELFDATA2LSB
    expected_ehsize = ELF64_EHDR_SIZE if is_64bit else ELF32_EHDR_SIZE
    remaining_needed = expected_ehsize - EI_NIDENT

    rest_bytes = fh.read(remaining_needed)
    if len(rest_bytes) < remaining_needed:
        raise TruncatedHeaderError(
            f"Truncated {'ELF64' if is_64bit else 'ELF32'} header in {file_path}: "
            f"expected {expected_ehsize} bytes, got {EI_NIDENT + len(rest_bytes)}"
        )

    raw_header = ident_bytes + rest_bytes
    endian_prefix = "<" if is_little_endian else ">"
    fmt = f"{endian_prefix}{'HHIQQQIHHHHHH' if is_64bit else 'HHIIIIIHHHHHH'}"

    (
        e_type,
        e_machine,
        e_version,
        e_entry,
        e_phoff,
        e_shoff,
        e_flags,
        e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    ) = struct.unpack(fmt, rest_bytes)

    type_name, type_known = describe_file_type(e_type)
    machine_name, machine_known = describe_machine(e_machine)

    ident = ElfIdent(
        magic_hex=ident_bytes[:4].hex(),
        magic_valid=True,
        ei_class=ei_class,
        class_name=ELF_CLASSES[ei_class],
        ei_data=ei_data,
        encoding_name=ELF_ENCODINGS[ei_data],
        ei_version=ei_version,
        version_name=ELF_VERSIONS.get(ei_version, f"{ei_version} (Non-standard)"),
        ei_osabi=ei_osabi,
        osabi_name=describe_osabi(ei_osabi),
        ei_abiversion=ei_abiversion,
        padding_hex=padding.hex(),
    )

    header = ElfHeader(
        ident=ident,
        e_type=e_type,
        type_name=type_name,
        type_known=type_known,
        e_machine=e_machine,
        machine_name=machine_name,
        machine_known=machine_known,
        e_version=e_version,
        e_entry=e_entry,
        e_phoff=e_phoff,
        e_shoff=e_shoff,
        e_flags=e_flags,
        e_ehsize=e_ehsize,
        e_phentsize=e_phentsize,
        e_phnum=e_phnum,
        e_shentsize=e_shentsize,
        e_shnum=e_shnum,
        e_shstrndx=e_shstrndx,
        expected_ehsize=expected_ehsize,
        is_64bit=is_64bit,
        is_little_endian=is_little_endian,
    )

    warnings, offset_errors = _validate_header_and_offsets(header, file_size)
    if opts.strict_offsets and offset_errors:
        raise InvalidOffsetError("; ".join(offset_errors))

    advanced = None
    if opts.include_advanced:
        advanced = inspect_advanced_metadata(
            fh=fh,
            file_size=file_size,
            header=header,
            offset_errors=offset_errors,
            max_program_headers=opts.max_program_headers,
            max_section_headers=opts.max_section_headers,
            max_string_table_bytes=opts.max_string_table_bytes,
            max_symbol_entries=opts.max_symbol_entries,
            display_symbol_limit=opts.display_symbol_limit,
        )

    return ElfAnalysisResult(
        file_path=file_path,
        file_size=file_size,
        header=header,
        raw_header_bytes=raw_header,
        validation_warnings=warnings,
        offset_errors=offset_errors,
        advanced=advanced,
    )


def _validate_header_and_offsets(
    header: ElfHeader, file_size: int
) -> tuple[list[str], list[str]]:
    warnings: list[str] = []
    offset_errors: list[str] = []

    if header.ident.ei_version != EV_CURRENT:
        warnings.append(
            f"Non-standard EI_VERSION={header.ident.ei_version} (expected {EV_CURRENT})"
        )
    if header.e_version != EV_CURRENT:
        warnings.append(f"Non-standard e_version={header.e_version} (expected {EV_CURRENT})")
    if header.e_ehsize != header.expected_ehsize:
        warnings.append(
            f"Declared e_ehsize ({header.e_ehsize}) differs from standard {header.ident.class_name} "
            f"header size ({header.expected_ehsize})"
        )
    if not header.type_known:
        warnings.append(f"Non-standard or unsupported e_type: {header.type_name}")
    if not header.machine_known:
        warnings.append(f"Unrecognized e_machine architecture ID: {header.e_machine}")

    # Program header table validation
    min_phentsize = ELF64_PHDR_SIZE if header.is_64bit else ELF32_PHDR_SIZE
    if header.e_phnum > 0:
        if header.e_phoff == 0:
            offset_errors.append(
                f"e_phnum={header.e_phnum} is non-zero but e_phoff is 0"
            )
        if header.e_phentsize < min_phentsize:
            offset_errors.append(
                f"e_phentsize ({header.e_phentsize}) is smaller than minimum {min_phentsize} bytes"
            )
        ph_end = header.e_phoff + (header.e_phnum * header.e_phentsize)
        if header.e_phoff >= file_size or ph_end > file_size:
            offset_errors.append(
                f"Program header table [0x{header.e_phoff:x}..0x{ph_end:x}] exceeds file size ({file_size} bytes)"
            )

    # Section header table validation
    min_shentsize = ELF64_SHDR_SIZE if header.is_64bit else ELF32_SHDR_SIZE
    if header.e_shnum > 0:
        if header.e_shoff == 0:
            offset_errors.append(
                f"e_shnum={header.e_shnum} is non-zero but e_shoff is 0"
            )
        if header.e_shentsize < min_shentsize:
            offset_errors.append(
                f"e_shentsize ({header.e_shentsize}) is smaller than minimum {min_shentsize} bytes"
            )
        sh_end = header.e_shoff + (header.e_shnum * header.e_shentsize)
        if header.e_shoff >= file_size or sh_end > file_size:
            offset_errors.append(
                f"Section header table [0x{header.e_shoff:x}..0x{sh_end:x}] exceeds file size ({file_size} bytes)"
            )
        if header.e_shstrndx not in (0, 0xFFFF) and header.e_shstrndx >= header.e_shnum:
            offset_errors.append(
                f"e_shstrndx ({header.e_shstrndx}) is >= e_shnum ({header.e_shnum})"
            )

    return warnings, offset_errors


def is_elf_file(path: Path) -> bool:
    """Return True if path is a regular file beginning with the 4-byte ELF magic."""
    try:
        with path.open("rb") as fh:
            return fh.read(4) == ELF_MAGIC
    except OSError:
        return False


def discover_elf_files(
    target: Path, recursive: bool, follow_symlinks: bool = False
) -> list[Path]:
    """Discover ELF files in a directory without reading entire file contents."""
    if not target.exists():
        raise InputPathError(f"Target path does not exist: {target}")
    if target.is_symlink() and not follow_symlinks:
        raise InputPathError(f"Refusing symlink target: {target}")
    if target.is_file():
        return [target]
    if not target.is_dir():
        raise InputPathError(f"Target is neither a file nor directory: {target}")

    found: list[Path] = []
    if recursive:
        for root, dirs, files in os.walk(target, followlinks=follow_symlinks):
            dirs.sort()
            for fname in sorted(files):
                fpath = Path(root) / fname
                if fpath.is_symlink() and not follow_symlinks:
                    continue
                if fpath.is_file() and is_elf_file(fpath):
                    found.append(fpath)
    else:
        for entry in sorted(target.iterdir()):
            if entry.is_symlink() and not follow_symlinks:
                continue
            if entry.is_file() and is_elf_file(entry):
                found.append(entry)

    if not found:
        raise InputPathError(f"No ELF binaries found in {target}")
    return found
