"""Typed data models for ELF headers and optional metadata inspection."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class ElfIdent:
    """16-byte ELF identification header (e_ident)."""

    magic_hex: str
    magic_valid: bool
    ei_class: int
    class_name: str
    ei_data: int
    encoding_name: str
    ei_version: int
    version_name: str
    ei_osabi: int
    osabi_name: str
    ei_abiversion: int
    padding_hex: str


@dataclass(frozen=True)
class ElfHeader:
    """Complete parsed ELF32 (52-byte) or ELF64 (64-byte) header."""

    ident: ElfIdent
    e_type: int
    type_name: str
    type_known: bool
    e_machine: int
    machine_name: str
    machine_known: bool
    e_version: int
    e_entry: int
    e_phoff: int
    e_shoff: int
    e_flags: int
    e_ehsize: int
    e_phentsize: int
    e_phnum: int
    e_shentsize: int
    e_shnum: int
    e_shstrndx: int
    expected_ehsize: int
    is_64bit: bool
    is_little_endian: bool


@dataclass(frozen=True)
class ProgramHeader:
    """Single ELF32 or ELF64 program header entry."""

    index: int
    p_type: int
    type_name: str
    p_flags: int
    flags_str: str
    p_offset: int
    p_vaddr: int
    p_paddr: int
    p_filesz: int
    p_memsz: int
    p_align: int


@dataclass(frozen=True)
class SectionHeader:
    """Single ELF32 or ELF64 section header entry."""

    index: int
    name: str
    sh_name: int
    sh_type: int
    type_name: str
    sh_flags: int
    flags_str: str
    sh_addr: int
    sh_offset: int
    sh_size: int
    sh_link: int
    sh_info: int
    sh_addralign: int
    sh_entsize: int


@dataclass(frozen=True)
class SymbolEntry:
    """Single symbol entry from .symtab or .dynsym."""

    name: str
    value: int
    size: int
    bind: str
    sym_type: str
    shndx: int


@dataclass
class SymbolTableOverview:
    """Bounded summary of a symbol table section."""

    section_name: str
    total_symbols: int
    displayed_symbols: list[SymbolEntry] = field(default_factory=list)
    truncated: bool = False


@dataclass
class DynamicMetadata:
    """Dynamic linking overview extracted from PT_DYNAMIC / .dynamic."""

    present: bool = False
    soname: str | None = None
    needed_libraries: list[str] = field(default_factory=list)
    rpath: str | None = None
    runpath: str | None = None
    flags: list[str] = field(default_factory=list)


@dataclass
class AdvancedMetadata:
    """Optional advanced ELF tables inspected safely beyond the ELF header."""

    interpreter: str | None = None
    program_headers: list[ProgramHeader] = field(default_factory=list)
    section_headers: list[SectionHeader] = field(default_factory=list)
    dynamic: DynamicMetadata | None = None
    symbol_tables: list[SymbolTableOverview] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class ElfAnalysisResult:
    """Full inspection result for a single ELF binary."""

    file_path: str
    file_size: int
    header: ElfHeader
    raw_header_bytes: bytes
    validation_warnings: list[str] = field(default_factory=list)
    offset_errors: list[str] = field(default_factory=list)
    advanced: AdvancedMetadata | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize into JSON-friendly dictionary (raw bytes represented as hex)."""
        data = asdict(self)
        data["raw_header_hex"] = self.raw_header_bytes.hex()
        data.pop("raw_header_bytes", None)
        addr_w = 16 if self.header.is_64bit else 8
        data["formatted"] = {
            "entry_point": f"0x{self.header.e_entry:0{addr_w}x}",
            "phoff": f"0x{self.header.e_phoff:0{addr_w}x}",
            "shoff": f"0x{self.header.e_shoff:0{addr_w}x}",
            "flags": f"0x{self.header.e_flags:08x}",
        }
        return data
