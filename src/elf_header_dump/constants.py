"""ELF specification constants, machine IDs, OS ABIs, types, and lookup helpers."""

from __future__ import annotations

ELF_MAGIC = b"\x7fELF"
EI_NIDENT = 16
ELF32_EHDR_SIZE = 52
ELF64_EHDR_SIZE = 64
ELF32_PHDR_SIZE = 32
ELF64_PHDR_SIZE = 56
ELF32_SHDR_SIZE = 40
ELF64_SHDR_SIZE = 64
ELF32_SYM_SIZE = 16
ELF64_SYM_SIZE = 24

# EI_CLASS
ELFCLASSNONE = 0
ELFCLASS32 = 1
ELFCLASS64 = 2

ELF_CLASSES: dict[int, str] = {
    ELFCLASSNONE: "Invalid / None",
    ELFCLASS32: "ELF32",
    ELFCLASS64: "ELF64",
}

# EI_DATA
ELFDATANONE = 0
ELFDATA2LSB = 1
ELFDATA2MSB = 2

ELF_ENCODINGS: dict[int, str] = {
    ELFDATANONE: "Invalid / None",
    ELFDATA2LSB: "Little Endian",
    ELFDATA2MSB: "Big Endian",
}

# EI_VERSION / e_version
EV_NONE = 0
EV_CURRENT = 1

ELF_VERSIONS: dict[int, str] = {
    EV_NONE: "0 (Invalid)",
    EV_CURRENT: "1 (Current)",
}

# EI_OSABI
ELF_OSABIS: dict[int, str] = {
    0: "UNIX - System V",
    1: "UNIX - HP-UX",
    2: "UNIX - NetBSD",
    3: "UNIX - GNU / Linux",
    4: "UNIX - GNU/Hurd",
    6: "UNIX - Solaris",
    7: "UNIX - AIX",
    8: "UNIX - IRIX",
    9: "UNIX - FreeBSD",
    10: "UNIX - Tru64",
    11: "Novell - Modesto",
    12: "UNIX - OpenBSD",
    13: "VMS - OpenVMS",
    14: "HP - Non-Stop Kernel",
    15: "AROS",
    16: "FenixOS",
    17: "Nuxi CloudABI",
    18: "Stratus Technologies OpenVOS",
    64: "ARM EABI",
    97: "ARM",
    255: "Standalone (Embedded) Application",
}

# e_type
ET_NONE = 0
ET_REL = 1
ET_EXEC = 2
ET_DYN = 3
ET_CORE = 4

ELF_TYPES: dict[int, str] = {
    ET_NONE: "None (No file type)",
    ET_REL: "Relocatable Object",
    ET_EXEC: "Executable",
    ET_DYN: "Shared Object",
    ET_CORE: "Core File",
}

# e_machine
ELF_MACHINES: dict[int, str] = {
    0: "None",
    1: "AT&T WE 32100",
    2: "SPARC",
    3: "x86",
    4: "Motorola 68000 (m68k)",
    5: "Motorola 88000 (m88k)",
    7: "Intel 80860",
    8: "MIPS",
    9: "IBM System/370",
    10: "MIPS RS3000 Little-Endian",
    15: "HP PA-RISC",
    18: "SPARC 32+",
    19: "Intel 80960",
    20: "PowerPC",
    21: "PowerPC64",
    22: "IBM S/390",
    23: "IBM SPU/SPC",
    36: "NEC V800",
    37: "Fujitsu FR20",
    38: "TRW RH-32",
    39: "Motorola RCE",
    40: "ARM",
    42: "Renesas / Hitachi SH (SuperH)",
    43: "SPARC V9 (64-bit)",
    44: "Siemens TriCore",
    45: "Argonaut RISC Core",
    46: "Hitachi H8/300",
    50: "Intel IA-64",
    51: "Stanford MIPS-X",
    52: "Motorola ColdFire",
    62: "x86-64",
    76: "Axis CRIS",
    83: "AVR",
    92: "OpenRISC",
    94: "Tensilica Xtensa",
    106: "Analog Devices Blackfin",
    113: "Altera Nios II",
    140: "TI C6000",
    164: "Qualcomm Hexagon",
    183: "AArch64",
    188: "Tilera TILE64",
    191: "Tilera TILE-Gx",
    224: "AMD GPU",
    243: "RISC-V",
    247: "Linux BPF",
    252: "C-SKY",
    258: "LoongArch",
}

# Program header types (p_type)
PT_TYPES: dict[int, str] = {
    0: "PT_NULL",
    1: "PT_LOAD",
    2: "PT_DYNAMIC",
    3: "PT_INTERP",
    4: "PT_NOTE",
    5: "PT_SHLIB",
    6: "PT_PHDR",
    7: "PT_TLS",
    0x6474E550: "PT_GNU_EH_FRAME",
    0x6474E551: "PT_GNU_STACK",
    0x6474E552: "PT_GNU_RELRO",
    0x6474E553: "PT_GNU_PROPERTY",
}

# Section header types (sh_type)
SHT_TYPES: dict[int, str] = {
    0: "SHT_NULL",
    1: "SHT_PROGBITS",
    2: "SHT_SYMTAB",
    3: "SHT_STRTAB",
    4: "SHT_RELA",
    5: "SHT_HASH",
    6: "SHT_DYNAMIC",
    7: "SHT_NOTE",
    8: "SHT_NOBITS",
    9: "SHT_REL",
    10: "SHT_SHLIB",
    11: "SHT_DYNSYM",
    14: "SHT_INIT_ARRAY",
    15: "SHT_FINI_ARRAY",
    16: "SHT_PREINIT_ARRAY",
    17: "SHT_GROUP",
    18: "SHT_SYMTAB_SHNDX",
    0x6FFFFFF6: "SHT_GNU_HASH",
    0x6FFFFFFE: "SHT_GNU_verneed",
    0x6FFFFFFF: "SHT_GNU_versym",
}

# Dynamic tags (d_tag)
DT_NEEDED = 1
DT_STRTAB = 5
DT_SYMTAB = 6
DT_STRSZ = 10
DT_SONAME = 14
DT_RPATH = 15
DT_RUNPATH = 29
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB

# Symbol binding & type
STB_NAMES: dict[int, str] = {
    0: "LOCAL",
    1: "GLOBAL",
    2: "WEAK",
}

STT_NAMES: dict[int, str] = {
    0: "NOTYPE",
    1: "OBJECT",
    2: "FUNC",
    3: "SECTION",
    4: "FILE",
    5: "COMMON",
    6: "TLS",
    10: "GNU_IFUNC",
}


def describe_machine(machine_id: int) -> tuple[str, bool]:
    """Return (readable_name, is_known) for an e_machine value."""
    if machine_id in ELF_MACHINES:
        return ELF_MACHINES[machine_id], True
    return f"Unknown (0x{machine_id:04x})", False


def describe_file_type(e_type: int) -> tuple[str, bool]:
    """Return (readable_name, is_known_standard) for an e_type value."""
    if e_type in ELF_TYPES:
        return ELF_TYPES[e_type], True
    if 0xFE00 <= e_type <= 0xFEFF:
        return f"OS-Specific (0x{e_type:04x})", False
    if 0xFF00 <= e_type <= 0xFFFF:
        return f"Processor-Specific (0x{e_type:04x})", False
    return f"Unsupported / Unknown (0x{e_type:04x})", False


def describe_osabi(osabi: int) -> str:
    """Return human-readable OS ABI name."""
    return ELF_OSABIS.get(osabi, f"Unknown (0x{osabi:02x})")


def describe_program_type(p_type: int) -> str:
    if p_type in PT_TYPES:
        return PT_TYPES[p_type]
    if 0x60000000 <= p_type <= 0x6FFFFFFF:
        return f"PT_LOOS+0x{p_type - 0x60000000:x}"
    if 0x70000000 <= p_type <= 0x7FFFFFFF:
        return f"PT_LOPROC+0x{p_type - 0x70000000:x}"
    return f"0x{p_type:08x}"


def describe_section_type(sh_type: int) -> str:
    if sh_type in SHT_TYPES:
        return SHT_TYPES[sh_type]
    if 0x60000000 <= sh_type <= 0x6FFFFFFF:
        return f"SHT_LOOS+0x{sh_type - 0x60000000:x}"
    if 0x70000000 <= sh_type <= 0x7FFFFFFF:
        return f"SHT_LOPROC+0x{sh_type - 0x70000000:x}"
    return f"0x{sh_type:08x}"


def format_program_flags(p_flags: int) -> str:
    r = "R" if (p_flags & 0x4) else "-"
    w = "W" if (p_flags & 0x2) else "-"
    x = "E" if (p_flags & 0x1) else "-"
    return f"{r}{w}{x}"


def format_section_flags(sh_flags: int) -> str:
    flags: list[str] = []
    if sh_flags & 0x1:
        flags.append("W")
    if sh_flags & 0x2:
        flags.append("A")
    if sh_flags & 0x4:
        flags.append("X")
    if sh_flags & 0x10:
        flags.append("M")
    if sh_flags & 0x20:
        flags.append("S")
    if sh_flags & 0x40:
        flags.append("I")
    return "".join(flags) or "-"
