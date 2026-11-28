"""Purpose-built ELF32 and ELF64 (little-endian and big-endian) binary fixture builder."""

from __future__ import annotations

import struct

from elf_header_dump.constants import (
    DT_NEEDED,
    DT_RUNPATH,
    DT_SONAME,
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
    ELF_MAGIC,
    ET_DYN,
    EV_CURRENT,
)


def build_elf_header_bytes(
    *,
    is_64bit: bool = True,
    little_endian: bool = True,
    ei_version: int = EV_CURRENT,
    ei_osabi: int = 3,
    ei_abiversion: int = 0,
    e_type: int = ET_DYN,
    e_machine: int = 62,
    e_version: int = EV_CURRENT,
    e_entry: int = 0,
    e_phoff: int = 0,
    e_shoff: int = 0,
    e_flags: int = 0,
    e_ehsize: int | None = None,
    e_phentsize: int | None = None,
    e_phnum: int = 0,
    e_shentsize: int | None = None,
    e_shnum: int = 0,
    e_shstrndx: int = 0,
) -> bytes:
    """Construct exact 52-byte ELF32 or 64-byte ELF64 header bytes."""
    ei_class = ELFCLASS64 if is_64bit else ELFCLASS32
    ei_data = ELFDATA2LSB if little_endian else ELFDATA2MSB
    ident = ELF_MAGIC + bytes([ei_class, ei_data, ei_version, ei_osabi, ei_abiversion]) + (b"\x00" * 7)

    ehsize = e_ehsize if e_ehsize is not None else (ELF64_EHDR_SIZE if is_64bit else ELF32_EHDR_SIZE)
    phentsize = e_phentsize if e_phentsize is not None else (ELF64_PHDR_SIZE if is_64bit else ELF32_PHDR_SIZE)
    shentsize = shentsize = e_shentsize if e_shentsize is not None else (ELF64_SHDR_SIZE if is_64bit else ELF32_SHDR_SIZE)

    endian = "<" if little_endian else ">"
    fmt = f"{endian}{'HHIQQQIHHHHHH' if is_64bit else 'HHIIIIIHHHHHH'}"
    rest = struct.pack(
        fmt,
        e_type,
        e_machine,
        e_version,
        e_entry,
        e_phoff,
        e_shoff,
        e_flags,
        ehsize,
        phentsize,
        e_phnum,
        shentsize,
        e_shnum,
        e_shstrndx,
    )
    return ident + rest


def build_rich_elf64_le(
    *,
    e_type: int = ET_DYN,
    e_machine: int = 62,
    e_entry: int = 0x401000,
    interpreter: str = "/lib64/ld-linux-x86-64.so.2",
    needed: tuple[str, ...] = ("libc.so.6", "libm.so.6"),
    soname: str = "libdemo.so.1",
    runpath: str = "/opt/demo/lib",
    symbol_names: tuple[str, ...] = ("main", "helper_fn"),
) -> bytes:
    """Build a realistic ELF64 LE binary with phdrs, shdrs, PT_INTERP, .dynamic, and .dynsym."""
    blob = bytearray(b"\x00" * ELF64_EHDR_SIZE)

    # 1. Interpreter string
    interp_off = len(blob)
    interp_bytes = interpreter.encode("utf-8") + b"\x00"
    blob.extend(interp_bytes)

    # 2. .dynstr
    dynstr_off = len(blob)
    dynstr = bytearray(b"\x00")
    str_offsets: dict[str, int] = {}
    for s in [soname, *needed, runpath, *symbol_names]:
        if s not in str_offsets:
            str_offsets[s] = len(dynstr)
            dynstr.extend(s.encode("utf-8") + b"\x00")
    blob.extend(dynstr)

    # 3. .dynamic
    while len(blob) % 8 != 0:
        blob.append(0)
    dyn_off = len(blob)
    dyn_entries: list[tuple[int, int]] = [(DT_SONAME, str_offsets[soname])]
    for lib in needed:
        dyn_entries.append((DT_NEEDED, str_offsets[lib]))
    dyn_entries.append((DT_RUNPATH, str_offsets[runpath]))
    dyn_entries.append((0, 0))  # DT_NULL
    for tag, val in dyn_entries:
        blob.extend(struct.pack("<qQ", tag, val))
    dyn_size = len(dyn_entries) * 16

    # 4. .dynsym (null entry + symbol_names)
    while len(blob) % 8 != 0:
        blob.append(0)
    dynsym_off = len(blob)
    # STN_UNDEF
    blob.extend(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0))
    for idx, sym in enumerate(symbol_names, start=1):
        # st_info: STB_GLOBAL (1) << 4 | STT_FUNC (2) = 0x12
        blob.extend(struct.pack("<IBBHQQ", str_offsets[sym], 0x12, 0, 1, e_entry + idx * 0x20, 16))
    dynsym_size = (1 + len(symbol_names)) * 24

    # 5. .shstrtab
    shstr_off = len(blob)
    sec_names = ["", ".interp", ".dynstr", ".dynamic", ".dynsym", ".shstrtab"]
    shstr = bytearray()
    sec_name_idx: dict[str, int] = {}
    for name in sec_names:
        sec_name_idx[name] = len(shstr)
        shstr.extend(name.encode("utf-8") + b"\x00")
    blob.extend(shstr)

    # 6. Program headers: PT_LOAD, PT_INTERP, PT_DYNAMIC
    while len(blob) % 8 != 0:
        blob.append(0)
    phoff = len(blob)
    # PT_LOAD (1), PF_R|PF_X (5)
    blob.extend(struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, len(blob), len(blob), 0x1000))
    # PT_INTERP (3), PF_R (4)
    blob.extend(
        struct.pack(
            "<IIQQQQQQ", 3, 4, interp_off, 0x400000 + interp_off, 0x400000 + interp_off, len(interp_bytes), len(interp_bytes), 1
        )
    )
    # PT_DYNAMIC (2), PF_R|PF_W (6)
    blob.extend(
        struct.pack(
            "<IIQQQQQQ", 2, 6, dyn_off, 0x400000 + dyn_off, 0x400000 + dyn_off, dyn_size, dyn_size, 8
        )
    )

    # 7. Section headers
    shoff = len(blob)
    # 0: SHT_NULL
    blob.extend(struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    # 1: .interp (SHT_PROGBITS=1, SHF_ALLOC=2)
    blob.extend(struct.pack("<IIQQQQIIQQ", sec_name_idx[".interp"], 1, 2, 0x400000 + interp_off, interp_off, len(interp_bytes), 0, 0, 1, 0))
    # 2: .dynstr (SHT_STRTAB=3, SHF_ALLOC=2)
    blob.extend(struct.pack("<IIQQQQIIQQ", sec_name_idx[".dynstr"], 3, 2, 0x400000 + dynstr_off, dynstr_off, len(dynstr), 0, 0, 1, 0))
    # 3: .dynamic (SHT_DYNAMIC=6, SHF_WRITE|SHF_ALLOC=3, link=2 (.dynstr))
    blob.extend(struct.pack("<IIQQQQIIQQ", sec_name_idx[".dynamic"], 6, 3, 0x400000 + dyn_off, dyn_off, dyn_size, 2, 0, 8, 16))
    # 4: .dynsym (SHT_DYNSYM=11, SHF_ALLOC=2, link=2 (.dynstr))
    blob.extend(struct.pack("<IIQQQQIIQQ", sec_name_idx[".dynsym"], 11, 2, 0x400000 + dynsym_off, dynsym_off, dynsym_size, 2, 1, 8, 24))
    # 5: .shstrtab (SHT_STRTAB=3)
    blob.extend(struct.pack("<IIQQQQIIQQ", sec_name_idx[".shstrtab"], 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0))

    ehdr = build_elf_header_bytes(
        is_64bit=True,
        little_endian=True,
        e_type=e_type,
        e_machine=e_machine,
        e_entry=e_entry,
        e_phoff=phoff,
        e_shoff=shoff,
        e_phnum=3,
        e_shnum=6,
        e_shstrndx=5,
    )
    blob[:ELF64_EHDR_SIZE] = ehdr
    return bytes(blob)
