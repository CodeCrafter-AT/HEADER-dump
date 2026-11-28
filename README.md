# elf-header-dump

A lightweight, zero-dependency Python 3 command-line utility that safely parses and displays **ELF32** and **ELF64** (little-endian and big-endian) headers and optional program/section/dynamic/symbol metadata without executing the inspected binary.

## Features

- **Full ELF32 & ELF64 Support**: Respects exact class header layouts (**52 bytes** for ELF32, **64 bytes** for ELF64) in both **Little Endian** (`ELFDATA2LSB`) and **Big Endian** (`ELFDATA2MSB`).
- **Complete `e_ident` & Header Extraction**: Magic verification, class, data encoding, ELF version, OS ABI, ABI version, file type (`ET_REL`, `ET_EXEC`, `ET_DYN`, `ET_CORE`, OS/proc-specific), machine architecture (both numeric ID and name), entry point, program/section header offsets and counts, processor flags, and `e_shstrndx`.
- **Architecture Coverage**: Recognizes x86, x86-64, ARM, AArch64, MIPS, PowerPC, PowerPC64, RISC-V, SPARC / SPARC V9, S/390, SuperH, IA-64, LoongArch, BPF, and more — while displaying unknown architecture IDs safely without crashing.
- **Validation & Safety**: Verifies ELF magic, truncated headers, header sizes, and program/section table bounds without reading entire large binaries into memory.
- **Optional Advanced Inspection (`--verbose` / `--format json`)**: Program headers, `PT_INTERP` interpreter path, section headers, `.dynamic` linking metadata (`DT_SONAME`, `DT_NEEDED`, `DT_RPATH`, `DT_RUNPATH`, flags), and bounded `.symtab` / `.dynsym` symbol-table overviews.
- **Multiple Output Modes**: Clean human-readable report, detailed `--verbose` report, JSON (`--format json`), raw header hexadecimal + ASCII dump (`--hex`), and recursive directory scanning (`--recursive`).

## Installation

Requires **Python 3.10+** and has **zero external runtime dependencies**.

```bash
pip install --no-build-isolation -e .

# Or run directly from the repository root
PYTHONPATH=src python3 -m elf_header_dump --help
```

## Usage

```bash
elf-header-dump ./binary
elf-header-dump ./binary --verbose
elf-header-dump ./binary --format json
elf-header-dump ./binary --hex
elf-header-dump ./directory --recursive
elf-header-dump --version
```

### Additional Flags

- `--strict-offsets`: Fail with exit code `3` if program/section header offsets or sizes exceed file bounds.
- `--follow-symlinks`: Allow following symbolic links during inspection or recursive scans.

## Sample Output

### Default Output

```text
ELF Binary Analysis

File: example_binary
Format: ELF64
Architecture: x86-64 (62 / 0x003e)
Endianness: Little Endian
Type: Shared Object
Entry Point: 0x0000000000401000
```

### Raw Hex Output (`--hex`)

```text
Raw ELF Header Hex Dump (52 bytes, ELF32):
  0x0000:  7f 45 4c 46 01 01 01 03  00 00 00 00 00 00 00 00  |.ELF............|
  0x0010:  02 00 28 00 01 00 00 00  00 00 00 00 00 00 00 00  |..(.............|
  0x0020:  00 00 00 00 00 00 00 00  34 00 20 00 00 00 28 00  |........4. ...(.|
  0x0030:  00 00 00 00                                       |....|
```

## Supported Architectures

Built-in readable mappings include (among 45+ standard `e_machine` IDs):
- x86 (`3`), x86-64 (`62`)
- ARM (`40`), AArch64 (`183`)
- MIPS (`8`, `10`)
- PowerPC (`20`), PowerPC64 (`21`)
- RISC-V (`243`)
- SPARC (`2`), SPARC 32+ (`18`), SPARC V9 64-bit (`43`)
- IBM S/390 (`22`), SuperH (`42`), IA-64 (`50`), Linux BPF (`247`), LoongArch (`258`)

Any unknown numeric `e_machine` ID is rendered as `Unknown (0x....)` with a header warning.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Unexpected runtime error |
| `2` | Invalid CLI usage or input path error |
| `3` | Invalid ELF magic, truncated header, unsupported class/encoding, or strict offset failure |
| `4` | Partial batch failure during directory scanning |

## Testing

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

When GNU/LLVM `readelf` is available on the host, the test suite also cross-checks `readelf -h` output; on systems without `readelf` (such as macOS by default), that comparison test is skipped.

## Limitations

- Not a disassembler or decompiler: inspects ELF headers and bounded metadata tables only.
- Extended ELF section numbering (`SHN_XINDEX` / `e_shnum == 0` with count in section 0 `sh_size`) is not expanded beyond standard 16-bit header counts.
- `PT_DYNAMIC` inspection relies on `SHT_DYNAMIC` section headers; stripped binaries lacking section headers will still display `PT_INTERP` and program headers but not `.dynamic`/symbol tables.
