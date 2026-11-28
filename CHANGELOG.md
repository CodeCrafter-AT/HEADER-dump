# Changelog

## [0.1.0] - 2026-11-27

### Added
- Initial release of `elf-header-dump`.
- ELF32 (52-byte) and ELF64 (64-byte) header parsing in both Little Endian and Big Endian.
- Full `e_ident` and header field extraction, offset validation, and architecture/ABI/type mapping.
- Optional bounded inspection of program headers, section headers, `PT_INTERP`, `.dynamic`, and `.symtab`/`.dynsym`.
- Text, `--verbose`, `--format json`, `--hex`, and `--recursive` CLI modes with explicit exit codes.
- Comprehensive ELF32/ELF64 LE/BE and malformed-input test suite.
