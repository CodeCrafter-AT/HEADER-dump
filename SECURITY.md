# Security Policy

## Defensive Guarantees

- **No Binary Execution**: Input files are opened strictly in read-only binary mode (`"rb"`); `elf-header-dump` never executes or `dlopen()`s inspected binaries.
- **Bounded Reads & Memory Caps**: Header parsing reads at most 52 or 64 bytes. Optional metadata inspection caps `max_program_headers` (2,048), `max_section_headers` (16,384), `max_string_table_bytes` (16 MiB), and `max_symbol_entries` (100,000).
- **Offset & Bounds Validation**: Every table offset (`e_phoff`, `e_shoff`), entry size (`e_phentsize`, `e_shentsize`), and string table index (`e_shstrndx`) is validated against file size before reading.
- **Symlink Protection**: Symlinks are refused by default (`follow_symlinks=False`) to prevent unexpected traversal outside target directories.
- **Zero External Runtime Dependencies**: Uses only the Python standard library.

## Reporting Vulnerabilities

Please report parser panics, integer/offset edge cases, or excessive-allocation bugs with a minimal binary sample or hex snippet.
