"""Command-line interface for elf-header-dump."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from elf_header_dump import __version__
from elf_header_dump.errors import ElfDumpError, ExitCode
from elf_header_dump.formatters import (
    format_batch_human,
    format_batch_json,
    format_hex_dump,
    format_human,
    format_json,
)
from elf_header_dump.models import ElfAnalysisResult
from elf_header_dump.parser import ParseOptions, discover_elf_files, parse_elf_file


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="elf-header-dump",
        description=(
            "Inspect ELF32/ELF64 headers, architecture, endianness, offsets, and optional "
            "program/section/dynamic/symbol metadata without executing binaries."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  elf-header-dump ./binary\n"
            "  elf-header-dump ./binary --verbose\n"
            "  elf-header-dump ./binary --format json\n"
            "  elf-header-dump ./binary --hex\n"
            "  elf-header-dump ./directory --recursive\n"
            "  elf-header-dump --version\n"
        ),
    )
    parser.add_argument(
        "target",
        nargs="?",
        type=Path,
        help="Path to an ELF binary or directory (with --recursive).",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show detailed ELF header fields and optional program/section/dynamic/symbol tables.",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format: 'text' (default) or 'json'.",
    )
    parser.add_argument(
        "--hex",
        action="store_true",
        help="Include raw hexadecimal dump of the ELF header bytes.",
    )
    parser.add_argument(
        "-r",
        "--recursive",
        action="store_true",
        help="Recursively scan a directory for ELF binaries.",
    )
    parser.add_argument(
        "--strict-offsets",
        action="store_true",
        help="Treat out-of-bounds program/section header offsets as fatal errors.",
    )
    parser.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Allow following symbolic links.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning an ExitCode integer."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.target is None:
        parser.print_help()
        return int(ExitCode.USAGE_OR_INPUT_ERROR)

    opts = ParseOptions(
        include_advanced=args.verbose or args.format == "json",
        strict_offsets=args.strict_offsets,
        follow_symlinks=args.follow_symlinks,
    )

    try:
        target: Path = args.target
        if target.is_dir():
            files = discover_elf_files(
                target, recursive=args.recursive, follow_symlinks=args.follow_symlinks
            )
            results: list[ElfAnalysisResult] = []
            failures: list[dict[str, str]] = []
            for fpath in files:
                try:
                    results.append(parse_elf_file(fpath, opts))
                except ElfDumpError as exc:
                    failures.append({"file": str(fpath), "error": str(exc)})

            if args.format == "json":
                print(format_batch_json(results, failures))
            else:
                print(
                    format_batch_human(
                        results, failures, verbose=args.verbose, include_hex=args.hex
                    )
                )

            if failures and not results:
                return int(ExitCode.INVALID_ELF_ERROR)
            if failures:
                return int(ExitCode.PARTIAL_BATCH_FAILURE)
            return int(ExitCode.SUCCESS)

        result = parse_elf_file(target, opts)
        if args.format == "json":
            print(format_json(result))
        elif args.hex and not args.verbose:
            print(format_human(result, verbose=False, include_hex=False))
            print("")
            print(format_hex_dump(result.raw_header_bytes, result.header.ident.class_name))
        else:
            print(format_human(result, verbose=args.verbose, include_hex=args.hex))

        if args.strict_offsets and result.offset_errors:
            return int(ExitCode.INVALID_ELF_ERROR)
        return int(ExitCode.SUCCESS)

    except ElfDumpError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return int(exc.exit_code)
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return int(ExitCode.RUNTIME_ERROR)
    except Exception as exc:  # pragma: no cover - defensive catch
        print(f"Unexpected error: {exc}", file=sys.stderr)
        return int(ExitCode.RUNTIME_ERROR)
