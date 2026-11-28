"""Explicit exceptions and exit codes for elf-header-dump."""

from __future__ import annotations

from enum import IntEnum


class ExitCode(IntEnum):
    """CLI exit codes."""

    SUCCESS = 0
    RUNTIME_ERROR = 1
    USAGE_OR_INPUT_ERROR = 2
    INVALID_ELF_ERROR = 3
    PARTIAL_BATCH_FAILURE = 4


class ElfDumpError(Exception):
    """Base exception for all elf-header-dump errors."""

    exit_code: ExitCode = ExitCode.RUNTIME_ERROR


class InputPathError(ElfDumpError):
    """Raised when an input file or directory is missing, unreadable, or invalid."""

    exit_code = ExitCode.USAGE_OR_INPUT_ERROR


class InvalidMagicError(ElfDumpError):
    """Raised when a file does not start with the 4-byte ELF magic signature."""

    exit_code = ExitCode.INVALID_ELF_ERROR


class TruncatedHeaderError(ElfDumpError):
    """Raised when the file is too small to contain the ELF identification or class header."""

    exit_code = ExitCode.INVALID_ELF_ERROR


class UnsupportedFormatError(ElfDumpError):
    """Raised when ELF class, data encoding, or header format is unsupported."""

    exit_code = ExitCode.INVALID_ELF_ERROR


class InvalidOffsetError(ElfDumpError):
    """Raised when ELF header offsets or entry bounds exceed the file or limits."""

    exit_code = ExitCode.INVALID_ELF_ERROR


class ResourceLimitError(ElfDumpError):
    """Raised when metadata tables exceed safe memory/count bounds."""

    exit_code = ExitCode.INVALID_ELF_ERROR
