"""Module entry point for ``python -m elf_header_dump``."""

import sys

from elf_header_dump.cli import main

if __name__ == "__main__":
    sys.exit(main())
