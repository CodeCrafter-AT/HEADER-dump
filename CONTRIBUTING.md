# Contributing

1. Clone the repository and ensure Python 3.10+ is available.
2. Run the test suite:
   ```bash
   PYTHONPATH=src python3 -m unittest discover -s tests -v
   ```
3. Add new architecture IDs, OS ABIs, or section/program constants in `src/elf_header_dump/constants.py` and cover them with tests in `tests/`.
4. Keep `parser.py` free of CLI dependencies and preserve all offset/bounds validations.
