# Contributing

Only original code and synthetic invented fixtures. Never commit real SAP exports, transport identifiers, files, logs, configuration, credentials or employer/customer material. The tool must remain offline, detached-copy only and read-only toward input parcels.

Run `python3 -m unittest discover -s tests -v` and `python3 -B examples/demo.py` from the source directory. New supported behavior needs a regression case; avoid new SAP functionality outside this explicit file-pair contract.

Build the wheel and source distribution with the standard Python build front end (installing build-only packages may require package index access), or `uv build`. The resulting package has no runtime dependencies. Install the wheel into a fresh venv with `python -m pip install --no-index --no-deps /path/to/wheel` and verify `python -m pip check`, CLI help/version, and the installed smoke test.

GitHub Actions tests Python 3.11 and 3.14 on Linux and macOS. The package check builds and installs from a clean venv and exercises a synthetic handoff. Running local tests on one OS is not a claim of all-platform certification.
