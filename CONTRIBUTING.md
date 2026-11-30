# Contributing to CloakVault

Contributions — especially new checksum-verified detectors, document format handlers, and test cases — are welcome!

## Development Setup
```bash
git clone https://github.com/Andacbasaran/CloakVault.git
cd CloakVault
python3 -m pip install -e ".[dev,full]"
python3 -m unittest discover -s tests -v
```

## Guidelines
- Keep the core engine (`detectors.py`, `engine.py`, `vault.py`, `cli.py`, `server.py`) **zero-dependency pure Python 3.10+**.
- Prefer algorithmic validation (checksums/format checks) over loose regexes to keep false positives near zero.
- Add unit tests for every new detector or file handler.
