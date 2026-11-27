# Contributing

Contributions are welcome. Please keep the project zero-dependency at runtime
and support Python 3.9 through 3.13.

## Required checks

Run these before submitting a change:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 examples/basic_upload.py
PYTHONPATH=src python3 examples/header_security.py
PYTHONPATH=src python3 examples/polyglot_scan.py
python3 -m build
python3 scripts/check_dist.py dist
```

## Security invariants

- Never trust a browser-supplied MIME type, extension, or filename by itself.
- Keep parsing bounded and linear in attacker-controlled input length.
- Do not scan unbounded files in a way that creates quadratic behavior.
- Preserve fail-closed behavior when findings are capped or suppressed.
- Do not mutate caller-owned byte containers or policy objects.
- Keep terminal output neutralized for control and Unicode formatting characters.
- Add regression tests for every security fix.

## Style

The project uses only the Python standard library at runtime. Public objects are
immutable and typed. Errors use stable `PYMIMECAGE_*` codes. Keep documentation
and examples ASCII-only unless a test deliberately exercises Unicode input.
