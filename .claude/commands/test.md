---
description: "Run the offline unit tests (no node required)"
allowed-tools: ["Bash"]
---

Run the offline unit tests for `cardano-adversarial` using the project venv.

```bash
cd /home/martink/Source/repos/pycardano_workspace
.venv/bin/pytest tests/test_cbor_mutator.py tests/test_generators.py -v 2>&1
```

If the venv does not exist yet, create it first:
```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]" -q
```

Report the number of passed/failed tests and any failures with their tracebacks.
