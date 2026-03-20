---
description: "Scaffold a new invalid transaction generator"
argument-hint: "<generator-name>"
allowed-tools: ["Read", "Write", "Bash", "Glob"]
---

Scaffold a new generator module for `cardano-adversarial`.

**Generator name:** `$ARGUMENTS`

## Steps

1. **Derive paths** from the argument:
   - Module file: `cardano_adversarial/generators/<name>.py`
   - Test additions: `tests/test_generators.py`

2. **Create the generator module** following this pattern:
   ```python
   """<Name> violation generators."""
   from __future__ import annotations
   from typing import Iterator
   from cardano_adversarial.generators.base import InvalidTxGenerator, InvalidTxSpec, SeedCbor
   from cardano_adversarial.mutators.cbor_mutator import set_body_field

   class <Name>Generator(InvalidTxGenerator):
       """Generates transactions with invalid <name> fields."""

       def generate(self, seed_cbor: SeedCbor) -> Iterator[InvalidTxSpec]:
           yield InvalidTxSpec(
               category="<name>_violation",
               subcategory="<variant>",
               raw_cbor=...,
               description="...",
               expected_rejection=None,
           )
   ```
   Rules:
   - Only use `cbor_mutator` helpers and `cbor2` — no node calls inside `generate()`.
   - Never raise; yield as many `InvalidTxSpec` variants as make sense.
   - Use Conway body map keys from CLAUDE.md.

3. **Add offline tests** in `tests/test_generators.py`:
   - Import the new generator class.
   - Write a `test_<name>_generator()` function using `_make_seed_tx()` and `_make_mock_adapter()`.
   - Assert at least one spec is yielded and call `_check_specs(specs)`.

4. **Run the tests** to verify:
   ```bash
   .venv/bin/pytest tests/test_generators.py -v -k <name>
   ```

5. Report what was created and the test result.
