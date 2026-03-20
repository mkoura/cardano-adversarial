# cardano-adversarial

Adversarial/fuzz testing library for `cardano-node`. Generates structurally
invalid Cardano transactions and submits them via a running cluster to verify
the node rejects them correctly — and never silently accepts malformed data.

## Motivation

**Poison Piggy (November 2025):** a stake delegation certificate with a 56-byte
pool ID hash (expected: 28 bytes) was silently truncated instead of rejected,
causing a ~16-minute consensus split. This library can reproduce that exact
incident and systematically sweep the full class of hash-size validation bugs
across every certificate type and transaction field.

## Installation

Requires Python 3.12+. Always use the project venv.

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

Optional extras:

```bash
.venv/bin/pip install -e ".[docs]"   # Sphinx documentation
.venv/bin/pip install -e ".[lint]"   # ruff + mypy + pre-commit
```

## Running tests

Offline unit tests — no running node required:

```bash
.venv/bin/pytest tests/ -v
```

## Usage

```python
from cardano_adversarial.fuzzing.harness import FuzzHarness, FuzzConfig
from cardano_adversarial.generators import certificates, fee

cfg = FuzzConfig(funded_addr=funded_addr, output_dir=tmp_path)
harness = FuzzHarness(cluster, cfg)
report = harness.run(
    [certificates.CertificatesGenerator, fee.FeeGenerator],
    n_iterations=50,
)
print(report.to_markdown_summary())
assert not report.interesting_events()
```

`cluster` and `funded_addr` come from `cardano-node-tests`'
`ClusterManager` fixture, exactly as in `test_tx_basic.py`.

### Reproducing Poison Piggy exactly

```python
from cardano_adversarial.generators.certificates import poison_piggy
import os

mutated_cbor = poison_piggy(seed_cbor, pool_hash=os.urandom(28) * 2)  # 56 bytes
```

## Module overview

```
cardano_adversarial/
  adapter.py          NodeAdapter — ClusterLib facade (submit_raw, get_utxos, …)
  mutators/
    cbor_mutator.py   Pure CBOR surgery (cbor2 only)
    tx_mutator.py     cbor_from_signed_tx_file helper
  generators/
    base.py           InvalidTxSpec + InvalidTxGenerator ABC
    fee.py            Zero / overflow / below-minimum fee
    inputs.py         Nonexistent UTxO, empty inputs, duplicate
    signatures.py     Missing / wrong / corrupt witness
    validity.py       Expired TTL, invalid validity interval
    size.py           Oversized tx, boundary+1
    mint.py           Missing policy script, wrong-size policy hash
    collateral.py     Missing / nonexistent collateral
    metadata.py       Deep nesting, negative label, oversized value
    certificates.py   Poison Piggy + all cert hash-size variants
    hashes.py         Systematic wrong-size sweep of every hash field
  fuzzing/
    harness.py        FuzzHarness + FuzzConfig (orchestrates the loop)
    corpus.py         Seed corpus as JSONL
    strategies.py     Hypothesis stateful machine (PoisonPiggyMachine)
  observation/
    recorder.py       NodeResponseRecorder → JSONL log, FuzzEvent
    reporter.py       FuzzReport + to_markdown_summary()
```

## Adding a new generator

1. Create `cardano_adversarial/generators/<name>.py`.
2. Subclass `InvalidTxGenerator` and implement `generate(seed_cbor) -> Iterator[InvalidTxSpec]`.
3. Use `cbor_mutator` helpers for CBOR surgery; never call the node inside `generate()`.
4. Add offline tests to `tests/test_generators.py`.
5. Register in `FuzzHarness.run()` or pass as a `generators=` argument.

Or use the scaffold command: `/add-generator <name>`

## Conway transaction body map keys

| Key | Field |
|-----|-------|
| 0 | inputs |
| 1 | outputs |
| 2 | fee |
| 3 | ttl |
| 4 | certificates |
| 5 | withdrawals |
| 7 | auxiliary_data_hash |
| 8 | validity_start_interval |
| 9 | mint |
| 11 | script_data_hash |
| 14 | collateral |
| 17 | collateral_return |
| 19 | reference_inputs |

## Rejection pattern mapping

| stderr substring | Category |
|---|---|
| `ValueNotConserved` | value_not_conserved |
| `BadInputsUTxO` | bad_inputs |
| `InvalidWitnesses` | invalid_witnesses |
| `FeeTooSmallUTxO` | fee_too_small |
| `OutsideValidityIntervalUTxO` | outside_validity_interval |
| `ExceededMemBound` | exceeded_size |
| `MissingScriptWitnessesUTxO` | missing_script_witness |
| `ConwayCertFailure` | cert_failure |

## Dependency repos

| Repo | Path | Role |
|---|---|---|
| cardano-clusterlib | <https://github.com/input-output-hk/cardano-clusterlib-py> | Node comms, tx building |
| PyCardano | <https://github.com/Python-Cardano/pycardano> | CBOR tx construction |
| cardano-node-tests | <https://github.com/IntersectMBO/cardano-node-tests> | Integration test suite |
