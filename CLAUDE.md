# cardano-adversarial

Adversarial/fuzz testing library for `cardano-node`. Generates structurally
invalid Cardano transactions and submits them via a running cluster to verify
the node rejects them correctly — and never silently accepts malformed data.

## Key motivation

**Poison Piggy (Nov 2025):** a stake delegation certificate with a 56-byte pool
ID hash (expected: 28 bytes) was silently truncated instead of rejected, causing
a 16-minute consensus split. This library can reproduce and systematically extend
that class of bug.

## Environment setup

Always use the project venv — never install into system Python.

```bash
# First time
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

# Run offline unit tests (no node needed)
.venv/bin/pytest tests/ -v
```

## Dependency repos (read-only)

| Repo | Path | Role |
|---|---|---|
| cardano-clusterlib | <https://github.com/input-output-hk/cardano-clusterlib-py> | Node comms, tx building |
| PyCardano | <https://github.com/Python-Cardano/pycardano> | CBOR tx construction |
| cardano-node-tests | <https://github.com/IntersectMBO/cardano-node-tests> | Integration test suite |

## Module map

```
cardano_adversarial/
  adapter.py          NodeAdapter — ClusterLib facade (submit_raw, get_utxos, etc.)
  mutators/
    cbor_mutator.py   Pure CBOR surgery (cbor2 only). set_body_field, replace_bytes_at_path, flip_bits, …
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
3. Use `cbor_mutator` helpers for surgery; never call the node inside `generate()`.
4. Add offline tests to `tests/test_generators.py`.
5. Register in `FuzzHarness.run()` call-sites or pass directly as a `generators=` arg.

Or use: `/add-generator <name>`

## Conway transaction body map keys

```
0=inputs  1=outputs  2=fee  3=ttl  4=certificates  5=withdrawals
7=auxiliary_data_hash  8=validity_start_interval  9=mint
11=script_data_hash  14=collateral  17=collateral_return  19=reference_inputs
```

## Rejection pattern mapping (recorder.py)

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

## Integration with cardano-node-tests

```python
from cardano_adversarial.fuzzing.harness import FuzzHarness, FuzzConfig
from cardano_adversarial.generators import certificates, fee

cfg = FuzzConfig(funded_addr=funded_addr, output_dir=tmp_path)
harness = FuzzHarness(cluster, cfg)
report = harness.run([certificates.CertificatesGenerator], n_iterations=20)
assert not report.interesting_events()
```

The `cluster` fixture and `funded_addr` come from `cluster_management.ClusterManager`
exactly as in `test_tx_basic.py`.
