"""Offline unit tests for all generators — no node required.

Each generator is instantiated with stub cluster/adapter objects and fed
a minimal but structurally valid transaction CBOR. We verify that:
  - At least one InvalidTxSpec is yielded
  - Every spec has non-empty raw_cbor
  - The CBOR is parseable (cbor2.loads succeeds)
  - category and subcategory are non-empty strings
"""

from __future__ import annotations

import os
from typing import Any
from unittest.mock import MagicMock

import cbor2

from cardano_adversarial.generators.base import InvalidTxSpec
from cardano_adversarial.generators.certificates import CertificatesGenerator
from cardano_adversarial.generators.certificates import poison_piggy
from cardano_adversarial.generators.collateral import CollateralGenerator
from cardano_adversarial.generators.fee import FeeGenerator
from cardano_adversarial.generators.hashes import HashesGenerator
from cardano_adversarial.generators.inputs import InputsGenerator
from cardano_adversarial.generators.metadata import MetadataGenerator
from cardano_adversarial.generators.mint import MintGenerator
from cardano_adversarial.generators.signatures import SignaturesGenerator
from cardano_adversarial.generators.size import SizeGenerator
from cardano_adversarial.generators.validity import ValidityGenerator

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_seed_tx(with_cert: bool = False) -> bytes:
    """Build a minimal Conway-like transaction CBOR."""
    cert = [2, [0, os.urandom(28)], os.urandom(28)]
    body: dict[int, Any] = {
        0: [[os.urandom(32), 0]],  # inputs
        1: [[b"\x60" + os.urandom(28), 2_000_000]],  # outputs
        2: 200_000,  # fee
        3: 9_999_999,  # ttl
    }
    if with_cert:
        body[4] = [cert]
    witnesses = {
        0: [[os.urandom(32), os.urandom(64)]],
    }
    return cbor2.dumps([body, witnesses, True, None])


def _make_mock_adapter(slot: int = 100_000, max_tx_size: int = 16_384):
    adapter = MagicMock()
    adapter.current_slot = slot
    adapter.protocol_params = {"maxTxSize": max_tx_size}
    return adapter


def _make_mock_cluster():
    return MagicMock()


def _check_specs(specs: list[InvalidTxSpec]) -> None:
    assert specs, "Generator must yield at least one spec"
    for spec in specs:
        assert spec.category, "category must be non-empty"
        assert spec.subcategory, "subcategory must be non-empty"
        assert isinstance(spec.raw_cbor, bytes), "raw_cbor must be bytes"
        assert spec.raw_cbor, "raw_cbor must not be empty"
        # CBOR must be parseable
        decoded = cbor2.loads(spec.raw_cbor)
        assert isinstance(decoded, (list, tuple)), "CBOR must decode to an array"


# ---------------------------------------------------------------------------
# Generator tests
# ---------------------------------------------------------------------------


def test_fee_generator():
    seed = _make_seed_tx()
    gen = FeeGenerator(_make_mock_cluster(), _make_mock_adapter())
    specs = list(gen.generate(seed))
    _check_specs(specs)
    subcats = {s.subcategory for s in specs}
    assert "zero_fee" in subcats
    assert "fee_overflow_uint64max" in subcats


def test_inputs_generator():
    seed = _make_seed_tx()
    gen = InputsGenerator(_make_mock_cluster(), _make_mock_adapter())
    specs = list(gen.generate(seed))
    _check_specs(specs)
    subcats = {s.subcategory for s in specs}
    assert "empty_inputs" in subcats
    assert "nonexistent_utxo" in subcats


def test_signatures_generator():
    seed = _make_seed_tx()
    gen = SignaturesGenerator(_make_mock_cluster(), _make_mock_adapter())
    specs = list(gen.generate(seed))
    _check_specs(specs)
    subcats = {s.subcategory for s in specs}
    assert "missing_witness_set" in subcats
    assert "wrong_vkey" in subcats


def test_validity_generator():
    seed = _make_seed_tx()
    gen = ValidityGenerator(_make_mock_cluster(), _make_mock_adapter(slot=500_000))
    specs = list(gen.generate(seed))
    _check_specs(specs)
    subcats = {s.subcategory for s in specs}
    assert "expired_ttl_slot0" in subcats


def test_size_generator():
    seed = _make_seed_tx()
    gen = SizeGenerator(_make_mock_cluster(), _make_mock_adapter())
    specs = list(gen.generate(seed))
    _check_specs(specs)
    assert any(s.subcategory == "oversized_tx" for s in specs)


def test_mint_generator():
    seed = _make_seed_tx()
    gen = MintGenerator(_make_mock_cluster(), _make_mock_adapter())
    specs = list(gen.generate(seed))
    _check_specs(specs)
    subcats = {s.subcategory for s in specs}
    assert "missing_policy_script" in subcats


def test_collateral_generator():
    seed = _make_seed_tx()
    gen = CollateralGenerator(_make_mock_cluster(), _make_mock_adapter())
    specs = list(gen.generate(seed))
    _check_specs(specs)
    assert any("collateral" in s.subcategory for s in specs)


def test_metadata_generator():
    seed = _make_seed_tx()
    gen = MetadataGenerator(_make_mock_cluster(), _make_mock_adapter())
    specs = list(gen.generate(seed))
    _check_specs(specs)
    assert len(specs) >= 2


def test_certificates_generator_without_cert_in_seed():
    """Generator must inject a synthetic cert when seed has none."""
    seed = _make_seed_tx(with_cert=False)
    gen = CertificatesGenerator(_make_mock_cluster(), _make_mock_adapter())
    specs = list(gen.generate(seed))
    _check_specs(specs)
    subcats = {s.subcategory for s in specs}
    assert "pool_hash_56b_poison_piggy" in subcats


def test_certificates_generator_with_cert_in_seed():
    seed = _make_seed_tx(with_cert=True)
    gen = CertificatesGenerator(_make_mock_cluster(), _make_mock_adapter())
    specs = list(gen.generate(seed))
    _check_specs(specs)
    subcats = {s.subcategory for s in specs}
    assert "pool_hash_56b_poison_piggy" in subcats
    assert "empty_cert_array" in subcats


def test_hashes_generator():
    seed = _make_seed_tx()
    gen = HashesGenerator(_make_mock_cluster(), _make_mock_adapter())
    specs = list(gen.generate(seed))
    _check_specs(specs)
    # Should cover auxiliary_data_hash and script_data_hash direct fields
    assert len(specs) >= 2


def test_hashes_generator_input_variants():
    seed = _make_seed_tx()
    gen = HashesGenerator(_make_mock_cluster(), _make_mock_adapter())
    specs = list(gen.generate(seed))
    input_specs = [s for s in specs if "input_tx_hash" in s.subcategory]
    assert len(input_specs) >= 3  # at least a few size variants


# ---------------------------------------------------------------------------
# Poison Piggy helper function
# ---------------------------------------------------------------------------


def test_poison_piggy_with_56_byte_hash():
    seed = _make_seed_tx(with_cert=True)
    pool_hash_56 = os.urandom(56)
    mutated = poison_piggy(seed, pool_hash_56)
    decoded = cbor2.loads(mutated)
    cert = decoded[0][4][0]
    assert cert[2] == pool_hash_56
    assert len(cert[2]) == 56


def test_poison_piggy_with_zero_byte_hash():
    seed = _make_seed_tx(with_cert=True)
    mutated = poison_piggy(seed, b"")
    decoded = cbor2.loads(mutated)
    cert = decoded[0][4][0]
    assert cert[2] == b""


def test_poison_piggy_returns_seed_when_no_certs():
    """When no cert is present, poison_piggy must return the original seed unchanged."""
    seed = _make_seed_tx(with_cert=False)
    result = poison_piggy(seed, os.urandom(56))
    # Should return seed unchanged (no certs to mutate)
    assert result == seed
