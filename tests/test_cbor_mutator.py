"""Unit tests for cbor_mutator — no node required."""

from __future__ import annotations

import random

import cbor2

from cardano_adversarial.mutators.cbor_mutator import append_garbage
from cardano_adversarial.mutators.cbor_mutator import clear_witness_set
from cardano_adversarial.mutators.cbor_mutator import flip_bits
from cardano_adversarial.mutators.cbor_mutator import remove_body_field
from cardano_adversarial.mutators.cbor_mutator import replace_bytes_at_path
from cardano_adversarial.mutators.cbor_mutator import set_body_field
from cardano_adversarial.mutators.cbor_mutator import truncate

# ---------------------------------------------------------------------------
# Minimal valid Conway-style transaction CBOR for testing
# [body_map, witness_set_map, True, null]
# ---------------------------------------------------------------------------


def _make_tx(body: dict | None = None, witnesses: dict | None = None) -> bytes:
    body = body or {
        0: [[b"\x00" * 32, 0]],  # inputs
        1: [[b"\x01" * 29, 2_000_000]],  # outputs (simplified)
        2: 200_000,  # fee
        3: 9_999_999,  # ttl
    }
    witnesses = witnesses or {
        0: [[b"\xaa" * 32, b"\xbb" * 64]],  # vkey witnesses
    }
    return cbor2.dumps([body, witnesses, True, None])


# ---------------------------------------------------------------------------
# set_body_field
# ---------------------------------------------------------------------------


def test_set_body_field_updates_fee():
    tx = _make_tx()
    mutated = set_body_field(tx, 2, 0)
    decoded = cbor2.loads(mutated)
    assert decoded[0][2] == 0


def test_set_body_field_adds_new_key():
    tx = _make_tx()
    mutated = set_body_field(tx, 7, b"\xff" * 32)
    decoded = cbor2.loads(mutated)
    assert decoded[0][7] == b"\xff" * 32


def test_set_body_field_preserves_witnesses():
    tx = _make_tx()
    mutated = set_body_field(tx, 2, 42)
    decoded = cbor2.loads(mutated)
    # Witness set must be unchanged
    assert decoded[1] == cbor2.loads(tx)[1]


# ---------------------------------------------------------------------------
# remove_body_field
# ---------------------------------------------------------------------------


def test_remove_body_field_removes_existing_key():
    tx = _make_tx()
    mutated = remove_body_field(tx, 3)  # remove ttl
    decoded = cbor2.loads(mutated)
    assert 3 not in decoded[0]


def test_remove_body_field_noop_on_missing_key():
    tx = _make_tx()
    mutated = remove_body_field(tx, 99)
    assert cbor2.loads(mutated)[0] == cbor2.loads(tx)[0]


# ---------------------------------------------------------------------------
# clear_witness_set
# ---------------------------------------------------------------------------


def test_clear_witness_set():
    tx = _make_tx()
    mutated = clear_witness_set(tx)
    decoded = cbor2.loads(mutated)
    assert decoded[1] == {}


# ---------------------------------------------------------------------------
# flip_bits
# ---------------------------------------------------------------------------


def test_flip_bits_changes_data():
    data = b"\x00" * 100
    rng = random.Random(42)
    result = flip_bits(data, rng, n=10)
    assert result != data
    assert len(result) == len(data)


def test_flip_bits_empty_data():
    assert flip_bits(b"", random.Random(0)) == b""


# ---------------------------------------------------------------------------
# truncate
# ---------------------------------------------------------------------------


def test_truncate_shorter():
    data = b"\xab" * 50
    rng = random.Random(7)
    result = truncate(data, rng)
    assert 1 <= len(result) < len(data)
    assert data.startswith(result)


def test_truncate_single_byte():
    assert truncate(b"\xff", random.Random(0)) == b"\xff"


# ---------------------------------------------------------------------------
# append_garbage
# ---------------------------------------------------------------------------


def test_append_garbage_extends_data():
    data = b"\x00" * 10
    rng = random.Random(99)
    result = append_garbage(data, rng, max_extra=20)
    assert len(result) > len(data)
    assert result[:10] == data


# ---------------------------------------------------------------------------
# replace_bytes_at_path
# ---------------------------------------------------------------------------


def test_replace_bytes_at_path_deep():
    """Navigate body → certs → cert[0] → field[2] and replace bytes."""
    cert = [2, [0, b"\xcc" * 28], b"\xdd" * 28]
    body = {
        0: [[b"\x00" * 32, 0]],
        2: 200_000,
        4: [cert],
    }
    tx = cbor2.dumps([body, {}, True, None])

    new_hash = b"\xee" * 56  # Poison Piggy: 56 bytes
    # path: tx[0] (body) → key 4 (certs) → index 0 (cert) → index 2 (pool_hash)
    mutated = replace_bytes_at_path(tx, [0, 4, 0, 2], new_hash)
    decoded = cbor2.loads(mutated)
    assert decoded[0][4][0][2] == new_hash


def test_replace_bytes_at_path_body_fee():
    tx = _make_tx()
    mutated = replace_bytes_at_path(tx, [0, 2], b"not_really_bytes")
    # The fee field is an int in normal tx, but the function replaces whatever's there
    decoded = cbor2.loads(mutated)
    assert decoded[0][2] == b"not_really_bytes"
