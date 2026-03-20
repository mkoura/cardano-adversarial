"""Systematic hash-size sweep across all transaction hash fields.

Motivation
----------
Every hash field in a Cardano transaction has a *fixed* expected size that is
an invariant of the cryptographic algorithm used to produce it.  The ledger
should reject *any* transaction where a hash field has the wrong size —
regardless of which field it is.

The Poison Piggy incident (see :mod:`~cardano_adversarial.generators.certificates`)
demonstrated that this invariant is not always enforced.  This module
systematically covers **all** hash fields across the transaction body to find
similar gaps.

Hash algorithm reference
------------------------
.. list-table::
    :header-rows: 1

    * - Hash type
      - Algorithm
      - Size (bytes)
      - Body key
    * - Transaction ID (UTxO reference)
      - BLAKE2b-256
      - 32
      - 0 (inputs, index 0 of each input pair)
    * - Verification key hash (payment credential)
      - BLAKE2b-224
      - 28
      - 1 (output address)
    * - Staking credential hash
      - BLAKE2b-224
      - 28
      - 1 (output address, staking part)
    * - Auxiliary data hash
      - BLAKE2b-256
      - 32
      - 7
    * - Script data hash
      - BLAKE2b-256
      - 32
      - 11
    * - Pool key hash (in certificates)
      - BLAKE2b-224
      - 28
      - 4 (cert field 2)
    * - VRF key hash (in pool_params)
      - BLAKE2b-256
      - 32
      - 4 (pool_params vrf_keyhash)
    * - Policy ID (minting)
      - BLAKE2b-224 (of script)
      - 28
      - 9 (mint map key)
    * - Withdrawal reward account hash
      - BLAKE2b-224
      - 28 (+ 1 byte network tag = 29 total)
      - 5 (withdrawals map key)
    * - Script hash (in native/plutus witnesses)
      - BLAKE2b-224
      - 28
      - witness set key 1/3/6/7

From PyCardano ``hash.py`` constants::

    VERIFICATION_KEY_HASH_SIZE = 28
    SCRIPT_HASH_SIZE            = 28
    SCRIPT_DATA_HASH_SIZE       = 32
    TRANSACTION_HASH_SIZE       = 32
    DATUM_HASH_SIZE             = 32
    AUXILIARY_DATA_HASH_SIZE    = 32
    POOL_KEY_HASH_SIZE          = 28
    VRF_KEY_HASH_SIZE           = 32
    REWARD_ACCOUNT_HASH_SIZE    = 29  ; includes 1-byte network/type prefix

Substitution sizes used
-----------------------
For each expected size *E*, we test::

    sizes = {0, 1, E-1, E+1, 2*E, 64, 256} minus {E}

This covers:

* **Zero bytes** — the hash is entirely absent.
* **One byte** — minimum non-empty CBOR bytestring.
* **Off-by-one** (E±1) — boundary errors in range checks.
* **Double size** (2E) — the exact Poison Piggy class.
* **64 and 256** — arbitrary large values.

Fuzzing ideas for future expansion
-------------------------------------
* Replace *all* hash fields simultaneously in a single transaction to probe
  which field the node validates first (validation order oracle).
* Submit transactions where two different fields contain the *same* wrong-size
  bytes to see if the error message identifies both.
* Replace a hash with bytes that are the correct length but whose content would
  be cryptographically invalid (e.g. all-zero 32-byte script_data_hash when
  there is no script data — though this is actually valid CBOR).
* Test hash fields inside Plutus redeemers and datum structures.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Iterator

from cardano_adversarial.generators.base import InvalidTxGenerator
from cardano_adversarial.generators.base import InvalidTxSpec
from cardano_adversarial.generators.base import SeedCbor
from cardano_adversarial.mutators.cbor_mutator import _decode
from cardano_adversarial.mutators.cbor_mutator import _encode
from cardano_adversarial.mutators.cbor_mutator import set_body_field

_ABSOLUTE_SIZES = [0, 1, 64, 256]
"""Sizes tested regardless of the expected hash size."""


def _hash_sizes(expected: int) -> list[int]:
    """Return the list of substitute sizes for a given expected hash size.

    Includes off-by-one (E±1), double (2E), plus the absolute sizes, with the
    expected size itself excluded (we only want invalid variants).

    Args:
        expected: The correct hash size in bytes.

    Returns:
        Sorted list of invalid substitute sizes, all distinct from ``expected``.

    """
    sizes = set(_ABSOLUTE_SIZES)
    sizes.add(expected - 1)
    sizes.add(expected + 1)
    sizes.add(expected * 2)
    sizes.discard(expected)
    sizes.discard(-1)  # guard: E=0 would produce -1
    return sorted(sizes)


@dataclass
class _HashField:
    """Descriptor for a directly-addressable hash field in the transaction body.

    Attributes:
        name: Human-readable field name for use in subcategory strings and
            descriptions.
        expected_size: The correct hash size in bytes per the ledger spec.
        body_key: The integer key in the transaction body map.

    """

    name: str
    expected_size: int
    body_key: int


_DIRECT_HASH_FIELDS: list[_HashField] = [
    _HashField(
        "auxiliary_data_hash",
        expected_size=32,
        body_key=7,
    ),
    _HashField(
        "script_data_hash",
        expected_size=32,
        body_key=11,
    ),
]
"""Hash fields that live directly at a top-level body map key.

The ``auxiliary_data_hash`` (key 7) is a BLAKE2b-256 hash of the transaction's
auxiliary data (metadata + native scripts).  It must match the hash of the
``transaction_metadata`` element (array index 3) when both are present.

The ``script_data_hash`` (key 11) is a BLAKE2b-256 hash over the concatenation
of serialised redeemers and cost models.  It is required whenever the
transaction includes Plutus scripts.
"""


class HashesGenerator(InvalidTxGenerator):
    """Generates transactions with wrong-size hash fields across the entire body.

    This is the broadest hash-size sweep generator.  It covers:

    1. **Direct body hash fields** — ``auxiliary_data_hash`` (key 7) and
       ``script_data_hash`` (key 11).
    2. **Input transaction hash** — the first element of each
       ``[tx_hash, index]`` input pair (key 0).
    3. **Withdrawal reward account hash** — the keyhash embedded in the
       reward account address bytes in the withdrawals map (key 5).

    For each field, every size in :func:`_hash_sizes` is tested.

    Note:
        Output address hash fields (payment / staking credentials embedded in
        addresses) are not currently covered because Cardano address encoding
        interleaves the hash with network tag bytes, making surgical replacement
        more complex.  A future ``AddressHashGenerator`` should handle this.

    """

    def generate(self, seed_cbor: SeedCbor) -> Iterator[InvalidTxSpec]:
        """Yield all hash-size violation specs.

        Args:
            seed_cbor: CBOR bytes of the seed transaction.

        Yields:
            :class:`~cardano_adversarial.generators.base.InvalidTxSpec`

        """
        yield from self._direct_field_variants(seed_cbor)
        yield from self._input_tx_hash_variants(seed_cbor)
        yield from self._withdrawal_hash_variants(seed_cbor)

    def _direct_field_variants(self, seed_cbor: SeedCbor) -> Iterator[InvalidTxSpec]:
        """Yield wrong-size variants for direct body map hash fields.

        Covers ``auxiliary_data_hash`` (key 7) and ``script_data_hash``
        (key 11).  Each field is added to the transaction body (overriding any
        existing value) with a wrong-size bytes value.

        Args:
            seed_cbor: The seed transaction CBOR.

        Yields:
            :class:`~cardano_adversarial.generators.base.InvalidTxSpec`

        """
        for field in _DIRECT_HASH_FIELDS:
            for size in _hash_sizes(field.expected_size):
                bad_hash = os.urandom(size) if size > 0 else b""
                yield InvalidTxSpec(
                    category="hash_size_violation",
                    subcategory=f"{field.name}_{size}b",
                    raw_cbor=set_body_field(seed_cbor, field.body_key, bad_hash),
                    description=(
                        f"Body key {field.body_key} ({field.name}): "
                        f"{size} bytes substituted for expected {field.expected_size} bytes. "
                        f"Algorithm: BLAKE2b-256 → {field.expected_size} bytes."
                    ),
                    expected_rejection=None,
                )

    def _input_tx_hash_variants(self, seed_cbor: SeedCbor) -> Iterator[InvalidTxSpec]:
        """Yield wrong-size tx_hash variants for the first transaction input.

        Each input is encoded as ``[tx_hash(32b), index(uint)]`` in the inputs
        set (body key 0).  The ``tx_hash`` is a BLAKE2b-256 digest of the
        original transaction's serialised body.

        Only the *first* input is mutated — this is sufficient to guarantee
        a ``BadInputsUTxO`` rejection without risking a ``ValueNotConserved``
        error that would mask the hash validation error.

        Args:
            seed_cbor: The seed transaction CBOR.

        Yields:
            :class:`~cardano_adversarial.generators.base.InvalidTxSpec`

        """
        parts = _decode(seed_cbor)
        body = dict(parts[0])
        inputs = list(body.get(0, []))
        if not inputs:
            return

        expected = 32
        for size in _hash_sizes(expected):
            bad_hash = os.urandom(size) if size > 0 else b""
            new_inputs = [list(inp) for inp in inputs]
            new_inputs[0][0] = bad_hash
            new_body = dict(body)
            new_body[0] = new_inputs
            parts_copy = list(parts)
            parts_copy[0] = new_body
            yield InvalidTxSpec(
                category="hash_size_violation",
                subcategory=f"input_tx_hash_{size}b",
                raw_cbor=_encode(parts_copy),
                description=(
                    f"First input tx_hash: {size} bytes "
                    f"(expected {expected}, BLAKE2b-256 of source tx body). "
                    "A non-32-byte hash can never match any real UTxO."
                ),
                expected_rejection="BadInputsUTxO",
            )

    def _withdrawal_hash_variants(self, seed_cbor: SeedCbor) -> Iterator[InvalidTxSpec]:
        """Yield wrong-size keyhash variants in withdrawal reward accounts.

        Withdrawal reward accounts are encoded as
        ``bytes(1 + 28)`` where the first byte is a network/type tag
        (``0xe0`` for mainnet staking address, ``0xe0`` XOR ``0x20 = 0x00``
        for testnet) and the remaining 28 bytes are the BLAKE2b-224 hash of the
        stake credential.

        This mutation replaces the 28-byte keyhash portion with wrong sizes,
        keeping the 1-byte prefix intact.

        Only runs if the seed transaction contains withdrawals (body key 5).

        Args:
            seed_cbor: The seed transaction CBOR.

        Yields:
            :class:`~cardano_adversarial.generators.base.InvalidTxSpec`

        """
        parts = _decode(seed_cbor)
        body = dict(parts[0])
        withdrawals: dict = dict(body.get(5, {}))
        if not withdrawals:
            return

        expected = 28
        first_key = next(iter(withdrawals))
        first_key_bytes = bytes(first_key) if isinstance(first_key, (bytes, bytearray)) else b"\xe0"
        network_tag = first_key_bytes[:1]
        for size in _hash_sizes(expected):
            bad_hash = os.urandom(size) if size > 0 else b""
            new_key = network_tag + bad_hash
            new_withdrawals = {new_key if k == first_key else k: v for k, v in withdrawals.items()}
            new_body = dict(body)
            new_body[5] = new_withdrawals
            parts_copy = list(parts)
            parts_copy[0] = new_body
            yield InvalidTxSpec(
                category="hash_size_violation",
                subcategory=f"withdrawal_keyhash_{size}b",
                raw_cbor=_encode(parts_copy),
                description=(
                    f"Withdrawal reward account: keyhash portion {size} bytes "
                    f"(expected {expected}). Full address bytes = network_tag(1) "
                    f"+ keyhash({size})."
                ),
                expected_rejection=None,
            )
