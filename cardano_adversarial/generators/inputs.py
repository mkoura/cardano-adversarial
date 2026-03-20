"""Input violation generators.

Ledger rule: input validation
------------------------------
The Cardano ledger validates every transaction input (body key 0) against the
current UTxO set.  For a transaction to be accepted:

1. The input set must be **non-empty** (at least one input is required).
2. Every input ``[tx_hash(32b), index(uint)]`` must reference a UTxO that
   *currently exists* in the ledger state.
3. The total value of all inputs must equal the total value of all outputs
   plus the fee (value conservation).
4. No input may appear more than once in the input set (set semantics in the
   CDDL: ``inputs = #{* transaction_input}``).

Input CBOR structure
---------------------
::

    transaction_input = [transaction_id, index]
    transaction_id    = bytes .size 32   ; BLAKE2b-256 of source tx body
    index             = uint             ; output index in source tx

The transaction_id is a 32-byte BLAKE2b-256 hash — the same as the
transaction hash visible in block explorers and wallets.

Rejection codes
---------------
``BadInputsUTxO``
    One or more inputs reference UTxOs that do not exist in the ledger.
    Also raised when the input set references a UTxO that was already spent
    by a prior transaction in the same block (double-spend within block).

``ValueNotConserved``
    Inputs exist but their total value does not satisfy the conservation
    equation with the given outputs and fee.

Fuzzing ideas for future expansion
-------------------------------------
* Input referencing a UTxO that exists in the ledger but is locked by a
  native script (without providing the script in witnesses).
* Input referencing a UTxO that exists but is locked by a Plutus script
  (without collateral — should give a different error than BadInputsUTxO).
* Input with ``index`` = UINT64_MAX (0xFFFFFFFFFFFFFFFF) — no transaction
  can have that many outputs, but the uint is syntactically valid.
* Input where ``tx_hash`` is 32 bytes but ``index`` is negative (CBOR
  negative integer instead of uint) — type mismatch at CDDL level.
* Very large input set (e.g., 1 000 inputs) to test memory/time behaviour.
"""

from __future__ import annotations

import os
from typing import Iterator

from cardano_adversarial.generators.base import InvalidTxGenerator
from cardano_adversarial.generators.base import InvalidTxSpec
from cardano_adversarial.generators.base import SeedCbor
from cardano_adversarial.mutators.cbor_mutator import _decode
from cardano_adversarial.mutators.cbor_mutator import set_body_field

_INPUTS_KEY = 0
"""Transaction body map key for the inputs set."""


class InputsGenerator(InvalidTxGenerator):
    """Generates transactions with invalid input sets.

    Variants produced
    -----------------
    ``empty_inputs``
        Input set = ``[]``.  Violates the non-empty constraint; expected
        rejection is ``BadInputsUTxO``.

    ``nonexistent_utxo``
        A single input with a randomly generated 32-byte tx_hash that
        almost certainly does not exist in the ledger.

    ``duplicate_input``
        The first input from the seed appears twice.  The CDDL uses set
        semantics (``#{* transaction_input}``), so duplicates are technically
        invalid CDDL.  However some CBOR decoders may silently deduplicate
        or accept the duplicate, making this an interesting edge case.
    """

    def generate(self, seed_cbor: SeedCbor) -> Iterator[InvalidTxSpec]:
        """Yield input violation specs.

        Args:
            seed_cbor: CBOR bytes of the seed transaction.

        Yields:
            :class:`~cardano_adversarial.generators.base.InvalidTxSpec`

        """
        yield InvalidTxSpec(
            category="inputs_violation",
            subcategory="empty_inputs",
            raw_cbor=set_body_field(seed_cbor, _INPUTS_KEY, []),
            description=(
                "Input set is empty (body key 0 = []). "
                "The ledger requires at least one input to prevent fee-free "
                "transactions and to anchor the transaction to a specific UTxO state."
            ),
            expected_rejection="BadInputsUTxO",
        )

        fake_tx_hash = os.urandom(32)
        fake_input = [fake_tx_hash, 0]
        yield InvalidTxSpec(
            category="inputs_violation",
            subcategory="nonexistent_utxo",
            raw_cbor=set_body_field(seed_cbor, _INPUTS_KEY, [fake_input]),
            description=(
                f"Single input with random tx_hash ({fake_tx_hash.hex()[:16]}...) "
                "that does not exist in the UTxO set. "
                "Expected error: BadInputsUTxO."
            ),
            expected_rejection="BadInputsUTxO",
        )

        parts = _decode(seed_cbor)
        body = dict(parts[0])
        inputs = list(body.get(_INPUTS_KEY, []))
        if inputs:
            dup_inputs = [inputs[0], inputs[0]]
            yield InvalidTxSpec(
                category="inputs_violation",
                subcategory="duplicate_input",
                raw_cbor=set_body_field(seed_cbor, _INPUTS_KEY, dup_inputs),
                description=(
                    "First input duplicated. "
                    "CDDL uses set semantics for inputs (#{* transaction_input}), "
                    "so a duplicate is structurally invalid CDDL. "
                    "Behaviour varies by CBOR decoder implementation."
                ),
                expected_rejection=None,
            )
