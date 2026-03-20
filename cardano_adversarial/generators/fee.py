"""Fee violation generators.

Ledger rule: fee validation
-----------------------------
The Cardano ledger enforces a minimum fee on every transaction using a
linear formula defined in the protocol parameters::

    fee_min = minFeeA x serialised_tx_size_bytes + minFeeB

Where ``minFeeA`` and ``minFeeB`` are protocol parameters.  In Conway-era
mainnet these are approximately:

* ``minFeeA`` = 44 lovelace/byte
* ``minFeeB`` = 155 381 lovelace (fixed base)

A transaction fee that is *below* this minimum is rejected with
``FeeTooSmallUTxO``.

Additionally, the fee must satisfy the value-conservation equation::

    Σ(inputs) = Σ(outputs) + fee + deposits + treasury_donation

A fee that is correct per the formula but makes the equation fail will be
rejected with ``ValueNotConserved`` instead.

CBOR encoding of fee
---------------------
The fee field (body key 2) must be a CBOR unsigned integer (major type 0).
Interesting adversarial encodings:

* ``0`` — major type 0, single byte ``0x00``.
* ``1`` — major type 0, single byte ``0x01``.
* ``2^64 - 1 = 18 446 744 073 709 551 615`` — maximum CBOR uint (8-byte
  encoding ``0x1b ff ff ff ff ff ff ff ff``).  Larger values require CBOR
  bignum (tag 2), which the ledger likely rejects with a deserialisation error.
* Negative integers (major type 1) — the CDDL type is ``uint``, so negative
  values are structurally invalid.  ``cbor2`` does not allow setting negative
  values for uint-typed fields but raw CBOR surgery can inject them.

Fuzzing ideas for future expansion
-------------------------------------
* Fee encoded as CBOR bignum (tag 2, value > 2^64): probe whether the ledger
  rejects with a CDDL error or a fee-too-small error.
* Fee encoded as a CBOR float (major type 7): type mismatch at the CDDL level.
* Fee set to exactly ``minFeeA x size + minFeeB - 1`` (one below minimum):
  requires computing the exact minimum from live protocol parameters.
* Fee set to the correct value but outputs adjusted so the equation doesn't
  balance: isolates ``ValueNotConserved`` from ``FeeTooSmallUTxO``.
"""

from __future__ import annotations

from typing import Iterator

from cardano_adversarial.generators.base import InvalidTxGenerator
from cardano_adversarial.generators.base import InvalidTxSpec
from cardano_adversarial.generators.base import SeedCbor
from cardano_adversarial.mutators.cbor_mutator import set_body_field

_FEE_KEY = 2
"""Transaction body map key for the fee field."""

_UINT64_MAX = (1 << 64) - 1
"""Maximum value for a CBOR unsigned 64-bit integer (18 446 744 073 709 551 615)."""


class FeeGenerator(InvalidTxGenerator):
    """Generates transactions with invalid fee fields.

    Every variant is structurally valid CBOR — the fee field exists and holds
    an integer — but the *value* violates ledger rules in different ways.

    Variants produced
    -----------------
    ``zero_fee``
        Fee = 0.  Expected rejection: ``FeeTooSmallUTxO`` (the minimum fee
        for even a tiny transaction is ~170 000 lovelace).

    ``fee_one_lovelace``
        Fee = 1.  Also below minimum; tests whether the error threshold is
        checked correctly at small values.

    ``fee_overflow_uint64max``
        Fee = 2^64 - 1 (UINT64_MAX ~= 18.4 x 10^18 ADA).  This exceeds any
        real account balance.  The expected behaviour depends on whether the
        ledger checks ``ValueNotConserved`` before or after fee validation.
        An interesting result would be acceptance (which would require the
        faucet address to hold 2^64 lovelace).

    ``fee_very_large``
        Fee = 10 000 000 ADA (10^13 lovelace).  Designed to trigger
        ``ValueNotConserved`` if the ledger doesn't also catch that no UTxO
        contains this much ADA.  Useful to observe the ordering of ledger
        checks.
    """

    def generate(self, seed_cbor: SeedCbor) -> Iterator[InvalidTxSpec]:
        """Yield fee violation specs.

        Args:
            seed_cbor: CBOR bytes of the seed transaction.

        Yields:
            :class:`~cardano_adversarial.generators.base.InvalidTxSpec`

        """
        yield InvalidTxSpec(
            category="fee_violation",
            subcategory="zero_fee",
            raw_cbor=set_body_field(seed_cbor, _FEE_KEY, 0),
            description=(
                "Fee = 0 lovelace. The minimum fee formula "
                "(minFeeA x size + minFeeB) always produces a positive value, "
                "so 0 is always below minimum."
            ),
            expected_rejection="FeeTooSmallUTxO",
        )

        yield InvalidTxSpec(
            category="fee_violation",
            subcategory="fee_one_lovelace",
            raw_cbor=set_body_field(seed_cbor, _FEE_KEY, 1),
            description=(
                "Fee = 1 lovelace. Significantly below the minimum fee "
                "(typically ~170 000 lovelace for a minimal transaction)."
            ),
            expected_rejection="FeeTooSmallUTxO",
        )

        yield InvalidTxSpec(
            category="fee_violation",
            subcategory="fee_overflow_uint64max",
            raw_cbor=set_body_field(seed_cbor, _FEE_KEY, _UINT64_MAX),
            description=(
                f"Fee = UINT64_MAX ({_UINT64_MAX} lovelace ~= 1.8 x 10^10 ADA). "
                "Syntactically valid CBOR uint but no UTxO can satisfy "
                "value conservation at this fee level."
            ),
            expected_rejection=None,
        )

        yield InvalidTxSpec(
            category="fee_violation",
            subcategory="fee_very_large",
            raw_cbor=set_body_field(seed_cbor, _FEE_KEY, 10_000_000_000_000),
            description=(
                "Fee = 10 000 000 ADA (10^13 lovelace). "
                "Designed to trigger ValueNotConserved: the fee exceeds any "
                "realistic UTxO balance."
            ),
            expected_rejection="ValueNotConserved",
        )
