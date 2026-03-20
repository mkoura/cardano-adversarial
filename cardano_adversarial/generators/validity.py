"""Validity interval violation generators.

Ledger rule: validity interval
--------------------------------
Every Conway transaction can carry an optional validity interval that restricts
which slots it may be included in:

* ``invalid_hereafter`` (body key 3, formerly called ``ttl``): The transaction
  is invalid if the current slot ≥ this value.  In other words, the slot must
  be *strictly before* the TTL.
* ``invalid_before`` (body key 8): The transaction is invalid if the current
  slot < this value.  The slot must be *at or after* this value.

Together these define the *valid range* ``[invalid_before, invalid_hereafter)``.

If neither field is present the transaction is valid for any slot (subject to
the default 72-hour mempool eviction policy in some node configurations).

Rejection code
--------------
``OutsideValidityIntervalUTxO``
    Raised when the current chain tip slot falls outside the declared validity
    range.  This error carries the current slot and the validity interval in
    the error body, making it useful for diagnosing timing issues.

Slot arithmetic
---------------
Slots on mainnet advance at 1 slot/second in ideal conditions.  One epoch is
432 000 slots (~5 days).  A TTL of ``current_slot + 300`` gives ~5 minutes.

For adversarial purposes the interesting cases are:

* TTL = 0 (slot 0 is always in the past on a live chain).
* TTL = current_slot - 1 (just expired, off-by-one).
* invalid_before = current_slot + 1 (not yet valid).
* invalid_before > invalid_hereafter (logically impossible window — zero or
  negative duration interval).
* invalid_hereafter = UINT64_MAX (far future; check for integer overflow in
  slot comparison arithmetic).

Fuzzing ideas for future expansion
-------------------------------------
* TTL set to exactly the current slot (is ``current_slot ≥ ttl`` or
  ``current_slot > ttl``? Off-by-one oracle).
* invalid_before = invalid_hereafter (zero-duration window: never valid).
* Validity interval wider than the Ouroboros epoch boundary: some protocol
  transitions constrain validity windows.
* TTL as a CBOR float or negative integer: type confusion at the CDDL level.
* Submit the same transaction twice, once with a valid TTL and once after
  the TTL expires, to verify that the node does not have a caching bug.
"""

from __future__ import annotations

from typing import Iterator

from cardano_adversarial.generators.base import InvalidTxGenerator
from cardano_adversarial.generators.base import InvalidTxSpec
from cardano_adversarial.generators.base import SeedCbor
from cardano_adversarial.mutators.cbor_mutator import set_body_field

_TTL_KEY = 3
"""Body map key for ``invalid_hereafter`` (TTL)."""

_VALIDITY_START_KEY = 8
"""Body map key for ``invalid_before`` (validity start interval)."""


class ValidityGenerator(InvalidTxGenerator):
    """Generates transactions with invalid validity intervals.

    All variants use the current slot (fetched from the adapter at generation
    time) to construct intervals that are definitively invalid.

    Variants produced
    -----------------
    ``expired_ttl_slot0``
        TTL = 0.  Always expired on a live chain (current slot > 0).

    ``expired_ttl_past``
        TTL = current_slot - 1.  Expired by exactly one slot.  Tests the
        strict inequality in the validity check.  (Only emitted if
        current_slot > 1.)

    ``ttl_before_start``
        TTL = far_future, invalid_before = far_future + 1.  Creates a
        logically impossible interval where the transaction can never be valid
        because the start is after the end.

    ``future_validity_start``
        invalid_before = current_slot + 10 000 000 (~115 days in the future).
        Tests that the node correctly identifies the transaction as not-yet-valid
        rather than silently ignoring the ``invalid_before`` field.
    """

    def generate(self, seed_cbor: SeedCbor) -> Iterator[InvalidTxSpec]:
        """Yield validity interval violation specs.

        Args:
            seed_cbor: CBOR bytes of the seed transaction.

        Yields:
            :class:`~cardano_adversarial.generators.base.InvalidTxSpec`

        """
        current_slot = self._adapter.current_slot

        yield InvalidTxSpec(
            category="validity_violation",
            subcategory="expired_ttl_slot0",
            raw_cbor=set_body_field(seed_cbor, _TTL_KEY, 0),
            description=(
                "TTL (invalid_hereafter) = slot 0. "
                "Always expired on a live chain. "
                "Tests the basic expired-TTL rejection path."
            ),
            expected_rejection="OutsideValidityIntervalUTxO",
        )

        if current_slot > 1:
            yield InvalidTxSpec(
                category="validity_violation",
                subcategory="expired_ttl_past",
                raw_cbor=set_body_field(seed_cbor, _TTL_KEY, current_slot - 1),
                description=(
                    f"TTL = current_slot - 1 = {current_slot - 1}. "
                    "Expired by exactly one slot; tests off-by-one in the "
                    "strict inequality check (slot < ttl)."
                ),
                expected_rejection="OutsideValidityIntervalUTxO",
            )

        far_future = current_slot + 10_000_000
        invalid_start = far_future + 1
        cbor_with_start = set_body_field(seed_cbor, _VALIDITY_START_KEY, invalid_start)
        yield InvalidTxSpec(
            category="validity_violation",
            subcategory="ttl_before_start",
            raw_cbor=set_body_field(cbor_with_start, _TTL_KEY, far_future),
            description=(
                f"TTL ({far_future}) < invalid_before ({invalid_start}). "
                "The validity window [invalid_before, invalid_hereafter) has "
                "negative duration — the transaction can never be valid."
            ),
            expected_rejection="OutsideValidityIntervalUTxO",
        )

        yield InvalidTxSpec(
            category="validity_violation",
            subcategory="future_validity_start",
            raw_cbor=set_body_field(seed_cbor, _VALIDITY_START_KEY, current_slot + 10_000_000),
            description=(
                f"invalid_before = current_slot + 10 000 000 "
                f"= {current_slot + 10_000_000} (~115 days in the future). "
                "The transaction is not yet valid and must be rejected."
            ),
            expected_rejection="OutsideValidityIntervalUTxO",
        )
