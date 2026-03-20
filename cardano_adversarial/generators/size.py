"""Transaction size violation generators.

Ledger rule: transaction size limit
-------------------------------------
The Conway protocol parameter ``maxTxSize`` sets the maximum number of bytes
in a serialised transaction (default: 16 384 bytes on mainnet).  The node
measures the size of the raw CBOR bytes *after* submission — the same bytes
that appear in the ``cborHex`` field of the JSON envelope.

The size check happens early in ledger validation (before fee or witness
checks), so oversized transactions are rejected cheaply.

Rejection code
--------------
``ExceededMemBound``
    Raised when ``len(serialised_tx) > maxTxSize``.  The error message
    typically includes the actual size and the limit.

Padding technique
-----------------
To inflate the transaction size without modifying semantically important
fields, this generator adds a key that does not appear in the standard CDDL
(key 255 is unused in Conway) and fills it with zero bytes.  The ledger will
reject the transaction for size before it attempts to validate the unknown key.

An alternative technique is to add many outputs, many witnesses, or large
metadata blobs, but those may trigger *different* errors (too many outputs,
duplicate metadata labels) that mask the size check.

Size boundary arithmetic
-------------------------
If the seed transaction has ``s`` bytes, we need::

    padding_needed = maxTxSize - s + 1

extra bytes to exceed the limit by exactly one.  We also test a much larger
padding (``maxTxSize + 1`` bytes) to exercise the error path at a wide margin.

Fuzzing ideas for future expansion
-------------------------------------
* Transaction *exactly* at ``maxTxSize`` bytes (valid): verify the boundary
  is inclusive (≤ maxTxSize allowed, > rejected).
* Transaction at ``maxTxSize - 1`` bytes: should be accepted.
* Protocol parameter change: submit a transaction valid under the old
  ``maxTxSize`` but after a parameter update reduces the limit.
* Measure node latency for a transaction at maximum valid size vs. one byte
  over: the check should be O(1) in both cases.
"""

from __future__ import annotations

from typing import Iterator

from cardano_adversarial.generators.base import InvalidTxGenerator
from cardano_adversarial.generators.base import InvalidTxSpec
from cardano_adversarial.generators.base import SeedCbor
from cardano_adversarial.mutators.cbor_mutator import set_body_field

_DEFAULT_MAX_TX_SIZE = 16_384
"""Conway-era default maximum transaction size in bytes."""

_PADDING_KEY = 255
"""Unused body map key used for size-inflation padding."""


class SizeGenerator(InvalidTxGenerator):
    """Generates transactions that exceed the maximum transaction size.

    The ``maxTxSize`` protocol parameter is read from the adapter on first
    use.  Both variants inflate the transaction using a padding field at the
    unused body key 255.

    Variants produced
    -----------------
    ``oversized_tx``
        Adds ``maxTxSize + 1`` bytes of zero padding — always oversized
        regardless of the seed transaction's base size.

    ``boundary_plus_one``
        Adds exactly enough bytes to push the transaction one byte over the
        limit.  Requires the seed to be smaller than ``maxTxSize``, which is
        normally the case for a minimal two-output transaction (~300 bytes).
    """

    def generate(self, seed_cbor: SeedCbor) -> Iterator[InvalidTxSpec]:
        """Yield size violation specs.

        Args:
            seed_cbor: CBOR bytes of the seed transaction.

        Yields:
            :class:`~cardano_adversarial.generators.base.InvalidTxSpec`

        """
        max_tx_size: int = self._adapter.protocol_params.get("maxTxSize", _DEFAULT_MAX_TX_SIZE)

        large_padding = b"\x00" * (max_tx_size + 1)
        yield InvalidTxSpec(
            category="size_violation",
            subcategory="oversized_tx",
            raw_cbor=set_body_field(seed_cbor, _PADDING_KEY, large_padding),
            description=(
                f"Transaction padded with {len(large_padding)} zero bytes "
                f"at unused body key {_PADDING_KEY}. "
                f"Guaranteed to exceed maxTxSize={max_tx_size}."
            ),
            expected_rejection="ExceededMemBound",
        )

        current_size = len(seed_cbor)
        gap = max_tx_size - current_size + 1
        if gap > 0:
            boundary_padding = b"\x00" * gap
            yield InvalidTxSpec(
                category="size_violation",
                subcategory="boundary_plus_one",
                raw_cbor=set_body_field(seed_cbor, _PADDING_KEY, boundary_padding),
                description=(
                    f"Transaction padded to exactly maxTxSize + 1 = {max_tx_size + 1} bytes "
                    f"(seed was {current_size} bytes, added {gap} bytes). "
                    "Tests the exact boundary of the size check."
                ),
                expected_rejection="ExceededMemBound",
            )
