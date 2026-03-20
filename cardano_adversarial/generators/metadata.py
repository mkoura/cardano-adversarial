"""Metadata (auxiliary data) violation generators.

Background: Transaction metadata
----------------------------------
Cardano transactions can carry arbitrary metadata in the ``auxiliary_data``
field (transaction array index 3).  Metadata is structured as a map from
**label** (uint64) to **metadatum** (a recursive value type):

.. code-block:: text

    transaction_metadata = { * transaction_metadatum_label => transaction_metadatum }
    transaction_metadatum_label = uint
    transaction_metadatum =
          { * transaction_metadatum => transaction_metadatum }
        / [ * transaction_metadatum ]
        / int
        / bytes .size (0..64)
        / text .size (0..64)

Key constraints from the CDDL and ledger rules:

1. **Label type**: Labels must be unsigned integers (``uint``, 0 to 2^64 - 1).
   Negative labels are not allowed.
2. **Bytes/text size**: Individual bytes and text values are limited to 64
   bytes / UTF-8 code units each.  Larger values must be split into chunks.
3. **Nesting depth**: The recursive structure has no explicit depth limit in
   the CDDL, but the ledger's deserialisation may impose a practical limit.
4. **Auxiliary data hash**: If body key 7 (``auxiliary_data_hash``) is present,
   it must equal the BLAKE2b-256 hash of the canonical CBOR encoding of the
   auxiliary data.  A mismatch causes rejection.

The metadata is *not* stored on-chain permanently in Conway era — it is
pruned after a certain number of epochs — but it is validated at submission
time and influences the block's auxiliary data hash.

CIP-20 (on-chain message standard) and CIP-25 (NFT metadata standard) define
well-known label conventions (label 674 and 721 respectively).  Violations of
the *format* defined by CIPs are not ledger errors — only the structural CDDL
constraints are enforced at the protocol level.

Rejection behaviour
-------------------
In practice, most metadata constraint violations result in a
``DecoderErrorDeserialiseFailure`` rather than a named ledger error, because
the CBOR deserialiser checks constraints before ledger rules run.

Fuzzing ideas for future expansion
-------------------------------------
* Auxiliary data hash (body key 7) that does not match the actual metadata
  hash: ``AuxiliaryDataHashMismatch``.
* Metadata with 1 000 000 labels: DoS via large-map parsing.
* Metadata where a bytes value is exactly 64 bytes (valid boundary).
* Metadata where a bytes value is 65 bytes (one over the limit).
* Metadata with duplicate labels (map with two entries for the same uint key).
* Metadata containing CBOR tags that are not part of the metadatum grammar.
* Empty metadata (key 3 = null vs. key 3 absent — are these equivalent?).
"""

from __future__ import annotations

from typing import Iterator

from cardano_adversarial.generators.base import InvalidTxGenerator
from cardano_adversarial.generators.base import InvalidTxSpec
from cardano_adversarial.generators.base import SeedCbor
from cardano_adversarial.mutators.cbor_mutator import _decode
from cardano_adversarial.mutators.cbor_mutator import _encode

_OVERSIZED_BYTES_LIMIT = 64
"""Maximum allowed size in bytes for a single metadata bytes value."""

_OVERSIZED_TEXT_LIMIT = 64
"""Maximum allowed size in UTF-8 code units for a single metadata text value."""


class MetadataGenerator(InvalidTxGenerator):
    """Generates transactions with invalid auxiliary data (metadata).

    All variants inject metadata into array index 3 (the auxiliary_data slot)
    of the transaction.  Importantly, none of them update body key 7
    (``auxiliary_data_hash``) to match — this creates a *double violation*
    (wrong hash + invalid metadata structure) that tests which error the node
    surfaces first.

    Variants produced
    -----------------
    ``deeply_nested_metadata``
        Three-level nested dict metadata (``{str: {str: {str: str}}}``) that
        exceeds the typical nesting depth limit.

    ``negative_label``
        Metadata label encoded as a CBOR negative integer (major type 1).
        Labels must be uint (major type 0).

    ``oversized_bytes_value``
        Single metadata entry whose value is a 65-byte bytestring (one over
        the 64-byte limit).

    ``oversized_text_value``
        Single metadata entry whose value is a 65-character text string (one
        over the 64-UTF-8-byte limit).
    """

    def generate(self, seed_cbor: SeedCbor) -> Iterator[InvalidTxSpec]:
        """Yield metadata violation specs.

        Args:
            seed_cbor: CBOR bytes of the seed transaction.

        Yields:
            :class:`~cardano_adversarial.generators.base.InvalidTxSpec`

        """
        parts = _decode(seed_cbor)

        def _with_metadata(meta: object) -> bytes:
            p = list(parts)
            while len(p) < 4:
                p.append(None)
            p[3] = meta
            return _encode(p)

        yield InvalidTxSpec(
            category="metadata_violation",
            subcategory="deeply_nested_metadata",
            raw_cbor=_with_metadata({0: {"level1": {"level2": {"level3": "too deep"}}}}),
            description=(
                "Metadata value nested three levels deep "
                "({0: {str: {str: {str: str}}}}). "
                "The metadatum CDDL is recursive with no explicit depth limit, "
                "but practical parser limits may reject deeply nested structures."
            ),
            expected_rejection=None,
        )

        yield InvalidTxSpec(
            category="metadata_violation",
            subcategory="negative_label",
            raw_cbor=_with_metadata({-1: "negative label"}),
            description=(
                "Metadata label = -1 (CBOR major type 1 negative integer). "
                "Labels must be uint (major type 0, range 0..2^64-1). "
                "A negative label is a CDDL type violation."
            ),
            expected_rejection=None,
        )

        oversized_bytes = b"\xab" * (_OVERSIZED_BYTES_LIMIT + 1)
        yield InvalidTxSpec(
            category="metadata_violation",
            subcategory="oversized_bytes_value",
            raw_cbor=_with_metadata({0: oversized_bytes}),
            description=(
                f"Metadata bytes value = {len(oversized_bytes)} bytes "
                f"(limit: {_OVERSIZED_BYTES_LIMIT}). "
                "Values exceeding 64 bytes must be chunked using CBOR indefinite "
                "arrays, but raw submission allows bypassing this convention."
            ),
            expected_rejection=None,
        )

        long_text = "x" * (_OVERSIZED_TEXT_LIMIT + 1)
        yield InvalidTxSpec(
            category="metadata_violation",
            subcategory="oversized_text_value",
            raw_cbor=_with_metadata({0: long_text}),
            description=(
                f"Metadata text value = {len(long_text)} UTF-8 code units "
                f"(limit: {_OVERSIZED_TEXT_LIMIT}). "
                "Same chunking requirement as bytes; testing whether the node "
                "enforces the text size constraint."
            ),
            expected_rejection=None,
        )
