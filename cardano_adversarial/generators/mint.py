"""Minting (multi-asset) violation generators.

Ledger rule: minting
---------------------
The ``mint`` field (body key 9) allows a transaction to create or destroy
native tokens.  It is a map from policy ID to asset bundles::

    mint = { * policy_id => { * asset_name => nonZeroInt64 } }

    policy_id  = scripthash  ; bytes .size 28 (BLAKE2b-224 of the script)
    asset_name = bytes .size (0..32)
    nonZeroInt64: positive = mint, negative = burn

For minting to be valid:

1. Every ``policy_id`` in the mint map must have a corresponding **policy
   script** in the transaction witness set (native script or Plutus script).
2. The policy script must evaluate to ``True`` for the current transaction.
3. For native scripts, this usually means the transaction must be signed
   by the required keys and the mint must occur within the time window
   specified by the script.
4. The policy ID must be the BLAKE2b-224 hash of the serialised policy script.
   A mismatch is a ``MissingScriptWitnessesUTxO`` error (the hash doesn't
   match any provided witness).

Policy ID size invariant
------------------------
Like the pool key hash, the policy ID is typed as ``bytes .size 28`` in the
CDDL.  This is a BLAKE2b-224 hash of the script.  The Poison Piggy class of
bugs may apply here too — a wrong-size policy ID should be rejected at the
CDDL deserialisation level.

Rejection codes
---------------
``MissingScriptWitnessesUTxO``
    The transaction references a policy ID in the mint field but no matching
    script is provided in the witness set.

``ExtraScriptWitnessesUTxO``
    The witness set contains a script whose hash doesn't match any policy in
    the mint field (converse error).

``NativeScriptFailure``
    A native policy script was provided but evaluated to ``False`` (e.g., a
    time-lock script expired, or a required key signature is missing).

Fuzzing ideas for future expansion
-------------------------------------
* Mint positive amount (create tokens) without a policy script: as tested here.
* Mint negative amount (burn tokens) that were never minted: the value
  conservation check should fail because the input value doesn't contain these
  tokens.
* Policy ID = hash of a valid script, but the script is *not* in the witness
  set: ``MissingScriptWitnessesUTxO``.
* Policy script provided in witnesses but no mint field: should succeed (the
  script is never evaluated).
* Mint with amount = 0: explicitly disallowed (``nonZeroInt64``).
* Mint with asset_name > 32 bytes: asset_name size limit violation.
* Mint with ``asset_name`` = ``b""`` (empty): valid in the protocol but
  interesting for indexers and wallets.
* Two entries in the mint map with the same policy ID: duplicate-key behaviour.
"""

from __future__ import annotations

import os
from typing import Iterator

from cardano_adversarial.generators.base import InvalidTxGenerator
from cardano_adversarial.generators.base import InvalidTxSpec
from cardano_adversarial.generators.base import SeedCbor
from cardano_adversarial.mutators.cbor_mutator import set_body_field

_MINT_KEY = 9
"""Transaction body map key for the mint field."""


class MintGenerator(InvalidTxGenerator):
    """Generates transactions with invalid minting fields.

    Variants produced
    -----------------
    ``missing_policy_script``
        A valid-size (28-byte) policy ID is inserted in the mint field but
        no corresponding script witness is provided.  This is the most
        common minting error.

    ``oversized_policy_hash_56b``
        Policy ID = 56 bytes (double the expected 28).  The Poison Piggy
        class applied to minting.

    ``empty_policy_hash``
        Policy ID = 0 bytes.  The map key is an empty bytestring, which is
        syntactically valid CBOR but violates the ``bytes .size 28``
        CDDL constraint.
    """

    def generate(self, seed_cbor: SeedCbor) -> Iterator[InvalidTxSpec]:
        """Yield minting violation specs.

        Args:
            seed_cbor: CBOR bytes of the seed transaction.

        Yields:
            :class:`~cardano_adversarial.generators.base.InvalidTxSpec`

        """
        fake_policy_id = os.urandom(28)
        fake_mint = {fake_policy_id: {b"": 1}}
        yield InvalidTxSpec(
            category="mint_violation",
            subcategory="missing_policy_script",
            raw_cbor=set_body_field(seed_cbor, _MINT_KEY, fake_mint),
            description=(
                f"Mint field references policy {fake_policy_id.hex()} "
                "(28 bytes, valid size) but no matching script is in the "
                "witness set. The ledger cannot evaluate the policy."
            ),
            expected_rejection="MissingScriptWitnessesUTxO",
        )

        oversized_policy = os.urandom(56)
        oversized_mint = {oversized_policy: {b"": 1}}
        yield InvalidTxSpec(
            category="mint_violation",
            subcategory="oversized_policy_hash_56b",
            raw_cbor=set_body_field(seed_cbor, _MINT_KEY, oversized_mint),
            description=(
                "Mint policy ID = 56 bytes (expected 28). "
                "Applies the Poison Piggy hash-size class to the minting field. "
                "BLAKE2b-224 always produces 28 bytes; 56 bytes can never be a "
                "valid script hash."
            ),
            expected_rejection=None,
        )

        zero_mint = {b"": {b"": 1}}
        yield InvalidTxSpec(
            category="mint_violation",
            subcategory="empty_policy_hash",
            raw_cbor=set_body_field(seed_cbor, _MINT_KEY, zero_mint),
            description=(
                "Mint policy ID = 0 bytes (empty bytestring as map key). "
                "Violates the bytes .size 28 CDDL constraint."
            ),
            expected_rejection=None,
        )
