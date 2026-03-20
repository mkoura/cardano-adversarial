"""Signature / witness violation generators.

Ledger rule: witness validation
---------------------------------
Every input in a transaction must be *authorised* — the signing key that
controls the UTxO must provide a valid cryptographic signature.

Cardano uses **Ed25519** for all base-layer key signatures.  The witness set
(transaction array index 1) holds these signatures as vkey witnesses:

.. code-block:: text

    vkeywitness = [ vkey, signature ]
    vkey        = bytes .size 32    ; Ed25519 public key
    signature   = bytes .size 64    ; Ed25519 signature over the tx body hash

The ledger validates each witness by:

1. Computing the BLAKE2b-256 hash of the canonical CBOR encoding of the
   transaction body (the ``transaction_id``).
2. Looking up the vkey in the set of required signers (derived from input
   address payment credentials).
3. Verifying the signature with ``Ed25519.verify(vkey, tx_body_hash, sig)``.

Rejection codes
---------------
``InvalidWitnesses``
    Thrown when a required vkey witness is missing, the vkey doesn't match
    any required signer, or the Ed25519 signature verification fails.

``MissingVkWitnesses``
    A subset case of ``InvalidWitnesses`` — the required key hash is absent
    from the witness set entirely.

``ExtraneousScriptWitnessesUTxO``
    The witness set contains scripts that are not referenced by any input,
    mint field, or certificate.

Witness set map keys
---------------------
.. code-block:: text

    Key  Content
    ───  ───────────────────────────────────────
    0    [*vkeywitness]      ; Ed25519 key witnesses
    1    [*native_script]    ; native (timelock/multisig) scripts
    2    [*bootstrap_witness]; Byron-era bootstrap witnesses
    3    [*plutus_v1_script] ; PlutusV1 scripts
    4    [*plutus_data]      ; datums
    5    [*redeemer]         ; redeemers
    6    [*plutus_v2_script]
    7    [*plutus_v3_script]

Fuzzing ideas for future expansion
-------------------------------------
* Witness for an input that *is not in the transaction* (extraneous witness) —
  should be accepted in current rules (extra witnesses are harmless) but may
  change in future protocol versions.
* Two witnesses for the same vkey (duplicate vkey in the set) — set vs. list
  semantics question.
* Witness with the correct vkey but signature over a *different* tx body hash
  (replay from another transaction) — should fail Ed25519 verification.
* Witness with ``vkey = bytes(32)`` = all zeros — a degenerate but
  syntactically valid vkey; Ed25519 verify should fail.
* Witness with ``sig = bytes(64)`` = all zeros — also degenerate; should fail.
* Required signer hash mismatch: include a valid Ed25519 signature with a
  correct vkey, but the vkey does not control any input UTxO.
"""

from __future__ import annotations

import os
from typing import Iterator

from cardano_adversarial.generators.base import InvalidTxGenerator
from cardano_adversarial.generators.base import InvalidTxSpec
from cardano_adversarial.generators.base import SeedCbor
from cardano_adversarial.mutators.cbor_mutator import _decode
from cardano_adversarial.mutators.cbor_mutator import _encode
from cardano_adversarial.mutators.cbor_mutator import clear_witness_set

_VKEY_WITNESSES_KEY = 0
"""Witness set map key for Ed25519 vkey witnesses."""


class SignaturesGenerator(InvalidTxGenerator):
    """Generates transactions with invalid Ed25519 witness data.

    Variants produced
    -----------------
    ``missing_witness_set``
        Witness set replaced with an empty CBOR map ``{}``.  No witnesses at
        all.  Every input requires authorisation, so this must be rejected.

    ``wrong_vkey``
        Witness contains a random 32-byte vkey with a random 64-byte signature.
        The vkey does not control any input UTxO.

    ``corrupt_signature``
        Witness retains the correct vkey from the seed, but the 64-byte
        signature is replaced with random bytes.  The Ed25519 verification
        step must fail.

    ``truncated_signature``
        Witness retains the correct vkey, but the signature is truncated to
        32 bytes (half the expected 64).  Tests size validation in the
        witness deserialiser before Ed25519 verification is attempted.
    """

    def generate(self, seed_cbor: SeedCbor) -> Iterator[InvalidTxSpec]:
        """Yield witness violation specs.

        Args:
            seed_cbor: CBOR bytes of the seed transaction.

        Yields:
            :class:`~cardano_adversarial.generators.base.InvalidTxSpec`

        """
        yield InvalidTxSpec(
            category="signature_violation",
            subcategory="missing_witness_set",
            raw_cbor=clear_witness_set(seed_cbor),
            description=(
                "Witness set replaced with empty map {}. "
                "All inputs require Ed25519 authorisation; "
                "an empty witness set provides no proof of ownership."
            ),
            expected_rejection="InvalidWitnesses",
        )

        wrong_vkey = os.urandom(32)
        wrong_sig = os.urandom(64)
        parts = _decode(seed_cbor)
        witness_map = dict(parts[1]) if isinstance(parts[1], dict) else {}
        witness_map[_VKEY_WITNESSES_KEY] = [[wrong_vkey, wrong_sig]]
        parts[1] = witness_map
        yield InvalidTxSpec(
            category="signature_violation",
            subcategory="wrong_vkey",
            raw_cbor=_encode(parts),
            description=(
                "Witness vkey replaced with random 32 bytes; signature also random. "
                "The vkey hash will not match any payment credential in the inputs, "
                "so the ledger cannot find a valid authorisation."
            ),
            expected_rejection="InvalidWitnesses",
        )

        parts2 = _decode(seed_cbor)
        witness_map2 = dict(parts2[1]) if isinstance(parts2[1], dict) else {}
        existing = witness_map2.get(_VKEY_WITNESSES_KEY, [])
        if existing:
            corrupted = [list(w) for w in existing]
            corrupted[0][1] = os.urandom(64)
            witness_map2[_VKEY_WITNESSES_KEY] = corrupted
            parts2[1] = witness_map2
            yield InvalidTxSpec(
                category="signature_violation",
                subcategory="corrupt_signature",
                raw_cbor=_encode(parts2),
                description=(
                    "First witness: correct vkey retained, "
                    "but 64-byte signature replaced with random bytes. "
                    "Ed25519 verification must fail."
                ),
                expected_rejection="InvalidWitnesses",
            )

        parts3 = _decode(seed_cbor)
        witness_map3 = dict(parts3[1]) if isinstance(parts3[1], dict) else {}
        existing3 = witness_map3.get(_VKEY_WITNESSES_KEY, [])
        if existing3:
            truncated = [list(w) for w in existing3]
            truncated[0][1] = bytes(truncated[0][1])[:32]
            witness_map3[_VKEY_WITNESSES_KEY] = truncated
            parts3[1] = witness_map3
            yield InvalidTxSpec(
                category="signature_violation",
                subcategory="truncated_signature",
                raw_cbor=_encode(parts3),
                description=(
                    "First witness: signature truncated from 64 to 32 bytes. "
                    "Ed25519 signatures are always 64 bytes; a 32-byte value "
                    "should be rejected at the CDDL size-check level."
                ),
                expected_rejection="InvalidWitnesses",
            )
