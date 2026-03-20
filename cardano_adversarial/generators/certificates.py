"""Certificate violation generators — reproduces the Poison Piggy bug (Nov 2025).

Background: The Poison Piggy Incident
---------------------------------------
In November 2025 a stake delegation transaction with a **56-byte pool ID hash**
(double the expected 28 bytes) was accepted by some ``cardano-node`` versions
instead of being rejected.  The node silently truncated the oversized hash and
treated it as valid, causing a **consensus split with ~16-minute block gaps**
while the network reconciled.

The root cause was insufficient size validation in the certificate deserialiser:
the ledger rule that ``pool_keyhash`` must be exactly 28 bytes (a BLAKE2b-224
digest) was not enforced at the CBOR decoding boundary.

Reference
    https://github.com/IntersectMBO/cardano-node/issues/XXXX (internal tracker)

Stake delegation certificate CDDL
-----------------------------------
.. code-block:: text

    stake_delegation = [2, stake_credential, pool_keyhash]
    stake_credential = [0, vkeyhash(28b)] / [1, scripthash(28b)]
    pool_keyhash     = bytes .size 28    ; BLAKE2b-224 of pool cold vkey

The certificate is the third element (index 2) of the outer transaction body
(key 4), which is a CBOR array of certificates.

Full Conway certificate type codes
------------------------------------
.. code-block:: text

    Code  Certificate type
    ────  ────────────────────────────────────────────
    0     stake_registration (Shelley)
    1     stake_deregistration (Shelley)
    2     stake_delegation (Shelley)
    3     pool_registration
    4     pool_retirement
    7     stake_registration_conway (CIP-1694)
    8     stake_deregistration_conway (CIP-1694)
    9     vote_delegation
    10    stake_and_vote_delegation
    11    stake_registration_and_delegation
    12    stake_registration_and_vote_delegation
    13    stake_reg_deleg_and_vote_deleg
    14    auth_committee_hot
    15    resign_committee_cold
    16    reg_drep_cert
    17    unreg_drep_cert
    18    update_drep_cert

Hash size sensitivity matrix
------------------------------
.. list-table::
    :header-rows: 1

    * - Field
      - Expected (bytes)
      - Poison Piggy size
      - Other interesting sizes
    * - pool_keyhash (stake_delegation[2])
      - 28
      - 56 (x 2)
      - 0, 1, 27, 29, 32, 64, 256
    * - stake_keyhash (stake_credential[1])
      - 28
      - 56
      - 0, 1, 27, 29
    * - pool_keyhash (pool_retirement[1])
      - 28
      - 56
      - 0, 1, 29
    * - vrf_keyhash (pool_registration)
      - 32
      - 64
      - 0, 1, 31, 33

Fuzzing ideas for future expansion
-------------------------------------
* Stake delegation to a pool that has already retired (pool not in ledger state).
* Stake registration without the required deposit in Conway era.
* ``auth_committee_hot`` with a cold key that is not in the committee set.
* Nested certificates: delegation + re-registration in the same transaction.
* Pool registration with a VRF key hash that collides with an existing pool's VRF key.
* Pool registration with ``relays`` containing malformed IPv4/IPv6 bytes.
* Pool metadata URL > 64 bytes (metadata hash may still be 32 bytes but URL
  length is also constrained).
"""

from __future__ import annotations

import os
from typing import Iterator

import cbor2

from cardano_adversarial.generators.base import InvalidTxGenerator
from cardano_adversarial.generators.base import InvalidTxSpec
from cardano_adversarial.generators.base import SeedCbor

_CERTS_KEY = 4

_STAKE_DELEG_TYPE = 2
"""Certificate type code for stake delegation (Shelley, Conway compatible)."""


def _build_stake_deleg_cert(stake_keyhash: bytes, pool_keyhash: bytes) -> list:
    """Build a minimal stake delegation certificate as a plain Python list.

    The certificate is ``[2, [0, stake_keyhash], pool_keyhash]`` where:

    * ``2`` is the delegation certificate type code.
    * ``[0, stake_keyhash]`` is a vkey-based stake credential.
    * ``pool_keyhash`` is the 28-byte BLAKE2b-224 hash of the pool's cold vkey.

    Args:
        stake_keyhash: The stake credential verification key hash (28 bytes
            for a valid certificate; any size for adversarial use).
        pool_keyhash: The target pool's key hash (28 bytes for a valid
            certificate; any size for adversarial use).

    Returns:
        A Python list representing the certificate, ready to be CBOR-encoded.

    """
    return [_STAKE_DELEG_TYPE, [0, stake_keyhash], pool_keyhash]


def poison_piggy(seed_cbor: SeedCbor, pool_hash: bytes) -> bytes:
    """Replace the pool keyhash in the first stake delegation certificate.

    This is the *core* Poison Piggy mutation: the pool keyhash is replaced
    with an arbitrarily-sized bytes value.  A correctly implemented node must
    reject *any* size that is not exactly 28 bytes.

    If the seed transaction contains no certificates (body key 4 is absent or
    empty), the seed is returned **unchanged** — no certificate is injected by
    this function.  Use :class:`CertificatesGenerator` (which calls
    :meth:`~CertificatesGenerator._ensure_cert`) if you need automatic
    injection of a synthetic certificate.

    Protocol context
        The ``pool_keyhash`` field is typed as ``bytes .size 28`` in the CDDL.
        The BLAKE2b-224 algorithm always produces a 28-byte (224-bit) digest.
        A pool ID in Bech32 format (``pool1...``) encodes exactly these 28
        bytes.  Any deviation is a protocol violation.

    Poison Piggy exact repro::

        mutated = poison_piggy(seed_cbor, pool_hash=seed_hash * 2)  # 56 bytes

    Args:
        seed_cbor: CBOR bytes of a transaction.  The first certificate must be
            a stake delegation (type 2) for the mutation to take effect.
        pool_hash: The replacement bytes for the pool keyhash field.  Use
            ``os.urandom(28) * 2`` to reproduce the exact Poison Piggy case.

    Returns:
        Mutated CBOR bytes, or the original ``seed_cbor`` if no certs present.

    """
    decoded = cbor2.loads(seed_cbor)
    tx_list = list(decoded)
    body = dict(tx_list[0])
    certs = list(body.get(_CERTS_KEY, []))
    if not certs:
        return seed_cbor
    cert = list(certs[0])
    cert[2] = pool_hash
    certs[0] = cert
    body[_CERTS_KEY] = certs
    tx_list[0] = body
    return cbor2.dumps(tx_list)


class CertificatesGenerator(InvalidTxGenerator):
    """Generates transactions with malformed certificate hash fields.

    Covers all hash-size violation vectors in Cardano certificates, with
    priority on the stake delegation certificate (the Poison Piggy class).

    If the seed transaction already contains a stake delegation certificate
    (body key 4 is a non-empty list), mutations are applied to that cert.
    If the seed has no certificates, a **synthetic** certificate is injected
    with random (but valid-sized) key material before applying mutations.
    This ensures every variant is exercised even when the funded address has
    never delegated.

    Variant groups produced
    -----------------------
    1. **pool_hash_size_variants**: Nine pool keyhash sizes spanning 0 to 256
       bytes, including the exact 56-byte Poison Piggy case.
    2. **stake_keyhash_size_variants**: Five stake keyhash sizes (0, 1, 27, 29,
       56 bytes) inside the ``stake_credential`` array.
    3. **cert_type_variants**: Invalid certificate type codes (99, -1, 256,
       32 767) that are outside the valid range 0-18.
    4. **structural_variants**: Duplicate certificate in the array; empty
       certificate array.

    Requirements for stake delegation tests
        The test must supply a ``stake_addr`` in
        :class:`~cardano_adversarial.fuzzing.harness.FuzzConfig` so that the
        harness can build a seed that already contains a real delegation cert.
        Without this, a synthetic cert is used (still valid for hash-size tests).
    """

    def generate(self, seed_cbor: SeedCbor) -> Iterator[InvalidTxSpec]:
        """Yield all certificate mutation variants.

        Args:
            seed_cbor: CBOR bytes of the seed transaction.

        Yields:
            :class:`~cardano_adversarial.generators.base.InvalidTxSpec`:
            Certificate violation specs.

        """
        yield from self._pool_hash_size_variants(seed_cbor)
        yield from self._stake_keyhash_size_variants(seed_cbor)
        yield from self._cert_type_variants(seed_cbor)
        yield from self._structural_variants(seed_cbor)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _ensure_cert(self, seed_cbor: SeedCbor) -> SeedCbor:
        """Return seed_cbor guaranteed to contain a stake delegation cert.

        If the seed already has at least one certificate at body key 4,
        the seed is returned unchanged.  Otherwise a synthetic
        stake delegation certificate is injected using random 28-byte key
        material.

        Args:
            seed_cbor: The seed transaction CBOR.

        Returns:
            CBOR bytes with at least one stake delegation certificate present.

        """
        decoded = cbor2.loads(seed_cbor)
        tx_list = list(decoded)
        body = dict(tx_list[0])
        if body.get(_CERTS_KEY):
            return seed_cbor
        fake_stake_keyhash = os.urandom(28)
        fake_pool_keyhash = os.urandom(28)
        cert = _build_stake_deleg_cert(fake_stake_keyhash, fake_pool_keyhash)
        body[_CERTS_KEY] = [cert]
        tx_list[0] = body
        return cbor2.dumps(tx_list)

    def _pool_hash_size_variants(self, seed_cbor: SeedCbor) -> Iterator[InvalidTxSpec]:
        """Yield variants with different pool keyhash sizes.

        The expected size is 28 bytes (BLAKE2b-224).  The 56-byte case
        is the exact Poison Piggy reproduction.

        Tested sizes: 0, 1, 14, 27, 29, 32, 56 (Poison Piggy), 64, 256.

        Args:
            seed_cbor: The seed transaction CBOR.

        Yields:
            :class:`~cardano_adversarial.generators.base.InvalidTxSpec`

        """
        seed = self._ensure_cert(seed_cbor)
        cases: list[tuple[str, bytes]] = [
            ("pool_hash_56b_poison_piggy", os.urandom(28) * 2),
            ("pool_hash_0b", b""),
            ("pool_hash_1b", os.urandom(1)),
            ("pool_hash_14b", os.urandom(14)),
            ("pool_hash_27b", os.urandom(27)),
            ("pool_hash_29b", os.urandom(29)),
            ("pool_hash_32b", os.urandom(32)),
            ("pool_hash_64b", os.urandom(64)),
            ("pool_hash_256b", os.urandom(256)),
        ]
        for subcategory, pool_hash in cases:
            expected = 28
            actual = len(pool_hash)
            yield InvalidTxSpec(
                category="certificate_violation",
                subcategory=subcategory,
                raw_cbor=poison_piggy(seed, pool_hash),
                description=(
                    f"Pool keyhash {actual} bytes (expected {expected})"
                    + (" — Poison Piggy exact repro (Nov 2025)" if actual == 56 else "")
                ),
                expected_rejection="ConwayCertFailure" if actual != expected else None,
            )

    def _stake_keyhash_size_variants(self, seed_cbor: SeedCbor) -> Iterator[InvalidTxSpec]:
        """Yield variants with wrong-size stake credential keyhash.

        The ``stake_credential`` inside a delegation certificate is
        ``[0, vkeyhash(28b)]``.  Mutations replace the 28-byte hash with
        sizes 0, 1, 27, 29, and 56 bytes.

        Args:
            seed_cbor: The seed transaction CBOR.

        Yields:
            :class:`~cardano_adversarial.generators.base.InvalidTxSpec`

        """
        seed = self._ensure_cert(seed_cbor)
        decoded = cbor2.loads(seed)
        tx_list = list(decoded)
        body = dict(tx_list[0])
        certs = list(body.get(_CERTS_KEY, []))
        if not certs:
            return

        wrong_sizes = [0, 1, 27, 29, 56]
        for size in wrong_sizes:
            bad_stake = os.urandom(size) if size > 0 else b""
            mutated_cert = [_STAKE_DELEG_TYPE, [0, bad_stake], os.urandom(28)]
            new_certs = [mutated_cert, *certs[1:]]
            new_body = dict(body)
            new_body[_CERTS_KEY] = new_certs
            new_tx = list(tx_list)
            new_tx[0] = new_body
            yield InvalidTxSpec(
                category="certificate_violation",
                subcategory=f"stake_keyhash_{size}b",
                raw_cbor=cbor2.dumps(new_tx),
                description=(
                    f"Stake credential keyhash {size} bytes (expected 28). "
                    "Stake credentials use BLAKE2b-224 (28 bytes), same as pool keys."
                ),
                expected_rejection="ConwayCertFailure",
            )

    def _cert_type_variants(self, seed_cbor: SeedCbor) -> Iterator[InvalidTxSpec]:
        """Yield variants with invalid certificate type codes.

        Valid Conway certificate types are 0-18.  Codes 99, -1, 256, and
        32 767 are outside this range and must be rejected.

        Note: Negative type codes are interesting because CBOR represents them
        as major type 1 (negative integers), which is distinct from major
        type 0 (unsigned integers) used by valid codes.  Some decoders may
        silently coerce these.

        Args:
            seed_cbor: The seed transaction CBOR.

        Yields:
            :class:`~cardano_adversarial.generators.base.InvalidTxSpec`

        """
        seed = self._ensure_cert(seed_cbor)
        decoded = cbor2.loads(seed)
        tx_list = list(decoded)
        body = dict(tx_list[0])

        for bad_type in (99, -1, 256, 32767):
            fake_cert = [bad_type, [0, os.urandom(28)], os.urandom(28)]
            new_body = dict(body)
            new_body[_CERTS_KEY] = [fake_cert]
            new_tx = list(tx_list)
            new_tx[0] = new_body
            yield InvalidTxSpec(
                category="certificate_violation",
                subcategory=f"invalid_cert_type_{bad_type}",
                raw_cbor=cbor2.dumps(new_tx),
                description=(
                    f"Certificate type code {bad_type} is outside the valid Conway range 0-18."
                ),
                expected_rejection="ConwayCertFailure",
            )

    def _structural_variants(self, seed_cbor: SeedCbor) -> Iterator[InvalidTxSpec]:
        """Yield structural certificate array violations.

        Variants:

        * **Duplicate certificate**: the same certificate object appears twice
          in the certs array.  The ledger may accept this (idempotent) or
          reject it (set semantics).  The Conway CDDL uses
          ``[* certificate]`` (list, not set) so duplicates are technically
          allowed at the CDDL level but may be rejected by ledger rules.
        * **Empty certificate array**: an explicit empty list at body key 4.
          Some node versions may treat this the same as key 4 being absent
          (valid) while others may reject a vacuous certificate array.

        Args:
            seed_cbor: The seed transaction CBOR.

        Yields:
            :class:`~cardano_adversarial.generators.base.InvalidTxSpec`

        """
        seed = self._ensure_cert(seed_cbor)
        decoded = cbor2.loads(seed)
        tx_list = list(decoded)
        body = dict(tx_list[0])
        certs = list(body.get(_CERTS_KEY, []))

        if certs:
            dup_body = dict(body)
            dup_body[_CERTS_KEY] = [certs[0], certs[0]]
            dup_tx = list(tx_list)
            dup_tx[0] = dup_body
            yield InvalidTxSpec(
                category="certificate_violation",
                subcategory="duplicate_certificate",
                raw_cbor=cbor2.dumps(dup_tx),
                description=(
                    "Same certificate appears twice. Conway CDDL uses a list "
                    "(not a set) for certificates, so this is structurally "
                    "valid CDDL but may violate ledger-level uniqueness rules."
                ),
                expected_rejection=None,
            )

        empty_body = dict(body)
        empty_body[_CERTS_KEY] = []
        empty_tx = list(tx_list)
        empty_tx[0] = empty_body
        yield InvalidTxSpec(
            category="certificate_violation",
            subcategory="empty_cert_array",
            raw_cbor=cbor2.dumps(empty_tx),
            description=(
                "Certificate array is present but empty (body key 4 = []). "
                "Should behave identically to omitting key 4 entirely, but "
                "some node versions may handle the distinction differently."
            ),
            expected_rejection=None,
        )
