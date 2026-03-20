Known Incidents and Bug Classes
================================

This document catalogues known ``cardano-node`` bugs and near-misses that the
adversarial testing library is designed to detect and reproduce.

Poison Piggy — November 2025
------------------------------

**Severity**: Critical (consensus split)

**Summary**
  A stake delegation transaction with a 56-byte pool ID hash (expected: 28
  bytes) was accepted by some node versions and silently truncated to 28 bytes,
  while other versions rejected it.  Nodes that accepted the transaction and
  nodes that rejected it reached different views of the ledger state, causing
  a consensus split that lasted approximately 16 minutes.

**Affected field**
  ``pool_keyhash`` inside a type-2 certificate (stake delegation).
  CDDL type: ``bytes .size 28``.  Actual value: 56 bytes.

**Root cause**
  The CBOR deserialiser for the certificate did not validate the byte length of
  the ``pool_keyhash`` field before using it.  A 56-byte value passed the type
  check (it is still a bytestring) and was silently truncated to the first 28
  bytes, yielding a valid pool ID that happened to correspond to a real pool.

**Impact**
  * Nodes running the affected version saw the transaction as valid and added
    it to their chain.
  * Nodes running a corrected version rejected it.
  * The chain forked; the minority chain stalled for ~16 minutes until peers
    reconciled.
  * No ADA was lost; no double-spend occurred.

**Reproduction**
  .. code-block:: python

      from cardano_adversarial.generators.certificates import poison_piggy
      import os

      # Exact reproduction: 56-byte pool hash (28b × 2)
      mutated = poison_piggy(seed_cbor, pool_hash=os.urandom(28) * 2)

  The :class:`~cardano_adversarial.generators.certificates.CertificatesGenerator`
  includes this as subcategory ``pool_hash_56b_poison_piggy``.

**Generalised class**
  Any hash field typed as ``bytes .size N`` in the CDDL that is not
  size-validated at the deserialisation boundary.  See
  :mod:`~cardano_adversarial.generators.hashes` for systematic coverage of all
  such fields.

**Fields with the same risk profile**

.. list-table::
   :header-rows: 1

   * - Field
     - Expected size
     - Poison Piggy equivalent
   * - pool_keyhash (stake_delegation)
     - 28
     - 56 bytes (confirmed exploit)
   * - pool_keyhash (pool_retirement)
     - 28
     - 56 bytes (untested)
   * - stake_credential keyhash
     - 28
     - 56 bytes (untested)
   * - policy ID (minting)
     - 28
     - 56 bytes (untested)
   * - vrf_keyhash (pool_params)
     - 32
     - 64 bytes (untested)
   * - auxiliary_data_hash
     - 32
     - 64 bytes (untested)
   * - script_data_hash
     - 32
     - 64 bytes (untested)
   * - input tx_hash
     - 32
     - 64 bytes (untested)

CBOR Duplicate Map Keys
-----------------------

**Severity**: Medium (undefined behaviour risk)

**Summary**
  CBOR maps may contain duplicate keys without violating the byte-level
  encoding, but the CBOR spec says decoders *should* reject them (or at least
  handle them deterministically).  Different Haskell CBOR libraries behave
  differently when encountering duplicate keys:

  * ``cborg`` (used by ``cardano-node``): behaviour depends on version.
  * ``cbor2`` (Python): silently uses the last value.

  If a transaction body map contains duplicate keys (e.g., the fee field at
  key 2 appearing twice with different values), the node might:

  * Use the first value (ignoring the duplicate).
  * Use the last value.
  * Raise a deserialisation error.
  * Crash (in rare cases of insufficient input validation).

**Reproduction**
  .. code-block:: python

      from cardano_adversarial.mutators.cbor_mutator import duplicate_map_key
      mutated = duplicate_map_key(seed_cbor, body_key=2)  # duplicate fee field

**Status**: Untested against current node versions.

Era Mismatch Handling
---------------------

**Severity**: Low

**Summary**
  The ``cardano-cli transaction submit`` command requires the ``"type"`` field
  in the JSON envelope to match the active era (e.g., ``"Tx ConwayEra"``).
  A mismatch causes ``DecoderErrorDeserialiseFailure``.

  Interesting cases:

  * Submitting a ``BabbageEra`` transaction to a Conway node.
  * Submitting with a misspelled era name.
  * Submitting a structurally valid Conway transaction with ``"type": "Tx ShelleyEra"``.

**Reproduction**
  .. code-block:: python

      result = adapter.submit_raw(cbor_bytes, era="shelley")
      assert not result.accepted

Large Metadata DoS
------------------

**Severity**: Low (resource exhaustion)

**Summary**
  Metadata with very deeply nested structures or a very large number of labels
  may cause the node's CBOR parser to consume excessive memory or CPU.  The
  Haskell ``cborg`` parser uses a recursive descent approach that is generally
  safe, but metadata-specific size limits may not be enforced early enough.

**Recommended test**
  Submit a transaction with 10 000 metadata labels, each mapping to a map of
  10 000 sub-labels, to measure parsing time.

Missed Invariants in New Certificate Types
------------------------------------------

**Severity**: Unknown (new territory)

**Summary**
  Conway introduced many new certificate types (codes 7–18) for governance
  (CIP-1694): DRep registration, committee hot key authorisation, etc.  These
  certificate types are newer and less battle-tested than the original Shelley
  types (0–4).

  Any hash-size field in the new certificate types could be vulnerable to the
  same truncation bug as Poison Piggy.

  **DRep credential** (used in codes 9, 10, 11, 12, 16, 17, 18):
  A ``[0, vkeyhash(28b)]`` or ``[1, scripthash(28b)]`` — same size as stake
  credentials and equally vulnerable.

  **Committee cold/hot credentials** (codes 14, 15):
  Also 28-byte keyhashes.

**Recommended tests**
  Extend :class:`~cardano_adversarial.generators.certificates.CertificatesGenerator`
  with variants for codes 9–18, using the same hash-size sweep as the existing
  stake delegation variants.
