Fuzzing Taxonomy
================

This document classifies the violation categories implemented in
``cardano-adversarial`` and describes the validation layer at which each
type of violation should be caught.

Validation Layers
-----------------

``cardano-node`` validates transactions in multiple layers.  Each layer has
a different error surface:

1. **CBOR Deserialisation** (``DecoderErrorDeserialiseFailure``)
   The raw bytes cannot be decoded as a valid Conway transaction structure.
   This is the first check and the cheapest.  Triggered by: truncated bytes,
   wrong CBOR major types, size-constrained fields with wrong sizes (e.g.
   a 64-byte value where 32 bytes are expected).

2. **Ledger Rule Validation** (named error codes)
   The CBOR structure is valid but violates a ledger invariant.  This is
   more expensive because it requires accessing ledger state (UTxO set,
   protocol parameters, reward accounts).  Error codes like ``FeeTooSmallUTxO``,
   ``BadInputsUTxO``, ``InvalidWitnesses``.

3. **Script Execution** (Plutus errors)
   Scripts are executed and can fail with ``ScriptFailure`` or
   ``NativeScriptFailure``.  The most expensive validation layer.

Categories and Expected Rejection Layer
-----------------------------------------

.. list-table::
   :header-rows: 1
   :widths: 25 20 55

   * - Category
     - Expected layer
     - Description
   * - ``fee_violation``
     - Ledger rules
     - Fee below minimum, extremely large, or zero.
   * - ``inputs_violation``
     - Ledger rules
     - Empty input set, nonexistent UTxO, duplicate input.
   * - ``signature_violation``
     - Ledger rules
     - Missing, wrong-key, or corrupt Ed25519 witness.
   * - ``validity_violation``
     - Ledger rules
     - Expired TTL, future validity start, impossible interval.
   * - ``size_violation``
     - Ledger rules (early)
     - Transaction exceeds ``maxTxSize`` bytes.
   * - ``mint_violation``
     - Ledger rules
     - Missing policy script, wrong-size policy hash.
   * - ``collateral_violation``
     - Ledger rules
     - Missing, nonexistent, or insufficient collateral.
   * - ``metadata_violation``
     - CBOR deserialisation
     - Oversized values, wrong label type, deep nesting.
   * - ``certificate_violation``
     - CBOR deser. or ledger rules
     - Hash-size errors (should be deser.), invalid type codes.
   * - ``hash_size_violation``
     - CBOR deserialisation
     - Wrong-size bytes in any hash field (Poison Piggy class).
   * - ``cbor_structural``
     - CBOR deserialisation
     - Truncated bytes, garbage appended, bit-flips.

Interesting vs. Expected Outcomes
----------------------------------

For each submitted variant, the harness classifies the result:

**Expected (not interesting)**
  The node rejects the transaction with the anticipated error code.
  This confirms the invariant is enforced.

**Interesting — unexpected acceptance**
  The node accepts the transaction into its mempool.  This is the primary
  signal that a validation invariant is missing.  The Poison Piggy incident
  is an example.

**Interesting — unexpected rejection code**
  The node rejects the transaction but with a different error than expected.
  For example, a wrong-size hash that produces ``ValueNotConserved`` instead
  of ``DecoderErrorDeserialiseFailure`` suggests the hash was silently
  coerced rather than type-checked.

**Interesting — anomalous latency**
  The rejection takes longer than expected (>5 s for a simple structural
  error).  This may indicate the node attempted expensive computation
  (script execution) before reaching the structural check.

**Interesting — node becomes unresponsive**
  Slot stops advancing after a submission.  This indicates the submission
  may have caused a crash or deadlock in the node.

Future Generator Ideas
-----------------------

The following violation classes are not yet implemented and represent
opportunities for future generators:

**Double-spend within a block**
  Submit two transactions that spend the same UTxO.  Only one should be
  accepted.  This requires timing control or a custom test harness that
  submits both transactions in the same slot.

**Circular reference**
  A transaction whose output is also listed as one of its inputs.  The
  UTXO must not exist (can't spend an output before it's confirmed), but
  testing whether the structural check catches this or lets it reach the
  UTxO lookup is interesting.

**Script budget violation**
  A Plutus transaction where the declared execution units (CPU/memory) are
  lower than what the script actually consumes.  Should fail during script
  execution budgeting.

**Governance action violations (Conway-specific)**
  Invalid ``voting_procedures`` map, wrong anchor hash size in governance
  proposals, malformed DRep credential in a governance vote.

**Reference script hash mismatch**
  A reference input that points to a real UTxO but the script hash of the
  UTxO doesn't match the hash declared in the transaction.

**Multi-sig script failure**
  A native script that requires M-of-N signatures where fewer than M are
  provided; or a time-lock script used before the unlock slot.

**Pool parameter violations**
  Pool registration with a ``pledge`` greater than the operator's stake,
  with a ``margin`` > 1 (101%), or with a VRF key that is already registered
  to a different pool.

**Epoch boundary edge cases**
  A transaction submitted just before an epoch boundary that has side effects
  (stake registration, delegation) that interact with snapshot timing.
