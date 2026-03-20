Rejection Patterns Reference
=============================

This document maps ``cardano-cli`` / ``cardano-node`` error strings to their
meanings, the ledger rules they correspond to, and which generator categories
are expected to trigger them.

Pattern Table
-------------

.. list-table::
   :header-rows: 1
   :widths: 30 20 50

   * - stderr substring
     - Category tag
     - Meaning and triggering conditions
   * - ``ValueNotConserved``
     - ``value_not_conserved``
     - Input value + minted ≠ output value + fee + deposits.
       Triggered by: wrong fee, wrong output amount, missing input ADA,
       minting without balancing.
   * - ``BadInputsUTxO``
     - ``bad_inputs``
     - One or more transaction inputs do not exist in the current UTxO set.
       Also raised for empty input sets in some node versions.
       Triggered by: nonexistent UTxO hash, already-spent UTxO, wrong index.
   * - ``InvalidWitnesses``
     - ``invalid_witnesses``
     - The witness set does not satisfy the authorisation requirements.
       Includes: missing vkey witness, wrong vkey, invalid Ed25519 signature.
   * - ``MissingVkWitnesses``
     - ``invalid_witnesses``
     - A sub-case of ``InvalidWitnesses``: the required vkey hash is entirely
       absent from the witness set.
   * - ``FeeTooSmallUTxO``
     - ``fee_too_small``
     - ``fee < minFeeA × tx_size + minFeeB``.
       The minimum fee is calculated from the current protocol parameters.
   * - ``OutsideValidityIntervalUTxO``
     - ``outside_validity_interval``
     - Current slot is outside ``[invalid_before, invalid_hereafter)``.
       The error body includes the current slot and the declared interval.
   * - ``ExceededMemBound``
     - ``exceeded_size``
     - Serialised transaction exceeds ``maxTxSize`` bytes.
       The error body includes the actual size and the limit.
   * - ``MissingScriptWitnessesUTxO``
     - ``missing_script_witness``
     - A script hash is referenced (in inputs, minting, certs, withdrawals)
       but no matching script is in the witness set.
   * - ``ExtraScriptWitnessesUTxO``
     - ``extra_script_witness``
     - The witness set contains a script that is not required by any field.
   * - ``TooManyCollateralInputs``
     - ``collateral_error``
     - Number of collateral inputs exceeds ``maxCollateralInputs``.
   * - ``NoCollateralInputs``
     - ``collateral_error``
     - A Plutus transaction has no collateral inputs.
   * - ``InsufficientCollateral``
     - ``collateral_error``
     - Total collateral ADA < ``ceil(script_fee × collateralPercentage / 100)``.
   * - ``CollateralContainsNonADA``
     - ``collateral_error``
     - A collateral UTxO holds native tokens in addition to ADA.
   * - ``ConwayCertFailure``
     - ``cert_failure``
     - A certificate failed Conway-era ledger validation.
       Sub-errors include hash-size mismatches, unknown certificate types,
       delegation to a non-existent pool, etc.
   * - ``DecoderErrorDeserialiseFailure``
     - ``cbor_structural``
     - The submitted bytes could not be deserialised as a valid Conway
       transaction.  Triggered by: truncated CBOR, wrong major types,
       size-constrained fields with wrong sizes.
   * - ``AuxiliaryDataHashMismatch``
     - ``metadata_mismatch``
     - The ``auxiliary_data_hash`` in the body (key 7) does not match the
       BLAKE2b-256 hash of the actual metadata (array index 3).
   * - ``NativeScriptFailure``
     - ``script_failure``
     - A native (timelock/multisig) script evaluated to ``False``.
   * - ``ScriptWitnessNotValidatingUTxO``
     - ``script_failure``
     - A Plutus script returned a failure result.

Classification in the Recorder
--------------------------------

The :func:`~cardano_adversarial.observation.recorder.classify_rejection`
function scans ``SubmitResult.rejection_reason`` for each pattern in the
order listed in :data:`~cardano_adversarial.observation.recorder._REJECTION_PATTERNS`
and returns the first matching category.

Patterns are checked in most-specific-first order to avoid broad patterns
masking specific ones.  For example, ``MissingVkWitnesses`` should be checked
before the broader ``InvalidWitnesses``.

Unknown rejections
^^^^^^^^^^^^^^^^^^^
When no pattern matches, :func:`~cardano_adversarial.observation.recorder.classify_rejection`
returns ``"unknown"``.  Unknown rejections should be investigated:

* They may indicate a new error code introduced in a recent node version.
* They may indicate a crash or timeout rather than a ledger error.
* They may be interesting — a structural error producing an unexpected
  high-level error code.

All ``"unknown"`` events are included in the interesting events output of
:meth:`~cardano_adversarial.observation.reporter.FuzzReport.interesting_events`
if their ``interesting`` flag is set.
