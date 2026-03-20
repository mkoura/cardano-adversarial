Conway Transaction Structure
============================

This document describes the CBOR encoding of Cardano transactions in the
Conway era as it relates to adversarial testing.

Overview
--------

A Conway-era transaction is a CBOR **definite-length array** of four elements:

.. code-block:: text

    transaction = [
        transaction_body,           ; index 0
        transaction_witness_set,    ; index 1
        bool,                       ; index 2  (True = script_valid)
        transaction_metadata / null ; index 3
    ]

The serialised bytes are what appear in the ``cborHex`` field of a
``cardano-cli`` transaction file.  The node validates the entire array
structure before applying any ledger rules.

Transaction Body (index 0)
--------------------------

The ``transaction_body`` is a CBOR **map** with integer keys.  Only key 0
(inputs) and key 2 (fee) are strictly required; all others are optional.

.. list-table:: Conway transaction body map keys
   :header-rows: 1
   :widths: 8 30 25 12 25

   * - Key
     - Field name
     - CDDL type
     - Required
     - Notes
   * - 0
     - inputs
     - ``#{* [tx_hash(32b), uint]}``
     - Yes
     - Set of UTxO references. Must be non-empty.
   * - 1
     - outputs
     - ``[* transaction_output]``
     - Yes
     - At least one output required for value conservation.
   * - 2
     - fee
     - ``uint`` (lovelace)
     - Yes
     - Must satisfy ``fee ≥ minFeeA × size + minFeeB``.
   * - 3
     - ttl / invalid_hereafter
     - ``uint`` (slot)
     - No
     - Tx invalid when ``slot ≥ ttl``.
   * - 4
     - certificates
     - ``[* certificate]``
     - No
     - Stake delegation, pool reg/retirement, etc.
   * - 5
     - withdrawals
     - ``{ reward_account → coin }``
     - No
     - Reward account withdrawals.
   * - 7
     - auxiliary_data_hash
     - ``bytes(32)``
     - No
     - BLAKE2b-256 of the metadata (must match index 3).
   * - 8
     - validity_start_interval
     - ``uint`` (slot)
     - No
     - Tx invalid when ``slot < validity_start``.
   * - 9
     - mint
     - ``{ policy_id(28b) → { asset_name → int64 } }``
     - No
     - Native token minting/burning.
   * - 11
     - script_data_hash
     - ``bytes(32)``
     - No
     - BLAKE2b-256 of redeemers + cost models. Required for Plutus txs.
   * - 13
     - collateral_inputs
     - ``#{* [tx_hash(32b), uint]}``
     - No
     - ADA-only UTxOs for Plutus script collateral.
   * - 14
     - required_signers
     - ``#{* vkey_hash(28b)}``
     - No
     - Extra required signing keys (for scripts).
   * - 15
     - network_id
     - ``uint`` (0=testnet, 1=mainnet)
     - No
     - Optional network tag.
   * - 16
     - collateral_return
     - ``transaction_output``
     - No
     - Change output from collateral inputs.
   * - 17
     - total_collateral
     - ``uint`` (lovelace)
     - No
     - Must equal sum(collateral_inputs) − collateral_return.
   * - 18
     - reference_inputs
     - ``#{* [tx_hash(32b), uint]}``
     - No
     - Read-only UTxOs for Plutus script context.

Transaction Witness Set (index 1)
----------------------------------

The witness set is a CBOR **map** with integer keys.  All entries are optional
but the combination must satisfy the authorisation requirements of all inputs,
minting policies, and certificates.

.. list-table:: Witness set map keys
   :header-rows: 1
   :widths: 8 35 57

   * - Key
     - Content
     - Notes
   * - 0
     - ``[* [vkey(32b), sig(64b)]]``
     - Ed25519 key witnesses.  ``vkey`` is the 32-byte public key; ``sig``
       is the 64-byte Ed25519 signature over the BLAKE2b-256 hash of the
       transaction body.
   * - 1
     - ``[* native_script]``
     - Native (timelock/multisig) scripts.
   * - 2
     - ``[* bootstrap_witness]``
     - Byron-era Icarus/Yoroi bootstrap witnesses.
   * - 3
     - ``[* plutus_v1_script]``
     - PlutusV1 serialised scripts.
   * - 4
     - ``[* plutus_data]``
     - Datum values needed by scripts.
   * - 5
     - ``[* redeemer]``
     - Redeemer values for scripts.
   * - 6
     - ``[* plutus_v2_script]``
     - PlutusV2 serialised scripts.
   * - 7
     - ``[* plutus_v3_script]``
     - PlutusV3 (Conway) serialised scripts.

Hash Sizes
----------

All hash fields in Cardano transactions are produced by BLAKE2b with a
specific output size.  These sizes are fixed by the protocol and the ledger
**must** reject any transaction where a hash field has the wrong number of
bytes.

.. list-table:: Hash sizes by algorithm and field
   :header-rows: 1
   :widths: 35 20 15 30

   * - Field
     - Algorithm
     - Size (bytes)
     - Used in
   * - Transaction ID (UTxO ref)
     - BLAKE2b-256
     - 32
     - inputs (key 0), collateral (key 13)
   * - Payment credential hash
     - BLAKE2b-224
     - 28
     - output addresses
   * - Staking credential hash
     - BLAKE2b-224
     - 28
     - output addresses, withdrawals
   * - Pool key hash
     - BLAKE2b-224
     - 28
     - certificates (stake_delegation[2])
   * - VRF key hash
     - BLAKE2b-256
     - 32
     - pool_params (pool registration cert)
   * - Policy ID / Script hash
     - BLAKE2b-224
     - 28
     - mint (key 9), scripts
   * - Auxiliary data hash
     - BLAKE2b-256
     - 32
     - body key 7
   * - Script data hash
     - BLAKE2b-256
     - 32
     - body key 11
   * - Datum hash
     - BLAKE2b-256
     - 32
     - output inline datums
   * - Verification key hash
     - BLAKE2b-224
     - 28
     - required_signers (key 14)
   * - Reward account hash
     - BLAKE2b-224 + 1-byte prefix
     - 29 total
     - withdrawals (key 5)

Certificate Structure
---------------------

Certificates in Conway (body key 4) cover stake registration, delegation,
pool management, and new governance actions (CIP-1694).

Stake delegation certificate (type 2) — the Poison Piggy target::

    stake_delegation = [
        2,                       ; type code
        stake_credential,        ; [0, vkeyhash(28b)] or [1, scripthash(28b)]
        pool_keyhash             ; bytes .size 28
    ]

All certificate type codes:

.. list-table::
   :header-rows: 1
   :widths: 10 50 40

   * - Code
     - Certificate type
     - Key hash fields
   * - 0
     - stake_registration (Shelley)
     - stake_credential[1] = vkeyhash(28b)
   * - 1
     - stake_deregistration (Shelley)
     - stake_credential[1] = vkeyhash(28b)
   * - 2
     - stake_delegation (Shelley)
     - stake_credential[1] = vkeyhash(28b), pool_keyhash(28b)
   * - 3
     - pool_registration
     - pool_params contains operator(28b), vrf_keyhash(32b), owners[{28b}]
   * - 4
     - pool_retirement
     - pool_keyhash(28b), epoch
   * - 7
     - stake_registration_conway (CIP-1694)
     - stake_credential[1] = vkeyhash(28b)
   * - 8
     - stake_deregistration_conway (CIP-1694)
     - stake_credential[1] = vkeyhash(28b)
   * - 9
     - vote_delegation
     - stake_credential[1] = vkeyhash(28b), drep
   * - 10
     - stake_and_vote_delegation
     - stake_credential, pool_keyhash(28b), drep
   * - 11
     - stake_registration_and_delegation
     - stake_credential, pool_keyhash(28b), deposit
   * - 14
     - auth_committee_hot
     - cold_credential, hot_credential (both 28b keyhash)
   * - 15
     - resign_committee_cold
     - cold_credential (28b keyhash), optional anchor
   * - 16
     - reg_drep_cert
     - drep_credential (28b keyhash), deposit, optional anchor
   * - 17
     - unreg_drep_cert
     - drep_credential (28b keyhash), deposit
   * - 18
     - update_drep_cert
     - drep_credential (28b keyhash), optional anchor

Value Conservation
------------------

Every valid transaction must satisfy::

    Σ(input values) + Σ(minted tokens) = Σ(output values) + fee + deposits + treasury_donation

Where:

* ``input values`` = sum of lovelace and multi-assets in all input UTxOs
* ``minted tokens`` = multi-assets with positive amounts in the mint field (key 9)
* ``output values`` = sum of lovelace and multi-assets in all outputs
* ``fee`` = the value at body key 2
* ``deposits`` = sum of stake registration and pool registration deposits
* ``treasury_donation`` = body key 20 (if present)

Burned tokens (negative amounts in the mint field) are added to the right-hand
side (they reduce the required input value).

The ledger checks this equation with the ``ValueNotConserved`` predicate.
