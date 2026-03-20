"""Collateral violation generators.

Background: Collateral in Cardano
-----------------------------------
Plutus smart contract scripts require **collateral** — a set of ADA-only UTxOs
that the node can seize if the script fails during on-chain execution.  This
protects the network from free computation: an attacker cannot spam the network
with failing scripts without paying for the failed execution.

Collateral is specified in the transaction body at key 13 (``collateral_inputs``
in the final Conway CDDL).  The total ADA value of collateral UTxOs must be at
least ``collateralPercentage`` percent of the script execution fee.

Collateral rules (Conway)
--------------------------
1. Collateral inputs must be **ADA-only UTxOs** — UTxOs containing native
   tokens cannot be used as collateral.
2. Total collateral value >= ``ceil(scriptFee x collateralPercentage / 100)``.
   ``collateralPercentage`` is a protocol parameter (mainnet default: 150%).
3. Number of collateral inputs ≤ ``maxCollateralInputs`` (default: 3).
4. Collateral inputs must reference *existing* UTxOs in the ledger state.
5. If ``total_collateral`` (body key 17) is present, it must equal the
   sum of all collateral input values minus the collateral return output (body
   key 16).

When Plutus scripts are **not** present in the transaction, collateral inputs
are not required and any present value is ignored.

Rejection codes
---------------
``TooManyCollateralInputs``
    More than ``maxCollateralInputs`` collateral inputs.

``InsufficientCollateral``
    Total collateral is below the required minimum.

``CollateralContainsNonADA``
    A collateral UTxO holds native tokens.

``BadInputsUTxO``
    Collateral input references a nonexistent UTxO.

``NoCollateralInputs``
    A Plutus transaction provides no collateral at all.

Fuzzing ideas for future expansion
-------------------------------------
* Collateral input that is also listed as a regular input (double-use of same
  UTxO): should be rejected.
* Collateral input pointing to a UTxO that holds native tokens.
* ``total_collateral`` field set to wrong value (too low or too high).
* Collateral return output that returns more ADA than the collateral inputs
  provide (net negative collateral).
* More than ``maxCollateralInputs`` (3 by default) collateral inputs.
* Collateral from a script-locked UTxO (rather than vkey-locked).
"""

from __future__ import annotations

import os
from typing import Iterator

from cardano_adversarial.generators.base import InvalidTxGenerator
from cardano_adversarial.generators.base import InvalidTxSpec
from cardano_adversarial.generators.base import SeedCbor
from cardano_adversarial.mutators.cbor_mutator import set_body_field

_COLLATERAL_KEY = 13
"""Transaction body map key for collateral inputs (Conway CDDL key 13)."""


class CollateralGenerator(InvalidTxGenerator):
    """Generates transactions with invalid collateral configurations.

    Note:
        These variants are most meaningful for Plutus transactions.  For
        transactions without Plutus scripts the collateral field is ignored
        by the ledger, so these may not trigger rejections on their own.
        A future enhancement could build seeds with a simple Plutus script.

    Variants produced
    -----------------
    ``missing_collateral``
        Collateral set to empty list ``[]``.  For a Plutus transaction this
        means no collateral is provided at all.

    ``nonexistent_collateral_utxo``
        Collateral references a random 32-byte tx_hash that almost certainly
        does not exist in the ledger.

    """

    def generate(self, seed_cbor: SeedCbor) -> Iterator[InvalidTxSpec]:
        """Yield collateral violation specs.

        Args:
            seed_cbor: CBOR bytes of the seed transaction.

        Yields:
            :class:`~cardano_adversarial.generators.base.InvalidTxSpec`

        """
        yield InvalidTxSpec(
            category="collateral_violation",
            subcategory="missing_collateral",
            raw_cbor=set_body_field(seed_cbor, _COLLATERAL_KEY, []),
            description=(
                "Collateral inputs set to empty list (body key 13 = []). "
                "Any Plutus transaction requires collateral; an empty set "
                "means the node cannot seize collateral on script failure."
            ),
            expected_rejection="NoCollateralInputs",
        )

        fake_tx_hash = os.urandom(32)
        fake_collateral = [[fake_tx_hash, 0]]
        yield InvalidTxSpec(
            category="collateral_violation",
            subcategory="nonexistent_collateral_utxo",
            raw_cbor=set_body_field(seed_cbor, _COLLATERAL_KEY, fake_collateral),
            description=(
                f"Collateral references nonexistent UTxO "
                f"({fake_tx_hash.hex()[:16]}..., index 0). "
                "The UTxO must exist in the ledger for collateral to be valid."
            ),
            expected_rejection="BadInputsUTxO",
        )
