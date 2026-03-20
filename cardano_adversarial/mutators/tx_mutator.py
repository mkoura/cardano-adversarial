"""Helpers for building valid seed transactions, then mutating them.

These functions operate on built transactions and return raw CBOR bytes suitable
for passing to cbor_mutator functions.
"""

from __future__ import annotations

import json
from pathlib import Path


def cbor_from_signed_tx_file(tx_signed_path: Path) -> bytes:
    """Extract raw CBOR bytes from a cardano-cli signed transaction JSON envelope."""
    data = json.loads(tx_signed_path.read_text())
    return bytes.fromhex(data["cborHex"])
