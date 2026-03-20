"""Pure CBOR surgery functions.

Overview
--------
This module contains low-level, **pure functions** that operate on raw
transaction CBOR bytes.  They are the foundation on which all generators
build their invalid variants.  Every function:

* Takes ``bytes`` as its primary input.
* Returns ``bytes`` as its output.
* Has no side effects and makes no network calls.
* Uses only the ``cbor2`` library for encoding/decoding.

Conway transaction structure
-----------------------------
A Conway-era transaction is a CBOR **array** with four elements::

    transaction = [
        transaction_body,           ; index 0 — the Map we mutate most often
        transaction_witness_set,    ; index 1 — vkey witnesses, scripts, etc.
        bool,                       ; index 2 — True = script_valid
        transaction_metadata / null ; index 3 — auxiliary data
    ]

The ``transaction_body`` is a CBOR **map** with integer keys.  The canonical
Conway CDDL key assignments are:

.. code-block:: text

    Key  Field                     Type / Expected size
    ───  ────────────────────────  ────────────────────────────────────────
    0    inputs                    set<[tx_hash(32b), index(uint)]>
    1    outputs                   [*transaction_output]
    2    fee                       uint (lovelace, non-negative)
    3    ttl (invalid_hereafter)   uint (slot number)
    4    certificates              [*certificate]
    5    withdrawals               { reward_account → coin }
    6    update                    (Shelley era, deprecated in Conway)
    7    auxiliary_data_hash       bytes(32)
    8    validity_start_interval   uint (invalid_before slot)
    9    mint                      { policy_id(28b) → { asset_name → int64 } }
    11   script_data_hash          bytes(32)
    13   collateral_inputs         set<[tx_hash(32b), index(uint)]>
    14   required_signers          set<vkey_hash(28b)>
    15   network_id                uint (0=testnet, 1=mainnet)
    16   collateral_return         transaction_output
    17   total_collateral          uint (lovelace)
    18   reference_inputs          set<[tx_hash(32b), index(uint)]>

.. note::

    The plan document uses key 14 = collateral inputs and 19 = reference
    inputs, which reflects an earlier draft of the CDDL.  The keys above
    match the final Conway ledger spec.  When in doubt, inspect
    ``pycardano.transaction.TransactionBody`` field order.

Witness set structure (index 1)
---------------------------------
::

    transaction_witness_set = {
        0 => [*vkeywitness],       ; vkey witnesses: [[vkey(32b), sig(64b)], ...]
        1 => [*native_script],     ; native scripts
        2 => [*bootstrap_witness], ; Byron-era bootstrap witnesses
        3 => [*plutus_v1_script],
        4 => [*plutus_data],
        5 => [*redeemer],
        6 => [*plutus_v2_script],
        7 => [*plutus_v3_script],
    }

Certificate CDDL (Conway)
--------------------------
::

    certificate =
        stake_registration           ; [0, stake_credential]
      / stake_deregistration         ; [1, stake_credential]
      / stake_delegation             ; [2, stake_credential, pool_keyhash(28b)]
      / pool_registration            ; [3, pool_params]
      / pool_retirement              ; [4, pool_keyhash(28b), epoch]
      / ... (Conway adds governance certs at codes 7-12)

    stake_credential = [0, keyhash(28b)] / [1, scripthash(28b)]

The *Poison Piggy* vulnerability exploited the stake_delegation certificate
(code 2): the third element, ``pool_keyhash``, is defined as exactly 28 bytes.
A 56-byte value was accepted and silently truncated by certain node versions,
splitting consensus.

CBOR integer encoding
----------------------
``cbor2`` uses Python's arbitrary-precision integers, so values larger than
``2^64 - 1`` are encoded as CBOR *bignum* (major type 6, tag 2/3) rather than
as a simple uint.  The ledger may reject bignum-encoded fee values differently
from a correctly-ranged uint overflow.
"""

from __future__ import annotations

import random as _random

import cbor2


def _decode(tx_cbor: bytes) -> list:
    """Decode a Conway transaction: ``[body_map, witness_set, bool, aux_data]``.

    Args:
        tx_cbor: Raw CBOR bytes of a Conway-era transaction.

    Returns:
        A Python list with four elements corresponding to the four CBOR array
        items.  The body map is a plain ``dict`` after decoding.

    Raises:
        ValueError: If the top-level decoded value is not an array of at
            least two items.

    """
    decoded = cbor2.loads(tx_cbor)
    if not isinstance(decoded, (list, tuple)) or len(decoded) < 2:
        msg = "Expected a CBOR array of at least 2 items (body, witnesses, ...)"
        raise ValueError(msg)
    return list(decoded)


def _encode(parts: list) -> bytes:
    """Encode a Python list back to CBOR bytes.

    This is the inverse of :func:`_decode`.  It uses ``cbor2.dumps`` directly,
    which means all Python objects are CBOR-encoded with default type mapping
    (bytes → major type 2, int → major type 0/1, list → major type 4, dict →
    major type 5, None → simple 22).

    Args:
        parts: A list (typically four items) representing the decoded
            transaction structure.

    Returns:
        Raw CBOR bytes.

    """
    return cbor2.dumps(parts)


def set_body_field(tx_cbor: bytes, key: int, value: object) -> bytes:
    r"""Set (or add) a field in the transaction body map.

    The body map is modified at the top level by key.  If the key does not
    exist it is inserted; if it already exists the existing value is
    overwritten.  All other transaction structure (witness set, script_valid
    flag, metadata) is preserved verbatim.

    Common use pattern::

        # Set fee to zero
        mutated = set_body_field(seed_cbor, 2, 0)

        # Add a bogus auxiliary_data_hash of the wrong size
        mutated = set_body_field(seed_cbor, 7, b"\x00" * 16)

    Args:
        tx_cbor: Raw CBOR bytes of a valid (seed) Conway transaction.
        key: The integer key in the transaction body CBOR map (see module
            docstring for the full key table).
        value: The new value to set.  Must be a Python type that ``cbor2``
            can serialise (int, bytes, list, dict, None, ...).

    Returns:
        Mutated transaction CBOR bytes.

    """
    parts = _decode(tx_cbor)
    body = dict(parts[0])
    body[key] = value
    parts[0] = body
    return _encode(parts)


def remove_body_field(tx_cbor: bytes, key: int) -> bytes:
    """Remove a field from the transaction body map.

    Removing a mandatory field (e.g., key 0 = inputs, key 2 = fee) will
    cause the node to reject the transaction with a deserialisation error.
    Removing an optional field (e.g., key 4 = certificates) is valid CDDL
    but may still be rejected for other reasons.

    Args:
        tx_cbor: Raw CBOR bytes of a Conway transaction.
        key: The integer key to remove.  A no-op if the key is absent.

    Returns:
        Mutated CBOR bytes with the key absent from the body map.

    """
    parts = _decode(tx_cbor)
    body = dict(parts[0])
    body.pop(key, None)
    parts[0] = body
    return _encode(parts)


def set_witness_set(tx_cbor: bytes, witness_cbor: bytes) -> bytes:
    """Replace the witness set (array index 1) with pre-encoded CBOR bytes.

    The ``witness_cbor`` argument is decoded and used as the new value at
    index 1.  This allows completely replacing the witness set with an
    independently-constructed witness structure.

    Args:
        tx_cbor: Raw CBOR bytes of a Conway transaction.
        witness_cbor: CBOR-encoded witness set map to substitute.

    Returns:
        Mutated transaction CBOR bytes.

    """
    parts = _decode(tx_cbor)
    parts[1] = cbor2.loads(witness_cbor)
    return _encode(parts)


def clear_witness_set(tx_cbor: bytes) -> bytes:
    """Replace the witness set with an empty CBOR map ``{}``.

    A transaction with an empty witness set has no vkey witnesses, no scripts,
    and no redeemers.  The node should reject it with ``InvalidWitnesses``
    because no input can be authorised without a witness.

    Interesting edge cases to investigate:

    * Does a transaction with *only* native script inputs (no vkey) produce a
      different error when witnesses are empty?
    * Does clearing witnesses on a Plutus transaction change the error from
      ``InvalidWitnesses`` to ``MissingScriptWitnessesUTxO``?

    Args:
        tx_cbor: Raw CBOR bytes of a Conway transaction.

    Returns:
        Mutated transaction CBOR bytes with ``{}`` as the witness set.

    """
    parts = _decode(tx_cbor)
    parts[1] = {}
    return _encode(parts)


def flip_bits(data: bytes, rng: _random.Random, n: int = 1) -> bytes:
    """Flip ``n`` random bits in ``data``.

    Useful for generating subtly malformed CBOR where the overall structure
    may still parse but semantic values are corrupted.  For example, flipping
    a single bit in a 32-byte transaction hash produces a UTxO reference that
    almost certainly does not exist.

    Bit-flipping a CBOR **header byte** (the first byte of a field) will
    change the major type or argument encoding, potentially turning a bytestring
    into an integer or a map into an array, causing ``DecoderErrorDeserialiseFailure``.

    Args:
        data: Input bytes.  Returned unchanged if empty.
        rng: A seeded :class:`random.Random` instance for reproducibility.
        n: Number of independent bit positions to flip.  Defaults to 1.

    Returns:
        Mutated bytes of the same length as ``data``.

    """
    if not data:
        return data
    arr = bytearray(data)
    for _ in range(n):
        byte_idx = rng.randrange(len(arr))
        bit_idx = rng.randrange(8)
        arr[byte_idx] ^= 1 << bit_idx
    return bytes(arr)


def truncate(data: bytes, rng: _random.Random) -> bytes:
    """Truncate ``data`` to a random prefix of at least 1 byte.

    Truncation at various positions exercises the node's CBOR deserialiser
    robustness.  A transaction truncated mid-field (e.g., in the middle of
    a 32-byte hash) will fail with ``DecoderErrorDeserialiseFailure`` but
    should never cause a node crash or infinite loop.

    Truncation of the *witness set* portion of an otherwise-valid transaction
    body may be interesting: does the node reach the ledger validation layer
    before or after full CBOR deserialisation?

    Args:
        data: Input bytes.  Returned unchanged if length ≤ 1.
        rng: A seeded :class:`random.Random` instance.

    Returns:
        A prefix of ``data`` with length in ``[1, len(data)-1]``.

    """
    if len(data) <= 1:
        return data
    cut = rng.randint(1, len(data) - 1)
    return data[:cut]


def append_garbage(data: bytes, rng: _random.Random, max_extra: int = 128) -> bytes:
    """Append random bytes to ``data``.

    The CBOR specification requires that decoders reject trailing bytes after
    a complete top-level item.  ``cardano-node`` should reject transactions
    with trailing garbage via ``DecoderErrorDeserialiseFailure``.

    Appending exactly the right number of bytes to reach ``maxTxSize + 1``
    (while keeping the body valid) is a more surgical alternative to the
    size-padding approach in
    :class:`~cardano_adversarial.generators.size.SizeGenerator`.

    Args:
        data: Input bytes.
        rng: A seeded :class:`random.Random` instance.
        max_extra: Upper bound on the number of random bytes to append.
            Defaults to 128.

    Returns:
        ``data`` with 1 to ``max_extra`` random bytes appended.

    """
    n = rng.randint(1, max_extra)
    return data + bytes(rng.getrandbits(8) for _ in range(n))


def duplicate_map_key(tx_cbor: bytes, body_key: int) -> bytes:
    """Encode the transaction body with a duplicate CBOR map key.

    The CBOR specification (RFC 7049 §3.10) states that map keys *should* be
    unique; however it does not forbid duplicate keys at the data model level.
    Different CBOR implementations handle duplicates differently:

    * ``cbor2`` (Python) uses the *last* value for a duplicated key.
    * The Haskell ``cborg`` library used by ``cardano-node`` may raise a
      deserialisation error or silently use the first occurrence.

    Sending a transaction body where a key appears twice (e.g., the fee field
    at key 2 appearing with value 0 and then again with the correct value)
    probes which behaviour the node implements and whether it is exploitable.

    .. warning::
        Because Python ``dict`` cannot hold duplicate keys, this function
        patches the raw CBOR byte-level map header to increment the item
        count, then appends the extra key-value pair directly.  The resulting
        bytes will be valid CBOR at the byte level but semantically ambiguous.

    Args:
        tx_cbor: Raw CBOR bytes of a Conway transaction.
        body_key: The body map key to duplicate.  A no-op if the key is absent.

    Returns:
        Mutated CBOR bytes with ``body_key`` appearing twice in the body map.

    """
    parts = _decode(tx_cbor)
    body: dict = dict(parts[0])
    if body_key not in body:
        return tx_cbor

    n = len(body) + 1
    extra_key = body_key
    extra_val = body[body_key]

    normal_body = cbor2.dumps(body)
    extra_pair = cbor2.dumps(extra_key)[1:] + cbor2.dumps(extra_val)

    patched_body = _patch_map_count(normal_body, n) + extra_pair
    return _encode_with_raw_body(parts, patched_body)


def _patch_map_count(cbor_map: bytes, new_count: int) -> bytes:
    """Return the CBOR map bytes with an updated item-count header.

    The CBOR major type 5 (map) header encodes the number of key-value pairs
    in the additional information bits of the initial byte:

    * 0xa0-0xb7: small map (count 0-23 inline)
    * 0xb8: 1-byte count follows
    * 0xb9: 2-byte big-endian count follows

    Args:
        cbor_map: CBOR-encoded map bytes whose header will be replaced.
        new_count: The new map item count to encode.

    Returns:
        ``cbor_map`` with its leading header byte(s) replaced.

    """
    b = cbor_map[0]
    if b == 0xB8:
        payload = cbor_map[2:]
    elif b == 0xB9:
        payload = cbor_map[3:]
    elif (b & 0xE0) == 0xA0:
        payload = cbor_map[1:]
    else:
        return cbor_map

    if new_count <= 23:
        header = bytes([0xA0 | new_count])
    elif new_count <= 0xFF:
        header = bytes([0xB8, new_count])
    else:
        header = bytes([0xB9, (new_count >> 8) & 0xFF, new_count & 0xFF])
    return header + payload


def _encode_with_raw_body(parts: list, raw_body: bytes) -> bytes:
    """Encode a transaction array where the body is pre-serialised raw CBOR.

    Used internally by :func:`duplicate_map_key` to embed a body that cannot
    be round-tripped through Python dicts (e.g., one with duplicate keys).

    Args:
        parts: The full transaction list; ``parts[0]`` will be replaced.
        raw_body: Pre-encoded CBOR bytes for the transaction body.

    Returns:
        CBOR bytes for the complete transaction array.

    """
    rest = cbor2.dumps(parts[1:])
    n = len(parts)
    if n <= 23:
        arr_header = bytes([0x80 | n])
    elif n <= 0xFF:
        arr_header = bytes([0x98, n])
    else:
        arr_header = bytes([0x99, (n >> 8) & 0xFF, n & 0xFF])

    rest_payload = _strip_array_header(rest, len(parts) - 1)
    return arr_header + raw_body + rest_payload


def _strip_array_header(cbor_array: bytes, n_items: int) -> bytes:  # noqa: ARG001
    """Strip the leading header bytes from a CBOR definite-length array.

    Args:
        cbor_array: CBOR-encoded array bytes.
        n_items: The expected number of items (used to verify the header size).
            Currently unused but retained for documentation clarity.

    Returns:
        The array bytes with the header removed (payload only).

    """
    b = cbor_array[0]
    if (b & 0xE0) == 0x80 and (b & 0x1F) <= 23:
        return cbor_array[1:]
    if b == 0x98:
        return cbor_array[2:]
    if b == 0x99:
        return cbor_array[3:]
    return cbor_array


def replace_bytes_at_path(tx_cbor: bytes, path: list[int], new_value: bytes) -> bytes:
    """Navigate a decoded CBOR structure by integer path and replace one bytes field.

    This is the surgical replacement primitive used for deep-nested hash
    mutations.  The ``path`` is a list of integer keys/indices that are
    applied recursively: lists are indexed by position, dicts are keyed by
    the integer value.

    Example — Poison Piggy mutation::

        # tx[0] = body dict
        # body[4] = certs list
        # certs[0] = first certificate
        # cert[2] = pool_keyhash bytes
        mutated = replace_bytes_at_path(tx_cbor, [0, 4, 0, 2], b"x" * 56)

    Other useful paths:

    .. code-block:: text

        [0, 0, 0, 0]  — tx_hash of first input (expect 32 bytes)
        [0, 4, 0, 1, 1]  — stake_keyhash inside first cert (expect 28 bytes)
        [0, 9]  — entire mint map (replace with malformed value)

    Args:
        tx_cbor: Raw CBOR bytes of the transaction to mutate.
        path: Ordered list of integer keys/indices to traverse.  The final
            element addresses the field to replace.
        new_value: The replacement bytes value.  The type is intentionally
            ``bytes`` even though the target field may be an integer or other
            type in a valid transaction; this allows type-confusion mutations.

    Returns:
        Mutated CBOR bytes.

    Raises:
        TypeError: If a path step encounters a CBOR value that is neither a
            list nor a dict (e.g., trying to index into an integer).
        IndexError: If a list index in the path is out of bounds.
        KeyError: If a dict key in the path is absent.

    """
    parts = _decode(tx_cbor)

    def _set(obj: object, keys: list[int], val: bytes) -> object:
        if not keys:
            return val
        k = keys[0]
        rest = keys[1:]
        if isinstance(obj, (list, tuple)):
            obj = list(obj)
            obj[k] = _set(obj[k], rest, val)
            return obj
        if isinstance(obj, dict):
            obj = dict(obj)
            obj[k] = _set(obj[k], rest, val)
            return obj
        msg = f"Cannot navigate into {type(obj)} with key {k}"
        raise TypeError(msg)

    parts = list(_set(parts, path, new_value))
    return _encode(parts)
