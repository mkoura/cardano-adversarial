"""NodeAdapter: thin wrapper over ClusterLib for adversarial testing.

This module provides a single-responsibility facade over ``cardano-clusterlib``'s
:class:`ClusterLib` that is suitable for adversarial/fuzzing use.  It adds:

* A structured :class:`SubmitResult` return value so all callers get consistent
  metadata (latency, timestamp, rejection text) regardless of whether submission
  succeeded or failed.
* ``submit_raw`` — submits arbitrary pre-encoded CBOR bytes to ``cardano-node``
  via the cardano-cli JSON envelope format, **never raises**, capturing errors as
  structured data instead.

Background — the JSON envelope format
--------------------------------------
``cardano-cli transaction submit`` does not accept raw CBOR directly; it requires
a JSON file with the following shape::

    {
        "type": "Tx ConwayEra",
        "description": "",
        "cborHex": "<lower-case hex encoding of the raw transaction CBOR>"
    }

The ``"type"`` field must match the era currently active on the network.  An era
mismatch causes immediate rejection with ``DecoderErrorDeserialiseFailure``.
Adversarial tests that explore era-mismatch behaviour can pass a different
``era`` argument to :meth:`NodeAdapter.submit_raw`.

Submission path
---------------
1. Write the JSON envelope to a temporary file.
2. Call ``cluster.cli(["transaction", "submit", "--tx-file", <tmp>])``.
3. On success: ``SubmitResult(accepted=True)``.
4. On ``Exception`` (which clusterlib raises when the CLI exits non-zero):
   capture the error string as ``rejection_reason``.
5. Always delete the temporary file in the ``finally`` block.

Rejection vs. acceptance semantics
-----------------------------------
A transaction that passes ledger validation is *accepted* and added to the
mempool.  Acceptance does not guarantee the transaction will be included in a
block (mempool eviction, TTL expiry, and chain forks can still prevent it).
For adversarial testing purposes, acceptance of an *invalid* transaction is the
signal we care about; see :class:`~cardano_adversarial.observation.recorder.FuzzEvent`.
"""

from __future__ import annotations

import contextlib
import json
import tempfile
import time
from dataclasses import dataclass
from dataclasses import field
from datetime import UTC
from datetime import datetime
from pathlib import Path

from cardano_clusterlib import clusterlib
from cardano_clusterlib.structs import UTXOData


@dataclass
class SubmitResult:
    """The result of a single raw transaction submission attempt.

    This dataclass is the primary observation type produced by
    :meth:`NodeAdapter.submit_raw`.  All fields are always populated —
    callers never need to handle ``None`` for timing or structural data.

    Attributes:
        raw_cbor: The exact bytes that were submitted.  Stored here so that a
            :class:`~cardano_adversarial.observation.recorder.FuzzEvent` can
            reproduce the submission without keeping a separate reference.
        accepted: ``True`` if the node accepted the transaction into its
            mempool; ``False`` if it was rejected or if submission raised an
            exception.
        rejection_reason: The full stderr / exception text from
            ``cardano-cli``, or ``None`` when ``accepted`` is ``True``.
            Useful for pattern-matching against known ledger error codes such
            as ``FeeTooSmallUTxO``, ``BadInputsUTxO``, ``InvalidWitnesses``,
            etc.
        latency_ms: Wall-clock time from the CLI invocation to receiving the
            result, in milliseconds.  Long latencies (> 5 s) on *invalid*
            transactions may indicate unexpected ledger computation paths and
            are flagged as interesting by the harness.
        timestamp: UTC time at which the result was recorded.  Used to
            correlate events with node log entries and slot times.

    Ledger rejection codes (non-exhaustive)
    ----------------------------------------
    The following substrings appear in ``rejection_reason`` for the
    corresponding ledger rule failures:

    ``FeeTooSmallUTxO``
        The transaction fee (body key 2) is below the minimum calculated by
        the linear fee formula ``a x size + b`` where ``a`` = ``minFeeA`` and
        ``b`` = ``minFeeB`` from protocol parameters.

    ``ValueNotConserved``
        Input ADA + minted assets ≠ output ADA + burned assets + fee.  The
        canonical "books don't balance" error.

    ``BadInputsUTxO``
        One or more inputs (body key 0) reference UTxOs that do not exist in
        the current ledger state.

    ``InvalidWitnesses``
        The witness set (array index 1) is missing a required vkey signature,
        contains a signature that doesn't verify against its vkey, or the vkey
        hash doesn't match any required signer.

    ``OutsideValidityIntervalUTxO``
        The current slot is outside the range
        ``[invalid_before, invalid_hereafter)`` (body keys 8 and 3).

    ``ExceededMemBound``
        The serialised transaction exceeds the ``maxTxSize`` protocol
        parameter (default 16 384 bytes in Conway).

    ``MissingScriptWitnessesUTxO``
        The transaction references a script hash (in inputs, minting, certs,
        or withdrawals) for which no matching script witness was provided.

    ``ConwayCertFailure``
        A certificate in body key 4 failed Conway ledger validation.  The
        sub-error text may reference specific hash-size mismatches.

    ``DecoderErrorDeserialiseFailure``
        The submitted bytes could not be deserialised as a valid Conway
        transaction at all (CBOR structural errors, wrong era type in the
        envelope, etc.).

    """

    raw_cbor: bytes
    accepted: bool
    rejection_reason: str | None
    latency_ms: float
    timestamp: datetime = field(default_factory=lambda: datetime.now(tz=UTC))


class NodeAdapter:
    """Thin facade over :class:`cardano_clusterlib.clusterlib.ClusterLib` for adversarial testing.

    All connection configuration (socket path, magic, era) is derived from the
    ``ClusterLib`` instance that the test framework already manages.  This class
    adds only the adversarial-specific concerns: raw-byte submission, structured
    results, and caching of slow queries (protocol parameters).

    Args:
        cluster: An initialised ``ClusterLib`` instance.
            ``CARDANO_NODE_SOCKET_PATH`` must be set in the environment, as
            ``ClusterLib`` itself requires.

    Example::

        from cardano_clusterlib import clusterlib
        from cardano_adversarial.adapter import NodeAdapter

        cluster = clusterlib.ClusterLib(state_dir="/path/to/cluster-state")
        adapter = NodeAdapter(cluster)
        params = adapter.protocol_params     # cached after first call
        slot   = adapter.current_slot        # always fresh
        utxos  = adapter.get_utxos("addr1...")

        result = adapter.submit_raw(my_cbor_bytes)
        if not result.accepted:
            print(result.rejection_reason)

    """

    def __init__(self, cluster: clusterlib.ClusterLib) -> None:
        self._cluster = cluster
        self._protocol_params_cache: dict | None = None

    @property
    def protocol_params(self) -> dict:
        """Return the current protocol parameters, cached after the first call.

        The parameters are fetched via
        ``cluster.g_query.get_protocol_params()`` which calls
        ``cardano-cli query protocol-parameters``.  Values relevant to
        adversarial testing include:

        ``maxTxSize`` (int, bytes)
            Maximum serialised transaction size.  Conway default: 16 384.
            Used by :class:`~cardano_adversarial.generators.size.SizeGenerator`.

        ``minFeeA`` / ``minFeeB`` (int, lovelace)
            Linear fee coefficients: ``fee_min = minFeeA x tx_size + minFeeB``.
            Used to compute the expected threshold in
            :class:`~cardano_adversarial.generators.fee.FeeGenerator`.

        ``maxValSize`` (int, bytes)
            Maximum size of the value field in a transaction output.

        ``collateralPercentage`` (int, percentage)
            Collateral must be at least this percentage of the script fee.

        ``maxCollateralInputs`` (int)
            Maximum number of collateral inputs (body key 14).

        Returns:
            dict: The raw protocol parameter dictionary as returned by
            ``cardano-cli``.

        """
        if self._protocol_params_cache is None:
            self._protocol_params_cache = self._cluster.g_query.get_protocol_params()
        return self._protocol_params_cache

    @property
    def current_slot(self) -> int:
        """Return the current chain tip slot number.

        Calls ``cluster.g_query.get_slot_no()`` on every access — no caching —
        so the value is always fresh.  Used by the harness to attach slot
        context to each :class:`~cardano_adversarial.observation.recorder.FuzzEvent`
        and to generate valid TTL values relative to the current slot.

        Returns:
            int: The slot number of the current chain tip.

        """
        return self._cluster.g_query.get_slot_no()

    def get_utxos(self, address: str) -> list[UTXOData]:
        """Return all UTxOs currently held at ``address``.

        Wraps ``cluster.g_query.get_utxo(address=address)``.  The returned
        :class:`~cardano_clusterlib.structs.UTXOData` objects carry the UTxO
        hash, index, lovelace amount, coin type, and optional inline datum /
        reference script fields.

        Args:
            address: A bech32-encoded Cardano address (``addr1...`` for mainnet,
                ``addr_test1...`` for testnets).

        Returns:
            list[UTXOData]: Possibly empty if the address has no unspent outputs.

        """
        return self._cluster.g_query.get_utxo(address=address)

    def submit_raw(self, cbor_bytes: bytes, era: str = "conway") -> SubmitResult:
        """Submit arbitrary CBOR bytes to the node without any validation.

        The bytes are wrapped in a ``cardano-cli``-compatible JSON envelope and
        written to a temporary file, then submitted via::

            cardano-cli transaction submit --tx-file <tmp>

        This method **never raises**.  Any exception (CLI non-zero exit,
        file-system error, socket timeout) is caught and returned as a
        ``SubmitResult`` with ``accepted=False``.

        The temporary file is always deleted in the ``finally`` block, even if
        the submission raises.

        Args:
            cbor_bytes: The raw transaction CBOR to submit.  This may be
                intentionally malformed — the node's CBOR deserialiser will
                be the first line of defence.
            era: The era string embedded in the JSON envelope ``"type"`` field.
                Must match the active era on the network for the node to
                attempt CBOR deserialisation.  Pass a wrong era (e.g.,
                ``"shelley"``) to test era-mismatch handling.
                Defaults to ``"conway"``.

        Returns:
            SubmitResult: A fully populated result; ``accepted`` is ``True``
            only if the CLI exited with status 0 (transaction entered the
            mempool).

        """
        envelope = {
            "type": f"Tx {era.capitalize()}Era",
            "description": "",
            "cborHex": cbor_bytes.hex(),
        }
        tmp_path: str | None = None
        t0 = time.monotonic()
        try:
            with tempfile.NamedTemporaryFile(mode="w", suffix=".signed", delete=False) as tmp:
                json.dump(envelope, tmp)
                tmp_path = tmp.name

            self._cluster.cli(
                ["transaction", "submit", *self._cluster.magic_args, "--tx-file", tmp_path]
            )
            latency_ms = (time.monotonic() - t0) * 1000
            return SubmitResult(
                raw_cbor=cbor_bytes,
                accepted=True,
                rejection_reason=None,
                latency_ms=latency_ms,
            )
        except Exception as exc:
            latency_ms = (time.monotonic() - t0) * 1000
            return SubmitResult(
                raw_cbor=cbor_bytes,
                accepted=False,
                rejection_reason=str(exc),
                latency_ms=latency_ms,
            )
        finally:
            if tmp_path is not None:
                with contextlib.suppress(Exception):
                    Path(tmp_path).unlink(missing_ok=True)
