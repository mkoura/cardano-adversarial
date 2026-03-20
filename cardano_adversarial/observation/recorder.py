"""NodeResponseRecorder: thread-safe JSONL event log and FuzzEvent data type.

Design
------
Every call to :meth:`~cardano_adversarial.adapter.NodeAdapter.submit_raw`
produces a :class:`~cardano_adversarial.adapter.SubmitResult`.  The recorder
pairs that result with its originating :class:`~cardano_adversarial.generators.base.InvalidTxSpec`
and the node's current slot number into a :class:`FuzzEvent`, then appends it
as a JSON line to a file on disk.

The JSONL format was chosen because:

* It is streamable — a reader can tail the file while the harness is running.
* Each line is self-contained and independently parseable.
* It can be trivially imported into NotebookLM, BigQuery, pandas, or any other
  analysis tool.
* New fields can be added without breaking existing parsers (forward-compatible).

Rejection pattern classification
----------------------------------
The :func:`classify_rejection` function maps substrings found in
``cardano-cli`` stderr to a short category name.  This allows the
:class:`~cardano_adversarial.observation.reporter.FuzzReport` to group events
by failure mode rather than by raw error text.

Known rejection patterns
^^^^^^^^^^^^^^^^^^^^^^^^
.. list-table::
    :header-rows: 1

    * - stderr substring
      - Category
      - Meaning
    * - ``ValueNotConserved``
      - value_not_conserved
      - Inputs + minted ≠ outputs + fee + burned
    * - ``BadInputsUTxO``
      - bad_inputs
      - One or more inputs don't exist in the UTxO set
    * - ``InvalidWitnesses``
      - invalid_witnesses
      - Missing, wrong, or cryptographically invalid Ed25519 witness
    * - ``FeeTooSmallUTxO``
      - fee_too_small
      - Fee below the minimum (minFeeA x size + minFeeB)
    * - ``OutsideValidityIntervalUTxO``
      - outside_validity_interval
      - Current slot outside [invalid_before, invalid_hereafter)
    * - ``ExceededMemBound``
      - exceeded_size
      - Serialised tx exceeds maxTxSize bytes
    * - ``MissingScriptWitnessesUTxO``
      - missing_script_witness
      - Script referenced but not provided in witness set
    * - ``TooManyCollateralInputs``
      - collateral_error
      - More collateral inputs than maxCollateralInputs
    * - ``ConwayCertFailure``
      - cert_failure
      - Certificate failed Conway ledger validation (incl. hash-size errors)

Interesting event classification
----------------------------------
An event is flagged ``interesting=True`` when:

* ``result.accepted=True`` — the node accepted an *invalid* transaction.
  This is the primary signal that something is wrong with the node.
* (Future) A new, unrecognised rejection pattern appears in stderr.
* (Future) The submission latency is anomalously high (> 5 s) for a
  transaction that should fail fast.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cardano_adversarial.adapter import SubmitResult
from cardano_adversarial.generators.base import InvalidTxSpec

_REJECTION_PATTERNS: list[tuple[str, str]] = [
    ("ValueNotConserved", "value_not_conserved"),
    ("BadInputsUTxO", "bad_inputs"),
    ("InvalidWitnesses", "invalid_witnesses"),
    ("FeeTooSmallUTxO", "fee_too_small"),
    ("OutsideValidityIntervalUTxO", "outside_validity_interval"),
    ("ExceededMemBound", "exceeded_size"),
    ("MissingScriptWitnessesUTxO", "missing_script_witness"),
    ("TooManyCollateralInputs", "collateral_error"),
    ("ConwayCertFailure", "cert_failure"),
]
"""Ordered list of ``(stderr_substring, category)`` pairs.

Checked in order; the first match wins.  Add new patterns at the *top* to
give them priority over broader catch-alls.
"""


@dataclass
class FuzzEvent:
    """A single paired observation: what was submitted and what the node replied.

    Attributes:
        spec: The :class:`~cardano_adversarial.generators.base.InvalidTxSpec`
            that describes the mutation and its expected behaviour.
        result: The :class:`~cardano_adversarial.adapter.SubmitResult` from the
            node.
        node_slot: The chain tip slot number at the time of submission.  Used
            to correlate events with node log entries and to detect consensus
            stalls (slot not advancing during the fuzz run).
        interesting: ``True`` if this event represents unexpected node
            behaviour (acceptance of an invalid tx, anomalous latency, etc.).
            Events with ``interesting=True`` are surfaced prominently in the
            :class:`~cardano_adversarial.observation.reporter.FuzzReport`.

    The :meth:`to_dict` serialisation is used for JSONL logging.

    """

    spec: InvalidTxSpec
    result: SubmitResult
    node_slot: int
    interesting: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialise this event to a JSON-serialisable dictionary.

        The ``cbor_hex`` field stores the full transaction CBOR so that any
        event can be reproduced exactly by decoding the hex and submitting it.

        Returns:
            dict with string keys, all values JSON-serialisable.

        """
        return {
            "category": self.spec.category,
            "subcategory": self.spec.subcategory,
            "description": self.spec.description,
            "expected_rejection": self.spec.expected_rejection,
            "accepted": self.result.accepted,
            "rejection_reason": self.result.rejection_reason,
            "rejection_category": classify_rejection(self.result.rejection_reason),
            "latency_ms": round(self.result.latency_ms, 2),
            "timestamp": self.result.timestamp.isoformat(),
            "node_slot": self.node_slot,
            "interesting": self.interesting,
            "cbor_hex": self.result.raw_cbor.hex(),
            "cbor_size_bytes": len(self.result.raw_cbor),
        }


def classify_rejection(stderr: str | None) -> str:
    """Map node stderr text to a known rejection category name.

    Iterates through :data:`_REJECTION_PATTERNS` and returns the category of
    the first matching pattern.  Returns ``"unknown"`` if no pattern matches
    or if ``stderr`` is ``None``.

    Args:
        stderr: The ``cardano-cli`` stderr / exception text from
            :attr:`~cardano_adversarial.adapter.SubmitResult.rejection_reason`.

    Returns:
        A short category string from :data:`_REJECTION_PATTERNS`, or
        ``"unknown"``.

    """
    if stderr is None:
        return "unknown"
    for pattern, category in _REJECTION_PATTERNS:
        if pattern in stderr:
            return category
    return "unknown"


class NodeResponseRecorder:
    """Appends :class:`FuzzEvent` objects as JSONL to a file.  Thread-safe.  Never raises.

    Args:
        output_path: Path to the ``.jsonl`` file.  The parent directory is
            created if it does not exist.  The file is opened in append mode
            so that multiple runs or a resumed run accumulate in the same file.

    Example::

        recorder = NodeResponseRecorder(output_dir / "fuzz_events.jsonl")
        recorder.record(FuzzEvent(spec=s, result=r, node_slot=100, interesting=False))
        print(recorder.summary())

    """

    def __init__(self, output_path: Path) -> None:
        self._path = output_path
        self._lock = threading.Lock()
        self._events: list[FuzzEvent] = []
        output_path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, event: FuzzEvent) -> None:
        """Append ``event`` to the in-memory list and to the JSONL file.

        Any exception during file I/O is silently swallowed so that a disk
        error cannot abort a running fuzz session.

        Args:
            event: The :class:`FuzzEvent` to record.

        """
        try:
            with self._lock:
                self._events.append(event)
                with self._path.open("a") as f:
                    f.write(json.dumps(event.to_dict()) + "\n")
        except Exception:
            pass

    def summary(self) -> dict[str, Any]:
        """Return a summary statistics dictionary.

        Returns:
            A dict with keys ``total``, ``accepted``, ``rejected``,
            ``interesting``, and ``by_category`` (a dict mapping category
            string to count).

        """
        with self._lock:
            total = len(self._events)
            accepted = sum(1 for e in self._events if e.result.accepted)
            interesting = sum(1 for e in self._events if e.interesting)
            categories: dict[str, int] = {}
            for e in self._events:
                categories[e.spec.category] = categories.get(e.spec.category, 0) + 1
            return {
                "total": total,
                "accepted": accepted,
                "rejected": total - accepted,
                "interesting": interesting,
                "by_category": categories,
            }

    @property
    def events(self) -> list[FuzzEvent]:
        """Return a snapshot of all recorded events (thread-safe copy).

        Returns:
            A new list containing all :class:`FuzzEvent` objects recorded so far.

        """
        with self._lock:
            return list(self._events)
