"""Base classes shared by all invalid transaction generators.

Design principles
-----------------
Every generator in the ``cardano_adversarial.generators`` package follows the
same contract:

1. **Pure generation**: ``generate()`` only builds CBOR bytes; it never calls
   the node.  This keeps generators fast, deterministic, and testable offline.
2. **Iterator output**: generators yield :class:`InvalidTxSpec` objects one at
   a time so the harness can interleave submission with generation and stop
   early on a budget.
3. **Seed-based**: every generator receives a *valid* seed transaction CBOR
   (built by the harness from a live cluster) and produces mutations of it.
   Starting from a valid transaction means each variant differs from a
   known-good state in exactly one way, making rejection reasons unambiguous.

Adding a new generator
----------------------
Subclass :class:`InvalidTxGenerator` and implement :meth:`~InvalidTxGenerator.generate`.
Register the class in the list passed to
:meth:`~cardano_adversarial.fuzzing.harness.FuzzHarness.run`.
See ``/add-generator`` Claude skill for automated scaffolding.
"""

from __future__ import annotations

from abc import ABC
from abc import abstractmethod
from dataclasses import dataclass
from typing import TYPE_CHECKING
from typing import Iterator

from cardano_clusterlib import clusterlib

if TYPE_CHECKING:
    from cardano_adversarial.adapter import NodeAdapter

SeedCbor = bytes
"""Type alias for the seed transaction CBOR bytes passed into every generator.

A seed is a fully-valid, signed Conway transaction built by the harness from
real UTxOs.  Each generator mutates the seed to produce invalid variants while
preserving the outer array structure so mutations are as surgical as possible.
"""


@dataclass
class InvalidTxSpec:
    """A specification for a single invalid transaction variant.

    Each :class:`InvalidTxSpec` captures everything needed to submit the
    variant, classify the result, and reproduce it later.

    Attributes:
        category: Broad violation category, e.g. ``"fee_violation"``,
            ``"hash_size"``, ``"certificate_violation"``.  Used for grouping
            in :class:`~cardano_adversarial.observation.reporter.FuzzReport`.
        subcategory: Specific variant within the category, e.g.
            ``"zero_fee"``, ``"pool_hash_56b_poison_piggy"``.  Should be
            stable across runs so that corpus entries can be matched.
        raw_cbor: The mutated transaction CBOR bytes to submit.
        description: Human-readable explanation of what was mutated and why.
            Written for an engineer reading a fuzz report, or for an AI
            (e.g. NotebookLM) analysing the corpus.
        expected_rejection: If known, the substring expected to appear in
            ``cardano-cli`` stderr when the node rejects this variant.
            ``None`` means the expected behaviour is unknown or the variant
            might legitimately be accepted by some node versions.

    Example::

        spec = InvalidTxSpec(
            category="certificate_violation",
            subcategory="pool_hash_56b_poison_piggy",
            raw_cbor=mutated_cbor,
            description="Pool keyhash 56 bytes — exact Poison Piggy repro",
            expected_rejection="ConwayCertFailure",
        )

    """

    category: str
    subcategory: str
    raw_cbor: bytes
    description: str
    expected_rejection: str | None = None


class InvalidTxGenerator(ABC):
    """Abstract base class for all invalid transaction generators.

    Subclasses implement :meth:`generate` to yield one or more
    :class:`InvalidTxSpec` objects from a valid seed transaction.

    The ``cluster`` and ``adapter`` arguments are provided so that generators
    can query protocol parameters or current slot when needed to produce
    *semantically* invalid variants (e.g., a fee that is below the minimum
    calculated from live protocol parameters).  Generators that need only
    structural mutations (hash-size, CBOR surgery) can ignore both.

    Args:
        cluster: The live :class:`cardano_clusterlib.clusterlib.ClusterLib`
            instance.  Available for any generator that needs to query chain
            state (current slot, protocol params) during generation.  Not all
            generators use this — it is always present for uniformity.
        adapter: The :class:`~cardano_adversarial.adapter.NodeAdapter` wrapping
            the same cluster.  Provides cached protocol parameters and current
            slot via a simpler interface.

    Note:
        Generators must **not** call :meth:`~cardano_adversarial.adapter.NodeAdapter.submit_raw`
        or any other node-submission method.  Only the harness submits.

    """

    def __init__(self, cluster: clusterlib.ClusterLib, adapter: NodeAdapter) -> None:
        self._cluster = cluster
        self._adapter = adapter

    @abstractmethod
    def generate(self, seed_cbor: SeedCbor) -> Iterator[InvalidTxSpec]:
        """Yield :class:`InvalidTxSpec` instances derived from ``seed_cbor``.

        Implementations should:

        * Yield at least one spec unconditionally.
        * Yield multiple specs for different size/value variants of the same
          violation class.
        * Never raise (catch and log or skip problematic variants internally).
        * Never call the node — return specs only.

        Args:
            seed_cbor: CBOR bytes of a valid, recently-built Conway transaction.
                The seed is valid as of the slot at which the harness built it;
                its TTL may expire during a long fuzz run.

        Yields:
            :class:`InvalidTxSpec`: One spec per mutation variant.

        """
