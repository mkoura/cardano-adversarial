"""FuzzHarness: orchestrates the fuzzing loop."""

from __future__ import annotations

import random
import tempfile
from dataclasses import dataclass
from datetime import UTC
from datetime import datetime
from pathlib import Path

from cardano_clusterlib import clusterlib
from cardano_clusterlib.structs import TxOut

from cardano_adversarial.adapter import NodeAdapter
from cardano_adversarial.adapter import SubmitResult
from cardano_adversarial.fuzzing.corpus import SeedCorpus
from cardano_adversarial.generators.base import InvalidTxGenerator
from cardano_adversarial.generators.base import InvalidTxSpec
from cardano_adversarial.mutators.tx_mutator import cbor_from_signed_tx_file
from cardano_adversarial.observation.recorder import FuzzEvent
from cardano_adversarial.observation.recorder import NodeResponseRecorder
from cardano_adversarial.observation.reporter import FuzzReport


@dataclass
class FuzzConfig:
    """Fuzzing settings. All connection config comes from the ClusterLib instance."""

    funded_addr: clusterlib.AddressRecord  # faucet address with .address + .skey_file
    output_dir: Path
    stake_addr: clusterlib.AddressRecord | None = None
    seed: int | None = None
    stop_on_crash: bool = True


class FuzzHarness:
    """Orchestrates the fuzzing loop.

    Args:
        cluster: ClusterLib instance (provided by test framework).
        cfg: Fuzzing settings including the funded faucet address.

    """

    def __init__(self, cluster: clusterlib.ClusterLib, cfg: FuzzConfig) -> None:
        self._cluster = cluster
        self._cfg = cfg
        self._adapter = NodeAdapter(cluster)
        self._rng = random.Random(cfg.seed)
        cfg.output_dir.mkdir(parents=True, exist_ok=True)

    def _build_seed_cbor(self) -> bytes:
        """Build a minimal valid transaction using ClusterLib and return its CBOR."""
        utxos = self._adapter.get_utxos(self._cfg.funded_addr.address)
        if not utxos:
            msg = f"No UTxOs available at {self._cfg.funded_addr.address}"
            raise RuntimeError(msg)

        utxo = utxos[0]
        txout = TxOut(
            address=self._cfg.funded_addr.address,
            amount=utxo.amount - 200_000,  # leave ~0.2 ADA for fee
        )

        with tempfile.TemporaryDirectory() as tmp_dir:
            tx_name = f"fuzz_seed_{self._rng.randint(0, 2**31)}"
            tx_raw = self._cluster.g_transaction.build_raw_tx(
                src_address=self._cfg.funded_addr.address,
                tx_name=tx_name,
                txins=[utxo],
                txouts=[txout],
                fee=200_000,
                destination_dir=tmp_dir,
            )
            tx_signed_path = self._cluster.g_transaction.sign_tx(
                signing_key_files=[self._cfg.funded_addr.skey_file],
                tx_name=tx_name,
                tx_body_file=tx_raw.out_file,
                destination_dir=tmp_dir,
            )
            return cbor_from_signed_tx_file(tx_signed_path)

    def run(
        self,
        generators: list[type[InvalidTxGenerator]],
        n_iterations: int | None = None,
    ) -> FuzzReport:
        """Run the fuzzing loop.

        Args:
            generators: Generator classes to instantiate and use.
            n_iterations: Number of mutations to attempt. None = unlimited.

        Returns:
            FuzzReport summarising the run.

        """
        recorder = NodeResponseRecorder(self._cfg.output_dir / "fuzz_events.jsonl")
        corpus = SeedCorpus(self._cfg.output_dir / "corpus.jsonl")

        gen_instances = [cls(self._cluster, self._adapter) for cls in generators]

        iteration = 0
        while n_iterations is None or iteration < n_iterations:
            try:
                seed_cbor = self._build_seed_cbor()
                corpus.add(seed_cbor)
            except Exception as exc:
                if self._cfg.stop_on_crash:
                    raise
                recorder.record(
                    FuzzEvent(
                        spec=_error_spec("seed_build_error", str(exc)),
                        result=_error_result(str(exc)),
                        node_slot=0,
                        interesting=False,
                    )
                )
                iteration += 1
                continue

            gen = self._rng.choice(gen_instances)
            try:
                for spec in gen.generate(seed_cbor):
                    current_slot = self._adapter.current_slot
                    result = self._adapter.submit_raw(spec.raw_cbor)

                    interesting = self._is_interesting(result)
                    event = FuzzEvent(
                        spec=spec,
                        result=result,
                        node_slot=current_slot,
                        interesting=interesting,
                    )
                    recorder.record(event)
                    iteration += 1
                    if n_iterations is not None and iteration >= n_iterations:
                        break
            except Exception:
                if self._cfg.stop_on_crash:
                    raise
            if n_iterations is not None and iteration >= n_iterations:
                break

        return FuzzReport(recorder)

    def _is_interesting(self, result: SubmitResult) -> bool:
        """Flag an event as interesting if the node behaved unexpectedly."""
        # Unexpected acceptance of an invalid transaction
        if result.accepted:
            return True
        # Rejection without any known pattern (possible crash/unexpected error)
        if result.rejection_reason and "error" not in result.rejection_reason.lower():
            return False
        return False


def _error_spec(subcategory: str, msg: str) -> InvalidTxSpec:
    return InvalidTxSpec(
        category="harness_error",
        subcategory=subcategory,
        raw_cbor=b"",
        description=msg,
        expected_rejection=None,
    )


def _error_result(msg: str) -> SubmitResult:
    return SubmitResult(
        raw_cbor=b"",
        accepted=False,
        rejection_reason=msg,
        latency_ms=0.0,
        timestamp=datetime.now(tz=UTC),
    )
