"""Seed corpus management — stores valid seed transaction CBOR as JSONL."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator


class SeedCorpus:
    """Persist and reload seed transaction CBOR blobs as a JSONL file."""

    def __init__(self, corpus_path: Path) -> None:
        self._path = corpus_path
        self._seeds: list[bytes] = []
        corpus_path.parent.mkdir(parents=True, exist_ok=True)
        if corpus_path.exists():
            self._load()

    def _load(self) -> None:
        with self._path.open() as f:
            for raw_line in f:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                record = json.loads(stripped)
                self._seeds.append(bytes.fromhex(record["cbor_hex"]))

    def add(self, cbor: bytes) -> None:
        """Append a new seed to the corpus file and in-memory list."""
        self._seeds.append(cbor)
        with self._path.open("a") as f:
            f.write(json.dumps({"cbor_hex": cbor.hex()}) + "\n")

    def __iter__(self) -> Iterator[bytes]:
        return iter(list(self._seeds))

    def __len__(self) -> int:
        return len(self._seeds)
