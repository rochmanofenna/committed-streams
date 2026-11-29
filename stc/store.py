"""SQLite storage for transcripts, seeds, receipts and run heads (prover side only).

Holds plaintext transcripts and seeds: protect the file like you protect the key.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Callable
from dataclasses import dataclass, field

from .committer import Leaf
from .hashing import decode_text, encode_text
from .receipt import Receipt, receipt_hash


@dataclass
class StoredStream:
    receipt: Receipt
    seed: bytes
    leaves: list[Leaf]
    times: list[int] = field(default_factory=list)  # per-leaf ms since the request was sent

    def __post_init__(self) -> None:
        if not self.times:
            self.times = [0] * len(self.leaves)

    def text_leaves(self) -> list[tuple[str, str]]:
        return [(k, decode_text(d)) for k, d in self.leaves]


class Store:
    def __init__(self, path: str = ":memory:") -> None:
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.RLock()
        with self.lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS streams (
                    stream_id TEXT PRIMARY KEY,
                    seed BLOB NOT NULL,
                    receipt TEXT NOT NULL,
                    leaves TEXT NOT NULL,
                    run_id TEXT,
                    step INTEGER
                );
                CREATE INDEX IF NOT EXISTS streams_run ON streams(run_id, step);
                CREATE TABLE IF NOT EXISTS stream_times (
                    stream_id TEXT PRIMARY KEY,
                    times TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    step INTEGER NOT NULL,
                    head TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def put(self, stream: StoredStream) -> None:
        r = stream.receipt
        leaves = json.dumps([[k, decode_text(d)] for k, d in stream.leaves])
        with self.lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO streams VALUES (?, ?, ?, ?, ?, ?)",
                (r.stream_id, stream.seed, json.dumps(r.to_dict()), leaves, r.run_id, r.step),
            )
            self._conn.execute("INSERT OR REPLACE INTO stream_times VALUES (?, ?)",
                               (r.stream_id, json.dumps(stream.times)))
            self._conn.commit()

    def get(self, stream_id: str) -> StoredStream | None:
        with self.lock:
            row = self._conn.execute(
                "SELECT s.seed, s.receipt, s.leaves, t.times FROM streams s "
                "LEFT JOIN stream_times t ON t.stream_id = s.stream_id WHERE s.stream_id = ?", (stream_id,)
            ).fetchone()
        if row is None:
            return None
        seed, receipt, leaves, times = row
        return StoredStream(
            receipt=Receipt.from_dict(json.loads(receipt)),
            seed=bytes(seed),
            leaves=[(k, encode_text(d)) for k, d in json.loads(leaves)],
            times=json.loads(times) if times else [],
        )

    def put_linked(self, run_id: str, build: Callable[[int, str | None], StoredStream]) -> StoredStream:
        """Atomically append a step to a run: build(step, prev_hash) must return the signed stream."""
        with self.lock:
            row = self._conn.execute("SELECT step, head FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            step, prev = (row[0] + 1, row[1]) if row else (1, None)
            stream = build(step, prev)
            self.put(stream)
            self._conn.execute(
                "INSERT OR REPLACE INTO runs VALUES (?, ?, ?)", (run_id, step, receipt_hash(stream.receipt))
            )
            self._conn.commit()
            return stream

    def run_receipts(self, run_id: str) -> list[dict]:
        with self.lock:
            rows = self._conn.execute(
                "SELECT receipt FROM streams WHERE run_id = ? ORDER BY step", (run_id,)
            ).fetchall()
        return [json.loads(r[0]) for r in rows]
