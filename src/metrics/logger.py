"""Tiny JSON-lines logger: one flushed line per event."""

import json
import threading
import time


class JsonlLogger:
    def __init__(self, path):
        # append mode: several processes (e.g. two senders on one node) may share a file
        self._f = open(path, "a", buffering=1)  # noqa: SIM115 -- long-lived; closed by close()
        self._lock = threading.Lock()

    def log(self, event, **fields):
        rec = {"t": time.time(), "event": event}
        rec.update(fields)
        line = json.dumps(rec, separators=(",", ":")) + "\n"
        with self._lock:
            self._f.write(line)
            self._f.flush()

    def close(self):
        with self._lock:
            if not self._f.closed:
                self._f.close()
