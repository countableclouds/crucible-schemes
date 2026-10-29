"""Elapsed pipeline phases; never substitutes for native operation samples."""
from contextlib import contextmanager
import time


def record():
    return {"format": "crucible-orchestration-timings-v1", "clock": "time.monotonic_ns",
            "scope": "Elapsed pipeline work, including setup and audits; not operation timings or a hardware-normalized benchmark.",
            "phases": []}


@contextmanager
def phase(timings, name):
    start = time.monotonic_ns()
    outcome = {"phase": name, "status": "failed"}
    try:
        yield
        outcome["status"] = "complete"
    finally:
        outcome["elapsed_ns"] = time.monotonic_ns() - start
        timings["phases"].append(outcome)
