"""Perf fixture: one critical finding (a pickle read from disk) and no route, so
that only routes.js makes finalize build the route model."""

import pickle
from pathlib import Path


def load_session(name: str) -> dict:
    return pickle.loads(Path("sessions", name).read_bytes())
