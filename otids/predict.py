"""Hand-off interface for integrators: predict(network_data) on an exported, hash-checked model."""
from functools import lru_cache
from pathlib import Path

import pandas as pd

from .common import FEATURES, ROOT
from .ml import Detector
from .schemas import Flow

DEFAULT_MODEL = ROOT / "artifacts" / "ids_model"


@lru_cache(maxsize=8)
def load(model_dir=DEFAULT_MODEL, candidate=None):
    return Detector(Path(model_dir), candidate)


def predict(network_data, model_dir=DEFAULT_MODEL, explain=True, candidate=None):
    """Classify one flow (dict), several flows (list of dicts) or a DataFrame.

    Columns outside the ton-flow-v1 contract (label, type, IPs...) are ignored. Each flow is
    validated like an API request, so an invalid value raises ValueError instead of a made-up score.
    By default the selected model scores; candidate="foret-aleatoire" (etc.) uses a kept candidate.
    Returns one dict per flow: score, prediction ("attaque"/"normal"), threshold, model_id, model_name, explanation.
    """
    if isinstance(network_data, pd.DataFrame):
        records = network_data.to_dict("records")
    elif isinstance(network_data, dict):
        records = [network_data]
    else:
        records = list(network_data)
    flows = []
    for record in records:
        missing = [c for c in FEATURES if c not in record]
        if missing:
            raise ValueError("Colonnes absentes : " + ", ".join(missing))
        flows.append(Flow(**{c: record[c] for c in FEATURES}).model_dump())
    if not flows:
        raise ValueError("Aucun flux à analyser.")
    return load(Path(model_dir), candidate).predict(flows, explain=explain)
