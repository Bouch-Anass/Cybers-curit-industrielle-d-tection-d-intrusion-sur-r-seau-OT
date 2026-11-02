"""Import a locally produced Personne 2 bundle without changing its ML decisions."""
import json
import re
from pathlib import Path

import numpy as np
import pandas as pd

from .common import FEATURES, SCHEMA, now, sha256
from .ml import Detector
from .predict import predict, load
from .schemas import Flow


def verify_handoff(directory):
    directory = Path(directory)
    report = json.loads((directory / "report.json").read_text(encoding="utf-8"))
    if not re.fullmatch(r"[a-f0-9]{32}", report.get("run_id", "")):
        raise ValueError("Identifiant de modèle invalide.")
    detector = Detector(directory)  # Hash and schema checked before deserialisation.
    if not np.isfinite(report["threshold"]) or not 0 <= report["threshold"] <= 1:
        raise ValueError("Seuil hors domaine.")
    if detector.bundle["threshold"] != report["threshold"]:
        raise ValueError("Le seuil du rapport diffère de celui du modèle.")
    if detector.bundle.get("model_name") != report["selected_model"]:
        raise ValueError("Le nom du modèle diffère du rapport.")
    pipeline = detector.bundle["pipeline"]
    if list(pipeline.feature_names_in_) != FEATURES or report["schema"] != SCHEMA:
        raise ValueError("Contrat de caractéristiques incompatible.")
    replay_path = directory / "replay.csv"
    if replay_path.stat().st_size > 5 * 1024 * 1024:
        raise ValueError("Échantillon de rejeu trop volumineux.")
    replay = pd.read_csv(replay_path)
    if not 1 <= len(replay) <= 1000 or not set(FEATURES + ["label", "type"]) <= set(replay.columns):
        raise ValueError("Échantillon de rejeu absent ou incompatible.")
    flows = [Flow(**r).model_dump() for r in replay[FEATURES].to_dict("records")]
    probe = flows[:32]
    # Clear handoff cache so an overwritten export is never compared to a stale model.
    load.cache_clear()
    handoff = predict(probe, model_dir=directory, explain=False)
    direct = detector.predict(probe, explain=False)
    score_delta = max(abs(a["score"] - b["score"]) for a, b in zip(handoff, direct))
    decisions_match = all(a["prediction"] == b["prediction"] for a, b in zip(handoff, direct))
    if score_delta > 1e-12 or not decisions_match:
        raise ValueError("La fonction predict() et le détecteur donnent des résultats différents.")
    verification = {"verified_at": now(), "run_id": report["run_id"], "schema": SCHEMA,
        "model_sha256": sha256(directory / "model.joblib"), "replay_sha256": sha256(replay_path),
        "feature_contract": FEATURES, "samples_compared": len(probe), "scores_atol": 1e-12,
        "maximum_score_delta": score_delta, "decisions_match": decisions_match,
        "threshold_unchanged": True, "source": "Export local de scripts/train_model.py",
        "trust_boundary": "SHA-256 contrôle l'intégrité, pas l'authenticité ; seuls les exports locaux de confiance sont admis."}
    return report, verification
