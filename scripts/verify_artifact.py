"""Record an explicit round-trip verification without retraining or retuning the model."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import joblib
import numpy as np
import pandas as pd
from otids.common import FEATURES, STATE, now, save_json, sha256
from otids.ml import Detector
from otids.store import Store


def main():
    # Do not instantiate Store here: doing so would reset running jobs.
    import sqlite3
    with sqlite3.connect(STATE / "otids.sqlite3") as db:
        model_id = db.execute("SELECT id FROM models ORDER BY created DESC LIMIT 1").fetchone()[0]
        folder = STATE / "models" / model_id
        detector = Detector(folder)
        records = pd.read_csv(folder / "replay.csv")[FEATURES].head(100)
        before = detector.bundle["pipeline"].predict_proba(records)[:, 1]
        reloaded = joblib.load(folder / "model.joblib")
        after = reloaded["pipeline"].predict_proba(records)[:, 1]
        threshold = reloaded["threshold"]
        evidence = {"verified_at": now(), "model_id": model_id, "model_sha256": sha256(folder / "model.joblib"),
            "samples": len(records), "score_absolute_tolerance": 1e-12,
            "maximum_score_difference": float(np.max(np.abs(before-after))),
            "decisions_identical": bool(np.array_equal(before>=threshold,after>=threshold)),
            "scores_equivalent": bool(np.allclose(before,after,rtol=0,atol=1e-12)),
            "reason": "The first check used exact score equality; parallel tree sums can differ at floating-point roundoff. This verification changes no training, threshold or test result."}
        assert evidence["decisions_identical"] and evidence["scores_equivalent"]
        report = detector.report
        report.setdefault("original_exact_score_equality_check", report["reload_predictions_identical"])
        report["reload_predictions_identical"] = evidence["decisions_identical"]
        report["reload_scores_equivalent"] = evidence["scores_equivalent"]
        report["reload_score_atol"] = 1e-12
        report["reload_max_score_delta"] = evidence["maximum_score_difference"]
        report["reload_verification"] = evidence
        save_json(folder / "reload_verification.json", evidence)
        save_json(folder / "report.json", report)
        db.execute("UPDATE models SET report=? WHERE id=?", (json.dumps(report), model_id))
        db.execute("INSERT INTO audit(created,action,actor,target,detail) VALUES(?,?,?,?,?)",
            (now(),"artifact_reload_verified","session-locale",model_id,json.dumps(evidence)))
        save_json(Path("evidence/runs/artifact-reload-verification.json"), evidence)
        print(json.dumps(evidence,indent=2))


if __name__ == "__main__":main()
