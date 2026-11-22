"""Evaluate an already frozen local export on the independent offline scenario."""
import argparse
import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from otids.common import ROOT, save_json, sha256
from otids.ml import Detector, FPR_TARGET, metrics
from otids.reports import evaluation_markdown
from otids.simulation import HOLDOUT_SEED, ROBUST_HOLDOUT_SEED, conduit_violation, simulate


def evaluate(model_path, output, profile):
    output.mkdir(parents=True, exist_ok=True)
    detector = Detector(model_path)
    seed = HOLDOUT_SEED if profile == "transfer" else ROBUST_HOLDOUT_SEED
    rows = list(simulate(seed, 12, profile=profile))
    scored = detector.predict([row["flow"] for row in rows], explain=False)
    inputs = pd.DataFrame({**row["flow"], **row["context"], **{key: row[key] for key in ("observed_at", "label", "scenario")}}
                          for row in rows)
    corpus = output / "simulation-holdout.csv"
    inputs.to_csv(corpus, index=False)
    inputs["model_score"] = [prediction["score"] for prediction in scored]
    inputs["model_alert"] = [int(prediction["prediction"] == "attaque") for prediction in scored]
    inputs["conduit_alert"] = [int(conduit_violation(row["context"])) for row in rows]
    inputs["combined_alert"] = inputs[["model_alert", "conduit_alert"]].max(axis=1)
    inputs.to_csv(output / "simulation-predictions.csv", index=False)
    threshold = detector.bundle["threshold"]
    model = metrics(inputs.label, inputs.model_score.to_numpy(), threshold, inputs.scenario)
    rule = metrics(inputs.label, inputs.conduit_alert.to_numpy(), .5, inputs.scenario)
    combined = metrics(inputs.label, inputs.combined_alert.to_numpy(), .5, inputs.scenario)
    result = {
        "run_id": detector.report["run_id"],
        "model_sha256": detector.report["model_sha256"], "threshold": threshold,
        "holdout_sha256": sha256(corpus), "simulation_source_sha256": sha256(ROOT / "otids/simulation.py"),
        "seed": seed, "profile": profile, "sessions": int(inputs.site.nunique()),
        "model": model, "conduit_rule": rule, "combined": combined, "model_fpr_target_met": model["false_positive_rate"] <= FPR_TARGET,
        "scope": "Évaluation prospective sur simulation tabulaire. Les règles lisent du contexte fourni par le simulateur. Aucune collecte réseau.",
    }
    save_json(output / "simulation-evaluation.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, default=ROOT / "artifacts/ids_model")
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/ids_model/prospective")
    parser.add_argument("--profile", choices=("transfer", "holdout"), default="transfer")
    parser.add_argument("--attach", action="store_true", help="Lier le résultat prospectif dans le rapport de l'export.")
    args = parser.parse_args()
    result = evaluate(args.model, args.output, args.profile)
    if args.attach:
        report_path = args.model / "report.json"
        report = json.loads(report_path.read_text(encoding="utf-8"))
        report["prospective"] = result
        save_json(report_path, report)
        (args.model / "evaluation.md").write_text(evaluation_markdown(report), encoding="utf-8")
    print(f"Simulation : {result['model']['n']} flux ; modèle FPR {result['model']['false_positive_rate']:.1%}, "
          f"rappel {result['model']['recall']:.1%} ; règle FPR {result['conduit_rule']['false_positive_rate']:.1%}, "
          f"rappel {result['conduit_rule']['recall']:.1%} ; combinaison FPR {result['combined']['false_positive_rate']:.1%}, "
          f"rappel {result['combined']['recall']:.1%}")


if __name__ == "__main__":
    main()
