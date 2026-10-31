"""Offline ML pipeline without the web app: EDA, preparation, model comparison, test evaluation and model export."""
import argparse
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from otids.common import ROOT, SOURCE, save_json
from otids.data import read_dataset
from otids.eda import explore
from otids.ml import train
from otids.reports import eda_markdown, evaluation_markdown


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", type=Path, default=SOURCE)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts" / "ids_model")
    args = parser.parse_args()
    sys.stdout.reconfigure(errors="replace")
    print(f"[1/3] Exploration de {args.data}")
    profile = explore(args.data)
    frame, quality = read_dataset(args.data)
    args.output.mkdir(parents=True, exist_ok=True)
    save_json(args.output / "eda.json", profile)
    (args.output / "eda.md").write_text(eda_markdown(profile, quality), encoding="utf-8")
    print(f"      {quality['rows_raw']} lignes lues, {quality['rows_clean']} conservées")
    print("[2/3] Entraînement et comparaison")
    report = train(frame, quality, args.output, uuid.uuid4().hex, lambda detail: print("      " + detail))
    (args.output / "evaluation.md").write_text(evaluation_markdown(report), encoding="utf-8")
    t = report["test"]
    print(f"[3/3] Modèle retenu : {report['selected_model']} (seuil {report['threshold']:.2f})")
    print(f"      Test : rappel {t['recall']:.3f}, précision {t['precision']:.3f}, F1 {t['f1']:.3f}, FPR {t['false_positive_rate']:.3f}")
    print(f"      Artefact et rapports : {args.output}")


if __name__ == "__main__":
    main()
