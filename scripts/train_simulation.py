"""Train a separate model on simulated development sessions using the shared pipeline."""
import argparse
import sys
import uuid
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from otids.common import ROOT
from otids.data import read_dataset
from otids.ml import train
from otids.reports import evaluation_markdown
from otids.simulation import DEVELOPMENT_SEED, simulate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/ot_model")
    output = parser.parse_args().output
    output.mkdir(parents=True, exist_ok=True)
    rows = []
    for record in simulate(DEVELOPMENT_SEED, 60, profile="development"):
        if record["scenario"] not in {"normal", "S1", "S2"}:
            continue
        context = record["context"]
        rows.append({
            **record["flow"], "label": record["label"], "type": record["scenario"],
            "src_ip": context["site"] + "/" + context["source_asset"],
            "dst_ip": context["site"] + "/" + context["destination_asset"],
        })
    corpus = output / "simulation-development.csv"
    pd.DataFrame(rows).to_csv(corpus, index=False)
    frame, quality = read_dataset(corpus)
    # Keep all endpoint pairs from a development session in the same partition.
    frame["group"] = [context.split("/")[0] for context in (row["src_ip"] for row in rows)]
    quality.update({"scope": "simulation_ot", "groups": int(frame.group.nunique()),
                    "limitation": "Développement sur sessions simulées. Les écarts d'autorisation sont évalués avec la règle de conduit."})
    report = train(frame, quality, output, uuid.uuid4().hex, print)
    (output / "evaluation.md").write_text(evaluation_markdown(report), encoding="utf-8")
    print(f"Modèle simulé figé : {report['run_id']} · {output}")


if __name__ == "__main__":
    main()
