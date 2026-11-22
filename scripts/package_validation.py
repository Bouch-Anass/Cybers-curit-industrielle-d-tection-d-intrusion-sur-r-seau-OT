"""Link the two frozen runs with the verified local demo and their report files."""
import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from otids.common import ROOT, now, save_json, sha256


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def main():
    output = ROOT / "evidence/validation"
    output.mkdir(parents=True, exist_ok=True)
    runs = {}
    for key, folder in (("toniot", "ids_model"), ("simulation", "ot_model")):
        export = ROOT / "artifacts" / folder
        report = read_json(export / "report.json")
        prospective = report["prospective"]
        assert prospective["run_id"] == report["run_id"]
        assert prospective["model_sha256"] == report["model_sha256"] == sha256(export / "model.joblib")
        assert report["replay_sha256"] == sha256(export / "replay.csv")
        assert prospective["holdout_sha256"] == sha256(export / "prospective/simulation-holdout.csv")
        shutil.copyfile(export / "evaluation.md", output / f"{key}-evaluation.md")
        save_json(output / f"{key}-partitions.json", report["split"])
        save_json(output / f"{key}-prospective.json", prospective)
        runs[key] = {
            "id": report["run_id"], "dataset_sha256": report["dataset"]["sha256"],
            "model_sha256": report["model_sha256"], "selected_model": report["selected_model"],
            "threshold": report["threshold"], "base_commit": report["git_base_commit"],
            "dependencies": report["dependencies"], "python": report["python"], "training_source_sha256": report["source_sha256"],
            "test": report["test"], "prospective_evidence": f"{key}-prospective.json",
        }
    shutil.copyfile(ROOT / "artifacts/ids_model/eda.md", output / "toniot-qualite.md")
    demo = read_json(output / "demo/demo-verification.json")
    assert demo["run_id"] == runs["simulation"]["id"] and demo["model_sha256"] == runs["simulation"]["model_sha256"]
    save_json(output / "executions.json", runs)
    # Match Git's checkout line endings before hashing the published evidence.
    for path in output.rglob("*"):
        if path.is_file() and path.suffix in {".csv", ".json", ".md", ".xml"}:
            data = path.read_bytes()
            if b"\r\n" in data:
                path.write_bytes(data.replace(b"\r\n", b"\n"))
    files = {
        path.relative_to(output).as_posix(): {"bytes": path.stat().st_size, "sha256": sha256(path)}
        for path in sorted(output.rglob("*")) if path.is_file() and path != output / "manifest.json"
    }
    source = [
        *ROOT.joinpath("otids").glob("*.py"),
        *ROOT.joinpath("otids/static").glob("*"),
        *ROOT.joinpath("scripts").glob("*.py"),
    ]
    save_json(output / "manifest.json", {"generated_at": now(), "files": files,
        "review_snapshot_sha256": {p.relative_to(ROOT).as_posix(): sha256(p) for p in sorted(source) if p.is_file()}})
    print(f"{len(files)} fichiers de validation indexés.")


if __name__ == "__main__":
    main()
