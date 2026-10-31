# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

OT Sentinel (`otids` package): an academic, **passive, loopback-only** intrusion detection prototype for an OT/IIoT network. It trains binary classifiers on the public ToN_IoT network CSV, serves them via FastAPI, replays held-out flows, and gives you a French web UI for alert triage. The project is out of scope for live traffic capture, injection, automatic blocking and production deployment. Keep it that way.

The README, UI strings, API error messages, audit details and report text are all in **French**. Keep them in French. Code identifiers and comments are in English.

## Commands (Windows / PowerShell, Python 3.12+)

```powershell
.\run.ps1                       # create .venv if missing, install requirements, serve on http://127.0.0.1:8765
.\run.ps1 -Port 9000
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

.\.venv\Scripts\python.exe -m pytest -q                                   # all tests
.\.venv\Scripts\python.exe -m pytest -q tests/test_project.py::test_split_is_reproducible_and_disjoint
.\.venv\Scripts\python.exe -m pytest -q --junitxml=evidence/runs/automated-tests.xml   # README's evidence run
```

```powershell
# Offline pipeline without the web app: EDA + 4-model comparison + test evaluation + export
.\.venv\Scripts\python.exe scripts/train_model.py            # writes artifacts/ids_model/{eda.md,evaluation.md,model.joblib,report.json,...}
```
`otids.predict.predict(network_data, model_dir=...)` is the hand-off function for integrators. It accepts a dict, a list of dicts or a DataFrame, validates each flow with `schemas.Flow` and loads the model through the hash-checked `Detector`.

`notebooks/` holds French, self-contained training notebooks: 00 is the EDA, 01–04 train one model each, 05 compares and opens the test. They deliberately do **not** import `otids`. They re-implement the same cleaning, split, preprocessing, hyperparameters and threshold rule, so their results match `scripts/train_model.py` exactly. If you change the pipeline, change the notebooks too, or the two will diverge. They need `notebooks/requirements.txt` (matplotlib, ipykernel). Run them from `notebooks/`; 01–04 write models to `artifacts/notebooks/`, which 05 reloads.

`run.ps1` bootstraps with whatever `python` is first on PATH. On a machine where that is 3.10 the pinned pandas 3.x fails to install, so create the venv with `py -3.12 -m venv .venv` instead.

The repo has no linter or formatter config. Tests create a synthetic fixture corpus and train real models (module-scoped fixture). They don't need the real dataset.

Evidence scripts expect a running server on port 8765 and the real `.runtime/` state. Run them from the repo root:
- `scripts/collect_evidence.py`: copies reports and audit/jobs from `.runtime/` into `evidence/runs/` and rewrites `evidence/manifest.json`.
- `scripts/check_runtime.py before|after|performance`: restart-persistence and HTTP latency checks. It hardcodes alert id `214` from the original local session.
- `scripts/verify_artifact.py`: re-verifies the latest model's reload equivalence and **mutates** its `report.json` and DB row. It deliberately avoids `Store()` because constructing one marks running jobs as interrupted.

Real data: `data/raw/train_test_network.csv` (ToN_IoT, gitignored; provenance and hash in `evidence/dataset-source.json`). `artifacts/*`, `data/raw/*`, `.runtime/`, `evidence/runs/` and `evidence/screenshots/` are all gitignored.

## Architecture

The flow is: CSV, then validation (`data.py`), then group split and training (`ml.py`), then a versioned model directory, then **explicit activation**, then the API, replay and SQLite store (`app.py`, `store.py`), then the static UI (`otids/static/`).

- **`common.py`** is the single source of truth for the feature contract (`NUMERIC`, `CATEGORICAL`, `FEATURES`), `SCHEMA = "ton-flow-v1"`, `SEED = 42` and the state dir (`OTIDS_STATE_DIR` env var, default `.runtime/`). If you change features, you must also change `SCHEMA`, `schemas.Flow` and the CSV validation in `data.read_dataset`. Detectors reject artifacts whose schema doesn't match.
- **Leakage prevention is the core ML invariant** (`data.py`):
  - `src_ip` and `dst_ip` are used only to build a hashed, bidirectional host-pair `group`. They are never features.
  - Feature vectors that appear with both labels are dropped.
  - `split_dataset` uses `GroupShuffleSplit` (60/20/20 of groups), then purges identical `fingerprint`s across partitions and asserts zero group and feature overlap.
  - The CSV has no timestamps, so there is no temporal split.
- **Model selection** (`ml.train`): `ml.candidates()` compares logistic regression, a decision-tree baseline, a random forest and scikit-learn's `HistGradientBoostingClassifier`, all with the same `build_pipeline` preprocessing. Feature importance is computed by permutation on validation, so it works for every model type. `eda.explore` profiles all raw columns, and `reports.py` renders the French EDA and evaluation Markdown from measured values. `otids/threats.py` maps corpus attack types to the threats, ATT&CK for ICS v20 IDs and risks R01–R10 of `docs/07-cartographie-des-menaces.md`. That document is the source of truth, so keep both in sync. The threshold is chosen on **validation only**, with a predeclared target of FPR ≤ 5%. Test scores are computed only after selection. Don't tune anything on test. The README stresses that the test set has already been consulted.
- **Each model directory** is `.runtime/models/<run_id>/` (`run_id` = training job id). It holds:
  - `model.joblib`, a bundle with pipeline, threshold, normal-reference values and schema
  - `candidates/<slug>.joblib`, one bundle per compared model, each with its own validation threshold. Their SHA-256 is stored in `report.json` under `models[].artifact_sha256`. Load one with `Detector(dir, candidate=slug)`, where `ml.slug("Forêt aléatoire")` gives `"foret-aleatoire"`.
  - `report.json`, which records the model's SHA-256, metrics, split audit, git commit, source hashes and limitations
  - `replay.csv`, a 1000-row sample of test used for the demo replay
  - membership CSVs and `test_predictions.csv`
- **`Detector`** checks the schema and the SHA-256 of `model.joblib` against the report before calling `joblib.load`. Only locally trained, hash-checked bundles may be loaded. Explanations come from replacing one feature at a time with its normal-traffic reference value and keeping the top 3 score deltas. They are not causal.
- **`app.create_app(state_dir)`** is a factory. uvicorn runs it with `--factory`, and tests pass `tmp_path`. Its pieces:
  - It keeps the active detector in closure state guarded by `model_lock`. The active model id is persisted in the `settings` table and restored at startup.
  - Training never activates a model. `POST /v1/models/{id}/activate` is required, and activation is refused while a replay runs.
  - Training and replay run in background threads with non-blocking locks (a second request gets 409). Progress goes to the `jobs` table.
  - If no valid model is active, readiness and inference fail closed with 503.
- **Security middleware** (`local_boundary`):
  - It rejects non-loopback clients or Host headers.
  - Every mutating request needs the `X-OTIDS-Action: local` header. Tests use `HEADERS` and the UI's `api()` helper adds it.
  - Any `Origin` header must match the server's own.
  - It sets a strict CSP, so the UI can't use inline scripts or styles.
  - SQLite/OS errors are turned into 503 responses with a correlation id.
- **`Store`** opens a fresh SQLite connection per operation (WAL mode). The `audit` table is append-only, enforced by triggers. On startup it marks `queued`/`running` jobs as `interrupted`. Alerts are created inside `record_predictions` for every `attaque` prediction (severity `high` if score ≥ 0.9). Triage uses optimistic concurrency via `alerts.version` / `expected_version` and writes an `alert_triaged` audit row.
- The attack `category`/`type` shown during replay comes from the corpus label (`events.truth`). It is never a prediction. MITRE ATT&CK for ICS mapping is deliberately left undetermined.

## Project conventions (from README)

- The README is a living status document. On each milestone, update **État actuel**, the roadmap and the decisions table, and add a dated entry at the top of **Journal d'avancement** using the template in the README. Include the README in the same commit as the changes it describes.
- Only check a roadmap item when evidence for it exists in the repo or behind a documented link. Report limitations honestly: the current model's 33.9% test FPR means it must not be presented as production-ready.
- `week 1/` holds the initial design PDFs (scope, requirements, OT/IT study, standards, architecture v0.1, data/ML model v0.1). They are proposals, not validated implementation.
- Known gaps: multi-user authentication, the PostgreSQL migration, PCAP/Zeek capture and segmented deployment.
