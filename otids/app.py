"""Loopback-only demonstration API. Production authentication is deliberately unfinished."""
import csv
import io
import json
import logging
import shutil
import sqlite3
import threading
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

import pandas as pd
from fastapi import FastAPI, HTTPException, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from .common import FEATURES, ROOT, SCHEMA, SOURCE, STATE, now, save_json
from .data import read_dataset
from .ml import Detector, train
from .integration import verify_handoff
from .security import posture
from .schemas import InferenceRequest, ReplayRequest, TrainRequest, TriageRequest
from .store import Store


def create_app(state_dir=STATE, handoff_dir=None):
    directory = Path(state_dir)
    directory.mkdir(parents=True, exist_ok=True)
    store = Store(directory / "otids.sqlite3")
    handoff_directory = Path(handoff_dir) if handoff_dir is not None else ROOT / "artifacts" / "ids_model"
    model_lock, training_lock, replay_lock = threading.Lock(), threading.Lock(), threading.Lock()
    detector = None
    model_error = "Aucun modèle activé. Importez, entraînez puis activez un modèle."
    stop_event = threading.Event()
    workers = []

    def activate(model_id):
        nonlocal detector, model_error
        candidate = Detector(directory / "models" / model_id)
        with model_lock:
            detector, model_error = candidate, None

    current = store.rows("SELECT value FROM settings WHERE key='active_model'")
    if current:
        try:
            activate(current[0]["value"])
        except Exception:
            model_error = "Artefact actif absent, corrompu ou incompatible. Réactivez un modèle valide."

    @asynccontextmanager
    async def lifespan(_):
        yield
        stop_event.set()
        for worker in workers:
            worker.join(timeout=3)

    app = FastAPI(title="OT Sentinel · API locale", version="0.8.0", lifespan=lifespan,
        description="Prototype académique passif, boucle locale uniquement. Authentification multi-utilisateur non implémentée.")
    app.state.store = store

    @app.middleware("http")
    async def local_boundary(request: Request, call_next):
        correlation = uuid.uuid4().hex[:12]
        # Reject non-loopback clients and Host spoofing. No CORS permissions are granted.
        client = request.client.host if request.client else ""
        if client not in {"127.0.0.1", "::1", "testclient"} or request.url.hostname not in {"127.0.0.1", "localhost", "testserver"}:
            return JSONResponse({"detail": "Ce prototype est réservé à la boucle locale."}, status_code=403)
        if request.method in {"POST", "PATCH", "PUT", "DELETE"}:
            if request.headers.get("x-otids-action") != "local":
                return JSONResponse({"detail": "En-tête X-OTIDS-Action: local requis."}, status_code=403)
            origin = request.headers.get("origin")
            if origin and origin != str(request.base_url).rstrip("/"):
                return JSONResponse({"detail": "Origine non autorisée."}, status_code=403)
        try:
            response = await call_next(request)
        except (sqlite3.Error, OSError):
            logging.exception("Storage failure [%s]", correlation)
            response = JSONResponse({"detail": "Stockage indisponible ; opération non confirmée.", "correlation_id": correlation}, status_code=503)
        response.headers["X-Correlation-ID"] = correlation
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if not request.url.path.startswith(("/docs", "/redoc")):
            response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_error(_, exc):
        # Avoid echoing raw, possibly sensitive inputs or NaN into JSON.
        errors = [{"field": ".".join(map(str, e["loc"])), "message": e["msg"]} for e in exc.errors()]
        return JSONResponse({"detail": "Requête invalide", "errors": errors}, status_code=422)

    def active_detector():
        with model_lock:
            if detector is None:
                raise HTTPException(503, model_error)
            return detector

    def run_worker(fn):
        thread = threading.Thread(target=fn, daemon=True)
        workers.append(thread)
        thread.start()

    def job_update(job_id, state, detail):
        store.execute("UPDATE jobs SET state=?, detail=? WHERE id=?", (state, detail, job_id))

    def import_file(path, display_name):
        try:
            frame, quality = read_dataset(path)
        except ValueError as exc:
            store.audit("import_rejected", display_name, {"reason": str(exc)})
            raise HTTPException(422, str(exc)) from exc
        quality["source_filename"] = display_name
        dataset_id = uuid.uuid4().hex
        dest = directory / "datasets"
        dest.mkdir(exist_ok=True)
        frame.to_csv(dest / f"{dataset_id}.csv", index=False)
        save_json(dest / f"{dataset_id}.json", quality)
        with store.connect() as db:
            db.execute("INSERT INTO datasets VALUES(?,?,?)", (dataset_id, now(), json.dumps(quality)))
            store.audit("dataset_imported", dataset_id, {"rows": len(frame), "sha256": quality["sha256"]}, db=db)
        return {"id": dataset_id, "quality": quality}

    @app.get("/health/live")
    def live():
        return {"status": "alive", "version": "0.8.0"}

    @app.get("/health/ready")
    def ready():
        store.rows("SELECT 1")
        model = active_detector()
        return {"status": "ready", "model_id": model.report["run_id"], "schema": SCHEMA}

    @app.get("/v1/overview")
    def overview():
        counts = store.rows("SELECT COUNT(*) AS flows, COALESCE(SUM(prediction='attaque'),0) AS detections FROM events")[0]
        counts.update(store.rows("SELECT COUNT(*) AS alerts, COALESCE(SUM(status='new'),0) AS new_alerts, COALESCE(SUM(status='false_positive'),0) AS triaged_false_positives FROM alerts")[0])
        return {"counts": counts, "model": detector.report if detector else None, "model_error": model_error,
            "protocols": store.rows("SELECT protocol, COUNT(*) AS count FROM events GROUP BY protocol ORDER BY count DESC"),
            "timeline": store.rows("SELECT substr(created,1,16) AS minute, COUNT(*) AS flows, SUM(prediction='attaque') AS alerts FROM events GROUP BY minute ORDER BY minute DESC LIMIT 20")[::-1],
            "jobs": store.rows("SELECT * FROM jobs ORDER BY created DESC LIMIT 8"),
            "mode": "Laboratoire local · données rejouées · aucune collecte réseau", "auth": "Session locale unique, sans authentification multi-utilisateur"}

    @app.get("/v1/datasets")
    def datasets():
        return [{"id": row["id"], "created": row["created"], "quality": json.loads(row["quality"])} for row in store.rows("SELECT * FROM datasets ORDER BY created DESC")]

    @app.post("/v1/datasets/builtin")
    def builtin():
        if not SOURCE.exists():
            raise HTTPException(404, "Placez le CSV officiel dans data/raw/train_test_network.csv ou utilisez l'import CSV.")
        return import_file(SOURCE, SOURCE.name)

    @app.post("/v1/datasets/import")
    async def upload(file: UploadFile):
        if not file.filename or not file.filename.lower().endswith(".csv"):
            raise HTTPException(422, "Un fichier .csv est requis.")
        temporary = directory / f"upload-{uuid.uuid4().hex}.csv"
        total = 0
        try:
            with temporary.open("wb") as out:
                while chunk := await file.read(1024 * 1024):
                    total += len(chunk)
                    if total > 40 * 1024 * 1024:
                        raise HTTPException(413, "Fichier trop volumineux (40 Mio maximum).")
                    out.write(chunk)
            from starlette.concurrency import run_in_threadpool
            return await run_in_threadpool(import_file, temporary, Path(file.filename).name)
        finally:
            temporary.unlink(missing_ok=True)
            await file.close()

    @app.post("/v1/training", status_code=202)
    def training(body: TrainRequest):
        rows = store.rows("SELECT * FROM datasets WHERE id=?", (body.dataset_id,))
        if not rows:
            raise HTTPException(404, "Corpus introuvable.")
        if not (directory / "datasets" / f"{body.dataset_id}.csv").is_file():
            raise HTTPException(409, "Ce corpus contient seulement la provenance du modèle importé. Importez le CSV pour entraîner.")
        if not training_lock.acquire(blocking=False):
            raise HTTPException(409, "Un entraînement est déjà en cours.")
        job_id = uuid.uuid4().hex
        store.execute("INSERT INTO jobs VALUES(?,?,?,?,?)", (job_id, "training", "queued", "En attente", now()))
        store.audit("training_started", job_id, {"dataset_id": body.dataset_id})
        def work():
            try:
                frame = pd.read_csv(directory / "datasets" / f"{body.dataset_id}.csv", dtype={"fingerprint": str, "group": str})
                report = train(frame, json.loads(rows[0]["quality"]), directory / "models" / job_id, job_id,
                    lambda detail: job_update(job_id, "running", detail))
                store.execute("INSERT INTO models VALUES(?,?,?,?)", (job_id, body.dataset_id, now(), json.dumps(report)))
                job_update(job_id, "completed", "Modèle candidat prêt. Activation explicite requise.")
                store.audit("training_completed", job_id, {"selected": report["selected_model"], "test_f1": report["test"]["f1"]})
            except Exception as exc:
                logging.exception("Training failure")
                job_update(job_id, "failed", str(exc)[:500])
                store.audit("training_failed", job_id, {"error": str(exc)[:500]})
            finally:
                training_lock.release()
        run_worker(work)
        return {"job_id": job_id}

    @app.get("/v1/jobs/{job_id}")
    def job(job_id: str):
        rows = store.rows("SELECT * FROM jobs WHERE id=?", (job_id,))
        if not rows:
            raise HTTPException(404, "Exécution introuvable.")
        return rows[0]

    @app.get("/v1/models")
    def models():
        return [{"id": r["id"], "created": r["created"], "active": detector is not None and detector.report["run_id"] == r["id"], "report": json.loads(r["report"])} for r in store.rows("SELECT * FROM models ORDER BY created DESC")]

    @app.post("/v1/models/import-local")
    def import_model():
        # No request path, remote URL or pickle upload: only the trusted local export.
        if not training_lock.acquire(blocking=False):
            raise HTTPException(409, "Attendez la fin de l'entraînement ou de l'import.")
        staging = directory / "models" / ("import-" + uuid.uuid4().hex)
        try:
            staging.mkdir(parents=True)
            # Copy to a private snapshot before loading, so a later export cannot change it.
            for name in ("report.json", "model.joblib", "replay.csv"):
                source = handoff_directory / name
                if source.is_symlink() or not source.is_file():
                    raise ValueError("Export incomplet : report.json, model.joblib et replay.csv sont requis.")
                shutil.copyfile(source, staging / name)
            report, verification = verify_handoff(staging)
            model_id = report["run_id"]
            if store.rows("SELECT id FROM models WHERE id=?", (model_id,)):
                raise HTTPException(409, "Cette version est déjà enregistrée ; activez le candidat existant.")
            destination = directory / "models" / model_id
            if destination.exists():
                raise ValueError("Un dossier porte déjà cet identifiant ; aucun fichier n'a été remplacé.")
            # Validation comparisons stay in the report; imported candidates are not loadable.
            for candidate in report["models"]:
                candidate.pop("artifact", None)
                candidate.pop("artifact_sha256", None)
            report["integration_verification"] = verification
            save_json(staging / "report.json", report)
            staging.rename(destination)
            dataset_id = uuid.uuid4().hex
            quality = {**report["dataset"], "import_only": True}
            with store.connect() as db:
                db.execute("INSERT INTO datasets VALUES(?,?,?)", (dataset_id, now(), json.dumps(quality)))
                db.execute("INSERT INTO models VALUES(?,?,?,?)", (model_id, dataset_id, now(), json.dumps(report)))
                store.audit("model_imported", model_id, verification, db=db)
            return {"model_id": model_id, "active": False, "verification": verification}
        except HTTPException:
            raise
        except Exception as exc:
            store.audit("model_import_rejected", "export-local", {"reason": str(exc)[:300]})
            raise HTTPException(422, "Import refusé : " + str(exc)[:300]) from exc
        finally:
            if staging.exists():
                shutil.rmtree(staging)  # Only this newly allocated staging directory.
            training_lock.release()

    @app.get("/v1/security")
    def security():
        return posture(detector.report if detector else None)

    @app.get("/v1/exports/personne3.json")
    def export_personne3():
        return JSONResponse({"security": security(), "audit": audit(), "active_model": detector.report if detector else None},
            headers={"Content-Disposition": 'attachment; filename="personne3-securite-integration.json"'})

    @app.get("/v1/models/current")
    def model_current():
        return active_detector().report

    @app.post("/v1/models/{model_id}/activate")
    def model_activate(model_id: str):
        if not store.rows("SELECT id FROM models WHERE id=?", (model_id,)):
            raise HTTPException(404, "Modèle introuvable.")
        if replay_lock.locked():
            raise HTTPException(409, "Terminez le rejeu avant de changer de modèle.")
        try:
            # Validate fully before persisting the pointer or swapping the serving model.
            candidate = Detector(directory / "models" / model_id)
        except Exception as exc:
            raise HTTPException(422, "Artefact invalide : empreinte, schéma ou fichier incorrect.") from exc
        nonlocal detector, model_error
        with model_lock:
            with store.connect() as db:
                db.execute("INSERT OR REPLACE INTO settings VALUES('active_model',?)", (model_id,))
                store.audit("model_activated", model_id, {"threshold": candidate.report["threshold"]}, db=db)
            detector, model_error = candidate, None
        return {"model_id": model_id, "active": True}

    @app.post("/v1/inference")
    def inference(body: InferenceRequest):
        model = active_detector()
        flows = [flow.model_dump() for flow in body.flows]
        start = time.perf_counter()
        results = store.record_predictions(flows, model.predict(flows), "api")
        return {"results": results, "elapsed_ms": (time.perf_counter() - start) * 1000}

    @app.post("/v1/replay", status_code=202)
    def replay(body: ReplayRequest):
        model = active_detector()
        if not replay_lock.acquire(blocking=False):
            raise HTTPException(409, "Un rejeu est déjà en cours.")
        stop_event.clear()
        job_id = uuid.uuid4().hex
        store.execute("INSERT INTO jobs VALUES(?,?,?,?,?)", (job_id, "replay", "queued", "Préparation du rejeu", now()))
        store.audit("replay_started", job_id, {"model_id": model.report["run_id"], "count": body.count, "target_rate": body.rate})
        def work():
            try:
                rows = pd.read_csv(model.directory / "replay.csv").head(body.count)
                count = 0
                start = time.monotonic()
                for _, row in rows.iterrows():
                    if stop_event.is_set():
                        break
                    flow = row[FEATURES].to_dict()
                    store.record_predictions([flow], model.predict([flow]), "replay", [str(row["type"])])
                    count += 1
                    if count % 10 == 0:
                        job_update(job_id, "running", f"{count}/{len(rows)} flux analysés")
                    wait = start + count / body.rate - time.monotonic()
                    if wait > 0:
                        stop_event.wait(wait)
                state = "stopped" if stop_event.is_set() else "completed"
                job_update(job_id, state, f"{count} flux analysés ; durée {time.monotonic()-start:.1f} s")
                store.audit("replay_" + state, job_id, {"count": count, "elapsed_seconds": time.monotonic() - start})
            except Exception as exc:
                logging.exception("Replay failure")
                job_update(job_id, "failed", str(exc)[:500])
                store.audit("replay_failed", job_id, {"error": str(exc)[:500]})
            finally:
                replay_lock.release()
        run_worker(work)
        return {"job_id": job_id}

    @app.post("/v1/replay/stop")
    def replay_stop():
        stop_event.set()
        return {"stop_requested": True}

    def alert_query(status=None, severity=None, protocol=None, category=None, since=None, until=None):
        parts, params = [], []
        for column, value, operator in [("status", status, "="), ("severity", severity, "="), ("protocol", protocol, "="), ("category", category, "="), ("created", since, ">="), ("created", until, "<=")]:
            if value:
                parts.append(f"a.{column} {operator} ?")
                params.append(value)
        return " WHERE " + " AND ".join(parts) if parts else "", params

    @app.get("/v1/alerts")
    def alerts(status: str | None = None, severity: str | None = None, protocol: str | None = None, category: str | None = None,
            since: str | None = None, until: str | None = None, offset: int = Query(0, ge=0), limit: int = Query(20, ge=1, le=100)):
        where, params = alert_query(status, severity, protocol, category, since, until)
        total = store.rows("SELECT COUNT(*) AS n FROM alerts a" + where, params)[0]["n"]
        items = store.rows("SELECT a.*, e.service, e.source, e.truth FROM alerts a JOIN events e ON a.event_id=e.id" + where + " ORDER BY a.id DESC LIMIT ? OFFSET ?", params + [limit, offset])
        for item in items:
            item["explanation"] = json.loads(item["explanation"])
        return {"items": items, "total": total, "offset": offset, "limit": limit}

    @app.get("/v1/alerts/{alert_id}")
    def alert(alert_id: int):
        rows = store.rows("SELECT a.*, e.flow, e.source, e.truth FROM alerts a JOIN events e ON a.event_id=e.id WHERE a.id=?", (alert_id,))
        if not rows:
            raise HTTPException(404, "Alerte introuvable.")
        result = rows[0]
        result["flow"], result["explanation"] = json.loads(result["flow"]), json.loads(result["explanation"])
        result["history"] = store.rows("SELECT * FROM audit WHERE action='alert_triaged' AND target=? ORDER BY id", (str(alert_id),))
        result["mitre"] = {"technique": None, "reason": "Non déterminé : un score de flux binaire ne suffit pas à justifier une technique ATT&CK for ICS."}
        return result

    @app.patch("/v1/alerts/{alert_id}/status")
    def triage(alert_id: int, body: TriageRequest):
        if len(body.comment.strip()) < 3:
            raise HTTPException(422, "Un commentaire explicite est requis.")
        with store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT status,version FROM alerts WHERE id=?", (alert_id,)).fetchone()
            if not row:
                raise HTTPException(404, "Alerte introuvable.")
            if row["version"] != body.expected_version:
                raise HTTPException(409, "Cette alerte a changé. Rechargez-la avant de qualifier.")
            if row["status"] == body.status:
                raise HTTPException(409, "Choisissez un statut différent.")
            db.execute("UPDATE alerts SET status=?,version=version+1 WHERE id=?", (body.status, alert_id))
            store.audit("alert_triaged", alert_id, {"previous": row["status"], "next": body.status, "comment": body.comment.strip()}, db=db)
        return alert(alert_id)

    @app.get("/v1/audit")
    def audit():
        return store.rows("SELECT * FROM audit ORDER BY id DESC LIMIT 200")

    @app.get("/v1/exports/alerts.csv")
    def export_alerts(status: str | None = None, severity: str | None = None, protocol: str | None = None, category: str | None = None, since: str | None = None, until: str | None = None):
        where, params = alert_query(status, severity, protocol, category, since, until)
        rows = store.rows("SELECT a.id,a.created,a.model_id,a.score,a.severity,a.status,a.protocol,a.category FROM alerts a" + where + " ORDER BY a.id", params)
        stream = io.StringIO()
        fields = ["id", "created", "model_id", "score", "severity", "status", "protocol", "category"]
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            # Protect spreadsheet consumers against formula-leading user categories.
            writer.writerow({k: "'" + v if isinstance(v, str) and v.startswith(("=", "+", "-", "@", "\t", "\r")) else v for k, v in row.items()})
        return Response(stream.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="otids-alerts.csv"'})

    @app.get("/v1/exports/metrics.json")
    def export_metrics():
        return JSONResponse(active_detector().report, headers={"Content-Disposition": 'attachment; filename="otids-metrics.json"'})

    @app.get("/")
    def index():
        return FileResponse(ROOT / "otids/static/index.html")

    app.mount("/static", StaticFiles(directory=ROOT / "otids/static"), name="static")
    return app
