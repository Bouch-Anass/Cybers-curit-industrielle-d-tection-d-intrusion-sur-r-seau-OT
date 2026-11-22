"""Verify a fresh loopback-only demo and its restart; save reproducible evidence."""
import argparse
import json
import os
import socket
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

import httpx
import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from otids.common import FEATURES, ROOT, SOURCE, now, save_json, sha256


@contextmanager
def running_server(state, export):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    env = {**os.environ, "OTIDS_STATE_DIR": str(state), "OTIDS_HANDOFF_DIR": str(export)}
    with (state / "server.log").open("ab") as log:
        process = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "otids.app:create_app", "--factory", "--host", "127.0.0.1", "--port", str(port)],
            cwd=ROOT, env=env, stdout=log, stderr=log,
        )
        try:
            with httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=30,
                              headers={"X-OTIDS-Action": "local"}) as client:
                for _ in range(200):
                    if process.poll() is not None:
                        raise RuntimeError(f"Arrêt du serveur. Voir {log.name}.")
                    try:
                        if client.get("/health/live").is_success:
                            break
                    except httpx.ConnectError:
                        pass
                    time.sleep(.1)
                else:
                    raise RuntimeError(f"Démarrage du serveur trop lent. Voir {log.name}.")
                yield client
        finally:
            process.terminate()
            process.wait(timeout=15)


def get_json(response):
    response.raise_for_status()
    return response.json()


def job(client, scenario, count):
    response = client.post("/v1/replay", json={"count": count, "rate": 50, "scenario": scenario})
    job_id = get_json(response)["job_id"]
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        state = get_json(client.get(f"/v1/jobs/{job_id}"))
        if state["state"] == "completed":
            detail = next(row["detail"] for row in get_json(client.get("/v1/audit"))
                          if row["action"] == "replay_completed" and row["target"] == job_id)
            result = json.loads(detail)
            assert result["count"] == count
            result["alerts_per_replay_minute"] = result["alerts"] * 60 / result["elapsed_seconds"]
            return result
        if state["state"] != "queued" and state["state"] != "running":
            raise AssertionError(state)
        time.sleep(.12)
    raise TimeoutError(f"Rejeu {job_id} indisponible.")


def verify(export, output):
    state = ROOT / ".runtime" / f"validation-{uuid.uuid4().hex[:10]}"
    state.mkdir(parents=True)
    output.mkdir(parents=True, exist_ok=True)
    report = json.loads((export / "report.json").read_text(encoding="utf-8"))
    assert sha256(export / "model.joblib") == report["model_sha256"]
    assert sha256(export / "replay.csv") == report["replay_sha256"]
    assert report["prospective"]["run_id"] == report["run_id"]
    expected_source = json.loads((ROOT / "evidence/dataset-source.json").read_text(encoding="utf-8"))["sha256"]
    with running_server(state, export) as client:
        assert client.get("/health/ready").status_code == 503
        assert client.post("/v1/inference", json={"flows": [{"duration": -1}]}).status_code == 422
        source = get_json(client.post("/v1/datasets/builtin")) if SOURCE.is_file() else None
        assert source is None or source["quality"]["sha256"] == expected_source
        candidate = get_json(client.post("/v1/models/import-local"))
        assert not candidate["active"] and client.get("/health/ready").status_code == 503
        model_id = candidate["model_id"]
        assert model_id == report["run_id"]
        assert get_json(client.post(f"/v1/models/{model_id}/activate"))["active"]
        nominal = job(client, "ot_nominal", 100)
        mixed = job(client, "ot", 140)
        nominal_alerts = get_json(client.get("/v1/alerts", params={"category": "non_determine", "limit": 100}))["items"]
        assert nominal_alerts
        for candidate_alert in nominal_alerts:
            alert = get_json(client.get(f"/v1/alerts/{candidate_alert['id']}"))
            if alert["source"] == "replay_ot" and alert["truth"] == "normal":
                break
        else:
            raise AssertionError("Le contrôle attend un faux positif parmi les sessions de démonstration.")
        alert_id = alert["id"]
        triaged = get_json(client.patch(f"/v1/alerts/{alert_id}/status", json={
            "status": "false_positive", "comment": "Rejeu simulé : flux normal vérifié.", "expected_version": alert["version"],
        }))
        assert triaged["status"] == "false_positive" and triaged["history"]
        rows = pd.read_csv(export / "replay.csv").head(40)
        samples = []
        for flow in rows[FEATURES].to_dict("records"):
            start = time.perf_counter()
            response = client.post("/v1/inference", json={"flows": [flow]})
            end = time.perf_counter()
            assert get_json(response)["results"][0]["model_id"] == model_id
            samples.append((end - start) * 1000)
        response = client.get("/v1/exports/alerts.csv", params={"status": "false_positive"})
        response.raise_for_status()
        (output / "alerts.csv").write_bytes(response.content)
        save_json(output / "triage.json", triaged)
        save_json(output / "session.json", get_json(client.get("/v1/exports/personne3.json")))
        before = get_json(client.get("/v1/overview"))["counts"]
    with running_server(state, export) as client:
        assert get_json(client.get("/health/ready"))["model_id"] == model_id
        assert get_json(client.get(f"/v1/alerts/{alert_id}")) == triaged
        assert get_json(client.get("/v1/overview"))["counts"] == before
    latency = float(np.percentile(samples, 95))
    evidence = {"verified_at": now(), "run_id": model_id, "dataset_sha256": report["dataset"]["sha256"],
                "official_source_verified": source is not None, "restart_verified": True, "web_ui_required_for_replay": False,
                "model_sha256": report["model_sha256"], "replay_nominal": nominal, "replay_mixed": mixed,
                "latency": {"samples": len(samples), "http_p95_ms": latency, "target_ms": 500, "passed": latency < 500},
                "checks": ["startup without model", "invalid input rejected", "explicit activation", "offline replay",
                           "false-positive triage", "filtered export", "model and alert restored after restart"]}
    save_json(output / "demo-verification.json", evidence)
    assert evidence["latency"]["passed"], evidence["latency"]
    print(f"Démo vérifiée, p95 HTTP {latency:.1f} ms, état : {state}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, default=ROOT / "artifacts/ot_model")
    parser.add_argument("--output", type=Path, default=ROOT / "evidence/runs/validation")
    args = parser.parse_args()
    verify(args.model.resolve(), args.output.resolve())


if __name__ == "__main__":
    main()
