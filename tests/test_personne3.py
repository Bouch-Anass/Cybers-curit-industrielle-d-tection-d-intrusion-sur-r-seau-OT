import json
import shutil
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import numpy as np
import pytest
from fastapi.testclient import TestClient

from otids.app import create_app
from otids.common import FEATURES
from otids.integration import verify_handoff
from otids.simulation import DEMO_SEED, HOLDOUT_SEED, conduit_violation, simulate
from tests.test_project import corpus

HEADERS = {"X-OTIDS-Action": "local"}


@pytest.fixture
def handoff(corpus, tmp_path):
    target = tmp_path / "export"
    shutil.copytree(corpus[4], target)
    return target


def test_local_handoff_preserves_decisions_and_requires_activation(handoff, tmp_path):
    with TestClient(create_app(tmp_path / "state", handoff)) as client:
        assert client.post('/v1/models/import-local').status_code == 403
        response = client.post('/v1/models/import-local', headers=HEADERS)
        assert response.status_code == 200, response.text
        result = response.json()
        assert result['verification']['decisions_match']
        assert result['verification']['maximum_score_delta'] <= 1e-12
        assert result['verification']['threshold_unchanged']
        assert client.get('/health/ready').status_code == 503
        models = client.get('/v1/models').json()
        assert not models[0]['active']
        dataset = client.get('/v1/datasets').json()[0]
        assert dataset['quality']['import_only']
        assert client.post('/v1/training', headers=HEADERS, json={'dataset_id':dataset['id']}).status_code == 409
        assert client.post(f"/v1/models/{result['model_id']}/activate", headers=HEADERS).status_code == 200
        assert client.get('/health/ready').status_code == 200
        current = client.get('/v1/models/current').json()
        assert current['threshold'] == json.loads((handoff/'report.json').read_text())['threshold']
        assert current['integration_verification']['decisions_match']
        again = client.post('/v1/models/import-local', headers=HEADERS)
        assert again.status_code == 200 and again.json()['already_imported']
        assert again.json()['model_id'] == result['model_id'] and again.json()['active']
        posture = client.get('/v1/security').json()
        assert posture['model']['id'] == result['model_id']
        assert 'sans identité' in posture['authentication']
        assert set(c['status'] for c in posture['controls']) == {'implemented','design','planned'}
        assert client.get('/v1/exports/personne3.json').json()['active_model']['run_id'] == result['model_id']
        assert client.get('/v1/audit').json()[-1]['action'] == 'model_imported'
        with (handoff/'model.joblib').open('ab') as stream:
            stream.write(b'changed-after-activation')
        assert client.post('/v1/models/import-local', headers=HEADERS).status_code == 422
        assert client.get('/health/ready').json()['model_id'] == result['model_id']
        assert client.get('/v1/models/current').json()['threshold'] == current['threshold']


@pytest.mark.parametrize('fault', ['hash','threshold','features','schema','replay','run_id','replay-label'])
def test_bad_export_is_rejected_without_replacing_active_state(handoff, tmp_path, fault):
    report_path = handoff/'report.json'
    report = json.loads(report_path.read_text())
    if fault == 'hash':
        with (handoff/'model.joblib').open('ab') as f:
            f.write(b'corrupt')
    elif fault == 'threshold':
        report['threshold'] = 0.123456789
    elif fault == 'schema':
        report['schema'] = 'unknown-v9'
    elif fault == 'run_id':
        report['run_id'] = '../escape'
    elif fault == 'replay':
        (handoff/'replay.csv').write_text('duration,label\n-1,1\n')
    elif fault == 'replay-label':
        import pandas as pd
        from otids.common import sha256
        replay_path = handoff / "replay.csv"
        replay = pd.read_csv(replay_path)
        replay.loc[0, "label"] = 9
        replay.to_csv(replay_path, index=False)
        report["replay_sha256"] = sha256(replay_path)
    elif fault == 'features':
        import joblib
        from otids.common import sha256
        bundle = joblib.load(handoff/'model.joblib')
        bundle['pipeline'].feature_names_in_[0] = 'unexpected'
        joblib.dump(bundle, handoff/'model.joblib')
        report['model_sha256'] = sha256(handoff/'model.joblib')
    report_path.write_text(json.dumps(report))
    with TestClient(create_app(tmp_path/'state', handoff)) as client:
        response = client.post('/v1/models/import-local', headers=HEADERS)
        assert response.status_code == 422, response.text
        assert client.get('/v1/models').json() == []
        assert client.get('/v1/datasets').json() == []
        assert client.get('/health/ready').status_code == 503
        assert client.get('/v1/audit').json()[0]['action'] == 'model_import_rejected'
        assert not list((tmp_path/'state/models').glob('import-*'))


def test_import_commit_failure_can_be_retried(handoff, tmp_path, monkeypatch):
    state = tmp_path / "state"
    app = create_app(state, handoff)
    connect = app.state.store.connect
    model_id = "a" * 32
    with TestClient(app) as client:
        @contextmanager
        def fail_commit():
            with connect() as db:
                yield db
                if (state / "models" / model_id).exists():
                    raise sqlite3.OperationalError("test commit failure")

        with monkeypatch.context() as patch:
            patch.setattr(app.state.store, "connect", fail_commit)
            assert client.post("/v1/models/import-local", headers=HEADERS).status_code == 503
        assert not (state / "models" / model_id).exists()
        assert client.get("/v1/models").json() == []
        assert client.post("/v1/models/import-local", headers=HEADERS).status_code == 200


def test_simulated_replay_recovers_from_failed_job_start_and_filters(handoff, tmp_path, monkeypatch):
    app = create_app(tmp_path / "state", handoff)
    with TestClient(app) as client:
        bundle = client.post("/v1/models/import-local", headers=HEADERS).json()
        assert client.post(f"/v1/models/{bundle['model_id']}/activate", headers=HEADERS).status_code == 200

        def fail_audit(*args, **kwargs):
            raise sqlite3.OperationalError("test job start failure")

        request = dict(headers=HEADERS, json={"scenario": "ot", "count": 35, "rate": 50})
        with monkeypatch.context() as patch:
            patch.setattr(app.state.store, "audit", fail_audit)
            assert client.post("/v1/replay", **request).status_code == 503
        assert client.get("/v1/overview").json()["jobs"] == []
        response = client.post("/v1/replay", **request)
        assert response.status_code == 202
        job_id = response.json()["job_id"]
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            job = client.get(f"/v1/jobs/{job_id}").json()
            if job["state"] in {"completed", "failed"}:
                break
            time.sleep(.025)
        assert job["state"] == "completed", job
        filtered = client.get("/v1/alerts", params={"category": "ecart_conduit"}).json()["items"]
        alert = client.get(f"/v1/alerts/{filtered[0]['id']}").json()
        assert alert["source"] == "replay_ot" and alert["observation"]["conduit_alert"]
        stamp = datetime.fromisoformat(alert["created"])
        same_time = stamp.astimezone(timezone(timedelta(hours=1))).isoformat()
        exact = client.get("/v1/alerts", params={"since": same_time, "until": same_time}).json()["items"]
        assert alert["id"] in {item["id"] for item in exact}
        assert client.get("/v1/alerts", params={"since": "2026-11-02", "until": "2026-11-01"}).status_code == 422


def test_simulation_separates_truth_and_observation():
    rows = list(simulate(HOLDOUT_SEED, 2))
    assert len(rows) == 280
    assert {row["context"]["site"] for row in rows}.isdisjoint({row["context"]["site"] for row in simulate(DEMO_SEED, 2)})
    for row in rows:
        assert conduit_violation(row["context"]) == (row["scenario"] in {"S1", "S3", "S7"})
        assert set(row["flow"]) == set(FEATURES)


def test_replay_cannot_start_during_activation(handoff, tmp_path, monkeypatch):
    import otids.app as module

    app = create_app(tmp_path / "state", handoff)
    loaded = threading.Event()
    release = threading.Event()
    detector = module.Detector

    def paused_detector(path):
        loaded.set()
        if not release.wait(timeout=5):
            raise RuntimeError("Activation non libérée par le test")
        return detector(path)

    with TestClient(app) as client, ThreadPoolExecutor() as executor:
        bundle = client.post("/v1/models/import-local", headers=HEADERS).json()
        url = f"/v1/models/{bundle['model_id']}/activate"
        assert client.post(url, headers=HEADERS).status_code == 200
        monkeypatch.setattr(module, "Detector", paused_detector)
        activation = executor.submit(client.post, url, headers=HEADERS)
        try:
            assert loaded.wait(timeout=5)
            assert client.post("/v1/replay", headers=HEADERS, json={"count": 1}).status_code == 409
        finally:
            release.set()
        assert activation.result(timeout=5).status_code == 200
