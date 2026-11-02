import json
import shutil

import numpy as np
import pytest
from fastapi.testclient import TestClient

from otids.app import create_app
from otids.common import FEATURES
from otids.integration import verify_handoff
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
        assert client.post('/v1/models/import-local', headers=HEADERS).status_code == 409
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


@pytest.mark.parametrize('fault', ['hash','threshold','features','schema','replay','run_id'])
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
