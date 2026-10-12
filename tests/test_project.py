import json
import sqlite3
import time

import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient

from otids.app import create_app
from otids.common import CATEGORICAL, FEATURES, NUMERIC, SCHEMA
from otids.data import read_dataset, split_dataset
from otids.ml import Detector, choose_threshold, train
from otids.schemas import Flow

HEADERS = {"X-OTIDS-Action": "local"}


@pytest.fixture(scope="module")
def corpus(tmp_path_factory):
    root = tmp_path_factory.mktemp("corpus")
    rng = np.random.default_rng(64)
    rows = []
    for group in range(40):
        for i in range(30):
            attack = int(i % 3 == 0)
            packets = int(rng.integers(1, 100)) + attack * 300
            rows.append(dict(duration=float(rng.uniform(.01, 10)), src_bytes=packets*54, dst_bytes=packets*20,
                missed_bytes=0, src_pkts=packets, src_ip_bytes=packets*70, dst_pkts=packets//2,
                dst_ip_bytes=packets*32, dst_port=502 if i%2 else 80, proto="tcp", service="modbus" if i%2 else "http",
                conn_state="SF", label=attack, type="dos" if attack else "normal",
                src_ip=f"10.0.{group}.1", dst_ip=f"10.0.{group}.2"))
    path = root / "fixture.csv"
    pd.DataFrame(rows).to_csv(path, index=False)
    frame, quality = read_dataset(path)
    output = root / "model"
    report = train(frame, quality, output, "a"*32)
    return root, path, frame, quality, output, report


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(tmp_path)) as session:
        yield session


def test_unconfigured_model_fails_closed(client):
    assert client.get('/health/live').status_code == 200
    assert client.get('/health/ready').status_code == 503
    assert client.get('/v1/models/current').status_code == 503


def test_loopback_and_csrf_boundary(client):
    assert client.post('/v1/replay/stop').status_code == 403
    assert client.post('/v1/replay/stop', headers={**HEADERS, "Origin":"https://outside.example"}).status_code == 403
    assert client.get('/health/live', headers={"Host":"outside.example"}).status_code == 403
    assert client.post('/v1/replay/stop', headers=HEADERS).status_code == 200


@pytest.mark.parametrize("field,value", [('dst_port',65536),('src_pkts',-1),('duration',float('inf')),('duration',float('nan')),('proto',''),('src_pkts',1.5)])
def test_flow_rejects_invalid_values(corpus,field,value):
    record=corpus[2][FEATURES].iloc[0].to_dict()
    record[field]=value
    with pytest.raises(ValueError): Flow(**record)


def test_unknown_and_label_fields_rejected(client,corpus):
    flow=corpus[2][FEATURES].iloc[0].to_dict()
    flow['label']=1
    assert client.post('/v1/inference',headers=HEADERS,json={'flows':[flow]}).status_code==422
    assert client.post('/v1/inference',headers=HEADERS,json={'flows':[]}).status_code==422


def test_invalid_csv_import(client):
    response=client.post('/v1/datasets/import',headers=HEADERS,files={'file':('bad.csv',b'a,b\n1,2\n','text/csv')})
    assert response.status_code==422
    assert 'Colonnes absentes' in response.json()['detail']
    assert client.get('/v1/datasets').json()==[]
    assert client.get('/v1/audit').json()[0]['action']=='import_rejected'


def test_split_is_reproducible_and_disjoint(corpus):
    a, audit = split_dataset(corpus[2]);b,_=split_dataset(corpus[2])
    for key in a:
        assert a[key].index.tolist()==b[key].index.tolist()
    assert not any(audit['group_overlap'].values())
    assert not any(audit['feature_overlap'].values())
    assert set(FEATURES).isdisjoint({'src_ip','dst_ip','group','fingerprint','type','label'})


def test_threshold_target_and_metrics(corpus):
    choice,_=choose_threshold(np.array([0,0,1,1]),np.array([.1,.2,.6,.9]))
    assert choice['fpr']==0 and choice['recall']==1
    r=corpus[5]
    assert r['reload_predictions_identical']
    assert r['reload_scores_equivalent']
    assert r['reload_max_score_delta'] <= 1e-12
    assert len(r['models'])==2
    assert sum(sum(row) for row in r['test']['confusion_matrix'])==r['test']['n']
    assert all(m['training_seconds']>0 for m in r['models'])


def test_corrupt_artifact_is_rejected(corpus,tmp_path):
    import shutil
    shutil.copytree(corpus[4],tmp_path/'model')
    with (tmp_path/'model/model.joblib').open('ab') as f:f.write(b'changed')
    with pytest.raises(ValueError,match='empreinte'):Detector(tmp_path/'model')


def test_unknown_categories_still_predict(corpus):
    d=Detector(corpus[4]);flow=corpus[2][FEATURES].iloc[0].to_dict();flow['service']='future-protocol'
    result=d.predict([flow])[0]
    assert 0<=result['score']<=1
    assert result['model_id']=='a'*32


def test_end_to_end_training_replay_triage_and_restart(tmp_path,corpus):
    app=create_app(tmp_path)
    with TestClient(app) as c:
        with corpus[1].open('rb') as f:
            response=c.post('/v1/datasets/import',headers=HEADERS,files={'file':('fixture.csv',f,'text/csv')})
        assert response.status_code==200
        dataset_id=response.json()['id']
        result=c.post('/v1/training',headers=HEADERS,json={'dataset_id':dataset_id})
        assert result.status_code==202
        job_id=result.json()['job_id']
        deadline=time.monotonic()+60
        while time.monotonic()<deadline:
            job=c.get('/v1/jobs/'+job_id).json()
            if job['state'] in {'completed','failed'}:break
            time.sleep(.1)
        assert job['state']=='completed',job
        assert c.get('/health/ready').status_code==503 # Training must not activate.
        assert c.post(f'/v1/models/{job_id}/activate',headers=HEADERS).status_code==200
        assert c.get('/health/ready').status_code==200
        flows=corpus[2].loc[corpus[2].label==1,FEATURES].head(3).to_dict('records')
        result=c.post('/v1/inference',headers=HEADERS,json={'flows':flows})
        assert result.status_code==200
        assert all(row['model_id']==job_id for row in result.json()['results'])
        alerts=c.get('/v1/alerts').json()
        assert alerts['total']>=1
        row=alerts['items'][0];aid=row['id']
        body={'status':'investigating','comment':'Vérification du scénario de test','expected_version':1}
        result=c.patch(f'/v1/alerts/{aid}/status',headers=HEADERS,json=body)
        assert result.status_code==200
        assert result.json()['history'][0]['actor']=='session-locale'
        assert c.patch(f'/v1/alerts/{aid}/status',headers=HEADERS,json={**body,'status':'closed'}).status_code==409
        filtered=c.get('/v1/alerts?status=investigating&protocol=tcp').json()
        assert filtered['total']==1 and filtered['items'][0]['id']==aid
        assert c.get('/v1/alerts?since=2099-01-01').json()['total']==0
        assert c.get('/v1/alerts?limit=101').status_code==422
        assert c.get('/v1/alerts?offset=-1').status_code==422
        csv=c.get('/v1/exports/alerts.csv?status=investigating').text
        assert 'investigating' in csv and len(csv.strip().splitlines())==2
        assert c.get('/v1/exports/metrics.json').json()['run_id']==job_id
        replay=c.post('/v1/replay',headers=HEADERS,json={'count':20,'rate':10}).json()['job_id']
        assert c.post('/v1/replay',headers=HEADERS,json={'count':20,'rate':10}).status_code==409
        assert c.post(f'/v1/models/{job_id}/activate',headers=HEADERS).status_code==409
        c.post('/v1/replay/stop',headers=HEADERS)
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            j=c.get('/v1/jobs/'+replay).json()
            if j['state'] not in {'queued','running'}:break
            time.sleep(.05)
        assert j['state']=='stopped'
        with pytest.raises(sqlite3.IntegrityError,match='append-only'):
            app.state.store.execute('DELETE FROM audit')
    with TestClient(create_app(tmp_path)) as c:
        assert c.get('/health/ready').status_code==200
        assert c.get(f'/v1/alerts/{aid}').json()['status']=='investigating'
        assert c.get(f'/v1/alerts/{aid}').json()['history']
    (tmp_path/'models'/job_id/'model.joblib').unlink()
    with TestClient(create_app(tmp_path)) as c:
        assert c.get('/health/ready').status_code==503
        assert c.post('/v1/inference',headers=HEADERS,json={'flows':flows}).status_code==503


def test_database_failure_is_explicit(client):
    store=client.app.state.store
    original=store.rows
    def broken(*args,**kwargs):raise sqlite3.OperationalError('test failure')
    store.rows=broken
    try:
        response=client.get('/health/ready')
        assert response.status_code==503
        assert 'Stockage indisponible' in response.json()['detail']
    finally:store.rows=original
