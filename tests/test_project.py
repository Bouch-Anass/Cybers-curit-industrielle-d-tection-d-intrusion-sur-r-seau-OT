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
                conn_state="SF", dns_query="-", label=attack, type="dos" if attack else "normal",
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


def test_holdout_labels_cannot_change_training_cleaning(corpus):
    frame = corpus[2].copy()
    original, audit = split_dataset(frame)
    holdout = original["test"].index
    frame.loc[holdout, "label"] = 1 - frame.loc[holdout, "label"]
    updated, audit_updated = split_dataset(frame)
    pd.testing.assert_frame_equal(original["train"], updated["train"])
    assert audit["training_cleaning"] == audit_updated["training_cleaning"]
    assert len(updated["test"]) == audit["rows_before_cross_split_purge"]["test"]


def test_threshold_rejects_candidates_with_high_fpr_in_one_fold():
    labels = np.array([0] * 21 + [1, 0, 1])
    scores = np.array([.1] * 21 + [.9, .8, .85])
    folds = np.array([0] * 22 + [1, 1])
    choice, curve = choose_threshold(labels, scores, folds)
    assert choice["worst_fpr"] == 0 and choice["recall"] == 1
    assert any(p["fpr"] <= .05 and p["worst_fpr"] > .05 for p in curve)


def test_threshold_target_and_metrics(corpus):
    choice,_=choose_threshold(np.array([0,0,1,1]),np.array([.1,.2,.6,.9]))
    assert choice['fpr']==0 and choice['recall']==1
    r=corpus[5]
    assert r['reload_predictions_identical']
    assert r['reload_scores_equivalent']
    assert r['reload_max_score_delta'] <= 1e-12
    assert [m['name'] for m in r['models']]==['Régression logistique','Arbre de référence','Forêt aléatoire','Gradient boosting']
    assert sum(sum(row) for row in r['test']['confusion_matrix'])==r['test']['n']
    assert all(m['training_seconds']>0 and m['batch_inference_us_per_flow']>0 for m in r['models'])
    assert r['test']['false_negatives']==r['test']['confusion_matrix'][1][0]
    assert 0<=r['test']['accuracy']<=1
    assert set(r['feature_importance'])==set(FEATURES)


def test_eda_profile_and_reports(corpus):
    from otids.eda import explore
    from otids.reports import eda_markdown, evaluation_markdown
    profile=explore(corpus[1])
    assert profile['rows']==1200 and profile['classes']['attaque']==400 and profile['classes']['types']=={'normal':800,'dos':400}
    columns=profile['column_profile']
    assert columns['src_ip']['role']=='séparation' and columns['label']['role']=='cible' and columns['duration']['role']=='variable'
    assert columns['dns_query']['placeholders']==1200 and columns['dns_query']['role']=='exclue'
    assert profile['median_by_type']['dos']['src_pkts']>profile['median_by_type']['normal']['src_pkts']
    assert profile['industrial_ports']['Modbus/TCP (502)']==600 and profile['industrial_ports']['DNP3 (20000)']==0
    eda=eda_markdown(profile,corpus[3])
    assert '`dns_query`' in eda and 'Classes et déséquilibre' in eda and 'Protocoles industriels' in eda
    evaluation=evaluation_markdown(corpus[5])
    assert corpus[5]['selected_model'] in evaluation and 'faux négatifs' in evaluation


def test_risk_coverage_follows_threat_map():
    from otids.reports import risk_coverage
    from otids.threats import CORPUS_THREATS, RISKS
    assert all(risk in RISKS for *_, risk in CORPUS_THREATS.values())
    rows,unproven=risk_coverage({'password':{'support':100,'alerts':99,'alert_rate':.99},'ransomware':{'support':3,'alerts':3,'alert_rate':1.0}})
    by_risk={row[0].split()[0]:row[2] for row in rows}
    assert 'Aucun équivalent' in by_risk['R03'] and 'effectif insuffisant' in by_risk['R04'] and '99/100' in by_risk['R06']
    # R03 has no corpus equivalent, R04 only an insufficient sample: neither counts as detection evidence.
    assert unproven==['R03','R04']
    _, unproven = risk_coverage({"password": {"support": 35, "alerts": 0, "alert_rate": 0}})
    assert "R06" in unproven


def test_predict_handoff(corpus):
    from otids.predict import predict
    frame=corpus[2]
    one=predict(frame[FEATURES].iloc[0].to_dict(),model_dir=corpus[4])
    assert len(one)==1 and one[0]['prediction'] in {'attaque','normal'} and one[0]['model_id']=='a'*32
    # Extra columns such as label/type are ignored, not used for scoring.
    batch=predict(frame.head(5),model_dir=corpus[4],explain=False)
    assert [r['score'] for r in batch]==[r['score'] for r in predict(frame[FEATURES].head(5).to_dict('records'),model_dir=corpus[4],explain=False)]
    with pytest.raises(ValueError,match='Colonnes absentes'):
        predict({'duration':1.0},model_dir=corpus[4])
    with pytest.raises(ValueError):
        predict({**frame[FEATURES].iloc[0].to_dict(),'dst_port':70000},model_dir=corpus[4])


def test_corrupt_artifact_is_rejected(corpus,tmp_path):
    import shutil
    shutil.copytree(corpus[4],tmp_path/'model')
    with (tmp_path/'model/model.joblib').open('ab') as f:f.write(b'changed')
    with pytest.raises(ValueError,match='empreinte'):Detector(tmp_path/'model')


def test_all_candidates_kept_and_hash_checked(corpus,tmp_path):
    import shutil
    from otids.ml import slug
    from otids.predict import predict
    report=corpus[5];flows=corpus[2][FEATURES].head(3).to_dict('records')
    for m in report['models']:
        d=Detector(corpus[4],candidate=slug(m['name']))
        assert d.bundle['model_name']==m['name'] and d.bundle['threshold']==m['threshold']
        assert predict(flows,model_dir=corpus[4],candidate=slug(m['name']))[0]['model_name']==m['name']
    best=Detector(corpus[4],candidate=slug(report['selected_model']))
    assert np.allclose([r['score'] for r in best.predict(flows)],[r['score'] for r in Detector(corpus[4]).predict(flows)],rtol=0,atol=1e-12)
    shutil.copytree(corpus[4],tmp_path/'model')
    with (tmp_path/'model/candidates/foret-aleatoire.joblib').open('ab') as f:f.write(b'changed')
    with pytest.raises(ValueError,match='empreinte'):Detector(tmp_path/'model',candidate='foret-aleatoire')
    with pytest.raises(ValueError,match='introuvable'):Detector(corpus[4],candidate='inconnu')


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
