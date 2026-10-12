"""Measured HTTP checks against a running local prototype; records real responses."""
import argparse
import csv
import io
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import httpx
import numpy as np
import pandas as pd
from otids.common import FEATURES, ROOT, STATE, now, save_json


def snapshot(client):
    overview=client.get('/v1/overview');overview.raise_for_status()
    ready=client.get('/health/ready');ready.raise_for_status()
    return {'at':now(),'health':ready.json(),'counts':overview.json()['counts'],
        'triaged_alert':client.get('/v1/alerts/214').json()}


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('phase',choices=['before','after','performance'])
    args=parser.parse_args()
    folder=ROOT/'evidence'/'runs'
    with httpx.Client(base_url='http://127.0.0.1:8765',timeout=30,headers={'X-OTIDS-Action':'local'},trust_env=False) as client:
        if args.phase=='before':
            save_json(folder/'restart-before.json',snapshot(client))
            print('Before-restart snapshot saved.')
        elif args.phase=='after':
            before=json.loads((folder/'restart-before.json').read_text(encoding='utf-8'))
            after=snapshot(client)
            checks={'active_model_restored':before['health']['model_id']==after['health']['model_id'],
                'event_and_alert_counts_unchanged':before['counts']==after['counts'],
                'triage_and_history_restored':before['triaged_alert']==after['triaged_alert']}
            assert all(checks.values()),checks
            save_json(folder/'restart-verification.json',{'before':before,'after':after,'checks':checks})
            print(json.dumps(checks,indent=2))
        else:
            model=client.get('/v1/models/current').json()
            replay=pd.read_csv(STATE/'models'/model['run_id']/'replay.csv').head(40)
            samples=[]
            for flow in replay[FEATURES].to_dict('records'):
                start=time.perf_counter()
                response=client.post('/v1/inference',json={'flows':[flow]})
                elapsed=(time.perf_counter()-start)*1000
                response.raise_for_status()
                row=response.json()
                assert row['results'][0]['model_id']==model['run_id']
                samples.append({'total_http_ms':elapsed,'server_ms':row['elapsed_ms'],'prediction':row['results'][0]['prediction']})
            malformed=client.post('/v1/inference',json={'flows':[{'duration':-1}]})
            assert malformed.status_code==422
            export=client.get('/v1/exports/alerts.csv?status=false_positive')
            export.raise_for_status()
            parsed=list(csv.DictReader(io.StringIO(export.text)))
            assert len(parsed)==1 and parsed[0]['id']=='214'
            (folder/'filtered-alerts.csv').write_text(export.text,encoding='utf-8')
            result={'recorded_at':now(),'samples':samples,'p95_http_ms':float(np.percentile([r['total_http_ms'] for r in samples],95)),
                'p95_server_ms':float(np.percentile([r['server_ms'] for r in samples],95)),
                'target_p95_ms':500,'invalid_inference_status':malformed.status_code,'filtered_csv_verified':True,
                'scope':'Single-flow API calls including explanation and SQLite persistence; local machine; not a sustained load test.'}
            result['target_met']=result['p95_http_ms']<500
            assert result['target_met'],result
            save_json(folder/'http-performance.json',result)
            print(json.dumps({k:v for k,v in result.items() if k!='samples'},indent=2))


if __name__=='__main__':main()
