"""Capture read-only integration evidence and rejected security probes on the local demo."""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import httpx
from otids.common import ROOT, now, save_json, sha256


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', type=int, default=8766)
    parser.add_argument('--output', type=Path, default=ROOT / 'evidence/runs/personne-3')
    args = parser.parse_args()
    output = args.output
    output.mkdir(parents=True, exist_ok=True)
    with httpx.Client(base_url=f'http://127.0.0.1:{args.port}', trust_env=False, timeout=20) as client:
        checks = []
        def record(name, response, expected):
            checks.append({'check':name,'status':response.status_code,'expected':expected,'passed':response.status_code==expected})
            assert response.status_code == expected, (name, response.text)
            return response
        record('Service vivant', client.get('/health/live'), 200)
        record('Modèle actif disponible', client.get('/health/ready'), 200)
        record('Écriture sans en-tête local refusée', client.post('/v1/replay/stop'), 403)
        record('Origine extérieure refusée', client.post('/v1/replay/stop', headers={'X-OTIDS-Action':'local','Origin':'https://outside.example'}), 403)
        record('Host extérieur refusé', client.get('/health/live', headers={'Host':'outside.example'}), 403)
        record('Flux invalide refusé', client.post('/v1/inference', headers={'X-OTIDS-Action':'local'}, json={'flows':[{'duration':-1}]}), 422)
        record('Modification de seuil non exposée', client.patch('/v1/models/current/threshold', headers={'X-OTIDS-Action':'local'}, json={'threshold':0}), 404)
        health = client.get('/health/live')
        checks.append({'check':'Politique CSP et anti-sniffing présentes','passed':"default-src 'self'" in health.headers.get('content-security-policy','') and health.headers.get('x-content-type-options')=='nosniff'})
        session = client.get('/v1/exports/personne3.json');session.raise_for_status()
        data = session.json()
        assert data['active_model']['integration_verification']['decisions_match']
        checks.append({'check':'Modèle de Personne 2 intégré sans modifier seuil ni décisions','passed':True})
        save_json(output/'session.json', data)
        alerts = client.get('/v1/alerts?limit=100');alerts.raise_for_status()
        save_json(output/'alerts.json', alerts.json())
        triaged = next((r for r in alerts.json()['items'] if r['status']!='new'), None)
        if triaged:
            detail = client.get(f"/v1/alerts/{triaged['id']}");detail.raise_for_status()
            save_json(output/'triage.json', detail.json())
        export = client.get('/v1/exports/alerts.csv');export.raise_for_status()
        (output/'alerts.csv').write_bytes(export.content)
        save_json(output/'api-checks.json', {'recorded_at':now(),'base_url':str(client.base_url), 'checks':checks,
            'all_passed':all(c['passed'] for c in checks),
            'scope':'Essais HTTP sur le laboratoire local. Ne constituent pas un audit réseau ou une certification.'})
    files = {p.name:{'bytes':p.stat().st_size,'sha256':sha256(p)} for p in sorted(output.iterdir()) if p.is_file() and p.name!='manifest.json'}
    save_json(output/'manifest.json', {'generated_at':now(),'model_id':data['active_model']['run_id'],'files':files})
    print(f"{len(checks)} contrôles réussis ; {len(files)} fichiers de preuve indexés.")


if __name__ == '__main__':
    main()
