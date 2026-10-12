"""Export reusable evidence from the local app without copying raw IPs or trained binaries."""
import argparse
import json
import shutil
import sqlite3
import sys
from pathlib import Path
from urllib.request import urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from otids.common import ROOT, STATE, now, save_json, sha256


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--port',type=int,default=8765)
    args=parser.parse_args()
    output=ROOT/'evidence'/'runs'
    output.mkdir(parents=True,exist_ok=True)
    with sqlite3.connect(STATE/'otids.sqlite3') as db:
        db.row_factory=sqlite3.Row
        model=db.execute("SELECT * FROM models ORDER BY created DESC LIMIT 1").fetchone()
        if not model:raise SystemExit('No completed model to export.')
        folder=STATE/'models'/model['id']
        for name in ['report.json','split_audit.json','reload_verification.json']:
            if (folder/name).exists():shutil.copy2(folder/name,output/name)
        # Record all execution events, including unsuccessful operations.
        for table in ['audit','jobs']:
            records=[dict(r) for r in db.execute(f'SELECT * FROM {table}')]
            save_json(output/f'{table}.json',records)
        save_json(output/'dataset-quality.json',json.loads(model['report'])['dataset'])
    for endpoint,name in [('health/ready','health-ready.json'),('v1/overview','overview.json'),('v1/exports/alerts.csv','alerts.csv')]:
        with urlopen(f'http://127.0.0.1:{args.port}/{endpoint}',timeout=15) as response:
            (output/name).write_bytes(response.read())
    files={str(p.relative_to(ROOT/'evidence')):{'bytes':p.stat().st_size,'sha256':sha256(p)} for p in sorted((ROOT/'evidence').rglob('*')) if p.is_file() and p.name!='manifest.json'}
    save_json(ROOT/'evidence'/'manifest.json',{'captured_at':now(),'model_id':model['id'],'files':files})
    print(f'Exported {len(files)} evidence files; model {model["id"]}')


if __name__=='__main__':main()
