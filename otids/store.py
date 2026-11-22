import json
import sqlite3
from contextlib import contextmanager

from .common import now
from .simulation import ASSET_CRITICALITY


class Store:
    def __init__(self, path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS datasets(id TEXT PRIMARY KEY, created TEXT NOT NULL, quality TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, kind TEXT NOT NULL, state TEXT NOT NULL, detail TEXT NOT NULL, created TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS models(id TEXT PRIMARY KEY, dataset_id TEXT NOT NULL REFERENCES datasets(id), created TEXT NOT NULL, report TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT NOT NULL, model_id TEXT NOT NULL,
                source TEXT NOT NULL, score REAL NOT NULL, prediction TEXT NOT NULL, protocol TEXT NOT NULL,
                service TEXT NOT NULL, flow TEXT NOT NULL, truth TEXT);
            CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, event_id INTEGER NOT NULL REFERENCES events(id),
                created TEXT NOT NULL, model_id TEXT NOT NULL, score REAL NOT NULL, severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'new', protocol TEXT NOT NULL, category TEXT NOT NULL DEFAULT 'non_determine',
                explanation TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1);
            CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT NOT NULL,
                action TEXT NOT NULL, actor TEXT NOT NULL, target TEXT NOT NULL, detail TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS idx_alerts_filters ON alerts(status,severity,created);
            CREATE INDEX IF NOT EXISTS idx_events_created ON events(created);
            CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'Audit append-only'); END;
            CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'Audit append-only'); END;
            """)
            columns = {row["name"] for row in db.execute("PRAGMA table_info(events)")}
            if "observation" not in columns:
                db.execute("ALTER TABLE events ADD COLUMN observation TEXT")
            db.execute("UPDATE jobs SET state='interrupted', detail='Interrompu au redémarrage' WHERE state IN ('queued','running')")

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def rows(self, sql, params=()):
        with self.connect() as db:
            return [dict(r) for r in db.execute(sql, params).fetchall()]

    def execute(self, sql, params=()):
        with self.connect() as db:
            return db.execute(sql, params).lastrowid

    def audit(self, action, target, detail, actor="session-locale", db=None):
        args = (now(), action, actor, str(target), json.dumps(detail, ensure_ascii=False))
        sql = "INSERT INTO audit(created,action,actor,target,detail) VALUES(?,?,?,?,?)"
        if db is not None:
            db.execute(sql, args)
        else:
            self.execute(sql, args)

    def record_predictions(self, flows, results, source, truth=None, observations=None):
        with self.connect() as db:
            for i, (flow, result) in enumerate(zip(flows, results)):
                created = now()
                observation = observations[i] if observations is not None else None
                rule_alert = bool(observation and observation["conduit_alert"])
                event_id = db.execute("""INSERT INTO events(created,model_id,source,score,prediction,protocol,service,flow,truth,observation)
                    VALUES(?,?,?,?,?,?,?,?,?,?)""", (created, result["model_id"], source, result["score"], result["prediction"],
                    flow["proto"], flow["service"], json.dumps(flow), truth[i] if truth else None, json.dumps(observation) if observation else None)).lastrowid
                result["event_id"] = event_id
                if result["prediction"] == "attaque" or rule_alert:
                    category = "ecart_conduit" if rule_alert else "non_determine"
                    criticality = ASSET_CRITICALITY.get(observation["destination_asset"]) if observation else None
                    if criticality is None:
                        severity = "unknown"
                    elif criticality == 4 and rule_alert:
                        severity = "critical"
                    else:
                        severity = "high" if rule_alert or (criticality >= 3 and result["score"] >= 0.9) else "medium"
                    result["alert_id"] = db.execute("""INSERT INTO alerts(event_id,created,model_id,score,severity,protocol,category,explanation)
                        VALUES(?,?,?,?,?,?,?,?)""", (event_id, created, result["model_id"], result["score"], severity,
                        flow["proto"], category, json.dumps(result["explanation"]))).lastrowid
        return results
