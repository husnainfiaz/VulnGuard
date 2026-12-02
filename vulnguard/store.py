import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self.connect() as db:
            db.executescript('''
            CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, target TEXT NOT NULL,
              profile TEXT NOT NULL, mode TEXT NOT NULL, created TEXT NOT NULL,
              status TEXT NOT NULL, error TEXT DEFAULT '', result TEXT DEFAULT '{}');
            CREATE TABLE IF NOT EXISTS cache(cpe TEXT PRIMARY KEY, saved INTEGER NOT NULL, payload TEXT NOT NULL);
            ''')
        self.path.chmod(0o600)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def create(self, target, profile, mode):
        with self.connect() as db:
            return db.execute('INSERT INTO scans(target,profile,mode,created,status) VALUES(?,?,?,?,?)',
                              (target, profile, mode, now(), 'running')).lastrowid

    def finish(self, scan_id, result=None, error=''):
        with self.connect() as db:
            db.execute('UPDATE scans SET status=?,error=?,result=? WHERE id=?',
                       ('failed' if error else 'complete', error, json.dumps(result or {}), scan_id))

    def recover(self):
        with self.connect() as db:
            db.execute("UPDATE scans SET status='failed',error='Process restarted before completion.' WHERE status='running'")

    def get(self, scan_id):
        with self.connect() as db:
            row = db.execute('SELECT * FROM scans WHERE id=?', (scan_id,)).fetchone()
        return self.decode(row) if row else None

    def history(self):
        with self.connect() as db:
            rows = db.execute('SELECT * FROM scans ORDER BY id DESC LIMIT 100').fetchall()
        return [self.decode(row) for row in rows]

    @staticmethod
    def decode(row):
        out = dict(row)
        out['result'] = json.loads(out['result'])
        return out

    def cache_get(self, cpe, timestamp):
        with self.connect() as db:
            row = db.execute('SELECT * FROM cache WHERE cpe=? AND saved>=?', (cpe, timestamp - 86400)).fetchone()
        return json.loads(row['payload']) if row else None

    def cache_set(self, cpe, timestamp, payload):
        with self.connect() as db:
            db.execute('INSERT OR REPLACE INTO cache VALUES(?,?,?)', (cpe, timestamp, json.dumps(payload)))
