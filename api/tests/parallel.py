"""Concurrence sur la pile jetable. Les données de l'essai sont synthétiques."""
import json
import os
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import psycopg
from campaign import Settings, h
from app.service import chain_hash
from psycopg.rows import dict_row


def run():
    assert os.environ.get("HK_ISOLATED_TEST") == "yes"
    sample = json.loads(Path("/batch.json").read_text(encoding="utf-8-sig"))
    cfg = Settings()
    assert h.key_fingerprint(sample["public_key"]) == cfg.generator_key_fingerprint
    now = datetime.now(timezone.utc).isoformat()
    batches = [dict(sample, batch_id=str(uuid.uuid4()), created_at=now) for _ in range(8)]
    ids = [item["batch_id"] for item in batches]

    def post(item):
        import urllib.error
        import urllib.request
        request = urllib.request.Request("http://api:8080/ingest/batch", json.dumps(item).encode())
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.status
        except urllib.error.HTTPError as exc:
            return exc.code

    with ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(post, [batches[0]]*5 + batches[1:]))
    assert sorted(codes) == [202]*8 + [409]*4, codes
    with psycopg.connect(cfg.db_dsn, autocommit=True, row_factory=dict_row) as db:
        rows = db.execute("SELECT * FROM custody ORDER BY seq").fetchall()
        prev = h.GENESIS_HASH
        for row in rows:
            assert row["previous_hash"] == prev and chain_hash(row) == row["current_hash"]
            prev = row["current_hash"]
        counts = db.execute("""SELECT batch_id, count(*) n FROM events
                         WHERE batch_id=ANY(%s::uuid[]) GROUP BY batch_id""", (ids,)).fetchall()
        assert len(counts)==len(ids) and all(r["n"]==len(sample["logs"]) for r in counts)
        print("8 lots distincts, 4 replays, lignes Hot et chaine OK")
        for _ in range(90):
            pending = db.execute("""SELECT count(*) n FROM hk_archive
                WHERE batch_id=ANY(%s::uuid[]) AND body IS NOT NULL""",(ids,)).fetchone()["n"]
            if not pending:
                break
            time.sleep(.25)
        assert pending == 0
        print("8 archives confirmees sur les trois noeuds")


if __name__=="__main__":
    run()
