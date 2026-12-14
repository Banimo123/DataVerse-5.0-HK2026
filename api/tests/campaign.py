"""Contrôles en boîte noire réservés à une pile Compose jetable."""
import os
import sys
import json
import io
import uuid
import time
import hashlib
import urllib.request
import urllib.error
from datetime import datetime, timezone, timedelta
from pathlib import Path
import psycopg
from psycopg.rows import dict_row
from minio import Minio
from minio.error import S3Error
from app.main import Settings, MINIO_HOSTS
from app import hklib as h
from app.service import Service
from types import SimpleNamespace
from cryptography.hazmat.primitives.asymmetric import ec
import hk2026_generator as generator


def call(path, expected=200, value=None, headers=None):
    req = urllib.request.Request("http://api:8080"+path, json.dumps(value).encode() if value is not None else None,
                                 headers or {})
    try:
        r = urllib.request.urlopen(req, timeout=15)
    except urllib.error.HTTPError as exc:
        r = exc
    data = json.load(r)
    assert r.status == expected, (path.split("?")[0], expected, r.status, data.get("cause"))
    return data


def snapshot(db, nodes):
    return (db.execute("SELECT count(*) n FROM events").fetchone()["n"],
            db.execute("SELECT count(*) n FROM custody").fetchone()["n"],
            *(len(list(c.list_objects("logs", recursive=True, include_version=True))) for c in nodes.values()))


def merkle(logs):
    level = [hashlib.sha256(json.dumps(e, ensure_ascii=False, sort_keys=True,
                                     separators=(",",":")).encode()).digest() for e in logs]
    while len(level)>1:
        if len(level)%2:
            level.append(level[-1])
        level = [hashlib.sha256(a+b).digest() for a,b in zip(level[::2],level[1::2])]
    return level[0].hex()


def run():
    assert os.environ.get("HK_ISOLATED_TEST")=="yes"
    cfg = Settings()
    nodes = {n:Minio(host, access_key=cfg.minio_user, secret_key=cfg.minio_password,secure=False)
             for n,host in MINIO_HOSTS.items()}
    s = Service(SimpleNamespace(settings=cfg,db=None,minio=nodes),None)
    sample = json.loads(Path("/batch.json").read_text(encoding="utf-8-sig"))
    assert h.key_fingerprint(sample["public_key"]) == cfg.generator_key_fingerprint
    now = datetime.now(timezone.utc)
    bid = str(uuid.uuid4())
    item = dict(sample, batch_id=bid,created_at=now.isoformat())
    path = "/ingest/batch"
    if "outage" in sys.argv:
        assert call("/health")["dependencies"]["n2"]["status"]!="healthy"
        call(path,202,item)
        print("N2 indisponible, HTTP 202")
        return
    auth={"Authorization":"Bearer "+cfg.jury_token}
    full={**auth,"X-HK-Approval-A":cfg.approval_a,"X-HK-Approval-B":cfg.approval_b}
    inv={"X-HK-Role":"investigator","X-HK-Case-ID":"demo","X-HK-Reason":"Verification de la chaine de garde"}
    with psycopg.connect(cfg.db_dsn,autocommit=True,row_factory=dict_row) as db:
        start=time.monotonic()
        call(path,202,item)
        for _ in range(100):
            row=db.execute("SELECT * FROM custody WHERE batch_id=%s",(bid,)).fetchone()
            if len(row["storage"])==3:
                break
            time.sleep(.05)
        duration=time.monotonic()-start
        assert len(row["storage"])==3
        events=db.execute("SELECT * FROM events WHERE batch_id=%s ORDER BY leaf_index",(bid,)).fetchall()
        assert len(events)==len(item["logs"])
        assert row["merkle_root"]==merkle(item["logs"])
        chain=":".join(str(row[x]) for x in ("previous_hash","batch_id","payload_hash","merkle_root",
                                           "created_at","source_module","pow_nonce","pow_difficulty"))
        assert hashlib.sha256(chain.encode()).hexdigest()==row["current_hash"]
        print("Hot, Merkle, garde et 3 copies",len(events),"evenements",round(duration,3),"s")
        versions=row["storage"]
        key=versions["n1"]["key"]
        copies=[s.read(n,key) for n in nodes]
        assert copies[0]==copies[1]==copies[2]
        for node in ("n2","n3"):
            meta=versions[node]["manifest"]
            manifest=json.loads(s.read(node,meta["key"]))
            assert manifest["sha256"]==hashlib.sha256(copies[0]).hexdigest()
            assert manifest["leaves"]==[x["leaf_hash"] for x in events]
            assert nodes[node].get_object_lock_config("logs").mode=="COMPLIANCE"
            try:
                nodes[node].remove_object("logs",key,version_id=versions[node]["version_id"])
            except S3Error as exc:
                assert exc.code in ("AccessDenied","InvalidRequest","ObjectLocked"),exc.code
                print(node,"version protegee",exc.code)
            else:
                raise AssertionError("WORM")
        stored=json.dumps(events,default=str).encode()+copies[0]
        for log in item["logs"]:
            for field in ("subject_id","actor","src_ip","dst_ip"):
                assert log[field].encode() not in stored
        assert b"HKDEV-" not in stored
        print("confidentialite et manifestes OK")
        before=snapshot(db,nodes)
        count=lambda:db.execute("SELECT count(*) n FROM rejections").fetchone()["n"]
        prev=count()
        other=generator.generate_batch(seed=541,count=2,scenario="normal",created_at=now,
                 difficulty=8,private_key=ec.generate_private_key(ec.SECP256R1()))
        assert h.verify_signature(h.load_public_key(other["public_key"]),other["logs"],other["signature"])
        nonce=next(i for i in range(1000) if not h.pow_ok(item["pow_challenge"],item["payload_hash"],i,6))
        altered=dict(item,logs=[dict(x,status=111) for x in item["logs"]])
        invalid=dict(item,signature="A"*96)
        for case,code,cause in [({},422,"structure"),(dict(item,pow_nonce=nonce),429,"pow"),
                (altered,422,"hash"),(other,403,"key"),(invalid,403,"signature"),
                (dict(item,created_at=(now+timedelta(minutes=5)).isoformat()),422,"clock"),(item,409,"replay")]:
            assert call(path,code,case)["cause"]==cause
            prev+=1
            assert count()==prev and before==snapshot(db,nodes),cause
        print("7 refus sans ecriture metier, 7 preuves OK")
        query="/forensics/search?q="+bid
        call(query,403)
        call(query+"&limit=101",403,headers=inv)
        call(query,403,headers={**inv,"X-HK-Approval-A":cfg.approval_a})
        proof=call(query,headers=inv)
        assert proof["merkle_proof"]["valid"] and "actor" not in proof["log"]
        target=next((x for x in sample["logs"] if not call("/privacy/status/"+x["subject_id"])["erased"]),None)
        if target:
            record="/forensics/search?q="+target["log_id"]
            assert call(record,headers={**full,**inv})["log"]["actor"]==target["actor"]
            call("/privacy/erase/"+target["subject_id"],200,{},full)
            assert "actor" not in call(record,headers={**full,**inv})["log"]
            print("acces et effacement OK")
        call("/audit/access",headers=inv)
        damaged=copies[0][:-1]+b"!"
        nodes["n1"].put_object("logs",key,io.BytesIO(damaged),len(damaged))
        start=time.monotonic()
        for _ in range(80):
            time.sleep(.2)
            if s.read("n1",key)==copies[0]:
                break
        assert s.read("n1",key)==copies[0]
        print("reparation autonome",round(time.monotonic()-start,2),"s")
        report=call("/integrity/verify",200,{},auth)
        assert all(report["chains"].values()) and report["errors"]==0
        print("chaines et verification OK")


if __name__=="__main__":
    run()
