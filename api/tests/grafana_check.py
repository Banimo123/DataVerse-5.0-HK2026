"""Contrôle des séries Grafana avec les requêtes des tableaux provisionnés."""
import json
import math
import time
import urllib.request
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from datetime import datetime, timezone

BASE = "http://127.0.0.1:29300"
END = int(time.time())
START = END - 900


def get(url, data=None):
    body = json.dumps(data).encode() if data else None
    req = urllib.request.Request(BASE+url, body, {"Content-Type":"application/json"})
    with urllib.request.urlopen(req, timeout=25) as response:
        return json.load(response)


def series(expr):
    expr = expr.replace("$__range","15m").replace("$__rate_interval","10s").replace("$__interval","5s")
    args = urllib.parse.urlencode(dict(query=expr,start=START,end=END,step=4))
    result=get("/api/datasources/proxy/uid/hk-prometheus/api/v1/query_range?"+args)
    return [float(v) for line in result["data"]["result"] for _,v in line["values"]
            if math.isfinite(float(v))]


def target_data(target):
    if "expr" in target:
        values=series(target["expr"])
        return bool(values)
    if "rawSql" in target:
        if not target["rawSql"].strip().upper().startswith("SELECT "):
            raise ValueError("SQL")
        query=dict(target,datasource={"uid":"hk-hot","type":"grafana-postgresql-datasource"},
                   format="table",rawQuery=True,intervalMs=5000,maxDataPoints=500)
        result=get("/api/ds/query",{"queries":[query],"from":str(START*1000),"to":str(END*1000)})
        data=result["results"][target["refId"]]
        if "error" in data:
            raise ValueError("SQL")
        return any(frame["data"]["values"][0] for frame in data["frames"] if frame["data"]["values"])
    return False


def check(panel):
    findings=[]
    for target in panel["targets"]:
        if target.get("hide"):
            continue
        try:
            findings.append("ok" if target_data(target) else "vide")
        except Exception as exc:
            findings.append(type(exc).__name__)
    return dict(title=panel["title"],type=panel["type"],id=panel["id"],data="ok" in findings,
                targets=findings)


def main():
    dashboards=[x for x in get("/api/search") if x["type"]=="dash-db"]
    report=dict(at=datetime.now(timezone.utc).isoformat(),home=get("/api/dashboards/home")["dashboard"]["title"],
                dashboards=[],metrics={})
    print(report["home"])
    with ThreadPoolExecutor(3) as pool:
        for dash in dashboards:
            board=get("/api/dashboards/uid/"+dash["uid"])["dashboard"]
            panels=list(pool.map(check,[x for x in board["panels"] if x.get("targets")]))
            report["dashboards"].append(dict(title=dash["title"],url=dash["url"],panels=panels))
            print(dash["uid"],sum(x["data"] for x in panels),"/",len(panels),
                  [(x["id"],x["targets"]) for x in panels if not x["data"]])
    for name in ["hk_db_secret_scan_suspects","hk_privacy_subjects{state=\"erased\"}",
                 "hk_chain_valid","hk_forensic_denials_total{reason=\"export\"}",
                 "hk_forensic_access_total{result=\"denied\"}","hk_pow_window_events",
                 "hk_logs_received_total","hk_logs_accepted_total","hk_storage_healthy{node=\"n2\"}",
                 "time() - (hk_integrity_last_verification_timestamp > 0)",
                 "hk_replication_lag_seconds","hk_rejections_total","hk_pow_validations_total",
                 "hk_pow_difficulty","hk_ingestion_seconds_count","hk_batches_total"]:
        values=series(name)
        if values:
            report["metrics"][name]=[min(values),max(values),values[-1]]
    print(report["metrics"])
    Path("tmp/grafana.json").write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding="utf8")


if __name__=="__main__":
    main()
