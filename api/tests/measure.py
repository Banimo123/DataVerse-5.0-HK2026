"""Charge cadencée du générateur DEV, concurrence bornée et retards explicites."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from threading import BoundedSemaphore
import json
import math
import sys
import time
import urllib.request
import urllib.error
import collections
import re
import secrets

sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
import hk2026_generator as gen

BASE="http://127.0.0.1:29443"


def snapshot():
    with urllib.request.urlopen(BASE+"/metrics", timeout=15) as response:
        text=response.read().decode()
    buckets={float(le):int(float(n)) for le,n in re.findall(
        r'hk_ingestion_seconds_bucket\{le="([^"]+)"\} ([0-9.e+]+)',text)}
    stages={(name,agg):float(value) for agg,name,value in re.findall(
        r'hk_pipeline_stage_seconds_(sum|count)\{stage="([^"]+)"\} ([0-9.e+]+)',text)}
    return buckets, stages


def send(body):
    start=time.perf_counter()
    try:
        with urllib.request.urlopen(BASE+"/ingest/batch", data=body,timeout=30) as result:
            code=result.status
            result.read()
    except urllib.error.HTTPError as exc:
        code=exc.code
    except OSError:
        code=0
    return code,time.perf_counter()-start


def main():
    key=gen.load_private_key(Path(sys.argv[2]))
    limit=8
    duration=60
    slots=BoundedSemaphore(limit)
    # Les UUID du générateur dépendent uniquement de la graine.
    # Réserver un bloc distinct même pour deux campagnes très rapprochées.
    seed=secrets.randbits(48) << 12
    before, initial=snapshot()
    futures=[]
    with ThreadPoolExecutor(limit) as pool:
        start=time.perf_counter()
        for i in range(30*duration):
            target=start+i/30
            wait=target-time.perf_counter()
            if wait>0:
                time.sleep(wait)
            if wait < -.0334 or not slots.acquire(blocking=False):
                continue
            batch=gen.generate_batch(seed=seed+i,count=500,scenario="mixed",
                created_at=datetime.now(timezone.utc),difficulty=8,private_key=key)
            future=pool.submit(send,json.dumps(batch,ensure_ascii=False).encode())
            future.add_done_callback(lambda _:slots.release())
            futures.append(future)
    elapsed=time.perf_counter()-start
    results=[f.result() for f in futures]
    times=sorted(lat*1000 for code,lat in results if code==202)
    after, final=snapshot()
    hist={le:n-before[le] for le,n in after.items()}
    stages={}
    for name, agg in final:
        if agg=="count":
            delta=final[name,agg]-initial.get((name,agg),0)
            if delta>0:
                stages[name]=round(1000*(final[name,"sum"]-initial.get((name,"sum"),0))/delta,2)
    total=hist[math.inf]
    bound=next((le for le in sorted(hist) if hist[le]>=total*.99 and total),math.inf)
    report=dict(seed=seed,duration_s=duration,elapsed_s=round(elapsed,2),planned=1800,sent=len(results),
        missed_slots=1800-len(results),codes=dict(collections.Counter(k for k,_ in results)),
        accepted_per_second=round(500*len(times)/elapsed,1),
        p99_client_ms=round(times[math.ceil(.99*len(times))-1],1) if times else None,
        p99_server_upper_ms=bound*1000 if math.isfinite(bound) else None,
        received_under_50ms=hist[.05],histogram_count=total,stage_mean_ms=stages)
    print(report)
    Path("tmp/charge.json").write_text(json.dumps(report,indent=2),encoding="utf8")


if __name__=="__main__":
    main()
