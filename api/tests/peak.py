"""Pic fonctionnel de 44 lots sur le port de test uniquement."""
from measure import BASE, gen, send
import time
import json
import sys
import urllib.request
import collections
import uuid
import re
from datetime import datetime, timezone
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor


def main():
    key=gen.load_private_key(Path(sys.argv[2]))
    sample=gen.generate_batch(seed=uuid.uuid4().int,count=500,scenario="mixed",
        created_at=datetime.now(timezone.utc),difficulty=8,private_key=key)
    bad_nonce=next(n for n in range(2048) if gen.leading_zero_bits(
        gen.pow_digest(sample["pow_challenge"],sample["payload_hash"],n))<6)
    data=[json.dumps(dict(sample,batch_id=str(uuid.uuid4()),
         pow_nonce=sample["pow_nonce"] if i%5==0 else bad_nonce)).encode() for i in range(44)]
    window=0
    difficulty=6
    health=[]
    start=time.monotonic()
    # Pic borné : un seul envoi par client, sans boucle de réémission.
    with ThreadPoolExecutor(len(data)) as pool:
        jobs=[pool.submit(send,x) for x in data]
        while True:
            with urllib.request.urlopen(BASE+"/metrics",timeout=15) as r:
                metrics=r.read().decode()
            window=max(window,int(float(re.search(r"(?m)^hk_pow_window_events (\S+)",metrics)[1])))
            difficulty=max(difficulty,int(float(re.search(r"(?m)^hk_pow_difficulty (\S+)",metrics)[1])))
            t=time.monotonic()
            with urllib.request.urlopen(BASE+"/health",timeout=15) as r:
                assert json.load(r)["status"]=="healthy"
            health.append(round(time.monotonic()-t,3))
            if all(x.done() for x in jobs):
                break
            time.sleep(.1)
    codes=[j.result()[0] for j in jobs]
    out=dict(peak=window,difficulty=difficulty,health_max_s=max(health),
             duration=round(time.monotonic()-start,3),codes=dict(collections.Counter(codes)),
             correct=all(c==(202 if i%5==0 else 429) for i,c in enumerate(codes)))
    print(out)
    Path("tmp/pic.json").write_text(json.dumps(out,indent=2),encoding="utf8")


if __name__=="__main__":
    main()
