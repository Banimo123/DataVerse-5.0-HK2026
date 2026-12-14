"""Exécuter uniquement sur une pile de test dédiée."""
import asyncio
import glob
import json
import os
import uuid
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from time import sleep, monotonic
import uvicorn
from app.main import app
from app import hklib as h


def http(path, code, data=None, headers=None):
    request = urllib.request.Request("http://127.0.0.1:8080" + path,
        json.dumps(data).encode() if data is not None else None, headers or {})
    try:
        response = urllib.request.urlopen(request, timeout=10)
    except urllib.error.HTTPError as exc:
        response = exc
    if code:
        assert response.status == code, (path.split("/")[1], response.status, code)
        return json.load(response)
    return response.status


def run(samples):
    s = app.state.service
    cfg = s.cfg
    auth = {"Authorization": "Bearer " + cfg.jury_token}
    full = {**auth, "X-HK-Approval-A": cfg.approval_a, "X-HK-Approval-B": cfg.approval_b}
    investigator = {"X-HK-Role": "investigator", "X-HK-Case-ID": "test",
                    "X-HK-Reason": "Verification des preuves locales"}
    assert http("/health", 200)["status"] == "healthy"
    path = "/ingest/batch"
    http(path, 422, {})
    first = samples[0]
    for date in ["2026-01-01", "2026-01-01T00:00:00+01:00", "2026-01-01 00:00:00Z", 123]:
        assert http(path, 422, dict(first, created_at=date))["cause"] == "structure"
    bad = dict(first, payload_hash="0"*64, public_key="A"*100)
    from app.hklib import pow_ok
    for valid, expected, code in [(False, "pow", 429), (True, "hash", 422)]:
        bad["pow_nonce"] = next(i for i in range(10000) if pow_ok(
            bad["pow_challenge"], bad["payload_hash"], i, 6) == valid)
        assert http(path, code, bad)["cause"] == expected
    assert http(path, 403, dict(first, public_key="A"*100))["cause"] == "key"
    ids = {}
    start = monotonic()
    for i, (item, code) in enumerate(zip(samples, [202,202,202,403,202,409,429,422], strict=True)):
        item["batch_id"] = ids.setdefault(item["batch_id"], str(uuid.uuid4()))
        if i != 7:
            item["created_at"] = datetime.now(timezone.utc).isoformat()
        result = http(path, code, item)
        print(i+1, code, result.get("cause", "OK"))
    item = samples[0]
    event = item["logs"][0]
    bid = item["batch_id"]
    item = dict(item, batch_id=str(uuid.uuid4()))
    with ThreadPoolExecutor(4) as pool:
        assert sorted(pool.map(lambda _: http(path, None, item), range(4))) == [202,409,409,409]
    print("concurrence OK")
    key = f"batches/{bid}.json"
    for _ in range(60):
        try:
            objects = [s.read(node, key) for node in s.nodes]
            break
        except Exception:
            sleep(.1)
    assert objects[0] == objects[1] == objects[2]
    print("copies OK", round(monotonic()-start, 3))
    assert event["subject_id"].encode() not in objects[0]
    assert http("/storage/status", 200)["nodes"]["n2"]["object_lock_mode"] == "COMPLIANCE"
    http("/integrity/verify", 403, {})
    s.write("n1", key, b"test-corrupt")
    check = http("/integrity/verify", 200, {}, auth)
    assert all(check["chains"].values()) and not check["errors"], check
    assert s.read("n1", key) == objects[0]
    print("restauration OK")
    query = "/forensics/search?q=" + bid
    http(query, 403)
    http(query+"&limit=101", 403, headers=investigator)
    http(query, 403, headers={**investigator, "X-HK-Approval-A":cfg.approval_a})
    for missing in investigator:
        http(query, 403, headers={k:v for k,v in investigator.items() if k != missing})
    proof = http(query, 200, headers=investigator)
    assert proof["merkle_proof"]["valid"] and "actor" not in proof["log"]
    subject = event["subject_id"]
    if not http("/privacy/status/"+subject, 200)["erased"]:
        assert http(query, 200, headers={**full, **investigator})["log"]["actor"] == event["actor"]
        print("dechiffrement OK")
    http("/privacy/erase/"+subject, 403, {}, auth)
    http("/privacy/erase/"+subject, 200, {}, full)
    assert http("/privacy/status/"+subject, 200)["erased"]
    assert "actor" not in http(query, 200, headers={**full, **investigator})["log"]
    assert http("/audit/access", 200, headers=investigator)["entries"]
    assert all(http("/integrity/verify", 200, {}, auth)["chains"].values())
    print("effacement, audit, preuves OK")


async def main():
    assert os.environ.get("HK_ISOLATED_TEST") == "yes"
    samples = [json.load(open(p)) for p in sorted(glob.glob("/samples/0*.json"))]
    os.environ["HK_GENERATOR_KEY_FINGERPRINT"] = h.key_fingerprint(samples[0]["public_key"])
    server = uvicorn.Server(uvicorn.Config(app, access_log=False, port=8080))
    task = asyncio.create_task(server.serve())
    try:
        while not server.started:
            if task.done():
                raise RuntimeError("startup")
            await asyncio.sleep(.1)
        await asyncio.to_thread(run, samples)
    finally:
        server.should_exit = True
        await task


if __name__ == "__main__":
    asyncio.run(main())
