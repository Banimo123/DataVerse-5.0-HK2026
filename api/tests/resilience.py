"""Campagne isolée. Démarrer avec cold-n2 arrêté, puis le relancer."""
from integration import *
from app.main import register_pow_events
from app.service import one, chains
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
import base64


def signed_batch():
    sample = json.load(open(glob.glob("/samples/01*.json")[0]))
    base = sample["logs"][0]
    subjects = [str(uuid.uuid4()) for _ in range(80)]
    sample["logs"] = [dict(base, log_id=str(uuid.uuid4()), subject_id=subjects[i%80])
                      for i in range(500)]
    key = ec.generate_private_key(ec.SECP256R1())
    sample["public_key"] = base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
    sample["signature"] = base64.b64encode(key.sign(h.canonical_json(sample["logs"]),
        ec.ECDSA(hashes.SHA256()))).decode()
    sample["payload_hash"] = h.payload_hash(sample["logs"])
    sample["pow_nonce"] = next(n for n in range(100000) if h.pow_ok(
        sample["pow_challenge"], sample["payload_hash"], n, 8))
    return sample


async def campaign():
    assert os.environ["HK_ISOLATED_TEST"] == "yes"
    sample = signed_batch()
    os.environ["HK_GENERATOR_KEY_FINGERPRINT"] = h.key_fingerprint(sample["public_key"])
    server = uvicorn.Server(uvicorn.Config(app, access_log=False, port=8080))
    task = asyncio.create_task(server.serve())
    try:
        while not server.started:
            assert not task.done()
            await asyncio.sleep(.1)
        s = app.state.service
        assert (await register_pow_events(20000))[1] == 6
        assert (await register_pow_events(1))[1] == 8
        await asyncio.sleep(1.05)
        assert (await register_pow_events(0))[1] == 6
        print("PoW 6/8/6 OK")
        def send(i):
            item = dict(sample, batch_id=str(uuid.uuid4()), created_at=datetime.now(timezone.utc).isoformat())
            t = monotonic()
            code = http("/ingest/batch", None, item)
            return code, monotonic()-t, item["batch_id"]

        health = await asyncio.to_thread(http, "/health", 200)
        print("N2", health["dependencies"]["n2"]["status"])
        start = monotonic()
        with ThreadPoolExecutor(8) as pool:
            results = await asyncio.to_thread(lambda: list(pool.map(send, range(100))))
        print("100 lots", round(50000/(monotonic()-start)), "evt/s, p99 ms",
              round(sorted(x[1] for x in results)[98]*1000), set(x[0] for x in results))
        assert all(x[0] == 202 for x in results)
        async with s.pool.connection() as db:
            assert (await chains(db, s.m))["custody"]
        print("chaine OK, attente N2")
        for _ in range(120):
            async with s.pool.connection() as db:
                left = await one(db, "SELECT count(*) n FROM hk_archive WHERE body IS NOT NULL")
            if not left["n"]:
                break
            await asyncio.sleep(1)
        assert left["n"] == 0
        print("synchronisation OK en", round(monotonic()-start, 2), "s depuis depart")
        key = "batches/" + results[-1][2] + ".json"
        original = await asyncio.to_thread(s.read, "n2", key)
        await asyncio.to_thread(s.write, "n1", key, original[:-1]+b"!")
        start = monotonic()
        for _ in range(30):
            if await asyncio.to_thread(s.read, "n1", key) == original:
                break
            await asyncio.sleep(.5)
        else:
            raise AssertionError("restauration")
        print("reparation automatique", round(monotonic()-start,2), "s")
    finally:
        server.should_exit = True
        await task


if __name__ == "__main__":
    asyncio.run(campaign())
