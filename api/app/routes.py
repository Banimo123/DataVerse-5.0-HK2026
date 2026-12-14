import asyncio
import base64
import hmac
import json

from fastapi import APIRouter, Request, HTTPException
from fastapi.responses import JSONResponse
from .service import NODES, h, rows, one, now, chains, unseal

router = APIRouter()


def match(value, expected):
    return bool(expected) and hmac.compare_digest(value.encode(), expected.encode())


def jury(request, cfg):
    return bool(cfg.jury_token) and match(request.headers.get("authorization", ""), "Bearer " + cfg.jury_token)


def approved(request, cfg):
    return (match(request.headers.get("x-hk-approval-a", ""), cfg.approval_a)
            and match(request.headers.get("x-hk-approval-b", ""), cfg.approval_b))


def describe(service, node):
    client = service.nodes[node]
    result = dict(healthy=False, object_count=0, size_bytes=0, object_lock_mode=None,
                  replication_lag_seconds=service.m.replication_lag.labels(node)._value.get())
    try:
        objects = list(client.list_objects("logs", recursive=True))
        if node != "n1":
            result["object_lock_mode"] = client.get_object_lock_config("logs").mode
        result.update(healthy=True, object_count=len(objects), size_bytes=sum(o.size for o in objects))
    except Exception:
        service.m.storage_healthy.labels(node).set(0)
    return result


@router.get("/storage/status")
async def storage(request: Request):
    service = request.app.state.service
    values = await asyncio.gather(*(asyncio.to_thread(describe, service, node) for node in NODES))
    return dict(timestamp=now(), nodes=dict(zip(NODES, values)))


@router.get("/integrity/status")
async def status(request: Request):
    async with request.app.state.db.connection() as db:
        return await one(db, """SELECT (SELECT max(last_verified_at) FROM custody) AS last_verified_at,
            count(*) AS incidents,count(*) FILTER(WHERE status='restored') AS restorations,
            count(*) FILTER(WHERE status='open') AS open_incidents FROM integrity_incidents""")


@router.post("/integrity/verify")
async def verify(request: Request):
    service = request.app.state.service
    if not jury(request, service.cfg):
        raise HTTPException(403)
    return await service.verify()


@router.get("/privacy/status/{subject_id}")
async def privacy(request: Request, subject_id: str):
    s = request.app.state.service
    async with s.pool.connection() as db:
        return dict(erased=bool(await one(db, """SELECT 1 FROM subject_keys
            WHERE subject_pseudo=%s AND destroyed_at IS NOT NULL""", (s.pseudo(subject_id),))))


@router.post("/privacy/erase/{subject_id}")
async def erase(request: Request, subject_id: str):
    s = request.app.state.service
    pseudo = s.pseudo(subject_id)
    async with s.pool.connection() as db:
        if not jury(request, s.cfg) or not approved(request, s.cfg):
            await s.audit(db, "erase", "denied", request, subject=pseudo)
            s.m.privacy_erasure.labels("failed").inc()
            return JSONResponse({"detail": "denied"}, 403)
        # Exclure les écritures en cours sans bloquer les lectures forensiques ordinaires.
        await db.execute("SELECT pg_advisory_xact_lock(202603)")
        key = await one(db, "SELECT wrapped_key FROM subject_keys WHERE subject_pseudo=%s", (pseudo,))
        if not key:
            await s.audit(db, "erase", "failed", request, subject=pseudo)
            s.m.privacy_erasure.labels("failed").inc()
            return JSONResponse({"detail": "unknown"}, 404)
        if key["wrapped_key"]:
            await db.execute("""UPDATE subject_keys SET wrapped_key=NULL,destroyed_at=now()
                                WHERE subject_pseudo=%s""", (pseudo,))
            await s.audit(db, "erase", "success", request, subject=pseudo,
                          key_ref=h.sha256_hex(key["wrapped_key"]))
            s.m.privacy_erasure.labels("success").inc()
        else:
            await s.audit(db, "erase", "success", request, subject=pseudo, already_erased=True)
        return {"erased": True}


async def proof(s, db, item, q, decrypt, valid, cache):
    bid = str(item["batch_id"])
    index = item["leaf_index"]
    leaves = [bytes.fromhex(x) for x in item["manifest"]["leaves"]]
    siblings = h.merkle_proof(leaves, index)
    leaf, root = item["leaf_hash"], item["merkle_root"]
    event = {k: item[k] for k in ("log_id", "source_type", "event_type", "action", "status",
                                   "src_ip_pseudo", "dst_ip_pseudo", "subject_pseudo", "actor_pseudo")}
    event["content"] = item["content_masked"]
    if decrypt and item["wrapped_key"]:
        if bid not in cache:
            body = item["body"]
            if body is None:
                for node, info in item["storage"].items():
                    try:
                        candidate = await asyncio.to_thread(s.read, node, info["key"], info["version_id"])
                    except Exception:
                        continue
                    if h.sha256_hex(candidate) == item["manifest"]["sha256"]:
                        body = candidate
                        break
            if not body or h.sha256_hex(body) != item["manifest"]["sha256"]:
                raise ValueError("archive indisponible")
            cache[bid] = json.loads(body)["logs"]
        data = cache[bid][index].get("encrypted")
        if data:
            key = unseal(s.master, item["wrapped_key"], item["subject_pseudo"])
            event.update(json.loads(unseal(key, base64.b64decode(data), f"{bid}:{index}")))
    custody = {k: item[k] for k in ("batch_id", "received_at", "signature_valid", "source_module",
                                     "previous_hash", "current_hash", "integrity_status", "payload_hash")}
    custody.update(storage_nodes=list(item["storage"]), chain_valid=valid)
    if not item["wrapped_key"]:
        custody["integrity_status"] = "erased"
    return dict(query=q, log=event, custody=custody, merkle_proof=dict(
        leaf_hash=leaf, siblings=siblings, root=root, valid=h.verify_merkle_proof(leaf, siblings, root)))


@router.get("/forensics/search")
async def search(request: Request, q: str = "", limit: int = 1, page: int = 1):
    s = request.app.state.service
    headers = request.headers
    decrypt = any(x in headers for x in ("x-hk-approval-a", "x-hk-approval-b"))
    denial = None
    if headers.get("x-hk-role") != "investigator":
        denial = "role"
    elif not headers.get("x-hk-case-id", "").strip():
        denial = "case"
    elif not 20 <= len(headers.get("x-hk-reason", "").strip()) <= 300:
        denial = "reason"
    elif decrypt and not approved(request, s.cfg):
        denial = "approval"
    elif not q or len(q) > 128 or not 1 <= limit <= 100 or page < 1 or page * limit > 500:
        denial = "export"
    async with s.pool.connection() as db:
        if denial:
            s.m.forensic_denials.labels(denial).inc()
            s.m.forensic_access.labels("denied").inc()
            await s.audit(db, "forensic_denied", "denied", request, cause=denial)
            return JSONResponse({"detail": denial}, 403)
        items = await rows(db, """SELECT c.*,e.log_id,e.source_type,e.event_type,e.action,e.status,
            e.src_ip_pseudo,e.dst_ip_pseudo,e.subject_pseudo,e.actor_pseudo,e.content_masked,
            e.leaf_index,e.leaf_hash,a.manifest,a.body,k.wrapped_key
            FROM events e JOIN custody c USING(batch_id) JOIN hk_archive a USING(batch_id)
            JOIN subject_keys k ON k.subject_pseudo=e.subject_pseudo
            WHERE %s IN (e.log_id::text,e.batch_id::text,e.src_ip_pseudo,e.dst_ip_pseudo,
                         e.leaf_hash,c.payload_hash,c.merkle_root,c.current_hash)
            ORDER BY c.seq,e.leaf_index LIMIT %s OFFSET %s FOR SHARE OF k""",
            (q, limit, (page-1)*limit))
        await s.audit(db, "forensic_search", "allowed", request, query=s.pseudo(q), count=len(items))
        s.m.forensic_access.labels("allowed").inc()
        if not items:
            return JSONResponse({"detail": "absent"}, 404)
        valid = (await chains(db, s.m))["custody"]
        cache = {}
        try:
            results = [await proof(s, db, x, q, decrypt, valid, cache) for x in items]
        except Exception:
            await s.audit(db, "forensic_read", "failed", request)
            return JSONResponse({"detail": "archive indisponible"}, 503)
        if decrypt:
            await s.audit(db, "decrypt", "allowed", request, count=sum("actor" in x["log"] for x in results))
        if limit > 1:
            await s.audit(db, "export", "allowed", request, count=len(results))
            return {**results[0], "results": results}
        return results[0]


@router.get("/audit/access")
async def audit(request: Request, action: str = "", case_id: str = "", page: int = 1, limit: int = 50):
    s = request.app.state.service
    async with s.pool.connection() as db:
        if request.headers.get("x-hk-role") != "investigator" or not 1 <= limit <= 100 or page < 1:
            await s.audit(db, "audit_access", "denied", request)
            return JSONResponse({"detail": "denied"}, 403)
        result = await rows(db, """SELECT * FROM audit_log WHERE (%s='' OR action=%s)
            AND (%s='' OR case_id=%s) ORDER BY seq DESC LIMIT %s OFFSET %s""",
            (action, action, case_id, s.pseudo(case_id), limit, (page-1)*limit))
        await s.audit(db, "audit_access", "allowed", request)
        return dict(entries=result, page=page)
