"""Ingestion et preuves HK2026."""
import asyncio
import base64
import hashlib
import hmac
import io
import json
import logging
import os
import re
import time
from contextlib import nullcontext
from datetime import datetime, timezone
from uuid import UUID

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.responses import JSONResponse
from minio.error import S3Error
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic_core import to_json
from prometheus_client import Histogram

from . import hklib as h
from .schemas import Batch
from .checks import check

log = logging.getLogger(__name__)
ZERO = h.GENESIS_HASH
NODES = ("n1", "n2", "n3")
PERSONAL = ("src_ip", "dst_ip", "subject_id", "actor")
PATTERNS = {
    "password": r"\b(?:password|passwd|pwd)\b",
    "token": r"\b(?:bearer|token|access_token|jwt)\b",
    "cookie": r"\b(?:cookie|session[_-]?id|set-cookie)\b",
    "key": r"(?:private[ _-]key|api[ _-]?key|x-api-key|secret[_-]?key)",
}


SENSITIVE = re.compile("|".join(PATTERNS.values()), re.I)
STAGE = Histogram("hk_pipeline_stage_seconds", "Durée des étapes de traitement", ["stage"])


def now():
    return datetime.now(timezone.utc)


def seal(key, data, aad):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, aad.encode())


def unseal(key, data, aad):
    return AESGCM(key).decrypt(data[:12], data[12:], aad.encode())


async def rows(db, sql, params=()):
    async with db.cursor(row_factory=dict_row) as cur:
        await cur.execute(sql, params)
        return await cur.fetchall()


async def one(db, sql, params=()):
    result = await rows(db, sql, params)
    return result[0] if result else {}


def chain_hash(row):
    return h.custody_hash(row["previous_hash"], str(row["batch_id"]), row["payload_hash"],
                          row["merkle_root"], row["created_at"], row["source_module"],
                          row["pow_nonce"], row["pow_difficulty"])


def audit_hash(row):
    fields = {k: row[k] for k in ("action", "role", "case_id", "reason", "result", "details")}
    fields["at"] = row["at"].astimezone(timezone.utc).isoformat()
    return h.sha256_hex(row["previous_hash"].encode() + h.canonical_json(fields))


async def chains(db, metrics):
    valid = {}
    for name, sql, digest in (
        ("custody", """SELECT batch_id,payload_hash,merkle_root,created_at,source_module,
            pow_nonce,pow_difficulty,previous_hash,current_hash FROM custody ORDER BY seq""", chain_hash),
        ("audit", "SELECT * FROM audit_log ORDER BY seq", audit_hash)
    ):
        prev = ZERO
        valid[name] = True
        for item in await rows(db, sql):
            if item["previous_hash"] != prev or digest(item) != item["current_hash"]:
                valid[name] = False
                break
            prev = item["current_hash"]
        metrics.chain_valid.labels(name).set(int(valid[name]))
    return valid


class Service:
    def __init__(self, state, metrics):
        self.cfg = state.settings
        self.pool = state.db
        self.nodes = state.minio
        self.m = metrics
        self.master = hashlib.sha256(self.cfg.master_key.encode()).digest()
        self.signals = {node: asyncio.Event() for node in NODES}
        self.writer = asyncio.Semaphore(4)
        self.lock = asyncio.Lock()

    def pseudo(self, text):
        return h.pseudonym(self.cfg.hmac_key, text)

    async def audit(self, db, action, result, request=None, **details):
        await db.execute("SELECT pg_advisory_xact_lock(202602)")
        last = await one(db, "SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
        headers = request.headers if request else {}
        case = headers.get("x-hk-case-id", "").strip()
        reason = headers.get("x-hk-reason", "").strip()
        role = "investigator" if headers.get("x-hk-role") == "investigator" else None
        row = dict(at=now(), action=action, result=result, role=role, details=details,
                   case_id=self.pseudo(case) if case else None, reason=self.pseudo(reason) if reason else None,
                   previous_hash=last.get("current_hash", ZERO))
        row["current_hash"] = audit_hash(row)
        row["details"] = Jsonb(details)
        await db.execute("""INSERT INTO audit_log
            (at,action,result,role,details,case_id,reason,previous_hash,current_hash)
            VALUES (%(at)s,%(action)s,%(result)s,%(role)s,%(details)s,%(case_id)s,
                    %(reason)s,%(previous_hash)s,%(current_hash)s)""", row)
        self.m.audit_entries.labels(action, result).inc()

    async def keys(self, db, subjects):
        found = await rows(db, "SELECT subject_pseudo,wrapped_key FROM subject_keys WHERE subject_pseudo=ANY(%s)",
                           (list(subjects),))
        keys = {r["subject_pseudo"]: unseal(self.master, r["wrapped_key"], r["subject_pseudo"])
                if r["wrapped_key"] else None for r in found}
        missing = subjects - keys.keys()
        if missing:
            # Acquérir les entrées dans le même ordre entre lots concurrents.
            ordered = sorted(missing)
            wrapped = [seal(self.master, os.urandom(32), subject) for subject in ordered]
            await db.execute("""INSERT INTO subject_keys(subject_pseudo,wrapped_key)
                SELECT * FROM unnest(%s::text[], %s::bytea[]) ORDER BY 1
                ON CONFLICT (subject_pseudo) DO NOTHING""", (ordered, wrapped))
            # Un concurrent a pu insérer sa propre clé. Toujours utiliser celle de la base.
            created = await rows(db, """SELECT subject_pseudo,wrapped_key FROM subject_keys
                WHERE subject_pseudo=ANY(%s)""", (ordered,))
            for row in created:
                subject = row["subject_pseudo"]
                keys[subject] = unseal(self.master, row["wrapped_key"], subject) if row["wrapped_key"] else None
        return keys

    def minimize(self, event):
        tags = []
        for kind, pattern in PATTERNS.items():
            if re.search(pattern, event.free_text, re.I):
                self.m.secret_redactions.labels(kind).inc()
                tags.append("[MASQUE " + kind + "]")
        # Aucun texte libre non maîtrisé dans les index.
        return " ".join(tags) or event.event_type

    async def save(self, db, batch, raw, bits, received, leaves):
        root = h.merkle_root(leaves)
        bid = str(batch.batch_id)
        # Le verrou à deux entiers a son propre espace de noms PostgreSQL.
        # La lecture suivante prend un nouveau snapshot après une éventuelle attente.
        await db.execute("SELECT pg_advisory_xact_lock(202600,hashtext(%s))", (bid,))
        if await one(db, "SELECT 1 FROM custody WHERE batch_id=%s", (bid,)):
            return False
        await db.execute("SELECT pg_advisory_xact_lock_shared(202603)")
        started = time.monotonic()
        # Cache borné à la requête. Aucune clé déchiffrée conservée entre lots.
        base = hmac.new(self.cfg.hmac_key.encode(), digestmod="sha256")
        aliases = {}
        for event in raw["logs"]:
            for field in PERSONAL:
                value = event[field]
                if value not in aliases:
                    mac = base.copy()
                    mac.update(value.encode())
                    aliases[value] = mac.hexdigest()[:16]
        keys = await self.keys(db, {aliases[e.subject_id] for e in batch.logs})
        STAGE.labels("keys").observe(time.monotonic()-started)
        started = time.monotonic()
        ciphers = {subject: AESGCM(key) for subject, key in keys.items() if key}
        masked = {}
        nonces = os.urandom(12 * len(batch.logs))
        logs = []
        async with db.cursor().copy("""COPY events(received_at,log_id,batch_id,event_ts,source_type,
                source_node,src_ip_pseudo,dst_ip_pseudo,subject_pseudo,actor_pseudo,action,status,
                event_type,content_masked,leaf_index,leaf_hash) FROM STDIN (FORMAT BINARY)""") as copy:
            copy.set_types(["timestamptz", "uuid", "uuid", "timestamptz", *["text"] * 7,
                            "int4", "text", "text", "int4", "text"])
            for i, event in enumerate(batch.logs):
                private = {k: getattr(event, k) for k in PERSONAL}
                src, dst, subject, actor = map(aliases.__getitem__, private.values())
                marker = (event.event_type, event.free_text)
                if marker not in masked:
                    masked[marker] = self.minimize(event)
                content = masked[marker]
                if content.startswith("[MASQUE "):
                    del masked[marker]
                action = event.action
                if SENSITIVE.search(action) or any(
                        value in action for value in private.values()):
                    action = "[MASKED]"
                entry = dict(log_id=raw["logs"][i]["log_id"], timestamp=raw["logs"][i]["timestamp"],
                             source_type=event.source_type, source_node=event.source_node,
                             src_ip_pseudo=src, dst_ip_pseudo=dst, subject_pseudo=subject,
                             actor_pseudo=actor, action=action, status=event.status,
                             event_type=event.event_type, content=content)
                if keys[subject]:
                    nonce = nonces[12*i:12*i+12]
                    blob = nonce + ciphers[subject].encrypt(nonce, to_json(private), f"{bid}:{i}".encode())
                    entry["encrypted"] = base64.b64encode(blob).decode()
                logs.append(entry)
                await copy.write_row((received, event.log_id, batch.batch_id, event.timestamp, event.source_type,
                                      event.source_node, src, dst, subject, actor, action, event.status,
                                      event.event_type, content, i, leaves[i].hex()))
        body = to_json(dict(batch_id=bid, logs=logs))
        manifest = dict(batch_id=bid, leaves=[v.hex() for v in leaves], merkle_root=root,
                        payload_hash=batch.payload_hash, sha256=h.sha256_hex(body))
        STAGE.labels("encrypt_copy").observe(time.monotonic()-started)
        started = time.monotonic()
        # Un seul auteur pour la tête. Le COPY est dans la même transaction.
        await db.execute("SELECT pg_advisory_xact_lock(202601)")
        parent = await one(db, "SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1")
        prev = parent.get("current_hash", ZERO)
        digest = h.custody_hash(prev, bid, batch.payload_hash, root, raw["created_at"],
                                batch.source_module, batch.pow_nonce, bits)
        STAGE.labels("chain_wait").observe(time.monotonic()-started)
        await db.execute("""WITH link AS (INSERT INTO custody(batch_id,source_module,key_fingerprint,created_at,
            received_at,event_count,payload_hash,merkle_root,previous_hash,current_hash,signature_valid,
            pow_nonce,pow_difficulty) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,true,%s,%s)
            RETURNING batch_id)
            INSERT INTO hk_archive(batch_id,body,manifest) SELECT batch_id,%s,%s FROM link""",
            (bid, batch.source_module, self.cfg.generator_key_fingerprint, raw["created_at"], received,
             len(logs), batch.payload_hash, root, prev, digest, batch.pow_nonce, bits, body, Jsonb(manifest)))
        return True

    async def ingest(self, request, register):
        body = await request.body()
        start = time.monotonic()
        received = now()
        raw = {}
        bid = None
        try:
            data = json.loads(body.decode("utf-8"))
            if isinstance(data, dict):
                raw = data
            count = len(raw["logs"]) if isinstance(raw.get("logs"), list) else 0
            self.m.logs_received.inc(count)
            _, bits = await register(count)
            if isinstance(raw.get("batch_id"), str):
                bid = str(UUID(raw["batch_id"]))
            if b"\\u0000" in body or type(raw.get("pow_difficulty")) is not int:
                raise ValueError()
            batch = Batch.model_validate(raw)
            if batch.pow_nonce >= 2**63:
                raise ValueError()
        except (ValueError, RecursionError, OverflowError):
            cause = "structure"
        else:
            leaves = []
            cause = check(batch, raw, bits, self.cfg.generator_key_fingerprint, received, leaves)
            self.m.pow_validations.labels("rejected" if cause == "pow" else "accepted").inc()
        # Les refus déjà décidés ne lisent jamais la tête de garde.
        ready = time.monotonic()
        STAGE.labels("validate").observe(ready-start)
        async with (nullcontext() if cause else self.writer), self.pool.connection() as db:
            STAGE.labels("queue").observe(time.monotonic()-ready)
            if not cause and not await self.save(db, batch, raw, bits, received, leaves):
                cause = "replay"
            if cause:
                code = {"pow": 429, "key": 403, "signature": 403, "replay": 409}.get(cause, 422)
                source = str(raw.get("source_module", "")).encode(errors="replace").decode()
                sender = self.pseudo(source + "|" + (request.client.host if request.client else ""))
                await db.execute("""INSERT INTO rejections(batch_id,sender_pseudo,cause,http_code)
                                    VALUES (%s,%s,%s,%s)""", (bid, sender, cause, code))
                self.m.rejections.labels(cause).inc()
                self.m.batches.labels("rejected").inc()
                return JSONResponse({"cause": cause}, code)
        self.m.ingestion_seconds.observe(time.monotonic() - start)
        self.m.logs_accepted.inc(count)
        self.m.batches.labels("accepted").inc()
        for trigger in self.signals.values():
            trigger.set()
        return JSONResponse({"batch_id": bid, "accepted": count}, 202)

    def read(self, node, key, version=None):
        stream = self.nodes[node].get_object("logs", key, version_id=version)
        try:
            return stream.read()
        finally:
            stream.close()
            stream.release_conn()

    def write(self, node, key, data):
        try:
            obj = self.nodes[node].put_object("logs", key, io.BytesIO(data), len(data),
                                              content_type="application/json")
            if node != "n1" and self.read(node, key, obj.version_id) != data:
                raise ValueError("copie incorrecte")
        except Exception:
            self.m.replication_writes.labels(node, "failed").inc()
            raise
        self.m.replication_writes.labels(node, "ok").inc()
        return dict(key=key, version_id=obj.version_id, sha256=h.sha256_hex(data))

    def copy_archive(self, node, item):
        started = time.monotonic()
        bid = str(item["batch_id"])
        if h.sha256_hex(item["body"]) != item["manifest"]["sha256"]:
            raise ValueError("archive incohérente")
        info = self.write(node, f"batches/{bid}.json", item["body"])
        if node != "n1":
            info["manifest"] = self.write(node, f"manifests/{bid}.json", h.canonical_json(item["manifest"]))
        STAGE.labels("copy_"+node).observe(time.monotonic()-started)
        return bid, {node: info}

    async def replicate(self, node):
        trigger = self.signals[node]
        while True:
            trigger.clear()
            try:
                async with self.pool.connection() as db:
                    pending = await rows(db, """SELECT q.*,a.body,a.manifest FROM (
                          SELECT batch_id,seq, count(*) OVER () AS n, min(received_at) OVER () AS oldest
                          FROM custody WHERE NOT (storage ? %s) ORDER BY seq LIMIT 8
                        ) q JOIN hk_archive a USING(batch_id) ORDER BY q.seq""", (node,))
                self.m.replication_pending.labels(node).set(pending[0]["n"] if pending else 0)
                lag = (now() - pending[0]["oldest"]).total_seconds() if pending else 0
                self.m.replication_lag.labels(node).set(max(0, lag))
                for index in range(0, len(pending), 4):
                    results = await asyncio.gather(*(asyncio.to_thread(self.copy_archive, node, item)
                        for item in pending[index:index+4]), return_exceptions=True)
                    copied = dict(r for r in results if isinstance(r, tuple))
                    if copied:
                        async with self.pool.connection() as db:
                            await db.execute("""WITH confirmed AS (
                                UPDATE custody c SET storage=c.storage || data.value
                                FROM jsonb_each(%s) data WHERE c.batch_id=data.key::uuid
                                RETURNING c.batch_id,c.storage)
                                UPDATE hk_archive a SET body=NULL FROM confirmed c
                                WHERE a.batch_id=c.batch_id
                                AND c.storage ?& ARRAY['n1','n2','n3']""", (Jsonb(copied),))
                    for result in results:
                        if isinstance(result, Exception):
                            raise result
                if pending:
                    continue
            except Exception as exc:
                log.warning("Réplication %s : %s", node, type(exc).__name__)
                await asyncio.sleep(1)
            try:
                await asyncio.wait_for(trigger.wait(), 2)
            except TimeoutError:
                pass

    async def inspect(self, item):
        bid, storage = item["batch_id"], item["storage"]
        key, expected = storage["n1"]["key"], storage["n1"]["sha256"]
        try:
            found = h.sha256_hex(await asyncio.to_thread(self.read, "n1", key))
        except S3Error as exc:
            if exc.code not in ("NoSuchKey", "NoSuchObject"):
                raise
            found = None
        self.m.integrity_objects_verified.inc()
        if found == expected:
            return bid
        async with self.pool.connection() as db:
            if not await one(db, "SELECT id FROM integrity_incidents WHERE batch_id=%s AND status='open'", (bid,)):
                await db.execute("""INSERT INTO integrity_incidents(batch_id,node,object_key,expected_sha256,found_sha256)
                                    VALUES (%s,'n1',%s,%s,%s)""", (bid, key, expected, found))
                await db.execute("UPDATE custody SET integrity_status='corrupt' WHERE batch_id=%s", (bid,))
                await self.audit(db, "integrity_incident", "success", batch_id=str(bid))
                self.m.integrity_incidents.inc()
        if "n2" not in storage:
            return
        body = await asyncio.to_thread(self.read, "n2", key, storage["n2"]["version_id"])
        if h.sha256_hex(body) != expected:
            return
        info = await asyncio.to_thread(self.write, "n1", key, body)
        if await asyncio.to_thread(self.read, "n1", key) != body:
            return
        async with self.pool.connection() as db:
            await db.execute("""UPDATE custody SET storage=storage || %s,integrity_status='restored',
                last_verified_at=now() WHERE batch_id=%s""", (Jsonb({"n1": info}), bid))
            await db.execute("""UPDATE integrity_incidents SET status='restored',resolved_at=now()
                WHERE batch_id=%s AND status='open'""", (bid,))
            await self.audit(db, "restore", "success", batch_id=str(bid))
        self.m.restorations.labels("n2", "n1").inc()

    async def verify(self, periodic=False):
        async with self.lock:
            with self.m.integrity_verification_seconds.time():
                async with self.pool.connection() as db:
                    if periodic:
                        # Objets récents et rotation du reste, même en flux continu.
                        items = await rows(db, """(SELECT batch_id,storage FROM custody
                            WHERE storage ? 'n1' ORDER BY seq DESC LIMIT 24)
                            UNION
                            (SELECT batch_id,storage FROM custody WHERE storage ? 'n1'
                            ORDER BY last_verified_at NULLS FIRST,seq LIMIT 40)""")
                    else:
                        items = await rows(db, """SELECT batch_id,storage FROM custody
                            WHERE storage ? 'n1' ORDER BY seq DESC""")
                    valid = await chains(db, self.m)
                good = []
                errors = 0
                for i in range(0, len(items), 8):
                    results = await asyncio.gather(*(self.inspect(x) for x in items[i:i+8]),
                                                   return_exceptions=True)
                    errors += sum(isinstance(x, Exception) for x in results)
                    good.extend(x for x in results if isinstance(x, UUID))
                if good:
                    async with self.pool.connection() as db:
                        await db.execute("""UPDATE custody SET last_verified_at=now(), integrity_status=
                            CASE WHEN integrity_status='pending' THEN 'valid' ELSE integrity_status END
                            WHERE batch_id=ANY(%s)""", (good,))
                if not errors:
                    self.m.integrity_last_verification.set_to_current_time()
                return dict(chains=valid, checked=len(items)-errors, errors=errors)

    async def watch(self):
        while True:
            started = time.monotonic()
            try:
                await self.verify(periodic=True)
            except Exception as exc:
                log.warning("Vérification : %s", type(exc).__name__)
            period = max(1, min(8, self.cfg.integrity_interval_s))
            await asyncio.sleep(max(0.25, period - (time.monotonic() - started)))
