"""SecureVault v2 - single-file build for cloud PaaS deployment (Render).
Combines common.py, storage.py and v2_optimised.py.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def load_key() -> bytes:
    """Read the 256-bit data key from the environment (base16).

    In production the key comes from AWS KMS / Secrets Manager and is
    injected as an environment variable; it is never stored in the code.
    """
    hex_key = os.environ.get("SV_DATA_KEY")
    if not hex_key:
        # Development fallback only: deterministic key so tests are repeatable.
        return hashlib.sha256(b"securevault-dev-only-key").digest()
    return bytes.fromhex(hex_key)


def encrypt(key: bytes, data: bytes, aad: bytes = b"") -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, aad)


def decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class JsonFormatter(logging.Formatter):
    """One JSON object per line, so CloudWatch Logs Insights can query it."""

    def format(self, record):
        payload = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)),
            "level": record.levelname,
            "msg": record.getMessage(),
        }
        payload.update(getattr(record, "extra_fields", {}))
        return json.dumps(payload)


def make_logger(name: str, path: str | None = None) -> logging.Logger:
    log = logging.getLogger(name)
    log.setLevel(logging.INFO)
    log.handlers.clear()
    handler = logging.FileHandler(path) if path else logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    log.addHandler(handler)
    log.propagate = False
    return log


def log_event(log: logging.Logger, msg: str, **fields):
    log.info(msg, extra={"extra_fields": fields})

import os


class LocalStore:
    def __init__(self, root):
        self.root = os.path.join(root, "chunks")
        os.makedirs(self.root, exist_ok=True)

    def _path(self, key):
        sub = os.path.join(self.root, key[:2])
        os.makedirs(sub, exist_ok=True)
        return os.path.join(sub, key)

    def put(self, key, blob):
        tmp = self._path(key) + ".tmp"
        with open(tmp, "wb") as f:
            f.write(blob)
        os.replace(tmp, self._path(key))  # atomic: never a half-written chunk

    def get(self, key):
        with open(self._path(key), "rb") as f:
            return f.read()


class S3Store:
    def __init__(self, bucket):
        import boto3  # imported only when S3 is used
        self.s3 = boto3.client("s3")
        self.bucket = bucket

    def put(self, key, blob):
        extra = {}
        sse = os.environ.get("SV_SSE", "AES256")  # second encryption layer at rest
        if sse:
            extra["ServerSideEncryption"] = sse
        self.s3.put_object(Bucket=self.bucket, Key=f"chunks/{key}", Body=blob, **extra)

    def get(self, key):
        return self.s3.get_object(Bucket=self.bucket,
                                  Key=f"chunks/{key}")["Body"].read()


def make_store(data_dir):
    if os.environ.get("SV_STORE", "local") == "s3":
        return S3Store(os.environ["SV_BUCKET"])
    return LocalStore(data_dir)

import os
import sqlite3
import threading
import time
import uuid
import zlib
from functools import lru_cache

from flask import Flask, Response, abort, request


CHUNK = 1024 * 1024
DATA_DIR = os.environ.get("SV_DATA_DIR", "/tmp/sv_v2")
os.makedirs(DATA_DIR, exist_ok=True)
DB = os.path.join(DATA_DIR, "catalogue.db")
KEY = load_key()
STORE = make_store(DATA_DIR)
log = make_logger("v2", os.environ.get("SV_LOG"))
app = Flask(__name__)
_local = threading.local()
METRICS = {"requests_total": 0, "errors_total": 0, "bytes_in": 0,
           "bytes_stored": 0, "chunks_deduped": 0}
_mlock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS backups(
  id TEXT PRIMARY KEY, user TEXT, name TEXT, size INTEGER,
  sha256 TEXT, ts REAL);
CREATE INDEX IF NOT EXISTS ix_user_name_ts ON backups(user, name, ts DESC);
CREATE TABLE IF NOT EXISTS chunks(
  backup_id TEXT, seq INTEGER, chunk_hash TEXT, PRIMARY KEY(backup_id, seq));
CREATE TABLE IF NOT EXISTS blobs(chunk_hash TEXT PRIMARY KEY, refs INTEGER);
"""


def db():
    conn = getattr(_local, "conn", None)
    if conn is None:
        conn = sqlite3.connect(DB, timeout=30, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.executescript(SCHEMA)
        _local.conn = conn
    return conn


def _count(key, n=1):
    with _mlock:
        METRICS[key] += n


@lru_cache(maxsize=512)
def _manifest(backup_id):
    rows = db().execute("SELECT chunk_hash FROM chunks WHERE backup_id=? "
                        "ORDER BY seq", (backup_id,)).fetchall()
    return tuple(r[0] for r in rows)


@app.post("/backup/<user>/<name>")
def backup(user, name):
    t0 = time.perf_counter()
    _count("requests_total")
    backup_id = uuid.uuid4().hex
    stream = request.stream
    size, seq, new_chunks, whole = 0, 0, 0, []
    conn = db()
    try:
        while True:
            piece = stream.read(CHUNK)
            if not piece:
                break
            h = sha256(piece)
            whole.append(h)
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT refs FROM blobs WHERE chunk_hash=?",
                               (h,)).fetchone()
            if row:
                conn.execute("UPDATE blobs SET refs=refs+1 WHERE chunk_hash=?", (h,))
                _count("chunks_deduped")
            else:
                blob = encrypt(KEY, zlib.compress(piece, 6), aad=h.encode())
                STORE.put(h, blob)
                conn.execute("INSERT INTO blobs VALUES(?,1)", (h,))
                _count("bytes_stored", len(blob))
                new_chunks += 1
            conn.execute("INSERT INTO chunks VALUES(?,?,?)", (backup_id, seq, h))
            conn.execute("COMMIT")
            size += len(piece)
            seq += 1
        conn.execute("INSERT INTO backups VALUES(?,?,?,?,?,?)",
                     (backup_id, user, name, size, sha256("".join(whole).encode()),
                      time.time()))
    except Exception as exc:  # roll back and report, never leave half a backup
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        _count("errors_total")
        log_event(log, "backup_failed", endpoint="backup", error=str(exc))
        abort(500)
    _count("bytes_in", size)
    ms = (time.perf_counter() - t0) * 1000
    log_event(log, "backup", endpoint="backup", user=user, bytes=size,
              chunks=seq, new_chunks=new_chunks, ms=round(ms, 1))
    return {"id": backup_id, "chunks": seq, "new_chunks": new_chunks}, 201


@app.get("/restore/<user>/<name>")
def restore(user, name):
    t0 = time.perf_counter()
    _count("requests_total")
    row = db().execute("SELECT id FROM backups WHERE user=? AND name=? "
                       "ORDER BY ts DESC LIMIT 1", (user, name)).fetchone()
    if not row:
        abort(404)
    hashes = _manifest(row[0])

    def generate():  # stream chunk by chunk instead of building one big file
        for h in hashes:
            plain = zlib.decompress(decrypt(KEY, STORE.get(h), aad=h.encode()))
            yield plain

    log_event(log, "restore", endpoint="restore", user=user, chunks=len(hashes),
              ms=round((time.perf_counter() - t0) * 1000, 1))
    return Response(generate(), mimetype="application/octet-stream")


@app.post("/scrub")
def scrub():
    """Integrity check of every stored chunk (run nightly, not per upload)."""
    bad = []
    for (h,) in db().execute("SELECT chunk_hash FROM blobs").fetchall():
        try:
            plain = zlib.decompress(decrypt(KEY, STORE.get(h), aad=h.encode()))
            if sha256(plain) != h:
                bad.append(h)
        except Exception:
            bad.append(h)
    log_event(log, "scrub", checked="all", corrupt=len(bad))
    return {"corrupt": bad}


@app.get("/")
def home():
    rows = "".join(f"<tr><td>{k}</td><td>{v}</td></tr>" for k, v in METRICS.items())
    return (f"<html><head><title>SecureVault v2</title></head><body style='font-family:Arial;margin:40px'>"
            f"<h1>SecureVault v2 &ndash; Trillium Backup and Recovery</h1>"
            f"<p>Status: <b style='color:green'>running</b> &middot; Encryption: AES-256-GCM &middot; "
            f"Chunk size: 1 MiB &middot; Deployed on Render (cloud PaaS)</p>"
            f"<h3>Live metrics</h3><table border=1 cellpadding=6 style='border-collapse:collapse'>{rows}</table>"
            f"<p>Endpoints: POST /backup/&lt;user&gt;/&lt;name&gt; &middot; GET /restore/&lt;user&gt;/&lt;name&gt; &middot; "
            f"GET /health &middot; GET /metrics &middot; POST /scrub</p></body></html>")


@app.get("/health")
def health():
    db().execute("SELECT 1")
    return {"status": "ok", "version": "v2"}


@app.get("/metrics")
def metrics():
    lines = [f"securevault_{k} {v}" for k, v in METRICS.items()]
    return Response("\n".join(lines) + "\n", mimetype="text/plain")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8002"))
    app.run(host="0.0.0.0", port=port, threaded=True)
