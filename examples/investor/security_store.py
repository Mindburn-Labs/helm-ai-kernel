"""SQLite storage for owner passkey settings and single-use attempts."""
from contextlib import contextmanager
import secrets
import time

LEASE_SECONDS = 120
MAX_ATTEMPTS = 16


SCHEMA_VERSION = 1
INITIALIZED = "security.initialized"


class SecurityStateError(RuntimeError):
    """The initialized security state is missing or inconsistent."""


SCHEMA = (
    """CREATE TABLE owner_security (
        owner TEXT PRIMARY KEY,
        revision INTEGER NOT NULL DEFAULT 0,
        enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
        user_handle BLOB, credential_id BLOB, public_key BLOB,
        sign_count INTEGER, rp_id TEXT, registered_at INTEGER,
        CHECK ((credential_id IS NULL AND enabled = 0 AND user_handle IS NULL
                AND public_key IS NULL AND sign_count IS NULL AND rp_id IS NULL
                AND registered_at IS NULL)
            OR (credential_id IS NOT NULL AND user_handle IS NOT NULL
                AND public_key IS NOT NULL AND sign_count IS NOT NULL
                AND sign_count >= 0 AND rp_id IS NOT NULL AND registered_at IS NOT NULL))
    )""",
    """CREATE TABLE owner_challenges (
        id TEXT PRIMARY KEY, challenge BLOB NOT NULL CHECK (length(challenge) = 32),
        kind TEXT NOT NULL, owner TEXT NOT NULL, revision INTEGER NOT NULL,
        origin TEXT NOT NULL, rp_id TEXT NOT NULL, expires_at INTEGER NOT NULL,
        credential_id BLOB, order_id TEXT, approve INTEGER, user_handle BLOB,
        CHECK ((kind = 'register' AND user_handle IS NOT NULL AND credential_id IS NULL
                AND order_id IS NULL AND approve IS NULL)
            OR (kind = 'review' AND user_handle IS NULL AND credential_id IS NOT NULL
                AND order_id IS NOT NULL AND approve IS NOT NULL AND approve IN (0, 1)))
    )""",
    """CREATE UNIQUE INDEX owner_registration_lease
        ON owner_challenges(owner) WHERE kind = 'register'""",
    """CREATE INDEX owner_challenge_lookup ON owner_challenges(owner)""",
    """CREATE TABLE owner_verifications (
        order_id TEXT PRIMARY KEY, approve INTEGER NOT NULL CHECK (approve IN (0, 1)),
        verified_at INTEGER NOT NULL, key_ref TEXT NOT NULL
    )""",
)
SCHEMA_OBJECTS = {
    statement.split()[statement.split().index(kind.upper()) + 1]: (kind, statement)
    for statement in SCHEMA
    for kind in ("table", "index")
    if statement.startswith(("CREATE " + kind.upper(), "CREATE UNIQUE " + kind.upper()))
}


def schema_version(db):
    return db.execute("PRAGMA user_version").fetchone()[0]


def existing_schema(db):
    names = tuple(SCHEMA_OBJECTS)
    placeholders = ",".join("?" for _ in names)
    entries = db.execute(
        f"SELECT name,type,sql FROM sqlite_schema WHERE name IN ({placeholders})", names,
    )
    return {name: (kind, statement) for name, kind, statement in entries}


def migrate(db, *, initialized=False):
    with write(db):
        version = schema_version(db)
        if version == 0 and not initialized and not existing_schema(db):
            for statement in SCHEMA:
                db.execute(statement)
            db.execute("INSERT INTO owner_security (owner) VALUES ('owner')")
            db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        owner(db)


@contextmanager
def write(db):
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.commit()
    except BaseException:
        db.rollback()
        raise


def owner(db, name="owner"):
    if schema_version(db) != SCHEMA_VERSION or existing_schema(db) != SCHEMA_OBJECTS:
        raise SecurityStateError("Security schema is unavailable")
    rows = db.execute("SELECT * FROM owner_security").fetchall()
    if len(rows) != 1 or rows[0]["owner"] != name:
        raise SecurityStateError("Owner security state is unavailable")
    row = rows[0]
    if (type(row["revision"]) is not int or row["revision"] < 0
        or type(row["enabled"]) is not int or row["enabled"] not in (0, 1)):
        raise SecurityStateError("Invalid owner settings")
    fields = ("user_handle", "credential_id", "public_key", "sign_count", "rp_id", "registered_at")
    if all(row[field] is None for field in fields) and not row["enabled"]:
        return row
    if (not all(isinstance(row[field], bytes) and row[field] for field in fields[:3])
        or not all(type(row[field]) is int and row[field] >= 0 for field in ("sign_count", "registered_at"))
        or not isinstance(row["rp_id"], str) or not row["rp_id"]):
        raise SecurityStateError("Invalid owner credential state")
    return row


def new_attempt(kind, state, origin, rp_id, *, order=None, approve=None):
    return dict(
        id=secrets.token_urlsafe(24), challenge=secrets.token_bytes(32), kind=kind,
        owner=state["owner"], revision=state["revision"], origin=origin, rp_id=rp_id,
        expires_at=int(time.time()) + LEASE_SECONDS, order_id=order, approve=approve,
        credential_id=state["credential_id"] if kind == "review" else None,
        user_handle=secrets.token_bytes(32) if kind == "register" else None,
    )


def issue(db, challenge):
    db.execute("DELETE FROM owner_challenges WHERE expires_at<=?", (int(time.time()),))
    if db.execute("SELECT count(*) FROM owner_challenges WHERE owner=?",
                  (challenge["owner"],)).fetchone()[0] >= MAX_ATTEMPTS:
        return False
    inserted = db.execute("""
        INSERT INTO owner_challenges
            (id,challenge,kind,owner,revision,origin,rp_id,expires_at,
             credential_id,order_id,approve,user_handle)
        VALUES (:id,:challenge,:kind,:owner,:revision,:origin,:rp_id,:expires_at,
                :credential_id,:order_id,:approve,:user_handle)
        ON CONFLICT(owner) WHERE kind='register' DO NOTHING
    """, challenge)
    return inserted.rowcount == 1


def take(db, id, *, kind, name="owner"):
    args = (id, kind, name)
    match = "WHERE id=? AND kind=? AND owner=?"
    row = db.execute("SELECT * FROM owner_challenges " + match, args).fetchone()
    if row is not None:
        db.execute("DELETE FROM owner_challenges " + match, args)
    return row


def invalidate(db, name):
    db.execute("DELETE FROM owner_challenges WHERE owner=?", (name,))


def evidence(db, order):
    return db.execute("SELECT * FROM owner_verifications WHERE order_id=?", (order,)).fetchone()
