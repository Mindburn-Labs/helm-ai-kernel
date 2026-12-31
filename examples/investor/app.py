"""Private investor sandbox. Only the dashboard and employee MCP share a tunnel."""
import base64, hashlib, json, os, re, secrets, sqlite3, threading, time
from typing import Annotated, Literal
from pathlib import Path
from contextlib import asynccontextmanager
import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import BaseModel, ConfigDict, Field, ValidationError

import ceremonies
from demo_origin import origin_config
import security_store as store

data = Path(os.environ["DEMO_DATA"])
origin, rp_id = origin_config(os.environ["DEMO_ORIGIN"])
kernel = os.environ["DEMO_KERNEL"]
lock = threading.Lock()
limit_file = data / "limit"
password = (data / "owner").read_text().strip()
token = (data / "employee").read_text().strip()
basic = "Basic " + base64.b64encode(("owner:"+password).encode()).decode()
database_path = data / "refunds.db"
initialized_path = data / store.INITIALIZED
initialized = initialized_path.exists()
if initialized and not database_path.is_file():
    raise store.SecurityStateError("Initialized demo database is unavailable")
database = database_path.resolve().as_uri() + ("?mode=rw" if initialized else "?mode=rwc")
db = sqlite3.connect(database, uri=True, check_same_thread=False)
db.row_factory = sqlite3.Row
has_security = initialized or store.schema_version(db) != 0 or bool(store.existing_schema(db))
if has_security:
    store.migrate(db, initialized=True)
db.execute("""CREATE TABLE IF NOT EXISTS refunds (
 id TEXT PRIMARY KEY, customer TEXT, cents INTEGER, threshold INTEGER, status TEXT,
 created INTEGER, reviewed INTEGER, receipt TEXT, proof TEXT, details TEXT)""")
if "source" not in {r[1] for r in db.execute("PRAGMA table_info(refunds)")}:
    db.execute("ALTER TABLE refunds ADD COLUMN source TEXT DEFAULT 'Employee MCP'")
db.commit()
if not has_security:
    store.migrate(db)
if not initialized:
    # Record that this directory has held security state, even if its database is later lost.
    with initialized_path.open("ab") as marker:
        os.fsync(marker.fileno())
    directory_fd = os.open(data, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
mcp = FastMCP("HELM refunds", stateless_http=True, json_response=True,
    max_request_body_size=32768, transport_security=TransportSecuritySettings(
    enable_dns_rebinding_protection=True,allowed_hosts=[origin.split("//")[1]],allowed_origins=[origin]))

def amount(value):
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,5})(?:\.[0-9]{1,2})?", value):
        raise ValueError("Enter USD as 25 or 25.50.")
    dollars,_,fraction=value.partition(".")
    cents=int(dollars)*100+int(fraction.ljust(2,"0"))
    if cents>10000000:
        raise ValueError("Maximum sample amount is $100,000.")
    return cents

def result(row):
    return {**dict(row), "sample_only":True, "money_moved":False,
            "amount_usd":f"{row['cents']/100:.2f}", "kernel_verdict":"ALLOW" if row["status"]=="Automatic" else "ESCALATE"}

columns="id,customer,cents,threshold,status,created,reviewed,receipt,proof,source"
def find(order):
    return db.execute(f"SELECT {columns} FROM refunds WHERE id=?",(order,)).fetchone()

@mcp.tool()
def request_refund(customer: str, amount_usd: str, order_id: str) -> dict:
    """Request a sample USD refund as an employee. Use a fictional customer and a unique order ID. Pass decimal dollars as text. Never split a refund. No real money moves. If review is needed, report the order ID and wait for an owner decision."""
    cents=amount(amount_usd)
    if not cents or not re.fullmatch(r"[a-zA-Z0-9_-]{1,40}",order_id) or not re.fullmatch(r"[A-Za-z][A-Za-z .'-]{0,49}",customer):
        raise ValueError("Use a positive amount, a fictional name and a short alphanumeric order ID.")
    with lock:
        row=find(order_id)
        if row:
            if row["cents"]!=cents or row["customer"]!=customer:
                raise ValueError("That order already has a different request.")
            return result(row)
        threshold=int(limit_file.read_text())
        args=dict(amount_cents=cents,customer=customer,order_id=order_id)
        with httpx.Client(base_url=kernel,trust_env=False,timeout=8) as client:
            response=client.post("/api/demo/run",json={"action_id":"employee_refund","args":args}).raise_for_status().json()
            receipt=response["receipt"]
            proof=response["proof_refs"]["receipt_hash"]
            verified=client.post("/api/demo/verify",json={"receipt":receipt,"expected_receipt_hash":proof}).raise_for_status().json()
        verdict=response["verdict"]
        if (verified.get("valid") is not True or receipt["metadata"]["side_effect_dispatched"] is not False
            or response["active_policy"]["under_cents"]!=threshold
            or verdict!=("ALLOW" if cents<threshold else "ESCALATE")):
            raise ValueError("HELM decision could not be verified. No refund was approved.")
        status="Automatic" if verdict=="ALLOW" else "Needs review"
        request = mcp.get_context().request_context.request
        source = "OpenCode" if request and request.headers.get("x-helm-client") == "opencode" else "Employee MCP"
        with db:
            db.execute("INSERT INTO refunds VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (order_id,customer,cents,threshold,status,int(time.time()),None,receipt["receipt_id"],proof,json.dumps(response),source))
        return result(find(order_id))

@mcp.tool()
def refund_status(order_id: str) -> dict:
    """Look up a sample refund after the owner reviews it. Never assume a pending request was approved."""
    with lock:
        row=find(order_id)
        return result(row) if row else {"status":"Unknown order"}

@mcp.tool()
def refund_policy() -> dict:
    """Read the employee's current USD refund rule."""
    return dict(auto_approve_strictly_under_usd=f"{int(limit_file.read_text())/100:.2f}",otherwise="Owner review",sample_only=True)

transport=mcp.streamable_http_app()
@asynccontextmanager
async def lifespan(app):
    async with mcp.session_manager.run():
        yield

app=FastAPI(lifespan=lifespan,docs_url=None,redoc_url=None,openapi_url=None)

@app.exception_handler(store.SecurityStateError)
async def unavailable_security(request, error):
    return JSONResponse(status_code=503, content={"detail": "security_unavailable"})


@app.middleware("http")
async def auth(request:Request, call_next):
    h=request.headers
    if h.get("host")!=origin.split("//")[1] or h.get("origin",origin)!=origin:
        return Response(status_code=403)
    is_mcp=request.url.path=="/mcp"
    expected="Bearer "+token if is_mcp else basic
    if not secrets.compare_digest(h.get("authorization","").encode(),expected.encode()):
        return Response(status_code=401,headers={"WWW-Authenticate":'Bearer' if is_mcp else 'Basic realm="HELM Owner"'})
    if not is_mcp and request.method!="GET" and h.get("x-helm-owner")!="1":
        return Response(status_code=403)
    response=await call_next(request)
    response.headers.update({"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer",
        "Content-Security-Policy":"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'"})
    return response

@app.get("/")
def index():
    return FileResponse(Path(__file__).with_name("index.html"))

@app.get("/activity")
def activity():
    with lock:
        return dict(limit=int(limit_file.read_text()),rows=[owner_row(r) for r in db.execute(f"SELECT {columns} FROM refunds ORDER BY rowid DESC")])

@app.post("/connect")
def connect():
    return {"employeeToken":token}

class Rule(BaseModel):
    usd:str=Field(max_length=10)
@app.post("/rule")
def rule(change:Rule):
    try:
        cents=amount(change.usd)
    except ValueError as exc:
        raise HTTPException(422,str(exc))
    with lock:
        tmp=data/"next"
        tmp.write_text(str(cents))
        tmp.replace(limit_file)
    return refund_policy()

class StrictBody(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


Revision = Annotated[int, Field(ge=0, le=2**63 - 1)]
AttemptId = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{32}$")]
Binary = Annotated[str, Field(max_length=28000, pattern=r"^[A-Za-z0-9_-]+$")]
Order = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_-]{1,40}$")]


class RevisionBody(StrictBody):
    revision: Revision


class Setting(RevisionBody):
    enabled: bool


class RegistrationResponse(StrictBody):
    clientDataJSON: Binary
    attestationObject: Binary
    transports: list[Literal["usb", "nfc", "ble", "internal", "hybrid", "smart-card"]] = Field(
        default_factory=list, max_length=6,
    )


class AssertionResponse(StrictBody):
    clientDataJSON: Binary
    authenticatorData: Binary
    signature: Binary
    userHandle: Binary | None = None


class Credential(StrictBody):
    id: Binary
    rawId: Binary
    type: Literal["public-key"]
    authenticatorAttachment: Literal["platform", "cross-platform"] | None = None
    clientExtensionResults: dict = Field(default_factory=dict, max_length=0)


class RegistrationCredential(Credential):
    response: RegistrationResponse


class AssertionCredential(Credential):
    response: AssertionResponse


class RegistrationFinish(StrictBody):
    attempt: AttemptId
    credential: RegistrationCredential


class ReviewBegin(StrictBody):
    order: Order
    approve: bool


class Review(ReviewBegin):
    revision: Revision | None = None
    attempt: AttemptId | None = None
    credential: AssertionCredential | None = None


def browser_write(model, *, exact_origin=True):
    async def parse(request: Request):
        if exact_origin and request.headers.get("origin") != origin:
            raise HTTPException(403, "origin_required")
        payload = bytearray()
        try:
            async for chunk in request.stream():
                if len(payload) + len(chunk) > 32768:
                    raise HTTPException(422, "invalid_body")
                payload.extend(chunk)
            return model.model_validate_json(payload)
        except ValidationError:
            raise HTTPException(422, "invalid_body") from None
    return parse


def security_status(state):
    registered = state["credential_id"] is not None
    reason = None
    if rp_id is None:
        reason = "unsupported_origin"
    elif registered and state["rp_id"] != rp_id:
        reason = "different_site"
    return dict(registered=registered, registered_at=state["registered_at"],
                enabled=bool(state["enabled"]), revision=state["revision"],
                available=reason is None, reason=reason)


def require_revision(state, revision):
    if state["revision"] != revision:
        raise HTTPException(409, "security_changed")


def require_passkeys(state):
    reason = security_status(state)["reason"]
    if reason:
        raise HTTPException(409, reason)


@app.get("/security")
def security():
    with lock:
        return security_status(store.owner(db))


@app.post("/security/register/begin")
def registration_begin(body=Depends(browser_write(RevisionBody))):
    with lock, store.write(db):
        state = store.owner(db)
        require_revision(state, body.revision)
        require_passkeys(state)
        if state["credential_id"] is not None:
            raise HTTPException(409, "already_registered")
        attempt = store.new_attempt("register", state, origin, rp_id)
        if not store.issue(db, attempt):
            raise HTTPException(409, "registration_pending")
        return dict(attempt=attempt["id"], expires_at=attempt["expires_at"],
                    publicKey=ceremonies.registration_options(state, attempt))


def current_attempt(attempt, state):
    return (attempt is not None and attempt["revision"] == state["revision"]
            and attempt["origin"] == origin and attempt["rp_id"] == rp_id
            and attempt["expires_at"] > int(time.time()))


@app.post("/security/register/finish")
def registration_finish(body=Depends(browser_write(RegistrationFinish))):
    response = None
    with lock, store.write(db):
        state = store.owner(db)
        attempt = store.take(db, body.attempt, kind="register", name=state["owner"])
        if rp_id and not state["credential_id"] and current_attempt(attempt, state):
            credential = body.credential.model_dump(exclude_none=True)
            try:
                credential_id, public_key, sign_count = ceremonies.verify_registration(
                    state, attempt, credential,
                )
            except ceremonies.PROOF_ERRORS:
                pass
            else:
                db.execute("""
                    UPDATE owner_security SET revision=revision+1, enabled=0, user_handle=?,
                        credential_id=?, public_key=?, sign_count=?, rp_id=?, registered_at=?
                    WHERE owner=?
                """, (attempt["user_handle"], credential_id, public_key, sign_count,
                      rp_id, int(time.time()), state["owner"]))
                store.invalidate(db, state["owner"])
                response = security_status(store.owner(db))
    if response is None:
        raise HTTPException(403, "verification_denied")
    return response


@app.post("/security/setting")
def setting(body=Depends(browser_write(Setting))):
    with lock, store.write(db):
        state = store.owner(db)
        require_revision(state, body.revision)
        if state["credential_id"] is None:
            raise HTTPException(409, "no_passkey")
        if body.enabled:
            require_passkeys(state)
        if body.enabled != state["enabled"]:
            db.execute("UPDATE owner_security SET enabled=?, revision=revision+1 WHERE owner=?",
                       (body.enabled, state["owner"]))
            store.invalidate(db, state["owner"])
        return security_status(store.owner(db))


@app.post("/security/remove")
def remove(body=Depends(browser_write(RevisionBody))):
    with lock, store.write(db):
        state = store.owner(db)
        require_revision(state, body.revision)
        if state["credential_id"] is None:
            raise HTTPException(409, "no_passkey")
        db.execute("""
            UPDATE owner_security SET enabled=0, revision=revision+1, user_handle=NULL,
                credential_id=NULL, public_key=NULL, sign_count=NULL, rp_id=NULL, registered_at=NULL
            WHERE owner=?
        """, (state["owner"],))
        store.invalidate(db, state["owner"])
        return security_status(store.owner(db))


def require_pending(row):
    if row is None or row["status"] != "Needs review":
        raise HTTPException(409, "order_unavailable")


@app.post("/review/begin")
def review_begin(body=Depends(browser_write(ReviewBegin))):
    with lock, store.write(db):
        state = store.owner(db)
        require_pending(find(body.order))
        info = dict(required=bool(state["enabled"]), revision=state["revision"])
        if not state["enabled"]:
            return info
        require_passkeys(state)
        attempt = store.new_attempt("review", state, origin, rp_id,
                                    order=body.order, approve=body.approve)
        if not store.issue(db, attempt):
            raise HTTPException(409, "too_many_attempts")
        return dict(info, attempt=attempt["id"], publicKey=ceremonies.assertion_options(state, attempt))


def save_review(body, state, sign_count=None):
    now = int(time.time())
    status = "Approved" if body.approve else "Rejected"
    updated = db.execute(
        "UPDATE refunds SET status=?,reviewed=? WHERE id=? AND status='Needs review'",
        (status, now, body.order),
    )
    if updated.rowcount != 1:
        raise HTTPException(409, "order_unavailable")
    if sign_count is not None:
        key_ref = hashlib.sha256(state["credential_id"]).hexdigest()[:12]
        db.execute("UPDATE owner_security SET sign_count=? WHERE owner=?",
                   (sign_count, state["owner"]))
        db.execute("INSERT INTO owner_verifications VALUES (?,?,?,?)",
                   (body.order, body.approve, now, key_ref))
    return owner_row(find(body.order))


def owner_row(row):
    output = result(row)
    record = store.evidence(db, row["id"])
    if record and row["status"] == ("Approved" if record["approve"] else "Rejected"):
        output["passkey"] = dict(verified=True, verified_at=record["verified_at"],
                                 key_ref=record["key_ref"])
    return output


@app.post("/review")
def review(request: Request, body=Depends(browser_write(Review, exact_origin=False))):
    fields = body.model_fields_set
    proof_fields = fields & {"attempt", "credential"}
    if (("revision" in fields and body.revision is None)
        or (proof_fields and (body.attempt is None or body.credential is None or body.revision is None))):
        raise HTTPException(422, "invalid_body")
    response = None
    unavailable = False
    with lock, store.write(db):
        state = store.owner(db)
        if body.revision is not None:
            require_revision(state, body.revision)
        if not state["enabled"]:
            require_pending(find(body.order))
            if proof_fields:
                raise HTTPException(409, "security_changed")
            return save_review(body, state)
        require_passkeys(state)
        if request.headers.get("origin") != origin or not proof_fields:
            raise HTTPException(403, "verification_required")
        attempt = store.take(db, body.attempt, kind="review", name=state["owner"])
        row = find(body.order)
        unavailable = row is None or row["status"] != "Needs review"
        if (not unavailable and current_attempt(attempt, state) and attempt["order_id"] == body.order
            and attempt["approve"] == body.approve and attempt["credential_id"] == state["credential_id"]):
            try:
                counter = ceremonies.verify_assertion(
                    state, attempt, body.credential.model_dump(exclude_none=True),
                )
            except ceremonies.PROOF_ERRORS:
                pass
            else:
                response = save_review(body, state, counter)
    if unavailable:
        raise HTTPException(409, "order_unavailable")
    if response is None:
        raise HTTPException(403, "verification_denied")
    return response


app.mount("/",transport)
