from contextlib import closing
import hashlib
import json
import sqlite3
import subprocess
import sys
import unittest

import httpx

from security_store import SecurityStateError, owner, schema_version

from demo_fixture import DEMO, WORK, SamplePasskey, assert_closed, demo_site, seed_pending, stored


def receipt_snapshot(site):
    return stored(site, "SELECT id,details,receipt,proof FROM refunds ORDER BY id")


class ApiTests(unittest.TestCase):
    def test_legacy_schema_without_source_survives_startup_and_restart(self):
        for source in (False, True):
            with self.subTest(source=source), demo_site(start=False) as site:
                with closing(sqlite3.connect(site.data / "refunds.db")) as db, db:
                    suffix = ", source TEXT DEFAULT 'Employee MCP'" if source else ""
                    db.execute("""CREATE TABLE refunds (
                        id TEXT PRIMARY KEY, customer TEXT, cents INTEGER, threshold INTEGER, status TEXT,
                        created INTEGER, reviewed INTEGER, receipt TEXT, proof TEXT, details TEXT)
                    """.rstrip()[:-1] + suffix + ")")
                    db.execute("""INSERT INTO refunds
                        (id,customer,cents,threshold,status,created,receipt,proof,details)
                        VALUES ('older','Sample Person',10000,10000,'Needs review',1,'receipt','hash','details')""")
                site.start()
                self.assertEqual(site.owner.get("/activity").json()["rows"][0]["source"], "Employee MCP")
                self.assertEqual(site.owner.get("/security").json()["revision"], 0)
                site.restart()
                self.assertEqual(receipt_snapshot(site), [("older", "details", "receipt", "hash")])

    def test_proof_validation_presence_verification_counter_expiry_and_stale_tabs(self):
        with demo_site() as site:
            orders = ("zero-one", "zero-two", "counter", "pending", "control")
            seed_pending(site, *orders)
            key = SamplePasskey()
            status = key.enroll(site)
            for order in orders[:2]:
                response = site.owner.post("/review", json=key.review(site, order, True, counter=0))
                self.assertEqual(response.status_code, 200)
            response = site.owner.post("/review", json=key.review(site, "counter", True, counter=9))
            self.assertEqual(response.status_code, 200)
            for options in ({"flags": 4, "counter": 10}, {"flags": 1, "counter": 10}, {"counter": 9}, {"counter": 0}):
                with self.subTest(options=options):
                    self.assertEqual(site.owner.post("/review", json=key.review(
                        site, "pending", True, **options)).status_code, 403)

            for binding in ("origin", "rp", "challenge", "handle", "signature"):
                with self.subTest(binding=binding):
                    proposal = dict(order="pending", approve=True)
                    begin = site.owner.post("/review/begin", json=proposal).raise_for_status().json()
                    options = dict(begin["publicKey"])
                    exact_origin = site.origin
                    if binding == "origin":
                        exact_origin = "https://elsewhere.example.test"
                    elif binding == "rp":
                        options["rpId"] = "elsewhere.example.test"
                    elif binding == "challenge":
                        options["challenge"] = "c3ludGhldGlj"
                    credential = key.assertion(options, exact_origin, counter=10)
                    if binding == "handle":
                        credential["response"]["userHandle"] = "c3ludGhldGlj"
                    elif binding == "signature":
                        credential["response"]["signature"] = "c3ludGhldGlj"
                    proposal.update(revision=begin["revision"], attempt=begin["attempt"], credential=credential)
                    self.assertEqual(site.owner.post("/review", json=proposal).status_code, 403)
            expired = key.review(site, "pending", True, counter=10)
            stored(site, "UPDATE owner_challenges SET expires_at=0 WHERE id=?", (expired["attempt"],))
            self.assertEqual(site.owner.post("/review", json=expired).status_code, 403)
            control = key.review(site, "control", True, counter=10)
            self.assertEqual(site.owner.post("/review", json=control).status_code, 200)
            self.assertEqual(site.owner.post("/review", json=control).status_code, 409)
            stale = key.review(site, "pending", True, counter=11)
            updated = site.owner.post("/security/setting", json=dict(revision=status["revision"], enabled=False)).json()
            self.assertEqual(site.owner.post("/review", json=stale).status_code, 409)
            site.owner.post("/security/remove", json={"revision": updated["revision"]}).raise_for_status()
            replacement = SamplePasskey()
            replacement.enroll(site)
            self.assertEqual(site.owner.post("/review", json=stale).status_code, 409)
            self.assertEqual(site.tool("refund_status", order_id="pending")["status"], "Needs review")
            self.assertEqual(site.owner.post("/review", json=replacement.review(site, "pending", False)).status_code, 200)

    def test_lost_security_state_fails_closed_during_review_and_restart(self):
        for loss in (
            "DELETE FROM owner_security",
            "DROP TABLE owner_challenges",
            "ALTER TABLE owner_verifications RENAME COLUMN key_ref TO wrong_column",
            "UPDATE owner_security SET public_key=NULL",
        ):
            with self.subTest(loss=loss), demo_site() as site:
                seed_pending(site, "at-risk")
                SamplePasskey().enroll(site)
                decision = {"order": "at-risk", "approve": False}
                self.assertEqual(site.owner.post("/review", json=decision).status_code, 403)
                with closing(sqlite3.connect(site.data / "refunds.db")) as db, db:
                    db.execute("PRAGMA ignore_check_constraints=ON")
                    db.execute(loss)
                for route in ("/review/begin", "/review"):
                    response = site.owner.post(route, json=decision)
                    self.assertEqual(response.status_code, 503)
                    self.assertEqual(response.json(), {"detail": "security_unavailable"})
                self.assertEqual(stored(site, "SELECT status,reviewed FROM refunds"),
                                 [("Needs review", None)])
                self.assertFalse(may_resume_rollback(site.data / "refunds.db"))
                with self.assertRaisesRegex(AssertionError, "did not become ready"):
                    site.restart()
                assert_closed(*site.standard_ports)
                self.assertEqual(stored(site, "SELECT status,reviewed FROM refunds"),
                                 [("Needs review", None)])

    def test_initialized_directory_cannot_recreate_a_lost_database(self):
        with demo_site() as site:
            seed_pending(site, "at-risk")
            SamplePasskey().enroll(site)
            site.stop()
            db = site.data / "refunds.db"
            saved = site.data / "saved.db"
            db.rename(saved)
            with self.assertRaisesRegex(AssertionError, "did not become ready"):
                site.start(ports=site.standard_ports)
            self.assertFalse(db.exists())
            self.assertFalse(may_resume_rollback(db))
            saved.rename(db)
            site.start(ports=site.standard_ports)
            self.assertTrue(site.owner.get("/security").json()["enabled"])
            self.assertEqual(stored(site, "SELECT status,reviewed FROM refunds"),
                             [("Needs review", None)])

    def test_ip_origin_retains_protection_and_allows_explicit_disable_or_remove(self):
        for action in ("setting", "remove"):
            with self.subTest(action=action), demo_site() as site:
                seed_pending(site, "test-ip")
                key = SamplePasskey()
                initial = key.enroll(site)
                proof = key.review(site, "test-ip", True)
                site.restart(origin=site.url)
                self.assertEqual(site.owner.get("/activity").status_code, 200)
                state = site.owner.get("/security").raise_for_status().json()
                self.assertTrue(state["enabled"])
                self.assertFalse(state["available"])
                self.assertEqual(state["reason"], "unsupported_origin")
                self.assertEqual(site.owner.post("/security/register/begin", json={"revision": state["revision"]}).status_code, 409)
                self.assertEqual(site.owner.post("/review/begin", json={"order": "test-ip", "approve": True}).status_code, 409)
                self.assertEqual(site.owner.post("/review", json=proof).status_code, 409)
                self.assertEqual(site.tool("refund_status", order_id="test-ip")["status"], "Needs review")
                body = {"revision": initial["revision"]}
                if action == "setting":
                    body["enabled"] = False
                off = site.owner.post("/security/" + action, json=body).raise_for_status().json()
                self.assertFalse(off["enabled"])
                self.assertEqual(off["registered"], action == "setting")

    def test_public_origin_and_changed_rp_with_asgi_only(self):
        with demo_site() as site:
            key = SamplePasskey()
            status = key.enroll(site)
            site.stop()
            site.origin = "https://portal.example.test:8443"
            command = """
import asyncio
import sys
from pathlib import Path
import httpx

sys.path.insert(0, sys.argv[1])
import app

async def check():
    assert app.rp_id == "portal.example.test"
    auth = ("owner", (Path(app.data) / "owner").read_text())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),
                                 base_url=app.origin, auth=auth, trust_env=False) as client:
        security = (await client.get("/security")).raise_for_status().json()
        assert security["enabled"] and not security["available"]
        assert security["reason"] == "different_site"
        response = await client.post("/security/setting", headers={"Origin": app.origin, "X-Helm-Owner": "1"},
                                     json={"revision": security["revision"], "enabled": False})
        response.raise_for_status()

asyncio.run(check())
"""
            subprocess.run([sys.executable, "-B", "-c", command, str(DEMO)], check=True,
                           cwd=site.data, env=site.env(kernel_port=site.standard_ports[1]), timeout=10)
            self.assertEqual(stored(site, "SELECT revision,enabled,rp_id FROM owner_security"),
                             [(status["revision"] + 1, 0, "localhost")])

    def test_kernel_threshold_receipt_and_employee_compatibility(self):
        with demo_site(kernel=True) as site:
            self.assertEqual(site.tool("refund_policy")["auto_approve_strictly_under_usd"], "100.00")
            self.assertEqual(site.refund("under", "99.99")["status"], "Automatic")
            equal = site.refund("equal")
            self.assertEqual(equal["status"], "Needs review")
            self.assertEqual(site.refund("equal"), equal)
            self.assertEqual(site.refund("over", "100.01")["status"], "Needs review")
            before = receipt_snapshot(site)
            self.assertEqual(site.employee.get("/activity").status_code, 401)
            self.assertEqual(site.employee.post("/review", json={"order": "equal", "approve": True}).status_code, 401)
            self.assertEqual(site.owner.post("/mcp", json={}).status_code, 401)
            self.assertTrue(site.owner.post("/connect", json={}).raise_for_status().json()["employeeToken"])
            self.assertEqual(site.owner.post("/rule", json={"usd": "105"}).status_code, 200)
            self.assertEqual(site.tool("refund_policy")["auto_approve_strictly_under_usd"], "105.00")
            key = SamplePasskey()
            status = key.enroll(site)
            for order, approve in (("equal", True), ("over", False)):
                site.owner.post("/review", json=key.review(site, order, approve)).raise_for_status()
            site.owner.post("/security/remove", json={"revision": status["revision"]}).raise_for_status()
            self.assertEqual(receipt_snapshot(site), before)
            for _, details, _, proof in before:
                verification = site.kernel_client.post("/api/demo/verify", json=dict(
                    receipt=json.loads(details)["receipt"], expected_receipt_hash=proof))
                self.assertIs(verification.raise_for_status().json()["valid"], True)


def backup_database(site):
    path = site.data / "refunds.db"
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as source:
        with closing(sqlite3.connect(site.data / "backup.db")) as backup:
            source.backup(backup)
            if backup.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise AssertionError("Backup integrity failed")
            with closing(sqlite3.connect(site.data / "restore.db")) as restored:
                backup.backup(restored)
                if restored.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                    raise AssertionError("Restore integrity failed")
                if schema_version(source) != schema_version(restored):
                    raise AssertionError("Restore changed the security schema version")
                tables = source.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                for (table,) in tables:
                    if table not in ("refunds", "owner_security", "owner_verifications", "owner_challenges"):
                        raise AssertionError("Unexpected demo table")
                    query = f"SELECT * FROM {table} ORDER BY rowid"
                    if source.execute(query).fetchall() != restored.execute(query).fetchall():
                        raise AssertionError("Restore changed demo state")


def may_resume_rollback(path):
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                return False
            db.row_factory = sqlite3.Row
            return owner(db)["enabled"] == 0
    except (sqlite3.Error, SecurityStateError):
        return False


class RolloutTests(unittest.TestCase):
    def test_rollout_pauses_both_targets_and_refuses_unsafe_rollback(self):
        public_origin = "https://public.example.test:8443"
        with demo_site(kernel=True, start=False) as local, demo_site(
            kernel=True, origin=public_origin, start=False
        ) as public:
            for site, limit in ((local, "11000"), (public, "17000")):
                (site.data / "limit").write_text(limit)
                # Recreate the pre-passkey database with real signed receipts and only the refunds table.
                with demo_site(kernel=True, start=False) as source:
                    (source.data / "limit").write_text(limit)
                    source.start()
                    source.refund("pending-" + limit, "200.00")
                    source.refund("completed-" + limit, "40.00")
                    before = receipt_snapshot(source)
                    source.stop()
                    # Keep the original kernel signer so the migrated receipts can still be verified.
                    (source.data / "state").rename(site.data / "state")
                    with closing(sqlite3.connect(site.data / "refunds.db")) as db, db:
                        db.execute("ATTACH DATABASE ? AS legacy", (str(source.data / "refunds.db"),))
                        db.execute(db.execute("SELECT sql FROM legacy.sqlite_master WHERE name='refunds'").fetchone()[0])
                        db.execute("INSERT INTO main.refunds SELECT * FROM legacy.refunds")
                backup_database(site)
                site.start(ports=site.standard_ports)
                key = SamplePasskey()
                key.enroll(site, enabled=(site is public))
                self.assertEqual(receipt_snapshot(site), before)
                site.stop()

            for site in (local, public):
                port = site.standard_ports[0]
                data, origin = site.data, site.origin
                limit = int((data / "limit").read_text())
                expected = receipt_snapshot(site)
                digest = self.candidate_snapshot()
                assert_closed(*local.standard_ports, *public.standard_ports)
                with httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=.5) as normal:
                    with self.assertRaises(httpx.ConnectError):
                        normal.post("/review", json={"order": f"pending-{limit}", "approve": True})
                    backup_database(site)
                    site.start(read_only=True, excluded=(*local.standard_ports, *public.standard_ports))
                    probe = site.ports
                    self.assertFalse(set(probe) & {*local.standard_ports, *public.standard_ports})
                    assert_closed(port)
                    state = site.owner.get("/security").raise_for_status().json()
                    activity = site.owner.get("/activity").raise_for_status().json()
                    self.assertTrue(state["registered"])
                    self.assertEqual(state["enabled"], site is public)
                    self.assertEqual(activity["limit"], limit)
                    self.assertEqual(len(activity["rows"]), 2)
                    self.assertEqual(site.tool("refund_policy")["auto_approve_strictly_under_usd"], f"{limit / 100:.2f}")
                    self.assertEqual(site.employee.get("/security").status_code, 401)
                    self.assertEqual(receipt_snapshot(site), expected)
                    for _, details, _, proof in expected:
                        check = site.kernel_client.post("/api/demo/verify", json=dict(
                            receipt=json.loads(details)["receipt"], expected_receipt_hash=proof))
                        self.assertIs(check.raise_for_status().json()["valid"], True)
                    with self.assertRaises(ValueError):
                        site.owner.post("/review", json={"order": f"pending-{limit}", "approve": True})
                    with self.assertRaises(httpx.ConnectError):
                        normal.post("/review", json={"order": f"pending-{limit}", "approve": True})
                    assert_closed(port)
                    site.stop()
                    assert_closed(*probe)
                self.assertEqual(self.candidate_snapshot(), digest)
                self.assertEqual((site.data, site.origin), (data, origin))
                site.start(ports=site.standard_ports)
                self.assertEqual(site.owner.get("/security").json(), state)
                self.assertEqual(site.owner.get("/activity").json(), activity)
                self.assertEqual(receipt_snapshot(site), expected)
                site.stop()
                self.assertEqual(may_resume_rollback(data / "refunds.db"), site is local)
                self.assertFalse(may_resume_rollback(data / "unreadable.db"))
            local.start(ports=local.standard_ports)
            self.assertEqual(len(local.owner.get("/activity").json()["rows"]), 2)
            assert_closed(*public.standard_ports)

    @staticmethod
    def candidate_snapshot():
        root = WORK / "examples/investor"
        paths = sorted(path for path in root.rglob("*")
                       if path.is_file() and "__pycache__" not in path.parts)
        return {str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}
