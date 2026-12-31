from concurrent.futures import ThreadPoolExecutor
import unittest

from demo_fixture import SamplePasskey, demo_site, seed_pending, stored


class ReviewTests(unittest.TestCase):
    def test_legacy_and_strict_protected_actions(self):
        with demo_site() as site:
            seed_pending(site, "legacy", "first", "second")
            legacy = {"order": "legacy", "approve": False}
            self.assertEqual(site.owner.post("/review", json=legacy).json()["status"], "Rejected")
            key = SamplePasskey()
            key.enroll(site)
            for body, status in (
                ({"order": "first", "approve": True}, 403),
                ({"order": "first", "approve": 1}, 422),
                ({"order": "first", "approve": True, "passkey": True}, 422),
            ):
                self.assertEqual(site.owner.post("/review", json=body).status_code, status)
            proof = key.review(site, "first", True)
            self.assertEqual(site.owner.post("/review", json=dict(proof, order="second")).status_code, 403)
            self.assertEqual(site.owner.post("/review", json=proof).status_code, 403)
            proof = key.review(site, "first", True)
            self.assertEqual(site.owner.post("/review", json=dict(proof, approve=False)).status_code, 403)
            proof = key.review(site, "first", True)
            with ThreadPoolExecutor(2) as pool:
                results = list(pool.map(lambda _: site.owner.post("/review", json=proof), range(2)))
            self.assertEqual(sorted(r.status_code for r in results), [200, 409])
            self.assertEqual(site.owner.post("/review", json=key.review(site, "second", False)).json()["status"], "Rejected")

    def test_storage_failure_rolls_back_status_counter_and_evidence(self):
        with demo_site() as site:
            seed_pending(site, "rollback")
            key = SamplePasskey()
            key.enroll(site)
            proof = key.review(site, "rollback", True)
            stored(site, """CREATE TRIGGER fail_verify BEFORE INSERT ON owner_verifications
                   BEGIN SELECT RAISE(ABORT, 'synthetic write failure'); END""")
            self.assertEqual(site.owner.post("/review", json=proof).status_code, 500)
            self.assertEqual(stored(site, "SELECT status, reviewed FROM refunds"), [("Needs review", None)])
            self.assertEqual(stored(site, "SELECT sign_count FROM owner_security"), [(0,)])
            self.assertEqual(stored(site, "SELECT count(*) FROM owner_verifications"), [(0,)])
            stored(site, "DROP TRIGGER fail_verify")
            self.assertEqual(site.owner.post("/review", json=key.review(site, "rollback", True)).status_code, 200)
