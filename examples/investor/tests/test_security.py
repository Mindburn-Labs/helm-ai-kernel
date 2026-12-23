from concurrent.futures import ThreadPoolExecutor
import unittest

from demo_fixture import SamplePasskey, demo_site, stored


class SecurityTests(unittest.TestCase):
    def test_owner_auth_exact_origin_header_and_strict_json(self):
        with demo_site() as site:
            self.assertEqual(site.employee.get("/security").status_code, 401)
            self.assertEqual(site.owner.get("/security", headers={"Host": "invalid.test"}).status_code, 403)
            for headers in ({"Origin": "https://invalid.test"}, {"X-Helm-Owner": "0"}):
                self.assertEqual(site.owner.post("/security/register/begin", headers=headers,
                                                json={"revision": 0}).status_code, 403)
            for body in ({"revision": True}, {"revision": 0, "private": "synthetic"},
                         {"revision": "0"}, {"revision": 0, "blob": "a" * 33000}):
                with self.subTest(body_keys=body.keys()):
                    response = site.owner.post("/security/register/begin", json=body)
                    self.assertEqual(response.status_code, 422)
                    self.assertEqual(response.json(), {"detail": "invalid_body"})

    def test_registration_reservation_finish_restart_and_remove(self):
        with demo_site() as site:
            key = SamplePasskey()

            def begin():
                return site.owner.post("/security/register/begin", json={"revision": 0})

            with ThreadPoolExecutor(2) as pool:
                results = list(pool.map(lambda _: begin(), range(2)))
            self.assertEqual(sorted(r.status_code for r in results), [200, 409])
            attempt = next(r.json() for r in results if r.is_success)
            finish = dict(attempt=attempt["attempt"], credential=key.registration(attempt["publicKey"], site.origin))
            registered = site.owner.post("/security/register/finish", json=finish).raise_for_status().json()
            self.assertEqual(set(registered), {"registered", "registered_at", "enabled", "revision", "available", "reason"})
            self.assertFalse(registered["enabled"])
            self.assertEqual(site.owner.post("/security/register/finish", json=finish).status_code, 403)
            site.restart()
            self.assertEqual(site.owner.get("/security").json(), registered)
            removed = site.owner.post("/security/remove", json={"revision": registered["revision"]}).raise_for_status().json()
            self.assertFalse(removed["enabled"])
            self.assertFalse(removed["registered"])
            self.assertEqual(stored(site, "SELECT user_handle, credential_id, rp_id FROM owner_security"),
                             [(None, None, None)])

    def test_conflicting_registration_ids_consume_the_lease(self):
        with demo_site() as site:
            key = SamplePasskey()
            begin = site.owner.post("/security/register/begin", json={"revision": 0}).raise_for_status().json()
            correct = key.registration(begin["publicKey"], site.origin)
            different_id = "c3ludGhldGlj"
            conflicting = dict(correct, id=different_id, rawId=different_id)
            response = site.owner.post("/security/register/finish", json=dict(
                attempt=begin["attempt"], credential=conflicting))
            self.assertEqual(response.status_code, 403)
            self.assertEqual(response.json(), {"detail": "verification_denied"})
            self.assertEqual(stored(site, "SELECT count(*) FROM owner_challenges"), [(0,)])
            self.assertFalse(site.owner.get("/security").json()["registered"])
            self.assertEqual(site.owner.post("/security/register/finish", json=dict(
                attempt=begin["attempt"], credential=correct)).status_code, 403)
            self.assertTrue(SamplePasskey().enroll(site, enabled=False)["registered"])

    def test_expired_and_failed_reservations_cannot_finish_or_clear_winner(self):
        with demo_site() as site:
            key = SamplePasskey()
            begin = lambda: site.owner.post("/security/register/begin", json={"revision": 0}).raise_for_status().json()
            old = begin()
            stored(site, "UPDATE owner_challenges SET expires_at=0")
            new = begin()
            for attempt, flags in ((old, 0x45), (new, 0x41)):
                body = dict(attempt=attempt["attempt"], credential=key.registration(attempt["publicKey"], site.origin, flags=flags))
                self.assertEqual(site.owner.post("/security/register/finish", json=body).status_code, 403)
            self.assertFalse(site.owner.get("/security").json()["registered"])
            self.assertNotEqual(begin()["attempt"], old["attempt"])
