import unittest

from demo_fixture import SamplePasskey, demo_site, seed_pending, stored


class ProjectionTests(unittest.TestCase):
    def test_verified_evidence_is_owner_only_and_initial_bytes_are_unchanged(self):
        with demo_site() as site:
            seed_pending(site, "approved", "rejected", "pending")
            before = stored(site, "SELECT id,details,receipt,proof FROM refunds ORDER BY id")
            key = SamplePasskey()
            key.enroll(site)
            for order, approve in (("approved", True), ("rejected", False)):
                response = site.owner.post("/review", json=key.review(site, order, approve)).raise_for_status().json()
                self.assertEqual(set(response["passkey"]), {"verified", "verified_at", "key_ref"})
                self.assertTrue(response["passkey"]["verified"])
                self.assertRegex(response["passkey"]["key_ref"], "^[0-9a-f]{12}$")
                self.assertNotIn("passkey", site.tool("refund_status", order_id=order))
            records = {row["id"]: row for row in site.owner.get("/activity").json()["rows"]}
            self.assertNotIn("passkey", records["pending"])
            self.assertTrue(records["approved"]["passkey"]["verified"])
            self.assertTrue(records["rejected"]["passkey"]["verified"])
            self.assertEqual(stored(site, "SELECT id,details,receipt,proof FROM refunds ORDER BY id"), before)
