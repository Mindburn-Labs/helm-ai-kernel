import unittest

from ceremonies import assertion_options, registration_options, verify_assertion


class CeremonyTests(unittest.TestCase):
    def setUp(self):
        self.owner = dict(owner="owner", credential_id=b"key", user_handle=b"handle")
        self.attempt = dict(rp_id="localhost", challenge=b"x" * 32, user_handle=b"candidate")

    def test_registration_requires_resident_key_and_verification(self):
        options = registration_options(self.owner, self.attempt)
        self.assertEqual(options["timeout"], 90000)
        self.assertEqual(options["user"]["id"], "Y2FuZGlkYXRl")
        self.assertEqual(options["attestation"], "none")
        self.assertEqual(options["authenticatorSelection"], {
            "residentKey": "required", "requireResidentKey": True, "userVerification": "required",
        })

    def test_assertion_limits_credential_and_requires_verification(self):
        options = assertion_options(self.owner, self.attempt)
        self.assertEqual(options["allowCredentials"], [{"id": "a2V5", "type": "public-key"}])
        self.assertEqual(options["userVerification"], "required")

    def test_wrong_credential_or_handle_is_rejected(self):
        for credential in (
            dict(id="other", rawId="a2V5", response={}),
            dict(id="a2V5", rawId="a2V5", response={"userHandle": "b3RoZXI"}),
        ):
            with self.subTest(credential=credential), self.assertRaises(ValueError):
                verify_assertion(self.owner, self.attempt, credential)
