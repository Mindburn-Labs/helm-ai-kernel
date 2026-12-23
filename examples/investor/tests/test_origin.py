import unittest

from demo_origin import origin_config


class OriginTests(unittest.TestCase):
    def test_exact_origins(self):
        for origin, rp in (
            ("http://localhost:18750", "localhost"),
            ("https://portal.example.test:8443", "portal.example.test"),
            ("http://demo.example.test", None),
            ("https://127.0.0.1:8443", None),
            ("http://[::1]:8000", None),
        ):
            with self.subTest(origin=origin):
                self.assertEqual(origin_config(origin), (origin, rp))

    def test_invalid_origins(self):
        for origin in (
            "localhost", "https://x.test/", "https://x.test?", "https://x.test#",
            "https://owner@x.test", "https://x.test:", "https://x.test:99999",
            "https://x.test\n", "https://a..test", "http://127.001",
        ):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                origin_config(origin)
