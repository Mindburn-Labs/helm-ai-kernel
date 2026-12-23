import os
import unittest
from unittest.mock import patch

from demo_fixture import assert_closed, demo_site


class FixtureTests(unittest.TestCase):
    def test_exact_environment_maps_ignore_parent_secrets(self):
        names = ("DATABASE_URL", "HELM_MIGRATION_DATABASE_URL", "HTTP_PROXY", "HTTPS_PROXY",
                 "ALL_PROXY", "DEMO_DATA", "DEMO_ORIGIN", "DEMO_KERNEL", "HELM_SAMPLE_REFUND_LIMIT",
                 "HELM_EMPLOYEE_TOKEN")
        with patch.dict(os.environ, dict.fromkeys(names, "invalid-synthetic")), demo_site(start=False) as site:
            for name in ("owner", "employee"):
                self.assertEqual((site.data / name).stat().st_mode & 0o777, 0o600)
            site.origin = "https://public.example.test"
            minimal = dict(PATH="/usr/bin:/bin", HOME=str(site.data / "home"), TMPDIR=str(site.data))
            self.assertEqual(site.env(kernel_port=31000), dict(minimal, DEMO_DATA=str(site.data),
                             DEMO_ORIGIN=site.origin, DEMO_KERNEL="http://127.0.0.1:31000"))
            self.assertEqual(site.env(health_port=31001), dict(minimal, HELM_SAMPLE_REFUND_LIMIT=str(site.data / "limit"),
                             HELM_HEALTH_PORT="31001"))
            with self.assertRaises(ValueError):
                site.env(kernel_port=18771)
            site.data = site.data.parent / ".."
            with self.assertRaises(ValueError):
                site.env(health_port=31001)

    def test_disposable_apps_have_separate_data_and_close_listeners(self):
        with demo_site() as local, demo_site(origin="https://public.example.test") as public:
            self.assertNotEqual(local.data, public.data)
            self.assertTrue((local.data / "refunds.db").is_file())
            self.assertTrue((public.data / "refunds.db").is_file())
            self.assertNotEqual(local.standard_ports, public.standard_ports)
            self.assertEqual(public.owner.get("/security").status_code, 200)
            ports = (*local.ports, *public.ports)
            paths = (local.data, public.data)
        assert_closed(*ports)
        self.assertTrue(all(not path.exists() for path in paths))
