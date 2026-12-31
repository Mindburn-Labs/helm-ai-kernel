import sqlite3
import unittest
from unittest.mock import patch

import security_store as store


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row

    def test_existing_rows_with_and_without_source(self):
        for source in ("", ", source TEXT DEFAULT 'Employee MCP'"):
            with self.subTest(source=source):
                self.db.execute("DROP TABLE IF EXISTS refunds")
                self.db.execute(f"CREATE TABLE refunds (id TEXT, receipt TEXT{source})")
                self.db.execute("INSERT INTO refunds (id,receipt) VALUES ('sample','receipt')")
                if not source:
                    self.db.execute("ALTER TABLE refunds ADD COLUMN source TEXT DEFAULT 'Employee MCP'")
                self.db.commit()
                store.migrate(self.db)
                store.migrate(self.db)
                self.assertEqual(tuple(self.db.execute("SELECT * FROM refunds").fetchone()),
                                 ("sample", "receipt", "Employee MCP"))

    def test_exclusive_lease_expiry_and_rollback(self):
        store.migrate(self.db)
        with patch.object(store.time, "time", return_value=100):
            first = store.new_attempt("register", store.owner(self.db), "http://localhost", "localhost")
            second = store.new_attempt("register", store.owner(self.db), "http://localhost", "localhost")
            with store.write(self.db):
                self.assertTrue(store.issue(self.db, first))
                self.assertFalse(store.issue(self.db, second))
            with self.assertRaises(RuntimeError), store.write(self.db):
                self.assertIsNotNone(store.take(self.db, first["id"], kind="register"))
                raise RuntimeError("Rollback")
        with patch.object(store.time, "time", return_value=220), store.write(self.db):
            third = store.new_attempt("register", store.owner(self.db), "http://localhost", "localhost")
            self.assertTrue(store.issue(self.db, third))
            self.assertNotEqual(first["user_handle"], third["user_handle"])
            self.assertIsNone(store.take(self.db, first["id"], kind="register"))
            self.assertIsNotNone(store.take(self.db, third["id"], kind="register"))
            self.assertIsNone(store.take(self.db, third["id"], kind="register"))
