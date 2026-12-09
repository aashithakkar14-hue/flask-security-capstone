"""Security regression tests for the patched local enquiry application.

Run from the project root:
    python -m unittest discover -s tests -v

These tests target app.py (the patched application), not original_app.py.
All data is fictional and no network requests are made.
"""

import logging
import os
import re
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing

os.environ.update(
    SECRET_KEY="test-secret-xyz",
    SMS_API_KEY="test-sms-key",
    ADMIN_TOKEN="test-admin-token",
)

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import app as mod

FAKE = "90000000{:02d}"


class Base(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

        mod.app.config.update(
            TESTING=True,
            DATABASE=os.path.join(self.tmp.name, "test.db"),
            SECRET_KEY="test-secret-xyz",
            ADMIN_TOKEN="test-admin-token",
            RETENTION_DAYS=180,
        )

        mod._hits.clear()
        mod.init_db()

        self.sms = []
        mod.send_sms = lambda phone, message, key: self.sms.append(
            (phone, message)
        )

        self.c = mod.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def rows(self):
        with closing(
            sqlite3.connect(mod.app.config["DATABASE"])
        ) as conn:
            return conn.execute(
                "SELECT name, phone, course FROM enquiries"
            ).fetchall()

    def seed(
        self,
        name,
        phone=FAKE.format(1),
        course="NEET",
        created_at=None,
    ):
        created_at = created_at or mod.utc_now_text()

        with closing(
            sqlite3.connect(mod.app.config["DATABASE"])
        ) as conn:
            conn.execute(
                """
                INSERT INTO enquiries
                (name, phone, course, contact_permission, created_at)
                VALUES (?, ?, ?, 1, ?)
                """,
                (name, phone, course, created_at),
            )
            conn.commit()

    def post(self, **over):

        # Get a fresh CSRF token before every POST request.
        page = self.c.get("/")

        self.assertEqual(page.status_code, 200)

        match = re.search(
            r'name="csrf_token"\s+value="([^"]+)"',
            page.get_data(as_text=True),
        )

        self.assertIsNotNone(
            match,
            "The form must contain a CSRF token.",
        )

        data = {
            "name": "Test Student",
            "phone": FAKE.format(1),
            "course": "NEET",
            "consent": "yes",
            "csrf_token": match.group(1),
        }

        data.update(over)

        return self.c.post("/enquire", data=data)

    def admin(self, q=""):

        return self.c.get(
            "/admin/enquiries",
            query_string={
                "key": "admin123",
                "q": q,
            },
            headers={
                "Authorization": "Bearer test-admin-token"
            },
        )


class Tests(Base):

    def test_F1_sqli_insert(self):

        self.post(
            name="a','1','c'),('INJECTED','2','3'),('z"
        )

        self.assertEqual(len(self.rows()), 1)

    def test_F1_sqli_search(self):

        self.seed("A", course="NEET")
        self.seed(
            "B",
            phone=FAKE.format(2),
            course="JEE",
        )

        body = self.admin(
            "zzz' OR 1=1 --"
        ).get_data(as_text=True)

        self.assertNotIn("NEET", body)

    def test_F2_no_secrets_in_source(self):

        with open(
            mod.__file__,
            encoding="utf-8",
        ) as source_file:

            source = source_file.read()

        for secret in (
            "sk_9f2c",
            "admin123",
            "lucknow-coaching",
        ):

            self.assertNotIn(secret, source)

    def test_F3_ssti_not_evaluated(self):

        self.seed("{{7*7}}")

        self.seed(
            "{{config['SECRET_KEY']}}",
            phone=FAKE.format(2),
        )

        body = self.admin().get_data(as_text=True)

        self.assertIn("{{7*7}}", body)

        self.assertNotIn(
            mod.app.config["SECRET_KEY"],
            body,
        )

    def test_F3_stored_xss_escaped(self):

        self.seed("<script>alert(1)</script>")

        body = self.admin().get_data(as_text=True)

        self.assertNotIn("<script>", body)

        self.assertIn("&lt;script&gt;", body)

    def test_F4_key_in_url_rejected(self):

        response = self.c.get(
            "/admin/enquiries?key=admin123"
        )

        self.assertEqual(response.status_code, 403)

    def test_F5_ip_rate_limit(self):

        codes = [
            self.post(phone=FAKE.format(i)).status_code
            for i in range(10)
        ]

        self.assertEqual(
            codes[:5],
            [303] * 5,
        )

        self.assertIn(429, codes[5:])

    def test_F5_sms_cap_per_phone(self):

        # Different IPs prevent the IP limit from masking
        # the independent per-phone notification limit.

        for i in range(6):

            self.c.environ_base["REMOTE_ADDR"] = (
                f"10.0.0.{i + 1}"
            )

            self.post(
                name="T",
                phone=FAKE.format(5),
                course="X",
            )

        self.assertLessEqual(
            len(self.sms),
            2,
        )

    def test_F6_bad_phone_rejected(self):

        response = self.post(
            phone="not-a-number"
        )

        self.assertEqual(
            response.status_code,
            400,
        )

        self.assertEqual(
            self.sms,
            [],
        )

    def test_F7_no_pii_in_logs(self):

        with self.assertLogs(
            "app",
            level=logging.INFO,
        ) as captured:

            self.post(
                name="Zed Fictional",
                phone=FAKE.format(7),
            )

        logged = "\n".join(captured.output)

        self.assertNotIn(
            FAKE.format(7),
            logged,
        )

        self.assertNotIn(
            "Zed Fictional",
            logged,
        )

    def test_F8_consent_required(self):

        response = self.post(
            consent=""
        )

        self.assertEqual(
            response.status_code,
            400,
        )

        self.assertEqual(
            self.rows(),
            [],
        )

    def test_F9_retention_purge(self):

        self.seed(
            "old",
            phone=FAKE.format(3),
            course="X",
            created_at="2000-01-01 00:00:00",
        )

        self.seed(
            "new",
            phone=FAKE.format(4),
            course="X",
        )

        mod.purge_old()

        self.assertEqual(
            [row[0] for row in self.rows()],
            ["new"],
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)