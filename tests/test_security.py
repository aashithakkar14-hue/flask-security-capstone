"""Run against the original:  APP_MODULE=original_app python -m unittest -v
Run against the fix:         APP_MODULE=app            python -m unittest -v
All data is fictional; nothing touches a network."""
import importlib, logging, os, sqlite3, sys, tempfile, unittest
from contextlib import closing

os.environ.update(SECRET_KEY="test-secret-xyz", SMS_API_KEY="test-sms-key",
                  ADMIN_TOKEN="test-admin-token")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
MODNAME = os.environ.get("APP_MODULE", "app")
mod = importlib.import_module(MODNAME)

FAKE = "90000000{:02d}"      # fictional placeholder numbers


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        mod.DB = os.path.join(self.tmp.name, "t.db")
        if hasattr(mod, "init_db"):
            mod.init_db()
        else:
            with closing(sqlite3.connect(mod.DB)) as c:
                c.execute("CREATE TABLE enquiries (name TEXT, phone TEXT, course TEXT)")
        if hasattr(mod, "_hits"):
            mod._hits.clear()
        self.sms = []
        mod.send_sms = lambda p, t, k: self.sms.append((p, t))
        self.c = mod.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def rows(self):
        with closing(sqlite3.connect(mod.DB)) as c:
            return c.execute("SELECT name, phone, course FROM enquiries").fetchall()

    def seed(self, name, phone=FAKE.format(1), course="NEET"):
        with closing(sqlite3.connect(mod.DB)) as c:
            c.execute("INSERT INTO enquiries (name, phone, course) VALUES (?,?,?)",
                      (name, phone, course))
            c.commit()

    def post(self, **over):
        data = dict(name="Test Student", phone=FAKE.format(1), course="NEET", consent="yes")
        data.update(over)
        return self.c.post("/enquire", data=data)

    def admin(self, q=""):  # sends the old query-string key AND the new header
        return self.c.get("/admin/enquiries", query_string={"key": "admin123", "q": q},
                          headers={"Authorization": "Bearer test-admin-token"})


class Tests(Base):
    def test_F1_sqli_insert(self):
        self.post(name="a','1','c'),('INJECTED','2','3'),('z")
        self.assertEqual(len(self.rows()), 1)

    def test_F1_sqli_search(self):
        self.seed("A", course="NEET"); self.seed("B", course="JEE")
        body = self.admin("zzz' OR 1=1 --").get_data(as_text=True)
        self.assertNotIn("NEET", body)

    def test_F2_no_secrets_in_source(self):
        with open(mod.__file__) as f:
            src = f.read()
        for s in ("sk_9f2c", "admin123", "lucknow-coaching"):
            self.assertNotIn(s, src)

    def test_F3_ssti_not_evaluated(self):
        self.seed("{{7*7}}"); self.seed("{{config['SECRET_KEY']}}", phone=FAKE.format(2))
        body = self.admin().get_data(as_text=True)
        self.assertIn("{{7*7}}", body)
        self.assertNotIn(mod.app.secret_key, body)

    def test_F3_stored_xss_escaped(self):
        self.seed("<script>alert(1)</script>")
        self.assertNotIn("<script>", self.admin().get_data(as_text=True))

    def test_F4_key_in_url_rejected(self):
        r = self.c.get("/admin/enquiries?key=admin123")
        self.assertEqual(r.status_code, 403)

    def test_F5_ip_rate_limit(self):
        codes = [self.post(phone=FAKE.format(i)).status_code for i in range(10)]
        self.assertIn(429, codes)

    def test_F5_sms_cap_per_phone(self):
        for i in range(6):
            self.c.post("/enquire", data=dict(name="T", phone=FAKE.format(5), course="X",
                        consent="yes"), environ_overrides={"REMOTE_ADDR": f"10.0.0.{i}"})
        self.assertLessEqual(len(self.sms), 2)

    def test_F6_bad_phone_rejected(self):
        r = self.post(phone="not-a-number")
        self.assertEqual(r.status_code, 400)
        self.assertEqual(self.sms, [])

    def test_F7_no_pii_in_logs(self):
        with self.assertLogs(level=logging.INFO) as cm:
            logging.getLogger().info("sentinel")   # ensures context is valid
            self.post(name="Zed Fictional", phone=FAKE.format(7))
        text = "\n".join(cm.output)
        self.assertNotIn(FAKE.format(7), text)
        self.assertNotIn("Zed Fictional", text)

    def test_F8_consent_required(self):
        r = self.post(consent="")
        self.assertEqual(r.status_code, 400)
        self.assertEqual(self.rows(), [])

    def test_F9_retention_purge(self):
        with closing(sqlite3.connect(mod.DB)) as c:
            c.execute("INSERT INTO enquiries (name,phone,course,created_at) VALUES "
                      "('old','9000000003','X','2000-01-01 00:00:00')")
            c.commit()
        self.seed("new")
        mod.purge_old()
        self.assertEqual([r[0] for r in self.rows()], ["new"])


if __name__ == "__main__":
    unittest.main()
