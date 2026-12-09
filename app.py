"""
Local security-remediated enquiry application for the fictional capstone.
Run with:
  Windows CMD:
    set SECRET_KEY=replace-with-a-long-random-secret
    set ADMIN_TOKEN=replace-with-a-long-random-admin-token
    set SMS_API_KEY=replace-with-provider-key
    python app.py

The SMS integration is intentionally a stub because no provider details were
supplied. Do not deploy until a real provider, shared rate limiter, HTTPS,
production configuration, and independent review are in place.
"""
from __future__ import annotations

import hmac
import logging
import os
import re
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import (
    Flask, abort, flash, redirect, render_template_string, request,
    session, url_for
)

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["DATABASE"] = os.environ.get("ENQUIRY_DB", "enquiries.db")
app.config["ADMIN_TOKEN"] = os.environ.get("ADMIN_TOKEN", "")
app.config["SMS_API_KEY"] = os.environ.get("SMS_API_KEY", "")
app.config["RETENTION_DAYS"] = int(os.environ.get("RETENTION_DAYS", "180"))

# Limits are deliberately conservative examples for this local exercise.
# In production, use a shared Redis-backed limiter and trusted proxy settings.
IP_LIMIT, IP_WINDOW = 5, 60
PHONE_LIMIT, PHONE_WINDOW = 2, 24 * 60 * 60
_hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)
PHONE_RE = re.compile(r"[6-9][0-9]{9}\Z")
NAME_COURSE_MAX = 100

FORM_TEMPLATE = """
<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Course enquiry</title>
<style>
body{font-family:Arial,sans-serif;max-width:680px;margin:40px auto;padding:0 18px;line-height:1.5;color:#202633}
main{border:1px solid #d9deea;border-radius:12px;padding:24px}
label{display:block;font-weight:600;margin-top:14px}input,select{box-sizing:border-box;width:100%;padding:11px;margin-top:5px;border:1px solid #9aa5b5;border-radius:6px}
button{margin-top:18px;padding:12px 20px;background:#2346a0;color:white;border:0;border-radius:6px}
.notice{background:#f2f5fb;padding:12px;border-radius:6px;font-size:.95rem}
.error{color:#9b1c1c}small{color:#4b5563}
</style></head><body><main>
<h1>Course enquiry</h1>
<p>Enter your details and a counsellor can contact you about the course you select.</p>
{% with messages = get_flashed_messages() %}{% for message in messages %}<p class="error">{{ message }}</p>{% endfor %}{% endwith %}
<div class="notice"><strong>Privacy notice:</strong> We collect your name, mobile number and course choice only to respond to this course enquiry and arrange a counselling callback. The details are accessible to authorised counselling staff. For access, correction or deletion requests, contact the institute through its published contact channel. Do not submit sensitive personal information.</div>
<form method="post" action="{{ url_for('enquire') }}">
<input type="hidden" name="csrf_token" value="{{ csrf_token }}">
<label for="name">Name</label><input id="name" name="name" maxlength="100" required autocomplete="name">
<label for="phone">Indian mobile number</label><input id="phone" name="phone" inputmode="numeric" pattern="[6-9][0-9]{9}" minlength="10" maxlength="10" required>
<label for="course">Course of interest</label><select id="course" name="course" required><option value="">Choose a course</option><option>JEE</option><option>NEET</option><option>Foundation</option><option>Other</option></select>
<label><input style="width:auto" type="checkbox" name="consent" value="yes" required> I agree to be contacted about this enquiry.</label>
<small>This checkbox is the application's chosen contact-permission mechanism; confirm the appropriate legal basis and notice with the organisation before real use.</small>
<button type="submit">Submit enquiry</button>
</form></main></body></html>
"""

THANKS_TEMPLATE = """
<!doctype html><html lang="en"><meta charset="utf-8"><title>Thank you</title>
<body style="font-family:Arial,sans-serif;max-width:620px;margin:50px auto;padding:0 18px">
<h1>Thank you</h1><p>Your enquiry has been recorded. A counsellor can follow up about your selected course.</p>
<a href="{{ url_for('index') }}">Submit another enquiry</a></body></html>
"""

ADMIN_TEMPLATE = """
<!doctype html><html lang="en"><meta charset="utf-8"><title>Enquiries</title>
<body style="font-family:Arial,sans-serif;max-width:900px;margin:35px auto;padding:0 18px">
<h1>Enquiries</h1>
<form method="get"><label>Filter by course
<input name="q" value="{{ query|e }}"></label><button>Search</button></form>
<table border="1" cellpadding="8" cellspacing="0"><thead><tr><th>ID</th><th>Name</th><th>Phone</th><th>Course</th><th>Created (UTC)</th></tr></thead><tbody>
{% for row in rows %}<tr><td>{{ row[0] }}</td><td>{{ row[1] }}</td><td>{{ row[2] }}</td><td>{{ row[3] }}</td><td>{{ row[4] }}</td></tr>{% else %}<tr><td colspan="5">No enquiries found.</td></tr>{% endfor %}
</tbody></table></body></html>
"""

def utc_now_text() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

@contextmanager
def db_connection():
    conn = sqlite3.connect(app.config["DATABASE"], timeout=10)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def init_db() -> None:
    with db_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS enquiries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                phone TEXT NOT NULL,
                course TEXT NOT NULL,
                contact_permission INTEGER NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_enquiries_created ON enquiries(created_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_enquiries_course ON enquiries(course)")

def csrf_value() -> str:
    token = session.get("_csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf"] = token
    return token

@app.context_processor
def inject_csrf():
    return {"csrf_token": csrf_value()}

def valid_csrf() -> bool:
    supplied = request.form.get("csrf_token", "")
    expected = session.get("_csrf", "")
    return bool(supplied and expected and hmac.compare_digest(supplied, expected))

def too_many(key: tuple[str, str], limit: int, window: int) -> bool:
    now = time.monotonic()
    bucket = _hits[key]
    while bucket and now - bucket[0] >= window:
        bucket.popleft()
    if len(bucket) >= limit:
        return True
    bucket.append(now)
    return False

def send_sms(phone: str, message: str, api_key: str) -> None:
    """Provider integration intentionally omitted; no SMS is sent by this demo."""
    app.logger.info("SMS integration is not configured; skipped notification.")

@app.get("/")
def index():
    return render_template_string(FORM_TEMPLATE)

@app.post("/enquire")
def enquire():
    if not valid_csrf():
        abort(400, description="Invalid or missing form token.")
    ip = request.remote_addr or "unknown"
    if too_many(("ip", ip), IP_LIMIT, IP_WINDOW):
        abort(429)

    name = request.form.get("name", "").strip()
    phone = request.form.get("phone", "").strip()
    course = request.form.get("course", "").strip()
    permission = request.form.get("consent") == "yes"

    if not (1 <= len(name) <= NAME_COURSE_MAX and 1 <= len(course) <= NAME_COURSE_MAX):
        abort(400, description="Name and course must contain 1–100 characters.")
    if not PHONE_RE.fullmatch(phone):
        abort(400, description="Enter a valid 10-digit Indian mobile number.")
    if not permission:
        abort(400, description="Contact permission is required for this demo form.")
    if too_many(("phone", phone), PHONE_LIMIT, PHONE_WINDOW):
        abort(429)

    init_db()
    with db_connection() as conn:
        cursor = conn.execute(
            """INSERT INTO enquiries
               (name, phone, course, contact_permission, created_at)
               VALUES (?, ?, ?, ?, ?)""",
            (name, phone, course, 1, utc_now_text())
        )
        enquiry_id = cursor.lastrowid

    # Log only a non-sensitive record identifier; never log submitted PII.
    app.logger.info("Enquiry stored id=%s", enquiry_id)
    try:
        send_sms(phone, "Your course enquiry has been received.", app.config["SMS_API_KEY"])
    except Exception:
        app.logger.exception("Notification failed for enquiry id=%s", enquiry_id)

    session.pop("_csrf", None)
    return redirect(url_for("thanks"), code=303)

@app.get("/thanks")
def thanks():
    return render_template_string(THANKS_TEMPLATE)

@app.get("/admin/enquiries")
def admin():
    supplied = request.headers.get("Authorization", "")
    token = app.config["ADMIN_TOKEN"]
    if not token or not hmac.compare_digest(
        supplied.encode("utf-8"), f"Bearer {token}".encode("utf-8")
    ):
        abort(403)

    query = request.args.get("q", "").strip()
    init_db()
    with db_connection() as conn:
        rows = conn.execute(
            """SELECT id, name, phone, course, created_at
               FROM enquiries WHERE course LIKE ? ORDER BY id DESC LIMIT 200""",
            (f"%{query}%",)
        ).fetchall()

    response = app.make_response(render_template_string(ADMIN_TEMPLATE, rows=rows, query=query))
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
    return response

def purge_old(now: datetime | None = None) -> int:
    """Delete records older than the configured retention period."""
    if app.config["RETENTION_DAYS"] < 1:
        raise ValueError("RETENTION_DAYS must be at least 1")
    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=app.config["RETENTION_DAYS"])).strftime("%Y-%m-%d %H:%M:%S")
    init_db()
    with db_connection() as conn:
        cursor = conn.execute("DELETE FROM enquiries WHERE created_at < ?", (cutoff,))
        return cursor.rowcount

@app.cli.command("purge-enquiries")
def purge_enquiries_command():
    """CLI command to be scheduled daily by the host's scheduler."""
    deleted = purge_old()
    print(f"Deleted {deleted} expired enquiry record(s).")

@app.get("/health")
def health():
    # Deliberately returns no secrets or database details.
    return {"status": "ok"}, 200

if __name__ == "__main__":
    required = ("SECRET_KEY", "ADMIN_TOKEN")
    missing = [key for key in required if not os.environ.get(key)]
    if missing:
        raise SystemExit("Set required environment variables before running: " + ", ".join(missing))
    init_db()
    logging.basicConfig(level=logging.INFO)
    app.run(host="127.0.0.1", port=5000, debug=False)
