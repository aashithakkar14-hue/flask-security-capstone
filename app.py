"""Patched enquiry app. Config comes from environment variables; the app refuses
to start without them (no hard-coded fallbacks)."""
import hmac
import logging
import os
import re
import sqlite3
import time
from collections import defaultdict, deque
from contextlib import closing
from datetime import datetime, timedelta, timezone

from flask import Flask, abort, redirect, render_template_string, request

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]            # F2: no secret in source
SMS_API_KEY = os.environ["SMS_API_KEY"]
ADMIN_TOKEN = os.environ["ADMIN_TOKEN"]
DB = os.environ.get("ENQUIRY_DB", "enquiries.db")
RETENTION_DAYS = int(os.environ.get("RETENTION_DAYS", "180"))

PHONE_RE = re.compile(r"[6-9][0-9]{9}")              # 10-digit Indian mobile
IP_LIMIT, IP_WINDOW = 5, 60                          # 5 enquiries / minute / IP
PHONE_LIMIT, PHONE_WINDOW = 2, 24 * 3600             # 2 SMS / day / phone number
_hits = defaultdict(deque)

ADMIN_TEMPLATE = """<h1>Enquiries</h1>
{% for n, p, c in rows %}<p>{{ n }} {{ p }} {{ c }}</p>{% endfor %}"""


def send_sms(phone, text, key):
    """Real SMS provider call goes here (not shown in the case pack)."""


def init_db():
    with closing(sqlite3.connect(DB)) as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS enquiries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL, phone TEXT NOT NULL, course TEXT NOT NULL,
            consent_at TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
        conn.commit()


def _too_many(key, limit, window):
    now = time.monotonic()
    q = _hits[key]
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= limit:
        return True
    q.append(now)
    return False


@app.route("/enquire", methods=["POST"])
def enquire():
    if _too_many(("ip", request.remote_addr), IP_LIMIT, IP_WINDOW):        # F5
        abort(429)
    name = request.form.get("name", "").strip()
    phone = request.form.get("phone", "").strip()
    course = request.form.get("course", "").strip()
    if (not 1 <= len(name) <= 100 or not 1 <= len(course) <= 100
            or not PHONE_RE.fullmatch(phone)):                              # F6
        abort(400)
    if request.form.get("consent") != "yes":                                # F8
        abort(400)
    if _too_many(("phone", phone), PHONE_LIMIT, PHONE_WINDOW):              # F5
        abort(429)
    with closing(sqlite3.connect(DB)) as conn:
        cur = conn.execute(                                                 # F1
            "INSERT INTO enquiries (name, phone, course, consent_at) VALUES (?, ?, ?, ?)",
            (name, phone, course, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()
        enquiry_id = cur.lastrowid
    app.logger.info("New enquiry id=%s", enquiry_id)                        # F7: no PII
    try:
        send_sms(phone, "Thanks! Our counsellor will call you.", SMS_API_KEY)
    except Exception:
        app.logger.exception("SMS failed for enquiry id=%s", enquiry_id)
    return redirect("/thanks")


@app.route("/admin/enquiries")
def admin():
    supplied = request.headers.get("Authorization", "")
    expected = f"Bearer {ADMIN_TOKEN}"
    if not hmac.compare_digest(supplied.encode(), expected.encode()):       # F4
        abort(403)
    q = request.args.get("q", "")
    with closing(sqlite3.connect(DB)) as conn:
        rows = conn.execute(
            "SELECT name, phone, course FROM enquiries WHERE course LIKE ?",  # F1
            (f"%{q}%",)).fetchall()
    resp = app.make_response(render_template_string(ADMIN_TEMPLATE, rows=rows))  # F3
    resp.headers["Cache-Control"] = "no-store"
    return resp


def purge_old(now=None):
    """Delete enquiries older than RETENTION_DAYS (run daily via cron). F9"""
    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=RETENTION_DAYS)).strftime("%Y-%m-%d %H:%M:%S")
    with closing(sqlite3.connect(DB)) as conn:
        n = conn.execute("DELETE FROM enquiries WHERE created_at < ?", (cutoff,)).rowcount
        conn.commit()
    return n
