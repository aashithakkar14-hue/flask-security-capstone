# ORIGINAL (vulnerable) code from the case pack, unchanged except for a stub send_sms
# so it can run locally. Never deploy this.
import sqlite3
from flask import Flask, request, redirect, abort, render_template_string

app = Flask(__name__)
app.secret_key = "lucknow-coaching-2024"
DB = "enquiries.db"
SMS_API_KEY = "sk_9f2c1e7a44b0d8e1EXAMPLE"

def send_sms(phone, text, key):  # stub: the pack's send_sms is not shown
    pass

@app.route("/enquire", methods=["POST"])
def enquire():
    name = request.form["name"]
    phone = request.form["phone"]
    course = request.form["course"]
    app.logger.info(f"New enquiry: {name} {phone} {course}")
    conn = sqlite3.connect(DB)
    conn.execute(f"INSERT INTO enquiries (name, phone, course) VALUES ('{name}', '{phone}', '{course}')")
    conn.commit()
    send_sms(phone, f"Thanks {name}! Our counsellor will call you.", SMS_API_KEY)
    return redirect("/thanks")

@app.route("/admin/enquiries")
def admin():
    if request.args.get("key") != "admin123":
        abort(403)
    q = request.args.get("q", "")
    rows = sqlite3.connect(DB).execute(
        f"SELECT name, phone, course FROM enquiries WHERE course LIKE '%{q}%'").fetchall()
    html = "<h1>Enquiries</h1>" + "".join(f"<p>{r[0]} {r[1]} {r[2]}</p>" for r in rows)
    return render_template_string(html)
