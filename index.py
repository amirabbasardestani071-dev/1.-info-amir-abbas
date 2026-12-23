"""
IRAN AI — secure starter web app
Run locally:
  python -m venv .venv
  # Windows: .venv\Scripts\activate
  # macOS/Linux: source .venv/bin/activate
  pip install -r requirements.txt
  export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
  export ADMIN_PASSWORD="set-a-long-unique-admin-password"
  python app.py

For Windows PowerShell, use:
  $env:SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
  $env:ADMIN_PASSWORD = "set-a-long-unique-admin-password"

This is a secure-minded starter, not a substitute for a production security review.
Do not deploy Flask's development server to the public internet.
"""
import os
import hmac
import secrets
import sqlite3
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from flask import (
    Flask, abort, flash, g, redirect, render_template_string,
    request, session, url_for
)
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("IRAN_AI_DB", BASE_DIR / "iran_ai.sqlite3"))
SECRET_KEY = os.environ.get("SECRET_KEY")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")

if not SECRET_KEY or len(SECRET_KEY) < 32:
    raise RuntimeError("Set SECRET_KEY to a random value of at least 32 characters.")
if not ADMIN_PASSWORD or len(ADMIN_PASSWORD) < 14:
    raise RuntimeError("Set ADMIN_PASSWORD to a unique password of at least 14 characters.")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=SECRET_KEY,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 8,
    MAX_CONTENT_LENGTH=1_000_000,
)

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(_error=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()

def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            phone TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_seen TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS prompts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            body TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS likes (
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            prompt_id INTEGER NOT NULL REFERENCES prompts(id) ON DELETE CASCADE,
            created_at TEXT NOT NULL,
            PRIMARY KEY(user_id, prompt_id)
        );
        CREATE TABLE IF NOT EXISTS activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            event TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """)
        count = conn.execute("SELECT COUNT(*) FROM prompts").fetchone()[0]
        if count == 0:
            samples = [
                ("Professional Email Writer", "Writing", "Write a polished business email.",
                 "Act as a professional communication assistant. Write a concise, friendly, and professional email about [topic]. Audience: [audience]. Desired outcome: [outcome]. Include a clear subject line and call to action."),
                ("Personalized Learning Coach", "Learning", "Build a practical learning path.",
                 "Act as an expert tutor. Teach me [topic] at a [beginner/intermediate/advanced] level. Break it into short lessons, explain key ideas with examples, and give me a small practice task."),
                ("Business Idea Validator", "Business", "Evaluate an idea and its assumptions.",
                 "Act as a thoughtful business analyst. Evaluate this idea: [idea]. Identify the target audience, problem solved, assumptions, risks, and low-cost ways to validate demand. Do not invent market data."),
                ("Code Reviewer", "Coding", "Review code quality and correctness.",
                 "Act as a senior software engineer. Review this code for correctness, readability, maintainability, and security. Explain issues and suggest improvements with tests: [paste code]."),
                ("Creative Design Brief", "Design", "Turn an idea into a design brief.",
                 "Act as a creative director. Build a design brief for [project]. Include audience, objective, visual direction, layout guidance, accessibility, and three creative concepts."),
            ]
            conn.executemany(
                "INSERT INTO prompts(title,category,description,body,created_at) VALUES(?,?,?,?,?)",
                [(a,b,c,d,now()) for a,b,c,d in samples]
            )

@app.before_request
def csrf_and_activity():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    # No IP addresses are collected or stored.
    if session.get("user_id") and request.endpoint not in ("static",):
        db().execute("UPDATE users SET last_seen=? WHERE id=?", (now(), session["user_id"]))
        db().commit()

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    )
    return response

def csrf_ok():
    sent = request.form.get("csrf_token", "")
    saved = session.get("csrf_token", "")
    return bool(sent and saved and hmac.compare_digest(sent, saved))

@app.before_request
def require_csrf_for_posts():
    if request.method == "POST" and not csrf_ok():
        abort(400, "Invalid form token. Refresh the page and try again.")

def current_user():
    if not session.get("user_id"):
        return None
    return db().execute("SELECT id,username,email,phone,created_at,last_seen FROM users WHERE id=?",
                        (session["user_id"],)).fetchone()

def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not current_user():
            flash("برای استفاده از این بخش ابتدا وارد حساب خود شوید.", "warning")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped

def admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("is_admin"):
            flash("ابتدا وارد پنل مدیریت شوید.", "warning")
            return redirect(url_for("admin_login"))
        return fn(*args, **kwargs)
    return wrapped

BASE = r"""
<!doctype html><html lang="fa" dir="rtl"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ title }} | IRAN AI</title>
<style>
:root{--bg:#080f1e;--panel:#111d33;--panel2:#172642;--line:#2b3c5d;--txt:#f2f6ff;--muted:#a9b8d2;--cyan:#45dfc5;--violet:#8e7cff}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 85% 0,#26315c 0,transparent 30%),var(--bg);color:var(--txt);font-family:Tahoma,Arial,sans-serif;line-height:1.9}
a{color:var(--cyan);text-decoration:none}.wrap{max-width:1120px;margin:auto;padding:24px 18px}
header{position:sticky;top:0;background:#080f1eee;backdrop-filter:blur(14px);border-bottom:1px solid var(--line);z-index:4}
.nav{max-width:1120px;margin:auto;padding:13px 18px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.brand{font-size:23px;font-weight:900;letter-spacing:1px;direction:ltr}.brand b{color:var(--cyan)}
nav{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
nav a,.navuser{padding:7px 11px;color:var(--muted);border-radius:10px;font-size:13px}nav a:hover{background:var(--panel2);color:white}
.hero{padding:42px;border:1px solid #3b4a70;border-radius:26px;background:linear-gradient(125deg,#1b3150,#1c2041 65%,#123b40);display:grid;grid-template-columns:1.5fr .5fr;gap:18px;align-items:center}
h1{font-size:clamp(30px,5vw,52px);line-height:1.35;margin:10px 0}.shine{color:var(--cyan)}.heroicon{text-align:center;font-size:90px}
p{color:var(--muted)}.tag{display:inline-block;background:#163e43;color:var(--cyan);padding:3px 10px;border-radius:20px;font-size:12px}
.btn,button{display:inline-block;border:0;border-radius:12px;padding:10px 16px;background:linear-gradient(120deg,var(--violet),#557df4);color:white;font:inherit;font-weight:bold;cursor:pointer}
.btn2{background:#263957;border:1px solid #3b5076}.panel,.card{background:linear-gradient(145deg,var(--panel),#0f192c);border:1px solid var(--line);border-radius:18px;padding:19px}
.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}.section{margin:30px 0}.section h2{margin-bottom:8px}
input,select,textarea{width:100%;padding:12px;border-radius:11px;background:#0a1426;border:1px solid #344765;color:white;font:inherit}
label{display:block;color:#d4def0;font-size:13px;margin:12px 0 5px}
.row{display:flex;gap:10px;flex-wrap:wrap}.row>*{flex:1}.prompt{direction:ltr;text-align:left;white-space:pre-wrap;background:#091324;padding:13px;border:1px solid #293b5c;border-radius:12px;overflow-wrap:anywhere;font:13px/1.7 Consolas,monospace}
.flash{padding:10px 14px;border-radius:12px;background:#283a59;margin:12px 0}.muted{color:var(--muted);font-size:13px}
table{width:100%;border-collapse:collapse;min-width:680px}td,th{padding:11px;border-bottom:1px solid var(--line);text-align:right;font-size:13px}th{color:var(--cyan)}.scroll{overflow:auto}
footer{text-align:center;border-top:1px solid var(--line);padding:26px;color:var(--muted);margin-top:40px}
@media(max-width:750px){.hero{grid-template-columns:1fr;padding:25px}.heroicon{display:none}.grid{grid-template-columns:1fr 1fr}}
@media(max-width:520px){.grid{grid-template-columns:1fr}.wrap{padding:18px 13px}}
</style></head><body>
<header><div class="nav"><a class="brand" href="{{ url_for('home') }}">IRAN <b>AI</b></a><nav>
<a href="{{ url_for('home') }}">خانه</a><a href="{{ url_for('home') }}#library">پرامپت‌ها</a>
{% if user %}<a href="{{ url_for('profile') }}">پروفایل</a><span class="navuser">{{ user.username }}</span>
<form method="post" action="{{ url_for('logout') }}" style="display:inline"><input type="hidden" name="csrf_token" value="{{ csrf }}"><button class="btn2">خروج</button></form>
{% else %}<a href="{{ url_for('login') }}">ورود</a><a href="{{ url_for('register') }}">ثبت‌نام</a>{% endif %}
</nav></div></header>
<div class="wrap">
{% with messages=get_flashed_messages(with_categories=true) %}{% for category,message in messages %}<div class="flash">{{ message }}</div>{% endfor %}{% endwith %}
{{ content|safe }}
</div><footer><b>IRAN AI</b><p class="muted">یادگیری هوشمند، ایده‌های بزرگ، آینده روشن</p></footer>
</body></html>
"""

def page(title, content, **context):
    return render_template_string(BASE, title=title, content=render_template_string(content, **context),
                                  user=current_user(), csrf=session.get("csrf_token"))

@app.get("/")
def home():
    rows = db().execute("SELECT p.*, (SELECT COUNT(*) FROM likes l WHERE l.prompt_id=p.id) AS likes FROM prompts p ORDER BY id DESC").fetchall()
    content = r"""
    <section class="hero"><div><span class="tag">LEARN • CREATE • INNOVATE</span>
    <h1>هوش مصنوعی،<br><span class="shine">به سبک IRAN AI</span></h1>
    <p>آموزش‌های کاربردی و پرامپت‌های انگلیسی برای نوشتن، طراحی، برنامه‌نویسی، کسب‌وکار و یادگیری. ابزارهای هوشمند را بهتر بشناس و ایده‌هایت را به نتیجه تبدیل کن.</p>
    <div class="row"><a class="btn" href="{{ url_for('register') }}">شروع رایگان</a><a class="btn btn2" href="#library">دیدن کتابخانه</a></div></div><div class="heroicon">✦ 🤖 ✦</div></section>
    <section class="section"><h2>مسیر یادگیری</h2><div class="grid">
    <article class="card"><span class="tag">01 · START</span><h3>مبانی هوش مصنوعی</h3><p>با مفاهیم پایه، مدل‌های زبانی و کاربردهای روزمره آشنا شو.</p></article>
    <article class="card"><span class="tag">02 · PROMPT</span><h3>مهندسی پرامپت</h3><p>درخواست دقیق، زمینه مناسب و قالب خروجی حرفه‌ای طراحی کن.</p></article>
    <article class="card"><span class="tag">03 · CREATE</span><h3>ساخت و خلاقیت</h3><p>از AI برای ایده‌پردازی، کدنویسی و تولید محتوای مسئولانه استفاده کن.</p></article></div></section>
    <section class="section" id="library"><h2>کتابخانه پرامپت‌های انگلیسی</h2><div class="grid">
    {% for p in prompts %}<article class="card"><span class="tag">{{ p.category }}</span><h3>{{ p.title }}</h3><p>{{ p.description }}</p><div class="prompt">{{ p.body }}</div><p class="muted">♥ {{ p.likes }} لایک</p>
    {% if user %}<form method="post" action="{{ url_for('like',prompt_id=p.id) }}"><input type="hidden" name="csrf_token" value="{{ csrf }}"><button class="btn2">پسندیدن</button></form>{% else %}<a href="{{ url_for('login') }}">برای لایک وارد شو</a>{% endif %}</article>{% endfor %}
    </div></section>
    """
    return page("خانه", content, prompts=rows, user=current_user())

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        username=request.form.get("username","").strip()
        email=request.form.get("email","").strip().lower()
        phone=request.form.get("phone","").strip()
        password=request.form.get("password","")
        if not (4 <= len(username) <= 24) or not username.replace("_","").isalnum():
            flash("نام کاربری باید ۴ تا ۲۴ نویسه و شامل حروف، عدد یا زیرخط باشد.","warning")
        elif "@" not in email or len(email)>254 or len(phone)<7:
            flash("ایمیل یا شماره همراه معتبر وارد کنید.","warning")
        elif len(password)<10 or not any(c.islower() for c in password) or not any(c.isupper() for c in password) or not any(c.isdigit() for c in password):
            flash("رمز عبور باید حداقل ۱۰ نویسه و شامل حروف کوچک، بزرگ و عدد باشد.","warning")
        else:
            try:
                cur=db().execute("INSERT INTO users(username,email,phone,password_hash,created_at,last_seen) VALUES(?,?,?,?,?,?)",
                    (username,email,phone,generate_password_hash(password),now(),now()))
                db().execute("INSERT INTO activity(user_id,event,created_at) VALUES(?,?,?)",(cur.lastrowid,"ثبت‌نام",now()))
                db().commit();session.clear();session["user_id"]=cur.lastrowid;session["csrf_token"]=secrets.token_urlsafe(32);session.permanent=True
                flash("حساب شما با موفقیت ساخته شد.","success");return redirect(url_for("home"))
            except sqlite3.IntegrityError:
                flash("این نام کاربری یا ایمیل قبلاً استفاده شده است.","warning")
    content=r"""<div class="panel" style="max-width:520px;margin:25px auto"><h2>ساخت حساب IRAN AI</h2>
    <form method="post"><input type="hidden" name="csrf_token" value="{{ csrf }}">
    <label>نام کاربری</label><input name="username" minlength="4" maxlength="24" required autocomplete="username">
    <label>ایمیل</label><input name="email" type="email" required autocomplete="email">
    <label>شماره همراه</label><input name="phone" type="tel" required autocomplete="tel">
    <label>رمز عبور قوی</label><input name="password" type="password" minlength="10" required autocomplete="new-password">
    <p class="muted">حداقل ۱۰ نویسه، شامل حروف کوچک و بزرگ انگلیسی و عدد.</p><button>ثبت‌نام</button></form></div>"""
    return page("ثبت‌نام",content)

@app.route("/login",methods=["GET","POST"])
def login():
    if request.method=="POST":
        ident=request.form.get("identity","").strip()
        row=db().execute("SELECT * FROM users WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE",(ident,ident)).fetchone()
        if row and check_password_hash(row["password_hash"],request.form.get("password","")):
            session.clear();session["user_id"]=row["id"];session["csrf_token"]=secrets.token_urlsafe(32);session.permanent=True
            db().execute("UPDATE users SET last_seen=? WHERE id=?",(now(),row["id"]))
            db().execute("INSERT INTO activity(user_id,event,created_at) VALUES(?,?,?)",(row["id"],"ورود",now()));db().commit()
            return redirect(url_for("home"))
        flash("نام کاربری یا رمز عبور صحیح نیست.","warning")
    content=r"""<div class="panel" style="max-width:480px;margin:25px auto"><h2>ورود به حساب</h2>
    <form method="post"><input type="hidden" name="csrf_token" value="{{ csrf }}"><label>نام کاربری یا ایمیل</label><input name="identity" required autocomplete="username">
    <label>رمز عبور</label><input name="password" type="password" required autocomplete="current-password"><button style="margin-top:15px">ورود</button></form>
    <p class="muted">حساب نداری؟ <a href="{{ url_for('register') }}">ثبت‌نام کن</a></p></div>"""
    return page("ورود",content)

@app.post("/logout")
def logout():
    uid=session.get("user_id")
    if uid:
        db().execute("INSERT INTO activity(user_id,event,created_at) VALUES(?,?,?)",(uid,"خروج",now()));db().commit()
    session.clear()
    flash("از حساب خارج شدید.","success")
    return redirect(url_for("home"))

@app.post("/like/<int:prompt_id>")
@login_required
def like(prompt_id):
    uid=session["user_id"]
    exists=db().execute("SELECT 1 FROM prompts WHERE id=?",(prompt_id,)).fetchone()
    if not exists: abort(404)
    try:
        db().execute("INSERT INTO likes(user_id,prompt_id,created_at) VALUES(?,?,?)",(uid,prompt_id,now()))
        db().execute("INSERT INTO activity(user_id,event,created_at) VALUES(?,?,?)",(uid,"لایک پرامپت #"+str(prompt_id),now()))
    except sqlite3.IntegrityError:
        db().execute("DELETE FROM likes WHERE user_id=? AND prompt_id=?",(uid,prompt_id))
    db().commit()
    return redirect(url_for("home")+"#library")

@app.get("/profile")
@login_required
def profile():
    uid=session["user_id"]
    u=current_user()
    liked=db().execute("SELECT p.title,p.category FROM prompts p JOIN likes l ON l.prompt_id=p.id WHERE l.user_id=?",(uid,)).fetchall()
    content=r"""<div class="panel"><h2>پروفایل کاربری</h2><p>نام کاربری: {{ u.username }}</p><p>ایمیل: {{ u.email }}</p><p>شماره همراه: {{ u.phone }}</p><p>آخرین بازدید: {{ u.last_seen }}</p><h3>پرامپت‌های پسندیده</h3>{% for p in liked %}<p>{{ p.title }} · {{ p.category }}</p>{% else %}<p>هنوز پرامپتی لایک نکرده‌اید.</p>{% endfor %}</div>"""
    return page("پروفایل",content,u=u,liked=liked)

@app.route("/admin",methods=["GET","POST"])
def admin_login():
    if request.method=="POST":
        supplied=request.form.get("password","")
        if hmac.compare_digest(supplied,ADMIN_PASSWORD):
            session.clear();session["is_admin"]=True;session["csrf_token"]=secrets.token_urlsafe(32);session.permanent=True
            return redirect(url_for("admin_dashboard"))
        flash("رمز مدیریت صحیح نیست.","warning")
    content=r"""<div class="panel" style="max-width:480px;margin:25px auto"><h2>ورود مدیریت</h2><form method="post">
    <input type="hidden" name="csrf_token" value="{{ csrf }}"><label>رمز مدیر</label><input type="password" name="password" required><button style="margin-top:14px">ورود</button></form></div>"""
    return page("ورود مدیریت",content)

@app.get("/admin/dashboard")
@admin_required
def admin_dashboard():
    users=db().execute("""SELECT u.id,u.username,u.email,u.phone,u.created_at,u.last_seen,
      (SELECT COUNT(*) FROM likes l WHERE l.user_id=u.id) AS likes
      FROM users u ORDER BY u.id DESC""").fetchall()
    prompts=db().execute("""SELECT p.id,p.title,p.category,p.created_at,
      (SELECT COUNT(*) FROM likes l WHERE l.prompt_id=p.id) AS likes
      FROM prompts p ORDER BY p.id DESC""").fetchall()
    activity=db().execute("""SELECT a.event,a.created_at,COALESCE(u.username,'کاربر حذف‌شده') username
      FROM activity a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 100""").fetchall()
    totals=db().execute("SELECT (SELECT COUNT(*) FROM users),(SELECT COUNT(*) FROM prompts),(SELECT COUNT(*) FROM likes)").fetchone()
    content=r"""<h2>داشبورد مدیریت IRAN AI</h2><div class="grid">
    <div class="card"><h2>{{ totals[0] }}</h2>کاربر</div><div class="card"><h2>{{ totals[1] }}</h2>پرامپت</div><div class="card"><h2>{{ totals[2] }}</h2>لایک</div></div>
    <section class="section panel"><h3>افزودن پرامپت</h3><form method="post" action="{{ url_for('admin_add_prompt') }}"><input type="hidden" name="csrf_token" value="{{ csrf }}">
    <div class="row"><div><label>عنوان</label><input name="title" required maxlength="120"></div><div><label>دسته</label><select name="category"><option>Writing</option><option>Learning</option><option>Business</option><option>Coding</option><option>Design</option></select></div></div>
    <label>توضیح کوتاه</label><input name="description" maxlength="250"><label>متن پرامپت انگلیسی</label><textarea name="body" rows="5" required maxlength="12000"></textarea><button>ذخیره پرامپت</button></form></section>
    <section class="section"><h3>کاربران</h3><div class="scroll"><table><tr><th>نام کاربری</th><th>ایمیل</th><th>موبایل</th><th>ثبت‌نام</th><th>آخرین بازدید</th><th>لایک</th></tr>
    {% for u in users %}<tr><td>{{ u.username }}</td><td>{{ u.email }}</td><td>{{ u.phone }}</td><td>{{ u.created_at }}</td><td>{{ u.last_seen }}</td><td>{{ u.likes }}</td></tr>{% endfor %}</table></div></section>
    <section class="section"><h3>پرامپت‌ها</h3><div class="scroll"><table><tr><th>عنوان</th><th>دسته</th><th>لایک</th><th>ثبت</th></tr>{% for p in prompts %}<tr><td>{{ p.title }}</td><td>{{ p.category }}</td><td>{{ p.likes }}</td><td>{{ p.created_at }}</td></tr>{% endfor %}</table></div></section>
    <section class="section"><h3>فعالیت‌های اخیر</h3><div class="scroll"><table><tr><th>کاربر</th><th>فعالیت</th><th>زمان</th></tr>{% for a in activity %}<tr><td>{{ a.username }}</td><td>{{ a.event }}</td><td>{{ a.created_at }}</td></tr>{% endfor %}</table></div></section>
    <form method="post" action="{{ url_for('admin_logout') }}"><input type="hidden" name="csrf_token" value="{{ csrf }}"><button class="btn2">خروج از مدیریت</button></form>
    <p class="muted">برای حفظ حریم خصوصی، IP کاربران جمع‌آوری یا ذخیره نمی‌شود.</p>"""
    return page("مدیریت",content,users=users,prompts=prompts,activity=activity,totals=totals)

@app.post("/admin/add-prompt")
@admin_required
def admin_add_prompt():
    title=request.form.get("title","").strip()
    category=request.form.get("category","Writing")
    description=request.form.get("description","").strip()
    body=request.form.get("body","").strip()
    if not title or not body or len(title)>120 or len(body)>12000:
        flash("عنوان و متن معتبر وارد کنید.","warning")
    else:
        db().execute("INSERT INTO prompts(title,category,description,body,created_at) VALUES(?,?,?,?,?)",
                     (title,category,description,body,now()));db().commit()
        flash("پرامپت اضافه شد.","success")
    return redirect(url_for("admin_dashboard"))

@app.post("/admin/logout")
@admin_required
def admin_logout():
    session.clear()
    flash("از پنل مدیریت خارج شدید.","success")
    return redirect(url_for("home"))

@app.errorhandler(400)
def bad_request(error):
    return page("درخواست نامعتبر", "<div class='panel'><h2>درخواست نامعتبر</h2><p>صفحه را تازه‌سازی کنید و دوباره تلاش کنید.</p></div>"),400

@app.errorhandler(404)
def not_found(_error):
    return page("یافت نشد","<div class='panel'><h2>صفحه پیدا نشد</h2><a href='/'>بازگشت به خانه</a></div>"),404

if __name__ == "__main__":
    init_db()
    # Local development only. Use a production WSGI server (e.g. gunicorn)
    # behind HTTPS for deployment.
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT","5000")), debug=False)
