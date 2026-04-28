import hashlib
import os
import sqlite3
from functools import wraps

from flask import Flask, flash, g, redirect, render_template, request, session, url_for

DATABASE = os.path.join(os.path.dirname(__file__), "users.db")
SECRET_KEY = os.environ.get("FLASK_SECRET_KEY") or os.urandom(24)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


def close_db(_e=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL
        )
        """
    )
    db.commit()


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    if salt is None:
        salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        390000,
        dklen=32,
    )
    return dk.hex(), salt.hex()


def verify_password(password: str, salt_hex: str, stored_hash_hex: str) -> bool:
    salt = bytes.fromhex(salt_hex)
    computed, _ = hash_password(password, salt)
    return computed == stored_hash_hex


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            flash("Требуется вход.", "warning")
            return redirect(url_for("login", next=request.url))
        return view(*args, **kwargs)

    return wrapped


app = Flask(__name__)
app.secret_key = SECRET_KEY
app.teardown_appcontext(close_db)


@app.before_request
def ensure_db():
    init_db()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        if not email or not password:
            flash("Укажите email и пароль.", "error")
            return render_template("register.html"), 400
        pw_hash, salt_hex = hash_password(password)
        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (email, password_hash, salt) VALUES (?, ?, ?)",
                (email, pw_hash, salt_hex),
            )
            db.commit()
        except sqlite3.IntegrityError:
            flash("Пользователь с таким email уже зарегистрирован.", "error")
            return render_template("register.html"), 409
        flash("Регистрация успешна. Войдите.", "success")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        db = get_db()
        row = db.execute(
            "SELECT id, password_hash, salt FROM users WHERE email = ?",
            (email,),
        ).fetchone()
        if row is None or not verify_password(password, row["salt"], row["password_hash"]):
            flash("Неверный email или пароль.", "error")
            return render_template("login.html"), 401
        session.clear()
        session["user_id"] = row["id"]
        session["email"] = email
        flash("Вы вошли.", "success")
        nxt = request.args.get("next") or url_for("profile")
        return redirect(nxt)
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("Вы вышли.", "info")
    return redirect(url_for("index"))


@app.route("/profile")
@login_required
def profile():
    return render_template("profile.html", email=session.get("email"))


if __name__ == "__main__":
    app.run(debug=True)
